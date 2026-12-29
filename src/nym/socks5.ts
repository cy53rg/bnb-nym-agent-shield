import net from 'node:net';
import tls from 'node:tls';

export interface Socks5HttpResponse {
  status: number;
  statusText: string;
  headers: Record<string, string>;
  body: Buffer;
}

function readExact(socket: net.Socket, length: number, existing: Buffer): Promise<{ chunk: Buffer; rest: Buffer }> {
  return new Promise((resolve, reject) => {
    let buf = existing;
    if (buf.length >= length) {
      resolve({ chunk: buf.subarray(0, length), rest: buf.subarray(length) });
      return;
    }
    const onData = (data: Buffer) => {
      buf = Buffer.concat([buf, data]);
      if (buf.length >= length) {
        cleanup();
        resolve({ chunk: buf.subarray(0, length), rest: buf.subarray(length) });
      }
    };
    const onError = (err: Error) => {
      cleanup();
      reject(err);
    };
    const onClose = () => {
      cleanup();
      reject(new Error('SOCKS5 proxy closed connection unexpectedly during handshake'));
    };
    const cleanup = () => {
      socket.off('data', onData);
      socket.off('error', onError);
      socket.off('close', onClose);
    };
    socket.on('data', onData);
    socket.on('error', onError);
    socket.on('close', onClose);
  });
}

function parseHttpResponse(raw: Buffer): Socks5HttpResponse {
  const sep = raw.indexOf('\r\n\r\n');
  if (sep < 0) {
    throw new Error('Malformed HTTP response received over SOCKS5 tunnel');
  }
  const headerPart = raw.subarray(0, sep).toString('latin1');
  let body = raw.subarray(sep + 4);
  const lines = headerPart.split('\r\n');
  const statusLine = lines[0] ?? 'HTTP/1.1 500';
  const match = statusLine.match(/^HTTP\/\d\.\d\s+(\d{3})\s*(.*)$/);
  const status = match ? Number.parseInt(match[1], 10) : 500;
  const statusText = match ? match[2] : '';

  const headers: Record<string, string> = {};
  for (let i = 1; i < lines.length; i++) {
    const idx = lines[i].indexOf(':');
    if (idx > 0) {
      const k = lines[i].slice(0, idx).trim().toLowerCase();
      const v = lines[i].slice(idx + 1).trim();
      headers[k] = v;
    }
  }

  if (headers['transfer-encoding']?.toLowerCase().includes('chunked')) {
    const chunks: Buffer[] = [];
    let offset = 0;
    while (offset < body.length) {
      const crlf = body.indexOf('\r\n', offset);
      if (crlf < 0) break;
      const sizeHex = body.subarray(offset, crlf).toString('ascii').trim().split(';')[0];
      const size = Number.parseInt(sizeHex, 16);
      if (!Number.isFinite(size) || size === 0) break;
      const start = crlf + 2;
      chunks.push(body.subarray(start, start + size));
      offset = start + size + 2;
    }
    body = Buffer.concat(chunks);
  }

  return { status, statusText, headers, body };
}

/**
 * Real RFC 1928 SOCKS5h client using ATYP=0x03 (DOMAINNAME) so DNS resolution
 * is performed remotely at the Nym SOCKS5 exit gateway (zero local DNS leak).
 */
export async function fetchViaSocks5h(
  socks5hProxyUrl: string,
  targetUrl: string,
  init?: RequestInit,
  timeoutMs = 30000,
): Promise<Response> {
  if (!socks5hProxyUrl.startsWith('socks5h://')) {
    throw new Error('SOCKS5 proxy URL must use socks5h:// scheme for remote DNS resolution');
  }
  const proxy = new URL(socks5hProxyUrl);
  const proxyHost = proxy.hostname || '127.0.0.1';
  const proxyPort = proxy.port ? Number.parseInt(proxy.port, 10) : 1080;

  const target = new URL(targetUrl);
  const isHttps = target.protocol === 'https:';
  const targetHost = target.hostname;
  const targetPort = target.port ? Number.parseInt(target.port, 10) : isHttps ? 443 : 80;
  const hostBytes = Buffer.from(targetHost, 'utf8');
  if (hostBytes.length === 0 || hostBytes.length > 255) {
    throw new Error(`Invalid target hostname length for SOCKS5 ATYP=0x03: ${targetHost}`);
  }

  const socket = await new Promise<net.Socket>((resolve, reject) => {
    const s = net.connect({ host: proxyHost, port: proxyPort });
    s.setTimeout(timeoutMs, () => {
      s.destroy(new Error(`SOCKS5 proxy connection timed out (${proxyHost}:${proxyPort})`));
    });
    s.once('connect', () => resolve(s));
    s.once('error', reject);
  });

  try {
    // 1. RFC 1928 greeting: VER=5, NMETHODS=1, METHOD=0x00 (no auth)
    socket.write(Buffer.from([0x05, 0x01, 0x00]));
    const greet = await readExact(socket, 2, Buffer.alloc(0));
    if (greet.chunk[0] !== 0x05 || greet.chunk[1] !== 0x00) {
      throw new Error(`SOCKS5 proxy rejected no-auth greeting (reply: ${greet.chunk.toString('hex')})`);
    }

    // 2. RFC 1928 CONNECT request with ATYP=0x03 (DOMAINNAME) -> remote DNS only
    const portBuf = Buffer.alloc(2);
    portBuf.writeUInt16BE(targetPort, 0);
    const reqBuf = Buffer.concat([
      Buffer.from([0x05, 0x01, 0x00, 0x03, hostBytes.length]),
      hostBytes,
      portBuf,
    ]);
    socket.write(reqBuf);

    const head = await readExact(socket, 4, greet.rest);
    if (head.chunk[0] !== 0x05 || head.chunk[1] !== 0x00) {
      throw new Error(`SOCKS5 CONNECT failed with REP=0x${head.chunk[1].toString(16)}`);
    }
    const atyp = head.chunk[3];
    let rest = head.rest;
    if (atyp === 0x01) {
      rest = (await readExact(socket, 6, rest)).rest; // 4-byte IPv4 + 2-byte port
    } else if (atyp === 0x03) {
      const lenRead = await readExact(socket, 1, rest);
      rest = (await readExact(socket, lenRead.chunk[0] + 2, lenRead.rest)).rest;
    } else if (atyp === 0x04) {
      rest = (await readExact(socket, 18, rest)).rest; // 16-byte IPv6 + 2-byte port
    } else {
      throw new Error(`Unsupported SOCKS5 reply ATYP=0x${atyp.toString(16)}`);
    }

    // 3. Wrap TLS for HTTPS targets or use tunnel socket directly for HTTP
    const stream: net.Socket | tls.TLSSocket = isHttps
      ? await new Promise<tls.TLSSocket>((resolve, reject) => {
          const ts = tls.connect({ socket, servername: targetHost });
          ts.once('secureConnect', () => resolve(ts));
          ts.once('error', reject);
        })
      : socket;

    const method = (init?.method ?? 'GET').toUpperCase();
    const pathAndQuery = `${target.pathname || '/'}${target.search}`;
    const bodyBuf =
      typeof init?.body === 'string'
        ? Buffer.from(init.body, 'utf8')
        : init?.body instanceof Uint8Array
          ? Buffer.from(init.body)
          : Buffer.alloc(0);

    const hdrs = new Headers(init?.headers);
    hdrs.set('host', target.host);
    hdrs.set('connection', 'close');
    hdrs.set('accept-encoding', 'identity');
    if (bodyBuf.length > 0 && !hdrs.has('content-length')) {
      hdrs.set('content-length', String(bodyBuf.length));
    }

    const headerLines = [`${method} ${pathAndQuery} HTTP/1.1`];
    hdrs.forEach((v, k) => headerLines.push(`${k}: ${v}`));
    const rawReq = Buffer.concat([Buffer.from(`${headerLines.join('\r\n')}\r\n\r\n`, 'utf8'), bodyBuf]);

    const rawResp = await new Promise<Buffer>((resolve, reject) => {
      const chunks: Buffer[] = rest.length > 0 && !isHttps ? [rest] : [];
      stream.on('data', (d: Buffer) => chunks.push(d));
      stream.once('end', () => resolve(Buffer.concat(chunks)));
      stream.once('error', reject);
      stream.write(rawReq);
    });

    const parsed = parseHttpResponse(rawResp);
    return new Response(new Uint8Array(parsed.body), {
      status: parsed.status,
      statusText: parsed.statusText,
      headers: parsed.headers,
    });
  } finally {
    socket.destroy();
  }
}
