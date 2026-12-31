import dgram from 'node:dgram';
import net from 'node:net';
import { MixnetLeakBlockedError } from './transport.js';

export interface EgressEvent {
  at: string;
  host: string;
  port: number;
  action: 'observed' | 'allowed' | 'blocked';
}

export interface EgressGuard {
  /** From here on, only connections accepted by the rule may open. */
  arm(): void;
  /** Restores normal networking. */
  remove(): void;
  events(): EgressEvent[];
}

/** Joining Nym needs its directory, and a gateway on port 9001. Nothing else may connect directly. */
export function isNymEntry(host: string, port: number): boolean {
  return port === 9001 || (port === 443 && /(^|\.)nymtech\.net$/.test(host));
}

type ConnectTarget = { host?: string; port?: number | string; path?: string };

function connectTarget(args: unknown[]): ConnectTarget {
  const first = args[0];
  if (Array.isArray(first)) return connectTarget(first); // net.connect passes its arguments pre-packed
  if (first && typeof first === 'object') return first as ConnectTarget;
  if (typeof first === 'string' && !/^\d+$/.test(first)) return { path: first };
  return { port: first as number, host: typeof args[1] === 'string' ? args[1] : undefined };
}

let active = false;

/**
 * Watches every TCP connection this process opens, including fetch, https, WebSocket and
 * third-party packages. Once armed it closes any connection the rule does not accept, before
 * a packet leaves, and it refuses UDP. It does not cover child processes, worker threads or native add-ons.
 */
export function installEgressGuard(allow: (host: string, port: number) => boolean = isNymEntry): EgressGuard {
  if (active) throw new Error('An egress guard is already installed');
  active = true;
  const log: EgressEvent[] = [];
  let armed = false;
  const record = (host: string, port: number, action: EgressEvent['action']) => {
    log.push({ at: new Date().toISOString(), host, port, action });
  };
  const refusal = (host: string, port: number) =>
    new MixnetLeakBlockedError(`Direct connection to ${host}:${port} blocked: only Nym may connect from this process`, `${host}:${port}`);

  const connect = net.Socket.prototype.connect;
  const guarded = function (this: net.Socket, ...args: unknown[]) {
    const target = connectTarget(args);
    if (!target.path) {
      const host = target.host ?? 'localhost';
      const port = Number(target.port);
      const ok = !armed || allow(host, port);
      record(host, port, !armed ? 'observed' : ok ? 'allowed' : 'blocked');
      if (!ok) {
        // Nothing is dialled, but the socket is closed one tick later. tls.connect and fetch still
        // set up the socket after this returns, and closing it now makes tls.connect throw before
        // fetch listens for errors, which crashes the process on Node 24.
        (this as { connecting: boolean }).connecting = true; // holds early writes back until the close
        process.nextTick(() => this.destroy(refusal(host, port)));
        return this;
      }
    }
    return (connect as (...a: unknown[]) => net.Socket).apply(this, args);
  };
  net.Socket.prototype.connect = guarded as typeof connect;

  const send = dgram.Socket.prototype.send;
  dgram.Socket.prototype.send = function (this: dgram.Socket, ...args: unknown[]) {
    if (armed) {
      record('udp', 0, 'blocked');
      throw refusal('udp', 0);
    }
    return (send as (...a: unknown[]) => void).apply(this, args);
  } as typeof send;

  return {
    arm: () => {
      armed = true;
    },
    remove: () => {
      if (net.Socket.prototype.connect === guarded) net.Socket.prototype.connect = connect;
      dgram.Socket.prototype.send = send;
      active = false;
      armed = false;
    },
    events: () => [...log],
  };
}
