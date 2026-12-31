// The connection guard against real sockets, and the routing report against good and bad sessions.
import assert from 'node:assert/strict';
import dgram from 'node:dgram';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import tls from 'node:tls';
import { after, before, describe, it } from 'node:test';
import { encodeErrorResult, encodeFunctionResult } from 'viem';
import { BNB_RPC_DEFAULTS, NymMixnetTransport, installEgressGuard, isNymEntry } from '../dist/index.js';
import { compileVault } from '../scripts/lib/compile-vault.mjs';
import { allowedHosts, buildFlows, measureSession } from '../scripts/lib/routing-session.mjs';
import { renderReport, summarize } from '../scripts/lib/routing-report.mjs';

const { abi } = compileVault();
const checkerUrl = 'https://checker.test/';
const deployment = {
  contractAddress: `0x${'a1'.repeat(20)}`, agent: `0x${'b2'.repeat(20)}`,
  payment: { recipient: `0x${'c3'.repeat(20)}`, amountWei: '1' }, transactions: { payment: { hash: `0x${'d4'.repeat(32)}` } },
};
const flows = buildFlows({ deployment, checkerUrl, abi });

describe('connection guard', () => {
  let server, port, hits;
  before(async () => {
    hits = 0;
    server = http.createServer((_, res) => (hits++, res.end('ok')));
    await new Promise((r) => server.listen(0, '127.0.0.1', r));
    port = server.address().port;
  });
  after(() => server.close());
  const isBlocked = (err) => {
    for (let e = err; e; e = e.cause) if (e.code === 'NYM_MIXNET_FAIL_CLOSED_BLOCKED') return true;
    return false;
  };

  it('only watches before arming, then cuts fetch, raw sockets, http and UDP', async () => {
    const guard = installEgressGuard();
    try {
      assert.equal(await (await fetch(`http://127.0.0.1:${port}/`, { headers: { connection: 'close' } })).text(), 'ok');
      assert.equal(guard.events()[0].action, 'observed');
      assert.equal(guard.events()[0].port, port);
      const before = hits;
      guard.arm();
      await assert.rejects(fetch(`http://localhost:${port}/`), isBlocked);
      await assert.rejects(new Promise((ok, no) => net.connect(port, '127.0.0.1', ok).on('error', no)), isBlocked);
      await assert.rejects(new Promise((ok, no) => http.get({ host: '127.0.0.1', port, agent: false }, ok).on('error', no)), isBlocked);
      const udp = dgram.createSocket('udp4');
      assert.throws(() => udp.send('x', port, '127.0.0.1'), isBlocked);
      udp.close();
      assert.equal(hits, before, 'nothing reached the server');
      assert.equal(guard.events().filter((e) => e.action === 'blocked').length, 4);
      assert.throws(() => installEgressGuard(), /already installed/);
    } finally {
      guard.remove();
    }
    assert.equal(await (await fetch(`http://127.0.0.1:${port}/`)).text(), 'ok');
  });

  // Closing a TLS socket too early made tls.connect throw and crashed the process on Node 24.
  it('refuses TLS connections with a normal error, never a crash', async () => {
    const guard = installEgressGuard();
    const dial = (open) => new Promise((ok, no) => open(ok).on('error', no));
    const before = hits;
    try {
      guard.arm();
      await assert.rejects(fetch(`https://localhost:${port}/`), isBlocked);
      await assert.rejects(dial((ok) => tls.connect({ host: 'localhost', servername: 'localhost', port }, ok)), isBlocked);
      await assert.rejects(dial((ok) => https.get({ host: 'localhost', port, agent: false }, ok)), isBlocked);
      await new Promise((ok, no) => {
        const ws = new WebSocket(`wss://localhost:${port}/`);
        ws.onerror = ok;
        ws.onopen = no;
      });
      await assert.rejects(dial(() => {
        const s = net.connect(port, '127.0.0.1');
        s.write('GET / HTTP/1.0\r\n\r\n'); // written before the refusal arrives
        return s;
      }), isBlocked);
      assert.equal(hits, before, 'nothing reached the server');
      assert.deepEqual(guard.events().map((e) => e.action), Array(5).fill('blocked'));
    } finally {
      guard.remove();
    }
  });

  it('lets an accepted connection through while armed', async () => {
    const guard = installEgressGuard((_, p) => p === port);
    try {
      guard.arm();
      assert.equal(await (await fetch(`http://localhost:${port}/`)).text(), 'ok');
      assert.equal(guard.events().at(-1).action, 'allowed');
    } finally {
      guard.remove();
    }
  });

  it('accepts Nym entry points and nothing that only looks like them', () => {
    assert.ok(isNymEntry('validator.nymtech.net', 443));
    assert.ok(isNymEntry('gateway.example', 9001));
    assert.ok(!isNymEntry('validator.nymtech.net', 80));
    assert.ok(!isNymEntry('nymtech.net.evil.example', 443));
    assert.ok(!isNymEntry('evilnymtech.net', 443));
    assert.ok(!isNymEntry('bsc-dataseed.bnbchain.org', 443));
  });
});

/** The internet as each side sees it. */
function network({ address, throughNym, refusal = 'InvalidRoutePass', failFirst = 0 }) {
  return async (url, init) => {
    if (failFirst-- > 0) throw new Error('mixnet timeout');
    if (url.includes('ipify')) return Response.json({ ip: address });
    if (url === checkerUrl) return Response.json({ throughNym, nymNodeId: throughNym ? 7 : null });
    const { method, params } = JSON.parse(init.body);
    const chain = Object.values(BNB_RPC_DEFAULTS).find((c) => c.rpcUrl === url) ?? BNB_RPC_DEFAULTS['bsc-testnet'];
    if (method === 'eth_chainId') return Response.json({ result: `0x${chain.chainId.toString(16)}` });
    if (method === 'eth_getTransactionReceipt') return Response.json({ result: { status: '0x1' } });
    if (method === 'eth_call' && params[0].from) {
      return Response.json(refusal ? { error: { code: 3, message: 'execution reverted', data: encodeErrorResult({ abi, errorName: refusal }) } } : { result: '0x' });
    }
    if (method === 'eth_call' && params[0].to === deployment.contractAddress) return Response.json({ result: encodeFunctionResult({ abi, functionName: 'nonce', result: 1n }) });
    return Response.json({ result: '0x10' });
  };
}

async function session({ nym = {}, showDirectAddress } = {}) {
  const guard = installEgressGuard();
  try {
    const transport = new NymMixnetTransport({ mode: 'nym-mix-fetch', allowedHosts: allowedHosts(checkerUrl), mixFetchFn: network({ address: '9.9.9.9', throughNym: true, ...nym }) });
    const s = await measureSession({ transport, guard, flows, showDirectAddress, directFetch: network({ address: '1.2.3.4', throughNym: false }) });
    return { connected: true, paddingTraffic: true, run: null, ...s };
  } finally {
    guard.remove();
  }
}

describe('routing report', () => {
  it('passes a clean session, blocks every bypass and hides a local address', async () => {
    const s = await session();
    assert.ok(s.flows.every((f) => f.direct.ok && f.nym.ok));
    assert.deepEqual(Object.values(s.bypass), [true, true, true]);
    assert.equal(s.vaultRefusal, 'InvalidRoutePass');
    assert.ok(!JSON.stringify(s).includes('1.2.3.4'));
    const sum = summarize([s], flows);
    assert.equal(sum.verdict, 'PASS');
    assert.equal(sum.requests.throughNym, flows.length);
    assert.match(renderReport(sum, flows), /Live vault refused to pay without a pass\*\* \| \*\*1 of 1/);
  });

  it('counts failed tries and failed sessions instead of hiding them', async () => {
    const sum = summarize([await session({ nym: { failFirst: 1 } }), { connected: false, startedAt: '2026-12-30T00:00:00Z', error: 'gateway' }], flows);
    assert.deepEqual(sum.sessions, { attempted: 2, connected: 1 });
    assert.equal(sum.requests.failedTries, 1);
    assert.equal(sum.requests.flowsCompleted, flows.length);
    assert.equal(sum.verdict, 'PASS');
  });

  it('stops early on an exit that carries nothing', async () => {
    await assert.rejects(session({ nym: { failFirst: 99 } }), /carried no traffic/);
  });

  const bad = [
    ['the source address did not change', { nym: { address: '1.2.3.4' } }, /address was not hidden/],
    ['the vault would pay without a pass', { nym: { refusal: null } }, /did not refuse/],
    ['the vault refused for another reason', { nym: { refusal: 'Unauthorized' } }, /did not refuse/],
  ];
  for (const [name, options, reason] of bad) {
    it(`fails when ${name}`, async () => {
      const sum = summarize([await session(options)], flows);
      assert.equal(sum.verdict, 'FAIL');
      assert.match(sum.broken.join(), reason);
    });
  }

  it('fails on an accidental direct connection or edited evidence', async () => {
    const s = await session();
    assert.match(summarize([{ ...s, accidentalDirectConnections: 1 }], flows).broken.join(), /direct connection/);
    const edited = structuredClone(s);
    edited.evidence.calls[0].latencyMs += 1;
    assert.match(summarize([edited], flows).broken.join(), /signature/);
  });

  it('fails with nothing measured', () => {
    assert.equal(summarize([], flows).verdict, 'FAIL');
  });
});
