import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import {
  auditMixnetLeakSurface,
  BnbMixnetRpcClient,
  checkPqPayloadBudget,
  createBnbX402Challenge,
  decryptHybridHndl,
  detectPqCapabilities,
  encryptHybridHndl,
  evaluateBnbPqReadiness,
  FileReplayStore,
  generateHybridKemKeys,
  generateHybridSigningKeys,
  MixnetLeakBlockedError,
  NymMixnetTransport,
  signHybridAttestation,
  verifyBnbX402Payment,
  verifyHybridAttestation,
} from '../dist/index.js';
import { createBnbNymMcpServer } from '../dist/mcp/server.js';

function jsonResponse(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  });
}

describe('Nym Mixnet Fail-Closed Leak Guard & Routing Evidence', () => {
  it('hard-blocks clearnet fallback when Nym mixnet is unavailable in failClosed mode', async () => {
    const transport = new NymMixnetTransport({
      mode: 'strict-fail-closed',
      failClosed: true,
    });

    await assert.rejects(
      () =>
        transport.fetch(
          'https://data-seed-prebsc-1-s1.bnbchain.org:8545',
          { method: 'POST' },
          'eth_chainId',
        ),
      MixnetLeakBlockedError,
    );

    const audit = transport.audit();
    assert.equal(audit.clearnetLeakCount, 0);
    assert.equal(audit.blockedAttemptsCount, 1);
    assert.equal(audit.failClosedEnforced, true);
  });

  it('routes BSC JSON-RPC via Nym mixFetch and emits a PQ-signed Routing Evidence Report with zero leaks', async () => {
    const mockMixFetch = async (_url, init) => {
      const req = JSON.parse(String(init?.body ?? '{}'));
      if (req.method === 'eth_chainId') return jsonResponse({ jsonrpc: '2.0', id: req.id, result: '0x61' });
      if (req.method === 'eth_getBalance')
        return jsonResponse({ jsonrpc: '2.0', id: req.id, result: '0xde0b6b3a7640000' });
      if (req.method === 'eth_getTransactionCount')
        return jsonResponse({ jsonrpc: '2.0', id: req.id, result: '0x2' });
      if (req.method === 'eth_getCode') return jsonResponse({ jsonrpc: '2.0', id: req.id, result: '0x' });
      return jsonResponse({ jsonrpc: '2.0', id: req.id, result: null });
    };

    const transport = new NymMixnetTransport({
      mode: 'nym-mix-fetch',
      failClosed: true,
      mixFetchFn: mockMixFetch,
      cspHeader: "default-src 'self'; connect-src 'self' wss://*.nymtech.net;",
    });

    const rpc = new BnbMixnetRpcClient({ network: 'bsc-testnet', transport });
    const preflight = await rpc.preflightAccount('0x0EAa4D0e6776d78DEB6569c05563F45F22c16Db5', 1000n);

    assert.equal(preflight.verdict, 'WARN');
    assert.equal(preflight.chainId, 97);
    assert.equal(preflight.balanceBnb, '1.000000');
    assert.equal(preflight.pubkeyExposedOnChain, true);

    const evidence = transport.generateSignedEvidenceReport();
    assert.equal(evidence.audit.verdict, 'PASS');
    assert.equal(evidence.telemetrySummary.mixnetRoutedCalls, 4);
    assert.equal(evidence.telemetrySummary.clearnetFallbackCalls, 0);
    assert.match(evidence.evidenceHash, /^0x[0-9a-f]{64}$/);

    const { pqAttestation, ...body } = evidence;
    assert.equal(verifyHybridAttestation(body, pqAttestation).valid, true);
  });

  it('flags local DNS leak risk when SOCKS5 omits remote DNS (socks5:// instead of socks5h://)', async () => {
    const audit = auditMixnetLeakSurface({
      mode: 'nym-socks5',
      failClosed: true,
      socks5ProxyUrl: 'socks5://127.0.0.1:1080',
    });
    assert.equal(audit.verdict, 'FAIL');
    assert.equal(audit.dnsLeakProtected, false);

    const transport = new NymMixnetTransport({
      mode: 'nym-socks5',
      failClosed: true,
      socks5ProxyUrl: 'socks5://127.0.0.1:1080',
    });
    await assert.rejects(
      () => transport.fetch('https://bsc-dataseed.bnbchain.org', { method: 'POST' }, 'eth_blockNumber'),
      MixnetLeakBlockedError,
    );
  });

  it('enforces allowedHosts egress allowlist strictly', async () => {
    const transport = new NymMixnetTransport({
      mode: 'nym-mix-fetch',
      failClosed: true,
      allowedHosts: ['bsc-dataseed.bnbchain.org'],
      mixFetchFn: async () => jsonResponse({ ok: true }),
    });
    await assert.rejects(
      () => transport.fetch('https://untrusted-rpc.example', { method: 'POST' }, 'eth_chainId'),
      MixnetLeakBlockedError,
    );
  });
});

describe('Post-Quantum Security (NIST FIPS 203/204 + WOTS Fallback + Budget)', () => {
  it('round-trips X25519+ML-KEM-768 HNDL encryption and rejects tamper and downgrade', () => {
    const caps = detectPqCapabilities();
    if (!caps.nativeMlKem768) return;

    const kemKeys = generateHybridKemKeys();
    const secretLog = JSON.stringify({ agent: '0x0EAa4D0e6776d78DEB6569c05563F45F22c16Db5', tx: '0xabc' });
    const env = encryptHybridHndl(secretLog, kemKeys.x25519PublicKeyDer, kemKeys.mlKem768PublicKeyDer);
    const decrypted = decryptHybridHndl(env, kemKeys.x25519PrivateKeyDer, kemKeys.mlKem768PrivateKeyDer);
    assert.equal(decrypted.toString('utf8'), secretLog);

    // Tamper ciphertext
    const tampered = { ...env, ciphertext: Buffer.from('corrupted').toString('base64') };
    assert.throws(() =>
      decryptHybridHndl(tampered, kemKeys.x25519PrivateKeyDer, kemKeys.mlKem768PrivateKeyDer),
    );

    // Downgrade algorithm header
    const downgraded = { ...env, header: { ...env.header, kemAlg: 'X25519-only' } };
    assert.throws(
      () => decryptHybridHndl(downgraded, kemKeys.x25519PrivateKeyDer, kemKeys.mlKem768PrivateKeyDer),
      /downgraded/i,
    );
  });

  it('signs and verifies hybrid Ed25519+ML-DSA-65 receipts, rejects independent tampering, and checks 8KB header budget', () => {
    const keys = generateHybridSigningKeys();
    const payload = { orderId: 'bnb-001', amountWei: '1000000000000000' };
    const receipt = signHybridAttestation(payload, keys);

    assert.equal(verifyHybridAttestation(payload, receipt).valid, true);
    assert.equal(verifyHybridAttestation({ ...payload, amountWei: '2' }, receipt).valid, false);

    // Independent classical tamper
    const badEd = { ...receipt, ed25519Signature: Buffer.alloc(64, 7).toString('base64') };
    assert.equal(verifyHybridAttestation(payload, badEd).valid, false);

    // Independent PQ tamper
    if (receipt.mlDsa65Signature) {
      const badMlDsa = { ...receipt, mlDsa65Signature: Buffer.alloc(128, 9).toString('base64') };
      assert.equal(verifyHybridAttestation(payload, badMlDsa).valid, false);
    }

    // Downgrade stripping PQ signature
    if (receipt.sigAlg === 'Ed25519+ML-DSA-65') {
      const stripped = { ...receipt, mlDsa65Signature: undefined };
      assert.equal(verifyHybridAttestation(payload, stripped).valid, false);
    }

    const budget = checkPqPayloadBudget(receipt);
    assert.equal(budget.fitsHttpHeader8KB, true);
    assert.equal(budget.withinEvmCalldataCommitment, true);
  });

  it('round-trips WOTS-SHA3-256 zero-dependency fallback and rejects tamper', () => {
    const baseKeys = generateHybridSigningKeys();
    const wotsKeys = {
      ed25519PublicKeyDer: baseKeys.ed25519PublicKeyDer,
      ed25519PrivateKeyDer: baseKeys.ed25519PrivateKeyDer,
      sigAlg: 'Ed25519+WOTS-SHA3-256',
    };
    const payload = { mode: 'wots-fallback', ok: true };
    const receipt = signHybridAttestation(payload, wotsKeys);
    assert.equal(receipt.sigAlg, 'Ed25519+WOTS-SHA3-256');
    assert.equal(verifyHybridAttestation(payload, receipt).valid, true);

    const tamperedWots = { ...receipt, wotsSignature: [...receipt.wotsSignature] };
    tamperedWots.wotsSignature[0] = '00'.repeat(32);
    assert.equal(verifyHybridAttestation(payload, tamperedWots).valid, false);
  });

  it('scores BNB PQ readiness deterministically across clearnet vs mixnet + PQ setups', () => {
    const risky = evaluateBnbPqReadiness({
      chain: 'bsc-mainnet',
      target: '0x0EAa4D0e6776d78DEB6569c05563F45F22c16Db5',
      isContract: false,
      nonce: 12,
      usesSmartAccount: false,
      anchorsPqCommitments: false,
      routesViaNymMixnet: false,
    });
    assert.equal(risky.verdict, 'FAIL');

    const hardened = evaluateBnbPqReadiness({
      chain: 'bsc-testnet',
      target: '0x0EAa4D0e6776d78DEB6569c05563F45F22c16Db5',
      isContract: true,
      nonce: 0,
      usesSmartAccount: true,
      anchorsPqCommitments: true,
      routesViaNymMixnet: true,
    });
    assert.equal(hardened.verdict, 'PASS');
    assert.equal(hardened.score, 100);
  });
});

describe('BNB x402 Payment Guard, Replay Protection & MCP E2E', () => {
  it('verifies a settled BNB payment over Nym mixnet, emits PQ receipt, and blocks replay across restarts', async () => {
    const recipient = '0x0EAa4D0e6776d78DEB6569c05563F45F22c16Db5';
    const txHash = '0x' + 'ab'.repeat(32);
    const challenge = createBnbX402Challenge({
      network: 'bsc-testnet',
      resource: '/api/v1/private-oracle',
      recipient,
      amountWei: '1000000000000000',
    });

    const mockMixFetch = async (_url, init) => {
      const req = JSON.parse(String(init?.body ?? '{}'));
      if (req.method === 'eth_getTransactionByHash') {
        return jsonResponse({
          jsonrpc: '2.0',
          id: req.id,
          result: {
            from: '0x1111111111111111111111111111111111111111',
            to: recipient,
            value: '0x38d7ea4c68000',
            input: challenge.memoTag,
          },
        });
      }
      if (req.method === 'eth_getTransactionReceipt') {
        return jsonResponse({
          jsonrpc: '2.0',
          id: req.id,
          result: { status: '0x1', blockNumber: '0x2a' },
        });
      }
      return jsonResponse({ jsonrpc: '2.0', id: req.id, result: null });
    };

    const transport = new NymMixnetTransport({
      mode: 'nym-mix-fetch',
      failClosed: true,
      mixFetchFn: mockMixFetch,
    });
    const rpc = new BnbMixnetRpcClient({ network: 'bsc-testnet', transport });

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'bnb-nym-replay-'));
    const replayFile = path.join(tmpDir, 'replay.json');
    const store1 = new FileReplayStore(replayFile);
    const keys = generateHybridSigningKeys();

    const first = await verifyBnbX402Payment({ rpc, challenge, txHash, replayStore: store1, signingKeys: keys });
    assert.equal(first.verified, true);
    assert.match(first.pqCommitment, /^0x[0-9a-f]{64}$/);

    // Simulate process restart with new FileReplayStore instance
    const store2 = new FileReplayStore(replayFile);
    const second = await verifyBnbX402Payment({ rpc, challenge, txHash, replayStore: store2, signingKeys: keys });
    assert.equal(second.verified, false);
    assert.match(second.reason, /replay/i);
  });

  it('rejects cross-resource memoTag mismatch in x402 verification', async () => {
    const recipient = '0x0EAa4D0e6776d78DEB6569c05563F45F22c16Db5';
    const txHash = '0x' + 'cd'.repeat(32);
    const challenge = createBnbX402Challenge({
      network: 'bsc-testnet',
      resource: '/api/v1/resource-A',
      recipient,
      amountWei: '1000000000000000',
    });

    const mockMixFetch = async (_url, init) => {
      const req = JSON.parse(String(init?.body ?? '{}'));
      if (req.method === 'eth_getTransactionByHash') {
        return jsonResponse({
          jsonrpc: '2.0',
          id: req.id,
          result: {
            from: '0x1111111111111111111111111111111111111111',
            to: recipient,
            value: '0x38d7ea4c68000',
            input: '0xdeadbeefcafebabe',
          },
        });
      }
      if (req.method === 'eth_getTransactionReceipt') {
        return jsonResponse({ jsonrpc: '2.0', id: req.id, result: { status: '0x1', blockNumber: '0x2b' } });
      }
      return jsonResponse({ jsonrpc: '2.0', id: req.id, result: null });
    };

    const transport = new NymMixnetTransport({ mode: 'nym-mix-fetch', failClosed: true, mixFetchFn: mockMixFetch });
    const rpc = new BnbMixnetRpcClient({ network: 'bsc-testnet', transport });
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'bnb-nym-xres-'));
    const store = new FileReplayStore(path.join(tmpDir, 'replay.json'));

    const res = await verifyBnbX402Payment({ rpc, challenge, txHash, replayStore: store });
    assert.equal(res.verified, false);
    assert.match(res.reason, /memoTag/i);
  });

  it('exposes all 8 MCP tools over InMemoryTransport and returns valid JSON outputs', async () => {
    const server = createBnbNymMcpServer();
    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    await server.connect(serverTransport);

    const client = new Client({ name: 'test-client', version: '1.0.0' }, { capabilities: {} });
    await client.connect(clientTransport);

    const listed = await client.listTools();
    const names = listed.tools.map((t) => t.name);
    assert.equal(names.length, 8);
    assert.ok(names.includes('bnb_nym_audit_privacy'));
    assert.ok(names.includes('bnb_nym_routing_report'));
    assert.ok(names.includes('bnb_pq_readiness'));

    const auditCall = await client.callTool({
      name: 'bnb_nym_audit_privacy',
      arguments: {
        mode: 'nym-mix-fetch',
        failClosed: true,
        cspHeader: "default-src 'self'; connect-src 'self' wss://*.nymtech.net;",
      },
    });
    assert.equal(JSON.parse(auditCall.content[0].text).verdict, 'PASS');

    const reportCall = await client.callTool({ name: 'bnb_nym_routing_report', arguments: {} });
    const parsedReport = JSON.parse(reportCall.content[0].text);
    assert.equal(parsedReport.payloadBudget.fitsHttpHeader8KB, true);

    await client.close();
  });
});
