// The whole journey against the real vault bytecode and the real checker.
// Only the network is simulated, and the normal fetch throws if anything uses it.
import assert from 'node:assert/strict';
import { after, before, describe, it } from 'node:test';
import { createEVM } from '@ethereumjs/evm';
import { Account, Address, bytesToHex, hexToBytes } from '@ethereumjs/util';
import { decodeFunctionData, keccak256, parseEther, parseTransaction, recoverTransactionAddress } from 'viem';
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';
import { createChecker } from '../checker/core.mjs';
import { ExitDirectory } from '../checker/directory.mjs';
import { BnbMixnetRpcClient, NymMixnetTransport, generateHybridSigningKeys, verifyHybridAttestation } from '../dist/index.js';
import { compileVault } from '../scripts/lib/compile-vault.mjs';
import { POLICY, runPrivateAgentPayment } from '../scripts/lib/private-agent-payment.mjs';

const contract = compileVault();
const RPC = 'https://rpc.test/';
const EXIT = '185.100.86.129';
const RECIPIENT = '0x00000000000000000000000000000000000000bb';
const owner = privateKeyToAccount(generatePrivateKey());
const agent = privateKeyToAccount(generatePrivateKey());
const checkerAccount = privateKeyToAccount(generatePrivateKey());
const checker = { url: 'https://checker.test/', address: checkerAccount.address };
const signingKeys = generateHybridSigningKeys();
const addr = (a) => new Address(hexToBytes(a));

/** A one-node BSC Testnet running real bytecode, plus the checker, behind one mixnet fetch. */
async function world(opts = {}) {
  const { chainId = 97, exitIp = EXIT, staleNonce = false, signer = checkerAccount, ownerBalance = parseEther('1') } = opts;
  let { dropFirst = 0, loseReplyTo = 0, codeLag = 0, holdPayments = 0 } = opts;
  const evm = await createEVM();
  evm.common.chainId = () => 97n;
  await evm.stateManager.putAccount(addr(owner.address), new Account(0n, ownerBalance));
  const w = { sent: [], receipts: new Map(), nonces: new Map(), calls: 0, clock: 1_700_000_000_000 };
  const block = () => ({
    header: { timestamp: BigInt(Math.floor(w.clock / 1000)), number: 100n, gasLimit: 30_000_000n, baseFeePerGas: 1n, coinbase: addr(`0x${'0'.repeat(40)}`), prevRandao: new Uint8Array(32), getBlobGasPrice: () => 1n },
  });
  const run = async ({ from, to, data = '0x', value = 0n }) => {
    const r = await evm.runCall({ caller: addr(from), origin: addr(from), to: to && addr(to), data: hexToBytes(data), value: BigInt(value), gasLimit: 8_000_000n, block: block() });
    return { failed: r.execResult.exceptionError, data: bytesToHex(r.execResult.returnValue), logs: r.execResult.logs ?? [], created: r.createdAddress?.toString() };
  };
  w.balance = async (a) => (await evm.stateManager.getAccount(addr(a)))?.balance ?? 0n;

  async function rpc(method, params) {
    switch (method) {
      case 'eth_chainId': return `0x${chainId.toString(16)}`;
      case 'eth_getBalance': return `0x${(await w.balance(params[0])).toString(16)}`;
      case 'eth_gasPrice': return '0x5f5e100';
      case 'eth_getCode': return codeLag-- > 0 ? '0x' : bytesToHex(await evm.stateManager.getCode(addr(params[0])));
      case 'eth_estimateGas': return '0x186a0';
      case 'eth_getTransactionCount': return staleNonce ? '0x0' : `0x${(w.nonces.get(params[0]) ?? 0).toString(16)}`;
      case 'eth_getTransactionReceipt': return w.receipts.get(params[0]) ?? null;
      case 'eth_call': {
        const r = await run(params[0].from ? params[0] : { ...params[0], from: RECIPIENT });
        if (r.failed) throw { code: 3, message: 'execution reverted', data: r.data };
        return r.data;
      }
      case 'eth_sendRawTransaction': {
        const hash = keccak256(params[0]);
        if (w.receipts.has(hash)) throw { code: -32000, message: 'already known' };
        const tx = parseTransaction(params[0]);
        const from = await recoverTransactionAddress({ serializedTransaction: params[0] });
        assert.equal(tx.chainId, 97);
        if (from === agent.address && holdPayments-- > 0) throw new Error('operation timed out');
        const nonce = w.nonces.get(from) ?? 0;
        if ((tx.nonce ?? 0) < nonce) throw { code: -32000, message: 'nonce too low' };
        assert.equal(tx.nonce ?? 0, nonce, 'no gaps');
        w.nonces.set(from, nonce + 1);
        const r = await run({ from, to: tx.to, data: tx.data, value: tx.value });
        w.sent.push({ hash, from, tx });
        w.receipts.set(hash, {
          status: r.failed ? '0x0' : '0x1', blockNumber: '0x64', gasUsed: '0x5208', contractAddress: r.created ?? null,
          logs: r.logs.map(([a, topics, data]) => ({ address: bytesToHex(a), topics: topics.map((t) => bytesToHex(t)), data: bytesToHex(data) })),
        });
        return hash;
      }
      default: throw new Error(`unexpected ${method}`);
    }
  }

  const nodes = Array.from({ length: 60 }, (_, i) => ({ node_id: i, ip_addresses: [i === 29 ? EXIT : `198.51.100.${i}`], supported_roles: { exit_ipr: true } }));
  const handle = createChecker({
    account: signer, now: () => w.clock,
    directory: new ExitDirectory({ now: () => w.clock, fetchFn: async () => Response.json({ nodes: { data: nodes } }) }),
  });
  w.passes = 0;
  w.fetch = async (url, init) => {
    w.calls++;
    if (dropFirst-- > 0) throw new Error('operation timed out');
    if (url === checker.url) {
      if (init.method === 'POST') w.passes++;
      return handle(new Request(url, { method: init.method, headers: init.headers, body: init.body }), exitIp);
    }
    const { id, method, params } = JSON.parse(init.body);
    let reply;
    try {
      reply = { jsonrpc: '2.0', id, result: await rpc(method, params) };
    } catch (error) {
      if (error instanceof Error) throw error;
      reply = { jsonrpc: '2.0', id, error };
    }
    if (method === 'eth_sendRawTransaction' && loseReplyTo && w.sent.length === loseReplyTo) {
      loseReplyTo = 0;
      throw new Error('connection dropped');
    }
    return Response.json(reply);
  };
  return w;
}

function setup(w, extra = {}) {
  const transport = new NymMixnetTransport({ mode: 'nym-mix-fetch', mixFetchFn: w.fetch, allowedHosts: ['rpc.test', 'checker.test'] });
  const rpc = new BnbMixnetRpcClient({ network: 'bsc-testnet', rpcUrl: RPC, transport, retry: { attempts: extra.attempts ?? 3 } });
  return {
    transport, rpc, owner, agent, checker, signingKeys, contract, recipient: RECIPIENT, now: () => w.clock,
    resourceHash: `0x${'11'.repeat(32)}`, pollMs: 1, receiptTries: 5, ...extra,
  };
}
/** Keeps a JSON copy, as the command does on disk. */
function disk() {
  const d = { saved: {} };
  d.saveState = (s) => { d.saved = JSON.parse(JSON.stringify(s)); };
  return d;
}

describe('Private agent payment: real vault, real checker, every request through Nym', () => {
  const realFetch = globalThis.fetch;
  before(() => { globalThis.fetch = () => { throw new Error('CLEARNET FETCH USED'); }; });
  after(() => { globalThis.fetch = realFetch; });

  it('launches, is refused without a pass, then pays from the vault with one', async () => {
    const w = await world();
    const out = await runPrivateAgentPayment(setup(w));
    assert.deepEqual(w.sent.map((s) => s.from), [owner.address, owner.address, agent.address]);
    assert.equal(out.refused.paymentWithoutPass, 'InvalidRoutePass');
    assert.equal(out.refused.paymentOverLimit, 'ExceedsPerTxCap');
    assert.equal(out.refused.unapprovedRecipient, 'RecipientNotAllowed');
    assert.equal(out.refused.agentWithdrawal, 'Unauthorized');
    assert.equal(await w.balance(RECIPIENT), POLICY.paymentWei);
    assert.equal(await w.balance(out.contractAddress), POLICY.depositWei - POLICY.paymentWei);
    assert.equal(out.checker.passFromNymNode, 29);
    assert.equal(out.routing.clearnetCalls, 0);
    assert.equal(out.routing.mixnetCalls, w.calls);
    const [payment] = decodeFunctionData({ abi: contract.abi, data: w.sent[2].tx.data }).args;
    assert.equal(payment.evidenceHash, out.signedRoutingEvidence.evidenceHash);
    const { pqAttestation, ...evidence } = out.signedRoutingEvidence;
    assert.ok(verifyHybridAttestation(evidence, pqAttestation).valid);
    assert.ok(!JSON.stringify(out).includes('"raw"'));
  });

  it('spends nothing when the checker says the route is not Nym', async () => {
    const w = await world({ exitIp: '203.0.113.7' });
    await assert.rejects(runPrivateAgentPayment(setup(w)), /does not recognise this route/);
    assert.equal(w.sent.length, 0);
  });

  it('stops when the checker uses a key the owner did not choose', async () => {
    const w = await world({ signer: privateKeyToAccount(generatePrivateKey()) });
    await assert.rejects(runPrivateAgentPayment(setup(w)), /unexpected key/);
    assert.equal(w.sent.length, 0);
  });

  it('retries dropped requests through the mixnet and records the failures', async () => {
    const out = await runPrivateAgentPayment(setup(await world({ dropFirst: 2 })));
    assert.equal(out.routing.failedMixnetTriesRetried, 2);
    assert.equal(out.routing.clearnetCalls, 0);
  });

  it('does not send twice when the reply to a broadcast is lost', async () => {
    for (const loseReplyTo of [1, 3]) {
      const w = await world({ loseReplyTo });
      await runPrivateAgentPayment(setup(w));
      assert.equal(w.sent.length, 3);
      assert.equal(await w.balance(RECIPIENT), POLICY.paymentWei);
    }
  });

  it('resumes after a crash with the same signed transactions', async () => {
    const w = await world({ loseReplyTo: 1 });
    const d = disk();
    await assert.rejects(runPrivateAgentPayment(setup(w, { attempts: 1, saveState: d.saveState })), /connection dropped/);
    const out = await runPrivateAgentPayment(setup(w, { state: d.saved, saveState: d.saveState }));
    assert.equal(w.sent.length, 3);
    assert.equal(out.transactions.launchVault.hash, w.sent[0].hash);
  });

  it('replaces an expired pass without risking a second payment', async () => {
    const w = await world({ holdPayments: 1 });
    const d = disk();
    await assert.rejects(runPrivateAgentPayment(setup(w, { attempts: 1, saveState: d.saveState })), /timed out/);
    const firstNonce = d.saved.steps.payment.nonce;
    w.clock += 11 * 60_000;
    await runPrivateAgentPayment(setup(w, { state: d.saved, saveState: d.saveState }));
    assert.equal(w.passes, 2);
    assert.equal(w.sent[2].tx.nonce ?? 0, firstNonce);
    assert.equal(await w.balance(RECIPIENT), POLICY.paymentWei);
  });

  it('recovers when an expired payment was mined and refused by the vault', async () => {
    const w = await world({ holdPayments: 1 });
    const d = disk();
    await assert.rejects(runPrivateAgentPayment(setup(w, { attempts: 1, saveState: d.saveState })), /timed out/);
    w.clock += 11 * 60_000;
    await w.fetch(RPC, { body: JSON.stringify({ id: 1, method: 'eth_sendRawTransaction', params: [d.saved.steps.payment.raw] }) });
    assert.equal(await w.balance(RECIPIENT), 0n);
    await runPrivateAgentPayment(setup(w, { state: d.saved, saveState: d.saveState }));
    assert.equal(await w.balance(RECIPIENT), POLICY.paymentWei);
  });

  it('copes with RPC nodes that lag behind', async () => {
    const w = await world({ staleNonce: true, codeLag: 3 });
    await runPrivateAgentPayment(setup(w));
    assert.deepEqual(w.sent.map((s) => s.tx.nonce ?? 0), [0, 1, 0]);
  });

  it('refuses the wrong chain, an empty wallet, and a changed setup', async () => {
    let w = await world({ chainId: 56 });
    await assert.rejects(runPrivateAgentPayment(setup(w)), /Refusing to sign/);
    assert.equal(w.sent.length, 0);
    w = await world({ ownerBalance: 1n });
    await assert.rejects(runPrivateAgentPayment(setup(w)), /at least 0.008/);
    assert.equal(w.sent.length, 0);
    await assert.rejects(runPrivateAgentPayment(setup(w, { state: { launchHash: '0x00' } })), /--restart/);
  });

  it('stops without a direct fallback when Nym stays down', async () => {
    const w = await world({ dropFirst: 99 });
    await assert.rejects(runPrivateAgentPayment(setup(w)), /timed out/);
    assert.equal(w.sent.length, 0);
  });
});
