import assert from 'node:assert/strict';
import { after, before, describe, it } from 'node:test';
import { encodeAbiParameters, encodeErrorResult, encodeEventTopics, decodeFunctionData, getAddress, keccak256, parseTransaction } from 'viem';
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';
import {
  BnbMixnetRpcClient,
  NymMixnetTransport,
  generateHybridSigningKeys,
  hybridPublicKeyCommitment,
} from '../dist/index.js';
import { compileGuard } from '../scripts/lib/compile-guard.mjs';
import { runPrivateAgentPayment } from '../scripts/lib/private-agent-payment.mjs';

const contract = compileGuard();
const RPC = 'https://rpc.test/';
const GUARD = getAddress('0x00000000000000000000000000000000000000aa');
const RECIPIENT = getAddress('0x00000000000000000000000000000000000000bb');
const account = privateKeyToAccount(generatePrivateKey());
const signingKeys = generateHybridSigningKeys();

/** Fake BSC node reachable only through the injected mixnet fetch. */
function fakeChain({ chainId = 97, loseBroadcastReply = 0, dropFirst = 0, tamperEvidence = false, staleNonce = false, codeLag = 0 } = {}) {
  const chain = { sent: [], receipts: new Map(), calls: 0 };
  const handle = (method, params) => {
    switch (method) {
      case 'eth_chainId': return `0x${chainId.toString(16)}`;
      case 'eth_getBalance': return '0x2386f26fc10000';
      case 'eth_gasPrice': return '0x5f5e100';
      case 'eth_getCode': return codeLag-- > 0 ? '0x' : '0x6000';
      case 'eth_estimateGas':
        if (params[0].to && codeLag > 0) return '0x5208'; // what a node without the contract would say
        return '0x186a0';
      case 'eth_getTransactionCount': return staleNonce ? '0x0' : `0x${chain.sent.length.toString(16)}`;
      case 'eth_getTransactionReceipt': return chain.receipts.get(params[0]) ?? null;
      case 'eth_sendRawTransaction': {
        const hash = keccak256(params[0]);
        if (chain.receipts.has(hash)) throw { code: -32000, message: 'already known' };
        const tx = parseTransaction(params[0]);
        assert.equal(tx.chainId, 97);
        chain.sent.push({ hash, tx });
        const logs = [];
        if (tx.value) {
          const { args } = decodeFunctionData({ abi: contract.abi, data: tx.data });
          logs.push({
            address: GUARD,
            topics: encodeEventTopics({
              abi: contract.abi,
              eventName: 'AgentPaymentAnchored',
              args: { receiptId: hash, agent: account.address, recipient: args[0] },
            }),
            data: encodeAbiParameters(
              ['uint256', 'uint64', 'bytes32', 'bytes32', 'bytes32'].map((type) => ({ type })),
              [tx.value, 0n, args[2], tamperEvidence ? hash : args[3], args[4]],
            ),
          });
        }
        chain.receipts.set(hash, {
          status: '0x1', blockNumber: '0x64', gasUsed: '0x5208', contractAddress: tx.to ? null : GUARD, logs,
        });
        return hash;
      }
      case 'eth_call': {
        if (params[0].value) {
          throw {
            code: 3, message: 'execution reverted',
            data: encodeErrorResult({ abi: contract.abi, errorName: 'ExceedsPerTxCap', args: [BigInt(params[0].value), 1n] }),
          };
        }
        return encodeAbiParameters([{ type: 'uint256' }], [100000000000000n]);
      }
      default: throw new Error(`unexpected ${method}`);
    }
  };
  chain.fetch = async (_url, init) => {
    chain.calls++;
    if (dropFirst-- > 0) throw new Error('operation timed out');
    const { id, method, params } = JSON.parse(init.body);
    let body;
    try {
      body = { jsonrpc: '2.0', id, result: handle(method, params) };
    } catch (error) {
      if (error instanceof Error) throw error;
      body = { jsonrpc: '2.0', id, error };
    }
    if (method === 'eth_sendRawTransaction' && loseBroadcastReply-- > 0) throw new Error('connection dropped');
    return new Response(JSON.stringify(body));
  };
  return chain;
}

function setup(chain, extra = {}) {
  const transport = new NymMixnetTransport({ mode: 'nym-mix-fetch', mixFetchFn: chain.fetch, allowedHosts: ['rpc.test'] });
  const rpc = new BnbMixnetRpcClient({ network: 'bsc-testnet', rpcUrl: RPC, transport, retry: { attempts: extra.attempts ?? 3 } });
  return {
    transport, rpc, account, signingKeys, contract, recipient: RECIPIENT,
    resourceHash: `0x${'11'.repeat(32)}`, pollMs: 1, receiptTries: 5, state: extra.state ?? {}, saveState: extra.saveState,
  };
}

describe('Private agent payment, every request through Nym', () => {
  const realFetch = globalThis.fetch;
  before(() => {
    globalThis.fetch = () => {
      throw new Error('CLEARNET FETCH USED');
    };
  });
  after(() => {
    globalThis.fetch = realFetch;
  });

  it('deploys, registers, refuses an over-limit payment, pays, and never touches clearnet', async () => {
    const chain = fakeChain();
    const out = await runPrivateAgentPayment(setup(chain));
    assert.equal(chain.sent.length, 3);
    assert.equal(out.overLimitPayment.refusedWith, 'ExceedsPerTxCap');
    assert.equal(out.routing.clearnetCalls, 0);
    assert.equal(out.routing.mixnetCalls, chain.calls);
    const pay = decodeFunctionData({ abi: contract.abi, data: chain.sent[2].tx.data });
    assert.equal(pay.args[3], out.signedRoutingEvidence.evidenceHash);
    const reg = decodeFunctionData({ abi: contract.abi, data: chain.sent[1].tx.data });
    assert.equal(reg.args[5], hybridPublicKeyCommitment(signingKeys));
  });

  it('retries dropped requests through the mixnet and records the failures', async () => {
    const out = await runPrivateAgentPayment(setup(fakeChain({ dropFirst: 2 })));
    assert.equal(out.routing.failedMixnetTriesRetried, 2);
    assert.equal(out.routing.clearnetCalls, 0);
  });

  it('does not send twice when the reply to a broadcast is lost', async () => {
    const chain = fakeChain({ loseBroadcastReply: 1 });
    await runPrivateAgentPayment(setup(chain));
    assert.equal(chain.sent.length, 3);
  });

  it('resumes after a crash with the same signed transactions', async () => {
    const chain = fakeChain({ loseBroadcastReply: 1 });
    let saved;
    const saveState = (s) => {
      saved = JSON.parse(JSON.stringify(s));
    };
    await assert.rejects(runPrivateAgentPayment(setup(chain, { attempts: 1, saveState })), /connection dropped/);
    assert.equal(chain.sent.length, 1);
    const out = await runPrivateAgentPayment(setup(chain, { state: saved, saveState }));
    assert.equal(chain.sent.length, 3);
    assert.equal(out.transactions.deploy.hash, chain.sent[0].hash);
  });

  it('never reuses a nonce when an RPC node lags behind', async () => {
    const chain = fakeChain({ staleNonce: true });
    await runPrivateAgentPayment(setup(chain));
    assert.deepEqual(chain.sent.map((s) => s.tx.nonce ?? 0), [0, 1, 2]);
  });

  it('waits until the contract is visible before estimating gas', async () => {
    const chain = fakeChain({ codeLag: 3 });
    await runPrivateAgentPayment(setup(chain));
    assert.ok(chain.sent.every((s) => s.tx.gas === 120000n));
  });

  it('refuses to sign on any chain except BSC Testnet', async () => {
    const chain = fakeChain({ chainId: 56 });
    await assert.rejects(runPrivateAgentPayment(setup(chain)), /Refusing to sign/);
    assert.equal(chain.sent.length, 0);
  });

  it('rejects an on-chain receipt that does not match the signed evidence', async () => {
    await assert.rejects(runPrivateAgentPayment(setup(fakeChain({ tamperEvidence: true }))), /does not match/);
  });

  it('stops without a clearnet fallback when Nym stays down', async () => {
    const chain = fakeChain({ dropFirst: 99 });
    await assert.rejects(runPrivateAgentPayment(setup(chain)), /timed out/);
    assert.equal(chain.sent.length, 0);
  });
});
