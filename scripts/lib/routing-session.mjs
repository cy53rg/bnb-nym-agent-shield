// One measured Nym session: the same real requests directly and then through Nym, with every
// connection this process opens watched and, once Nym is on, any direct one cut.
import net from 'node:net';
import { decodeErrorResult, decodeFunctionResult, encodeFunctionData } from 'viem';
import { BNB_RPC_DEFAULTS, BnbRpcError, verifyHybridAttestation } from '../../dist/index.js';

export const ECHO_URL = 'https://api.ipify.org/?format=json';
export const RPC_URLS = {
  'bsc-testnet': 'https://bsc-testnet-rpc.publicnode.com',
  'bsc-mainnet': BNB_RPC_DEFAULTS['bsc-mainnet'].rpcUrl,
  'opbnb-mainnet': BNB_RPC_DEFAULTS['opbnb-mainnet'].rpcUrl,
  'greenfield-mainnet': BNB_RPC_DEFAULTS['greenfield-mainnet'].rpcUrl,
};
const WBNB = '0xbb4CdB9CBd36B01bD1cBaEBF2De08d9173bc095c';
const FILLER = `0x${'11'.repeat(32)}`;

export const allowedHosts = (checkerUrl) => [ECHO_URL, checkerUrl, ...Object.values(RPC_URLS)].map((u) => new URL(u).hostname);

/** Every request the session makes. Each runs directly first, then through Nym. */
export function buildFlows({ deployment, checkerUrl, abi }) {
  const { contractAddress: vault, agent, payment, transactions } = deployment;
  const rpc = (id, label, network, method, params = [], read) => ({ id, label, network, method, url: RPC_URLS[network], params, read });
  const read = (functionName) => encodeFunctionData({ abi, functionName });
  const pay = (nonce) =>
    encodeFunctionData({
      abi,
      functionName: 'pay',
      args: [
        {
          recipient: payment.recipient, amountWei: BigInt(payment.amountWei), nonce, resourceHash: FILLER,
          evidenceHash: FILLER, pqCommitment: FILLER, expiresAt: BigInt(Math.floor(Date.now() / 1000) + 600),
        },
        '0x',
      ],
    });
  return [
    { id: 'echo', label: 'Source address echo', url: ECHO_URL, read: (r) => r.ip },
    { id: 'checker', label: 'Route checker: "am I arriving through Nym?"', url: checkerUrl, read: (r) => ({ throughNym: r.throughNym, nymNodeId: r.nymNodeId }) },
    rpc('testnetChain', 'BSC Testnet: network check', 'bsc-testnet', 'eth_chainId'),
    rpc('testnetGas', 'BSC Testnet: gas price', 'bsc-testnet', 'eth_gasPrice'),
    rpc('agentBalance', 'BSC Testnet: agent balance', 'bsc-testnet', 'eth_getBalance', [agent, 'latest']),
    rpc('agentNonce', 'BSC Testnet: agent transaction count', 'bsc-testnet', 'eth_getTransactionCount', [agent, 'latest']),
    rpc('receipt', 'BSC Testnet: receipt of the live private payment', 'bsc-testnet', 'eth_getTransactionReceipt', [transactions.payment.hash], (r) => r?.status),
    rpc('vaultNonce', 'BSC Testnet: vault payment counter', 'bsc-testnet', 'eth_call', [{ to: vault, data: read('nonce') }, 'latest'],
      (r) => Number(decodeFunctionResult({ abi, functionName: 'nonce', data: r }))),
    {
      ...rpc('refusal', 'BSC Testnet: vault refuses a payment without a pass', 'bsc-testnet', 'eth_call'),
      params: (seen) => [{ from: agent, to: vault, data: pay(BigInt(seen.vaultNonce)) }, 'latest'],
      needs: 'vaultNonce',
      refused: (data) => decodeErrorResult({ abi, data }).errorName,
    },
    rpc('mainnetChain', 'BSC Mainnet: network check', 'bsc-mainnet', 'eth_chainId'),
    rpc('mainnetHead', 'BSC Mainnet: latest block', 'bsc-mainnet', 'eth_blockNumber'),
    rpc('mainnetWbnb', 'BSC Mainnet: WBNB contract read', 'bsc-mainnet', 'eth_call', [{ to: WBNB, data: '0x18160ddd' }, 'latest']),
    rpc('opbnbChain', 'opBNB: network check', 'opbnb-mainnet', 'eth_chainId'),
    rpc('opbnbHead', 'opBNB: latest block', 'opbnb-mainnet', 'eth_blockNumber'),
    rpc('greenfieldChain', 'Greenfield: network check', 'greenfield-mainnet', 'eth_chainId'),
    rpc('greenfieldHead', 'Greenfield: latest block', 'greenfield-mainnet', 'eth_blockNumber'),
  ];
}

async function runFlow(flow, send, seen, tries) {
  const out = { ok: false, tries: 0 };
  if (flow.needs && seen[flow.needs] === undefined) return { ...out, error: `needs ${flow.needs}` };
  for (let i = 0; i < tries && !out.ok; i++) {
    out.tries++;
    const t0 = performance.now();
    try {
      const params = typeof flow.params === 'function' ? flow.params(seen) : flow.params;
      const init = flow.method
        ? { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: flow.method, params }) }
        : { headers: { accept: 'application/json' } };
      const res = await send(flow.url, { ...init, signal: AbortSignal.timeout(40000) }, flow.method ?? flow.id);
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const body = await res.json();
      const ms = Math.round(performance.now() - t0);
      let value = flow.method ? body.result : body;
      if (flow.refused) {
        // A successful answer here would mean the vault agreed to pay.
        value = typeof body.error?.data === 'string' ? flow.refused(body.error.data) : 'NOT REFUSED';
      } else if (body.error) {
        throw new BnbRpcError(flow.method, body.error);
      } else if (flow.read) value = flow.read(value);
      Object.assign(out, { ok: true, ms, value });
      delete out.error;
    } catch (err) {
      out.error = String(err.cause?.message ?? err.message).slice(0, 160);
    }
  }
  return out;
}

async function runAll(flows, send, tries, stopIfFirstFails) {
  const seen = {};
  const results = {};
  for (const flow of flows) {
    results[flow.id] = await runFlow(flow, send, seen, tries);
    if (results[flow.id].ok) seen[flow.id] = results[flow.id].value;
    else if (stopIfFirstFails && flow === flows[0]) throw new Error(`this Nym exit carried no traffic: ${results[flow.id].error}`);
  }
  return results;
}

/** Tries to get out directly, three ways. Every one must fail. */
export async function tryBypass(transport) {
  const url = RPC_URLS['bsc-testnet'];
  const blocked = async (fn) => {
    try {
      await fn();
      return false;
    } catch (err) {
      for (let e = err; e; e = e.cause) if (e.code === 'NYM_MIXNET_FAIL_CLOSED_BLOCKED') return true;
      return false;
    }
  };
  return {
    normalFetch: await blocked(() => fetch(url, { signal: AbortSignal.timeout(8000) })),
    rawSocket: await blocked(
      () =>
        new Promise((resolve, reject) => {
          const s = net.connect({ host: new URL(url).hostname, port: 443 }, () => (s.destroy(), resolve()));
          s.on('error', reject);
        }),
    ),
    unlistedHostThroughLibrary: await blocked(() => transport.fetch('https://example.com/', {}, 'unlisted_host')),
  };
}

export async function measureSession({ transport, guard, flows, directFetch = fetch, signingKeys, showDirectAddress = false, tries = 2 }) {
  const session = { startedAt: new Date().toISOString() };
  const direct = await runAll(flows, (u, i) => directFetch(u, i), tries);

  guard.arm();
  const t0 = performance.now();
  await transport.connect();
  session.joinMs = Math.round(performance.now() - t0);
  const nym = await runAll(flows, (u, i, m) => transport.fetch(u, i, m), tries, true);

  // Count the blocks made before the deliberate bypass attempts, so an accident cannot hide among them.
  const sockets = guard.events();
  session.accidentalDirectConnections = sockets.filter((e) => e.action === 'blocked').length;
  session.bypass = await tryBypass(transport);

  const evidence = await transport.generateSignedEvidenceReport(signingKeys);
  const { pqAttestation, ...body } = evidence;
  const directAddress = direct.echo.value;
  const hideAddress = (r) => (r.value === directAddress && !showDirectAddress ? { ...r, value: 'hidden (local run)' } : r);
  Object.assign(session, {
    flows: flows.map((f) => ({ id: f.id, direct: hideAddress(direct[f.id]), nym: nym[f.id] })),
    addressChanged: Boolean(directAddress && nym.echo.value) && directAddress !== nym.echo.value,
    exitAddress: nym.echo.value ?? null,
    checkerSaidNym: nym.checker.value?.throughNym === true,
    checkerRefusedDirect: direct.checker.value?.throughNym === false,
    vaultRefusal: nym.refusal.value ?? null,
    nymEntryConnections: sockets.filter((e) => e.action === 'allowed').map((e) => `${e.host}:${e.port}`),
    signatureValid: verifyHybridAttestation(body, pqAttestation).valid,
    evidence,
  });
  return session;
}
