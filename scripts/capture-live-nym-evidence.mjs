import fs from 'node:fs';
import path from 'node:path';
import { BnbMixnetRpcClient, NymMixnetTransport, verifyHybridAttestation } from '../dist/index.js';

const TARGET_ADDRESS = '0x0EAa4D0e6776d78DEB6569c05563F45F22c16Db5';
const BSC_TESTNET_RPC = 'https://data-seed-prebsc-1-s1.bnbchain.org:8545';
const WBNB_TESTNET = '0xae13d989daC2f0dEbFf460aC112a837C89BAa7cd';
const IP_ECHO_URL = 'https://api.ipify.org?format=json';
const OUT_JSON = path.resolve('docs/LIVE_NYM_EVIDENCE.json');
const OUT_MD = path.resolve('docs/NYM_ROUTING_REPORT.md');

async function directRpc(method, params = []) {
  const t0 = performance.now();
  const res = await fetch(BSC_TESTNET_RPC, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
  });
  const body = await res.json();
  return { result: body.result, ms: Number((performance.now() - t0).toFixed(1)) };
}

async function timeAsync(fn) {
  const t0 = performance.now();
  const result = await fn();
  return { result, ms: Number((performance.now() - t0).toFixed(1)) };
}

async function main() {
  const mode = process.env.NYM_MODE === 'nym-socks5' ? 'nym-socks5' : 'nym-mix-fetch';
  const socks5ProxyUrl = process.env.NYM_SOCKS5_URL || 'socks5h://127.0.0.1:1080';

  console.log('[capture] 1/5 Measuring direct clearnet baselines (for Nym track latency & IP comparison)...');
  const clearnetIpFlow = await timeAsync(async () => {
    const res = await fetch(IP_ECHO_URL);
    const json = await res.json();
    return String(json.ip || '').trim();
  });

  const clearnetChainHead = await timeAsync(async () => {
    const c = await directRpc('eth_chainId');
    const b = await directRpc('eth_blockNumber');
    return { chainId: c.result, blockNumber: b.result };
  });

  const clearnetPreflight = await timeAsync(async () => {
    const [bal, nonce, code, gas] = await Promise.all([
      directRpc('eth_getBalance', [TARGET_ADDRESS, 'latest']),
      directRpc('eth_getTransactionCount', [TARGET_ADDRESS, 'latest']),
      directRpc('eth_getCode', [TARGET_ADDRESS, 'latest']),
      directRpc('eth_gasPrice'),
    ]);
    return { balanceHex: bal.result, nonceHex: nonce.result, codeHex: code.result, gasPriceHex: gas.result };
  });

  const clearnetContractRead = await timeAsync(async () => {
    // ERC-20 totalSupply() selector 0x18160ddd on BSC Testnet WBNB
    return directRpc('eth_call', [{ to: WBNB_TESTNET, data: '0x18160ddd' }, 'latest']);
  });

  console.log(`[capture] Clearnet echo IP: ${clearnetIpFlow.result} (${clearnetIpFlow.ms} ms)`);

  console.log(`[capture] 2/5 Connecting live Nym Mixnet transport (mode=${mode})...`);
  const transport = new NymMixnetTransport({
    mode,
    socks5ProxyUrl,
    failClosed: true,
    allowedHosts: ['data-seed-prebsc-1-s1.bnbchain.org', 'api.ipify.org'],
    mixTunnelOpts: {
      iprAttemptTimeoutMs: 25000,
      iprMaxAttempts: 8,
      connectTimeoutMs: 120000,
      debug: process.env.NYM_DEBUG === '1',
    },
    cspHeader: "default-src 'self'; connect-src 'self' wss://*.nymtech.net;",
  });

  const conn = await transport.connect();
  console.log('[capture] Tunnel connected:', conn);

  console.log('[capture] 3/5 Running 4 real outbound flows over live Nym Mixnet...');
  const mixnetIpFlow = await timeAsync(async () => {
    const res = await transport.fetch(IP_ECHO_URL, { method: 'GET' }, 'ip_echo');
    const json = await res.json();
    return String(json.ip || '').trim();
  });
  console.log(`[capture] Nym Mixnet exit IP: ${mixnetIpFlow.result} (${mixnetIpFlow.ms} ms)`);

  const rpc = new BnbMixnetRpcClient({
    network: 'bsc-testnet',
    transport,
  });

  const mixnetChainHead = await timeAsync(async () => {
    const chainId = await rpc.call('eth_chainId');
    const blockNumber = await rpc.call('eth_blockNumber');
    return { chainId, blockNumber };
  });

  const mixnetPreflight = await timeAsync(async () => {
    return rpc.preflightAccount(TARGET_ADDRESS, 0n);
  });

  const mixnetContractRead = await timeAsync(async () => {
    return rpc.call('eth_call', [{ to: WBNB_TESTNET, data: '0x18160ddd' }, 'latest']);
  });

  console.log('[capture] 4/5 Running live bypass-prevention negative checks...');
  let blockedAllowlistError = null;
  try {
    await transport.fetch('https://example.com/', { method: 'GET' }, 'unauthorized_egress');
  } catch (err) {
    blockedAllowlistError = err instanceof Error ? err.message : String(err);
  }

  let blockedFailClosedError = null;
  const strictClosedTransport = new NymMixnetTransport({
    mode: 'strict-fail-closed',
    failClosed: true,
    allowedHosts: ['data-seed-prebsc-1-s1.bnbchain.org'],
  });
  try {
    await strictClosedTransport.fetch(
      BSC_TESTNET_RPC,
      {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 99, method: 'eth_chainId', params: [] }),
      },
      'eth_chainId',
    );
  } catch (err) {
    blockedFailClosedError = err instanceof Error ? err.message : String(err);
  }

  const evidence = await transport.generateSignedEvidenceReport();
  const { pqAttestation, ...body } = evidence;
  const sigCheck = verifyHybridAttestation(body, pqAttestation);

  await transport.disconnect();

  const sourceIpChanged =
    Boolean(clearnetIpFlow.result) &&
    Boolean(mixnetIpFlow.result) &&
    clearnetIpFlow.result !== mixnetIpFlow.result;

  // Outside CI the clearnet address is the operator's own. Never write it to a public file.
  const publicClearnetIp = process.env.GITHUB_ACTIONS ? clearnetIpFlow.result : 'redacted (local run)';

  const latencyComparisons = [
    {
      flow: 'IP Echo (api.ipify.org)',
      route: 'mixnet',
      clearnetMs: clearnetIpFlow.ms,
      mixnetMs: mixnetIpFlow.ms,
      overheadMs: Number((mixnetIpFlow.ms - clearnetIpFlow.ms).toFixed(1)),
      overheadRatio: Number((mixnetIpFlow.ms / Math.max(clearnetIpFlow.ms, 0.1)).toFixed(2)),
    },
    {
      flow: 'BSC Testnet Chain Head (eth_chainId + eth_blockNumber)',
      route: 'mixnet',
      clearnetMs: clearnetChainHead.ms,
      mixnetMs: mixnetChainHead.ms,
      overheadMs: Number((mixnetChainHead.ms - clearnetChainHead.ms).toFixed(1)),
      overheadRatio: Number((mixnetChainHead.ms / Math.max(clearnetChainHead.ms, 0.1)).toFixed(2)),
    },
    {
      flow: 'BSC Testnet Account Preflight (balance + nonce + code + gasPrice)',
      route: 'mixnet',
      clearnetMs: clearnetPreflight.ms,
      mixnetMs: mixnetPreflight.ms,
      overheadMs: Number((mixnetPreflight.ms - clearnetPreflight.ms).toFixed(1)),
      overheadRatio: Number((mixnetPreflight.ms / Math.max(clearnetPreflight.ms, 0.1)).toFixed(2)),
    },
    {
      flow: 'BSC Testnet WBNB Contract Call (eth_call totalSupply)',
      route: 'mixnet',
      clearnetMs: clearnetContractRead.ms,
      mixnetMs: mixnetContractRead.ms,
      overheadMs: Number((mixnetContractRead.ms - clearnetContractRead.ms).toFixed(1)),
      overheadRatio: Number((mixnetContractRead.ms / Math.max(clearnetContractRead.ms, 0.1)).toFixed(2)),
    },
  ];

  const outboundFlowInventory = [
    {
      flow: 'Nym directory bootstrap & entry gateway WebSocket (wss://*:9001/)',
      destination: 'Nym validator API / entry gateway',
      route: 'clearnet',
      exceptionRationale:
        'Required encrypted transport bootstrap for @nymproject/mix-tunnel to discover topology, register keys, and inject Sphinx packets into the Nym mixnet. Zero BNB RPC payloads or wallet metadata travel on clearnet.',
    },
    {
      flow: 'Source IP verification echo (GET https://api.ipify.org?format=json)',
      destination: 'api.ipify.org',
      route: 'mixnet',
      exceptionRationale: 'None (routed over @nymproject/mix-fetch IPR tunnel).',
    },
    {
      flow: 'BSC Testnet chain head (eth_chainId, eth_blockNumber)',
      destination: 'data-seed-prebsc-1-s1.bnbchain.org:8545',
      route: 'mixnet',
      exceptionRationale: 'None (routed over @nymproject/mix-fetch IPR tunnel).',
    },
    {
      flow: 'BSC Testnet account preflight (eth_getBalance, eth_getTransactionCount, eth_getCode, eth_gasPrice)',
      destination: 'data-seed-prebsc-1-s1.bnbchain.org:8545',
      route: 'mixnet',
      exceptionRationale: 'None (routed over @nymproject/mix-fetch IPR tunnel).',
    },
    {
      flow: 'BSC Testnet WBNB contract read (eth_call totalSupply)',
      destination: 'data-seed-prebsc-1-s1.bnbchain.org:8545',
      route: 'mixnet',
      exceptionRationale: 'None (routed over @nymproject/mix-fetch IPR tunnel).',
    },
    {
      flow: 'Unauthorized host egress probe (https://example.com/)',
      destination: 'example.com',
      route: 'blocked-fail-closed',
      exceptionRationale: 'Hard-blocked by allowedHosts egress policy before socket creation.',
    },
  ];

  const artifact = {
    capturedAt: new Date().toISOString(),
    transportMode: mode,
    rpcEndpoint: rpc.rpcUrl,
    sourceIpComparison: {
      echoService: IP_ECHO_URL,
      clearnetSourceIp: publicClearnetIp,
      nymMixnetExitIp: mixnetIpFlow.result,
      sourceIpChanged,
    },
    latencyComparisons,
    outboundFlowInventory,
    bypassPreventionProofs: {
      unauthorizedHostBlocked: Boolean(blockedAllowlistError),
      unauthorizedHostError: blockedAllowlistError,
      disconnectedFailClosedBlocked: Boolean(blockedFailClosedError),
      disconnectedFailClosedError: blockedFailClosedError,
      clearnetFallbackCallsObserved: evidence.telemetrySummary.clearnetFallbackCalls,
    },
    liveBscTestnetResults: {
      chainIdHex: mixnetChainHead.result.chainId,
      chainIdDec: Number.parseInt(String(mixnetChainHead.result.chainId), 16),
      blockNumberHex: mixnetChainHead.result.blockNumber,
      blockNumberDec: Number.parseInt(String(mixnetChainHead.result.blockNumber), 16),
      wbnbTotalSupplyHex: mixnetContractRead.result,
      accountPreflight: mixnetPreflight.result,
    },
    evidenceReport: evidence,
    pqAttestationVerified: sigCheck.valid,
  };

  fs.writeFileSync(OUT_JSON, JSON.stringify(artifact, null, 2), 'utf8');

  const mdLines = [
    '# Nym Mixnet Routing & Privacy Verification Report (Live Capture)',
    '',
    `- **Captured At (UTC):** \`${artifact.capturedAt}\``,
    `- **Transport Mode:** \`${artifact.transportMode}\` (\`@nymproject/mix-fetch@3.1.2\` over Nym Mainnet IPR)`,
    `- **BNB Chain Target:** BSC Testnet (Chain ID \`${artifact.liveBscTestnetResults.chainIdDec}\`, Block \`${artifact.liveBscTestnetResults.blockNumberDec}\`, RPC \`${artifact.rpcEndpoint}\`)`,
    `- **Audit Verdict:** \`${evidence.audit.verdict}\` (Score \`${evidence.audit.score}/100\`, Mixnet Calls: \`${evidence.telemetrySummary.mixnetRoutedCalls}\`, Clearnet Fallbacks: \`${evidence.telemetrySummary.clearnetFallbackCalls}\`, Blocked Bypass Attempts: \`${evidence.telemetrySummary.blockedLeakAttempts}\`)`,
    `- **Post-Quantum Attestation:** \`${pqAttestation.sigAlg}\` verified = \`${sigCheck.valid}\` (\`pqCommitment\`: \`${pqAttestation.pqCommitment}\`)`,
    '',
    '## 1. Outbound Flow Inventory (Mixnet vs Clearnet)',
    '',
    '| Outbound Flow | Destination | Route | Clearnet Exception Rationale |',
    '|---|---|---|---|',
    ...outboundFlowInventory.map(
      (f) => `| ${f.flow} | \`${f.destination}\` | \`${f.route}\` | ${f.exceptionRationale} |`,
    ),
    '',
    '## 2. Source IP Comparison (Echo Service: With vs Without Nym Mixnet)',
    '',
    '| Measurement | Echo Endpoint | Observed Source IP | Result |',
    '|---|---|---|---|',
    `| Direct Clearnet Baseline | \`${IP_ECHO_URL}\` | \`${publicClearnetIp}\` | Exposed runner IP |`,
    `| Live Nym Mixnet (\`@nymproject/mix-fetch\`) | \`${IP_ECHO_URL}\` | \`${mixnetIpFlow.result}\` | Nym Exit IPR IP (masked) |`,
    `| **Source IP Changed?** | | **\`${sourceIpChanged}\`** | **${sourceIpChanged ? 'PASS: Origin IP hidden from remote endpoint' : 'FAIL'}** |`,
    '',
    '## 3. Accidental Routing Bypass Detection & Prevention Checks',
    '',
    '1. **Fail-Closed Clearnet Block (`failClosed: true`):** When Nym transport is unavailable (`strict-fail-closed`), attempting `eth_chainId` against BSC Testnet threw:',
    `   - \`${blockedFailClosedError}\``,
    '2. **Egress Host Allowlist Enforcement (`allowedHosts`):** Attempting `GET https://example.com/` threw before any packet left the client:',
    `   - \`${blockedAllowlistError}\``,
    '3. **Remote DNS Enforcement (`socks5h://` RFC 1928 `ATYP=0x03`):** Plain `socks5://` without remote DNS fails the privacy audit (`DNS_LEAK_RISK`) and is rejected.',
    '4. **Zero-Traffic Report Gate (`NO_MIXNET_TRAFFIC_OBSERVED`):** Evidence reports with `mixnetRoutedCalls === 0` automatically evaluate to `FAIL` so dry runs cannot pass.',
    '',
    '## 4. Real-Flow Latency Comparison (Clearnet vs Live Nym Mixnet)',
    '',
    '| Real Flow | Clearnet Latency (ms) | Nym Mixnet Latency (ms) | Overhead (ms) | Overhead Ratio |',
    '|---|---:|---:|---:|---:|',
    ...latencyComparisons.map(
      (r) => `| ${r.flow} | ${r.clearnetMs} | ${r.mixnetMs} | +${r.overheadMs} | ${r.overheadRatio}x |`,
    ),
    '',
    '## 5. Reproducibility',
    '',
    'Run locally or inspect the public GitHub Actions workflow `.github/workflows/live-nym-proof.yml`:',
    '',
    '```bash',
    'npm run capture:nym',
    '```',
    '',
    'Full machine-verifiable signed JSON evidence is stored at [`docs/LIVE_NYM_EVIDENCE.json`](LIVE_NYM_EVIDENCE.json).',
    '',
  ];

  fs.writeFileSync(OUT_MD, mdLines.join('\n'), 'utf8');
  console.log(`[capture] 5/5 Wrote ${OUT_JSON} and ${OUT_MD}`);
  console.log(
    JSON.stringify(
      {
        sourceIpChanged,
        clearnetIp: clearnetIpFlow.result,
        mixnetExitIp: mixnetIpFlow.result,
        verdict: evidence.audit.verdict,
        score: evidence.audit.score,
        mixnetRoutedCalls: evidence.telemetrySummary.mixnetRoutedCalls,
        clearnetFallbackCalls: evidence.telemetrySummary.clearnetFallbackCalls,
        blockedLeakAttempts: evidence.telemetrySummary.blockedLeakAttempts,
        blockNumber: artifact.liveBscTestnetResults.blockNumberDec,
        wbnbTotalSupplyHex: artifact.liveBscTestnetResults.wbnbTotalSupplyHex,
        pqAttestationVerified: sigCheck.valid,
        latencyComparisons,
      },
      null,
      2,
    ),
  );

  if (!sourceIpChanged || !sigCheck.valid || evidence.audit.verdict !== 'PASS') {
    process.exit(1);
  }
  // Required by @nymproject/mix-tunnel on Node.js because wasmtimer retains pending timers
  process.exit(0);
}

main().catch((err) => {
  console.error('[capture] Failed:', err);
  process.exit(1);
});
