import fs from 'node:fs';
import path from 'node:path';
import { BnbMixnetRpcClient, NymMixnetTransport, verifyHybridAttestation } from '../dist/index.js';

const TARGET_ADDRESS = '0x0EAa4D0e6776d78DEB6569c05563F45F22c16Db5';
const OUT_PATH = path.resolve('docs/LIVE_NYM_EVIDENCE.json');

async function main() {
  const mode = process.env.NYM_MODE === 'nym-socks5' ? 'nym-socks5' : 'nym-mix-fetch';
  const socksProxyUrl = process.env.NYM_SOCKS5_URL || 'socks5h://127.0.0.1:1080';

  const transport = new NymMixnetTransport({
    mode,
    socksProxyUrl,
    failClosed: true,
    mixTunnelOpts: {
      iprAttemptTimeoutMs: 25000,
      iprMaxAttempts: 8,
      connectTimeoutMs: 120000,
      debug: process.env.NYM_DEBUG === '1',
    },
    cspHeader: "default-src 'self'; connect-src 'self' wss://*.nymtech.net;",
  });

  console.log(`[capture] Connecting live Nym transport (mode=${mode})...`);
  const conn = await transport.connect();
  console.log('[capture] Tunnel connected:', conn);

  const rpc = new BnbMixnetRpcClient({
    network: 'bsc-testnet',
    transport,
  });

  const chainId = await rpc.call('eth_chainId');
  const blockNumber = await rpc.call('eth_blockNumber');
  const preflight = await rpc.preflightAccount(TARGET_ADDRESS, 0n);

  const evidence = await transport.generateSignedEvidenceReport();
  const { pqAttestation, ...body } = evidence;
  const sigCheck = verifyHybridAttestation(body, pqAttestation);

  await transport.disconnect();

  const artifact = {
    capturedAt: new Date().toISOString(),
    transportMode: mode,
    rpcEndpoint: rpc.rpcUrl,
    liveBscTestnetResults: {
      chainIdHex: chainId,
      chainIdDec: Number.parseInt(String(chainId), 16),
      blockNumberHex: blockNumber,
      blockNumberDec: Number.parseInt(String(blockNumber), 16),
      accountPreflight: preflight,
    },
    evidenceReport: evidence,
    pqAttestationVerified: sigCheck.valid,
  };

  fs.writeFileSync(OUT_PATH, JSON.stringify(artifact, null, 2), 'utf8');
  console.log(`[capture] Wrote live verified Nym Mixnet evidence to ${OUT_PATH}`);
  console.log(
    JSON.stringify(
      {
        verdict: evidence.audit.verdict,
        score: evidence.audit.score,
        mixnetRoutedCalls: evidence.telemetrySummary.mixnetRoutedCalls,
        clearnetFallbackCalls: evidence.telemetrySummary.clearnetFallbackCalls,
        blockNumber: artifact.liveBscTestnetResults.blockNumberDec,
        pqAttestationVerified: sigCheck.valid,
      },
      null,
      2,
    ),
  );
  // Required by @nymproject/mix-tunnel on Node.js because wasmtimer retains pending timers
  process.exit(0);
}

main().catch((err) => {
  console.error('[capture] Failed:', err);
  process.exit(1);
});
