import fs from 'node:fs';
import path from 'node:path';
import { BnbMixnetRpcClient, NymMixnetTransport, verifyHybridAttestation } from '../dist/index.js';

const TARGET_ADDRESS = '0x0EAa4D0e6776d78DEB6569c05563F45F22c16Db5';
const OUT_PATH = path.resolve('docs/LIVE_NYM_EVIDENCE.json');

async function main() {
  const transport = new NymMixnetTransport({
    mode: 'nym-mix-fetch',
    failClosed: true,
    mixTunnelOpts: {
      iprAttemptTimeoutMs: 12000,
      iprMaxAttempts: 12,
      connectTimeoutMs: 90000,
    },
    cspHeader: "default-src 'self'; connect-src 'self' wss://*.nymtech.net;",
  });

  console.log('[capture] Connecting live @nymproject/mix-fetch tunnel...');
  const conn = await transport.connect();
  console.log('[capture] Tunnel connected:', conn);

  const rpc = new BnbMixnetRpcClient({
    network: 'bsc-testnet',
    transport,
  });

  const [chainId, blockNumber, preflight] = await Promise.all([
    rpc.call('eth_chainId'),
    rpc.call('eth_blockNumber'),
    rpc.preflightAccount(TARGET_ADDRESS, 0n),
  ]);

  const evidence = await transport.generateSignedEvidenceReport();
  const { pqAttestation, ...body } = evidence;
  const sigCheck = verifyHybridAttestation(body, pqAttestation);

  await transport.disconnect();

  const artifact = {
    capturedAt: new Date().toISOString(),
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
}

main().catch((err) => {
  console.error('[capture] Failed:', err);
  process.exit(1);
});
