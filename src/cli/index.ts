#!/usr/bin/env node
import {
  auditMixnetLeakSurface,
  NymMixnetTransport,
  NymTransportMode,
} from '../nym/transport.js';
import {
  checkPqPayloadBudget,
  detectPqCapabilities,
  evaluateBnbPqReadiness,
  generateHybridSigningKeys,
} from '../pq/index.js';
import { createBnbX402Challenge } from '../x402/index.js';
import { BnbNetwork } from '../bnb/preflight.js';

function printHelp(): void {
  console.log(`bnb-nym-agent-shield CLI v1.0.0

Commands:
  audit-privacy [--mode nym-mix-fetch|nym-socks5] [--fail-open] [--socks5 socks5h://127.0.0.1:1080]
  pq-readiness <0xAddress> [--chain bsc-mainnet|bsc-testnet] [--nonce 0] [--contract]
  x402-challenge <resource> <0xRecipient> <amountWei> [--network bsc-testnet|bsc-mainnet]
  evidence-report
  capabilities
`);
}

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  const cmd = args[0];

  if (!cmd || cmd === '--help' || cmd === '-h') {
    printHelp();
    return;
  }

  if (cmd === 'capabilities') {
    console.log(JSON.stringify(detectPqCapabilities(), null, 2));
    return;
  }

  if (cmd === 'audit-privacy') {
    const modeIdx = args.indexOf('--mode');
    const mode = (modeIdx >= 0 ? args[modeIdx + 1] : 'nym-mix-fetch') as NymTransportMode;
    const failClosed = !args.includes('--fail-open');
    const socksIdx = args.indexOf('--socks5');
    const socks5ProxyUrl = socksIdx >= 0 ? args[socksIdx + 1] : undefined;
    const report = auditMixnetLeakSurface({
      mode,
      failClosed,
      socks5ProxyUrl,
      cspHeader: "default-src 'self'; connect-src 'self' wss://*.nymtech.net;",
    });
    console.log(JSON.stringify(report, null, 2));
    process.exitCode = report.verdict === 'FAIL' ? 1 : 0;
    return;
  }

  if (cmd === 'pq-readiness') {
    const target = args[1];
    if (!target) {
      console.error('Missing <0xAddress>');
      process.exitCode = 1;
      return;
    }
    const chainIdx = args.indexOf('--chain');
    const chain = (chainIdx >= 0 ? args[chainIdx + 1] : 'bsc-testnet') as BnbNetwork;
    const nonceIdx = args.indexOf('--nonce');
    const nonce = nonceIdx >= 0 ? Number.parseInt(args[nonceIdx + 1], 10) : 0;
    const isContract = args.includes('--contract');
    const report = evaluateBnbPqReadiness({
      chain,
      target,
      isContract,
      nonce,
      anchorsPqCommitments: true,
      routesViaNymMixnet: true,
    });
    console.log(JSON.stringify(report, null, 2));
    return;
  }

  if (cmd === 'x402-challenge') {
    const [, resource, recipient, amountWei] = args;
    if (!resource || !recipient || !amountWei) {
      console.error('Usage: x402-challenge <resource> <0xRecipient> <amountWei>');
      process.exitCode = 1;
      return;
    }
    const netIdx = args.indexOf('--network');
    const network = (netIdx >= 0 ? args[netIdx + 1] : 'bsc-testnet') as BnbNetwork;
    console.log(JSON.stringify(createBnbX402Challenge({ network, resource, recipient, amountWei }), null, 2));
    return;
  }

  if (cmd === 'evidence-report') {
    const live = args.includes('--live');
    const netIdx = args.indexOf('--network');
    const network = (netIdx >= 0 ? args[netIdx + 1] : 'bsc-testnet') as BnbNetwork;
    const transport = new NymMixnetTransport({
      mode: 'nym-mix-fetch',
      failClosed: true,
      cspHeader: "default-src 'self'; connect-src 'self' wss://*.nymtech.net;",
    });
    if (live) {
      const { BnbMixnetRpcClient } = await import('../bnb/preflight.js');
      const rpc = new BnbMixnetRpcClient({ network, transport });
      await rpc.call('eth_chainId');
      await rpc.call('eth_blockNumber');
      await transport.disconnect();
    }
    const keys = generateHybridSigningKeys();
    const report = await transport.generateSignedEvidenceReport(keys);
    const budget = checkPqPayloadBudget(report.pqAttestation);
    console.log(JSON.stringify({ report, budget }, null, 2));
    process.exitCode = report.audit.verdict === 'FAIL' ? 1 : 0;
    return;
  }

  console.error(`Unknown command: ${cmd}`);
  printHelp();
  process.exitCode = 1;
}

main().catch((err) => {
  console.error(err);
  process.exitCode = 1;
});
