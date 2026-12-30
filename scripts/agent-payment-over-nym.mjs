#!/usr/bin/env node
// npm run launch:testnet            create the test wallet, or continue the launch
// npm run launch:testnet -- --restart   start a new deployment with the same wallet
// npm run launch:testnet -- --light     for slow connections: Nym without padding traffic
//
// The first wallet is the owner. The agent gets its own key and can only use the vault.
// The test wallets live outside this repo, hold test coins only, and are never printed.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';
import { BnbMixnetRpcClient, BnbRpcError, NymMixnetTransport, generateHybridSigningKeys } from '../dist/index.js';
import { compileVault } from './lib/compile-vault.mjs';
import { LaunchError, runPrivateAgentPayment } from './lib/private-agent-payment.mjs';

const DIR = process.env.AGENT_SHIELD_HOME || path.join(os.homedir(), '.bnb-nym-agent-shield');
const WALLET = path.join(DIR, 'testnet-wallet.json');
const STATE = path.join(DIR, 'vault-launch.json');
const OUT = new URL('../docs/BSC_TESTNET_DEPLOYMENT.json', import.meta.url);
const CHECKER = JSON.parse(fs.readFileSync(new URL('../docs/checker.json', import.meta.url), 'utf8'));
const RPCS = ['https://bsc-testnet-rpc.publicnode.com', 'https://bsc-testnet.drpc.org'];
const RECIPIENT = process.env.MERCHANT_ADDRESS || '0x0EAa4D0e6776d78DEB6569c05563F45F22c16Db5';
// Nym's padding traffic can fill a slow uplink until requests time out. Light mode turns it
// off. Requests still use the mixnet, but timing analysis gets easier, so it is opt-in and
// recorded in the output.
const LIGHT = process.argv.includes('--light');
const RESUME_EXIT = 75;
const MAX_SESSIONS = 10;
const RESOURCE = 'https://cy53rg.github.io/bnb-nym-agent-shield/api/x402-demo';

function writePrivate(file, value) {
  fs.mkdirSync(DIR, { recursive: true, mode: 0o700 });
  const tmp = `${file}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(value, null, 2), { mode: 0o600 });
  fs.renameSync(tmp, file);
}
const readJson = (file) => JSON.parse(fs.readFileSync(file, 'utf8'));

async function main() {
  if (!fs.existsSync(WALLET)) {
    writePrivate(WALLET, { network: 'bsc-testnet', privateKey: generatePrivateKey(), agentPrivateKey: generatePrivateKey(), signingKeys: generateHybridSigningKeys() });
    console.log('Created a new TEST wallet. Use it for test coins only.\n');
    console.log(`  Address: ${privateKeyToAccount(readJson(WALLET).privateKey).address}\n`);
    console.log('Next: send 0.01 or more tBNB (BNB test coins) to that address, then run this command again.');
    return;
  }
  const wallet = readJson(WALLET);
  if (!CHECKER.url) throw new LaunchError('docs/checker.json has no checker address yet. See checker/README.md.');
  if (!wallet.agentPrivateKey) {
    wallet.agentPrivateKey = generatePrivateKey();
    writePrivate(WALLET, wallet);
  }
  const owner = privateKeyToAccount(wallet.privateKey);
  const agent = privateKeyToAccount(wallet.agentPrivateKey);
  if (process.argv.includes('--restart') && fs.existsSync(STATE)) {
    fs.renameSync(STATE, `${STATE}.${Date.now()}.old`);
  }
  const state = fs.existsSync(STATE) ? readJson(STATE) : {};

  const transport = new NymMixnetTransport({
    mode: 'nym-mix-fetch',
    failClosed: true,
    allowedHosts: [...RPCS, CHECKER.url].map((u) => new URL(u).hostname),
    mixTunnelOpts: { iprAttemptTimeoutMs: 25000, iprMaxAttempts: 4, connectTimeoutMs: 60000, disableCoverTraffic: LIGHT, disablePoissonTraffic: LIGHT },
  });
  console.log(`Owner: ${owner.address}\nAgent: ${agent.address}`);
  if (LIGHT) console.log('Light mode: still through Nym, but with weaker protection against timing analysis.');
  console.log('Opening the Nym connection. This can take a minute or two...');
  await Promise.race([
    transport.connect(),
    new Promise((_, reject) => {
      setTimeout(() => reject(new Error('the entry gateway stopped answering')), 80000);
    }),
  ]);
  // Some exits accept a connection but carry no traffic. Find out early and pick another.
  await new BnbMixnetRpcClient({
    network: 'bsc-testnet',
    rpcUrl: RPCS[0],
    transport,
    retry: { attempts: 2, timeoutMs: 35000, fallbackRpcUrls: RPCS.slice(1) },
  }).call('eth_chainId');
  console.log('Connected. Every request from here goes through Nym.');

  const rpc = new BnbMixnetRpcClient({
    network: 'bsc-testnet',
    rpcUrl: RPCS[0],
    transport,
    retry: {
      attempts: 3,
      timeoutMs: 40000,
      fallbackRpcUrls: RPCS.slice(1),
      onRetry: ({ method, attempt, reason }) => console.log(`  retrying ${method} through Nym (${attempt}): ${reason}`),
    },
  });

  const result = await runPrivateAgentPayment({
    transport,
    rpc,
    owner,
    agent,
    checker: CHECKER,
    signingKeys: wallet.signingKeys,
    contract: compileVault(),
    recipient: RECIPIENT,
    resourceHash: `0x${createHash('sha3-256').update(RESOURCE).digest('hex')}`,
    state,
    saveState: (s) => writePrivate(STATE, s),
    log: console.log,
  });
  fs.writeFileSync(OUT, `${JSON.stringify({ completedAt: new Date().toISOString(), nymPaddingTraffic: LIGHT ? 'off in the final session (light mode)' : 'on in the final session', ...result }, null, 2)}\n`);
  console.log(`\nDone. Contract: ${result.contractUrl}`);
  console.log('Saved docs/BSC_TESTNET_DEPLOYMENT.json');
}

// Each Nym session picks a random entry gateway and some are slow. The parent starts a
// fresh session when one drops. The child resumes from the saved signed transactions.
if (process.env.AGENT_SHIELD_CHILD) {
  main().then(
    () => process.exit(0), // the Nym runtime keeps timers alive, so exit explicitly
    (err) => {
      const final = err instanceof LaunchError || err instanceof BnbRpcError;
      console.error(`${final ? 'Stopped' : 'Nym session dropped'}: ${err.message.slice(0, 300)}`);
      process.exit(final ? 1 : RESUME_EXIT);
    },
  );
} else {
  let code = RESUME_EXIT;
  for (let session = 1; session <= MAX_SESSIONS && code === RESUME_EXIT; session++) {
    if (session > 1) console.log(`Trying a new Nym session (${session} of ${MAX_SESSIONS})...`);
    const args = process.argv.slice(2).filter((a) => a !== '--restart' || session === 1);
    code = spawnSync(process.execPath, [fileURLToPath(import.meta.url), ...args], {
      stdio: 'inherit',
      env: { ...process.env, AGENT_SHIELD_CHILD: '1' },
    }).status ?? 1;
  }
  if (code !== 0) console.error('Nothing was sent outside Nym. Run the same command again to continue.');
  if (code === RESUME_EXIT && !LIGHT) console.error('On a slow connection, add: -- --light');
  process.exit(code === 0 ? 0 : 1);
}
