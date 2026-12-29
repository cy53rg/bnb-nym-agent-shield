import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';
import { createPublicClient, createWalletClient, defineChain, http, parseEther } from 'viem';
import { privateKeyToAccount } from 'viem/accounts';

const require = createRequire(import.meta.url);
const solc = require('solc');

const bscTestnet = defineChain({
  id: 97,
  name: 'BNB Smart Chain Testnet',
  nativeCurrency: { name: 'tBNB', symbol: 'tBNB', decimals: 18 },
  rpcUrls: {
    default: { http: [process.env.BSC_TESTNET_RPC || 'https://data-seed-prebsc-1-s1.bnbchain.org:8545'] },
  },
  blockExplorers: {
    default: { name: 'BscScan Testnet', url: 'https://testnet.bscscan.com' },
  },
  testnet: true,
});

function compileGuard() {
  const source = fs.readFileSync(path.resolve('contracts/BnbPrivateAgentGuard.sol'), 'utf8');
  const input = {
    language: 'Solidity',
    sources: { 'BnbPrivateAgentGuard.sol': { content: source } },
    settings: {
      optimizer: { enabled: true, runs: 200 },
      evmVersion: 'paris',
      outputSelection: { '*': { '*': ['abi', 'evm.bytecode.object'] } },
    },
  };
  const out = JSON.parse(solc.compile(JSON.stringify(input)));
  const errors = (out.errors || []).filter((e) => e.severity === 'error');
  if (errors.length > 0) {
    throw new Error(errors.map((e) => e.formattedMessage).join('\n'));
  }
  const c = out.contracts['BnbPrivateAgentGuard.sol'].BnbPrivateAgentGuard;
  return { abi: c.abi, bytecode: `0x${c.evm.bytecode.object}` };
}

async function main() {
  const pk = process.env.BSC_TESTNET_PRIVATE_KEY;
  if (!pk || !/^0x[0-9a-fA-F]{64}$/.test(pk)) {
    throw new Error('Set BSC_TESTNET_PRIVATE_KEY=0x<64-hex> funded with BSC Testnet tBNB.');
  }

  const account = privateKeyToAccount(pk);
  const publicClient = createPublicClient({ chain: bscTestnet, transport: http() });
  const walletClient = createWalletClient({ account, chain: bscTestnet, transport: http() });

  const balance = await publicClient.getBalance({ address: account.address });
  console.log(`[deploy] Deployer: ${account.address}, balance: ${balance} wei`);
  if (balance < parseEther('0.003')) {
    throw new Error('Insufficient BSC Testnet tBNB (need >= 0.003 tBNB).');
  }

  const { abi, bytecode } = compileGuard();
  const deployHash = await walletClient.deployContract({ abi, bytecode });
  const deployReceipt = await publicClient.waitForTransactionReceipt({ hash: deployHash });
  const contractAddress = deployReceipt.contractAddress;
  if (!contractAddress) throw new Error('Deployment returned no contractAddress');
  console.log(`[deploy] BnbPrivateAgentGuard deployed at ${contractAddress} (tx: ${deployHash})`);

  const evidencePath = path.resolve('docs/LIVE_NYM_EVIDENCE.json');
  const evidenceRaw = fs.existsSync(evidencePath)
    ? fs.readFileSync(evidencePath, 'utf8')
    : JSON.stringify({ fallback: 'live-evidence-pending' });
  const mixnetEvidenceHash = `0x${crypto.createHash('sha3-256').update(evidenceRaw).digest('hex')}`;

  let pqCommitment = `0x${crypto.createHash('sha3-256').update('bnb-nym-agent-shield-pq-v1').digest('hex')}`;
  try {
    const parsed = JSON.parse(evidenceRaw);
    if (parsed?.evidenceReport?.pqAttestation?.pqCommitment) {
      pqCommitment = `0x${parsed.evidenceReport.pqAttestation.pqCommitment.replace(/^0x/, '')}`;
    }
  } catch {
    // keep default SHA3-256 commitment
  }

  const pqPublicKeyCommitment = `0x${crypto
    .createHash('sha3-256')
    .update(`ml-dsa-65:${account.address}`)
    .digest('hex')}`;
  const resourceHash = `0x${crypto
    .createHash('sha3-256')
    .update('https://cy53rg.github.io/bnb-nym-agent-shield/api/x402-demo')
    .digest('hex')}`;

  const regHash = await walletClient.writeContract({
    address: contractAddress,
    abi,
    functionName: 'registerPolicy',
    args: [account.address, parseEther('0.01'), parseEther('0.05'), true, true, pqPublicKeyCommitment],
  });
  await publicClient.waitForTransactionReceipt({ hash: regHash });
  console.log(`[deploy] registerPolicy confirmed: ${regHash}`);

  const recipient = process.env.MERCHANT_ADDRESS || '0x0EAa4D0e6776d78DEB6569c05563F45F22c16Db5';
  const payHash = await walletClient.writeContract({
    address: contractAddress,
    abi,
    functionName: 'executeGuardedPayment',
    args: [recipient, 0n, pqCommitment, mixnetEvidenceHash, resourceHash],
    value: parseEther('0.0001'),
  });
  await publicClient.waitForTransactionReceipt({ hash: payHash });
  console.log(`[deploy] executeGuardedPayment confirmed: ${payHash}`);

  const summary = {
    network: 'bsc-testnet',
    chainId: 97,
    deployedAt: new Date().toISOString(),
    deployer: account.address,
    contractAddress,
    explorerContractUrl: `https://testnet.bscscan.com/address/${contractAddress}`,
    transactions: {
      deployTx: deployHash,
      deployTxUrl: `https://testnet.bscscan.com/tx/${deployHash}`,
      registerPolicyTx: regHash,
      registerPolicyTxUrl: `https://testnet.bscscan.com/tx/${regHash}`,
      executeGuardedPaymentTx: payHash,
      executeGuardedPaymentTxUrl: `https://testnet.bscscan.com/tx/${payHash}`,
    },
    anchoredCommitments: {
      pqPublicKeyCommitment,
      pqCommitment,
      mixnetEvidenceHash,
      resourceHash,
      recipient,
      amountWei: parseEther('0.0001').toString(),
    },
  };

  fs.writeFileSync(path.resolve('docs/BSC_TESTNET_DEPLOYMENT.json'), JSON.stringify(summary, null, 2), 'utf8');
  console.log('[deploy] Wrote docs/BSC_TESTNET_DEPLOYMENT.json');
}

main().catch((err) => {
  console.error('[deploy] Failed:', err);
  process.exit(1);
});
