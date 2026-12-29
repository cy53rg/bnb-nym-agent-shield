// One full agent journey on BSC Testnet with every request routed through Nym:
// deploy the guard, register a policy, prove an over-limit payment is refused,
// then make a guarded payment that anchors the signed routing evidence.
//
// Signing is local. `saveState` runs before every broadcast, so a dropped mixnet
// connection resumes the same signed transaction instead of sending a second one.
import {
  decodeErrorResult,
  decodeEventLog,
  decodeFunctionResult,
  encodeDeployData,
  encodeFunctionData,
  keccak256,
  parseEther,
} from 'viem';
import { BnbRpcError, hybridPublicKeyCommitment, verifyHybridAttestation } from '../../dist/index.js';

export const POLICY = {
  maxPerTxWei: parseEther('0.001'),
  dailyLimitWei: parseEther('0.005'),
  paymentWei: parseEther('0.0001'),
};
/** A final, explained stop. Every other error is a network problem that is safe to resume. */
export class LaunchError extends Error {}
const HARMLESS_REBROADCAST = /already known|known transaction|nonce too low|already exists|already imported/i;

export async function runPrivateAgentPayment({
  transport,
  rpc,
  account,
  signingKeys,
  contract,
  recipient,
  resourceHash,
  state = {},
  saveState = () => {},
  log = () => {},
  pollMs = 3000,
  receiptTries = 40,
}) {
  const { abi, bytecode } = contract;
  const codeHash = keccak256(bytecode);
  if (state.codeHash && state.codeHash !== codeHash) {
    throw new LaunchError('The contract changed since this launch began. Start a fresh launch with --restart.');
  }
  state.codeHash = codeHash;
  state.steps ??= {};

  const chainId = Number(await rpc.call('eth_chainId'));
  if (chainId !== 97) throw new LaunchError(`Refusing to sign: expected BSC Testnet (97), got chain ${chainId}.`);

  const balance = BigInt(await rpc.call('eth_getBalance', [account.address, 'latest']));
  if (Object.keys(state.steps).length === 0 && balance < parseEther('0.003')) {
    throw new LaunchError(`Test wallet ${account.address} needs at least 0.003 tBNB (it has ${Number(balance) / 1e18}).`);
  }
  const gasPrice = BigInt(await rpc.call('eth_gasPrice'));

  async function waitForReceipt(step) {
    for (let i = 0; i < receiptTries; i++) {
      const receipt = await rpc.call('eth_getTransactionReceipt', [step.hash]);
      if (receipt) return receipt;
      if (i > 0 && i % 10 === 0) await broadcast(step);
      await new Promise((r) => setTimeout(r, pollMs));
    }
    throw new Error(`No receipt yet for ${step.hash}`);
  }

  /** Gas estimated on a node without the contract yet is far too low and would fail on-chain. */
  async function waitForCode(address) {
    for (let i = 0; i < receiptTries; i++) {
      if ((await rpc.call('eth_getCode', [address, 'latest'])) !== '0x') return;
      await new Promise((r) => setTimeout(r, pollMs));
    }
    throw new Error(`The contract is not visible yet at ${address}`);
  }

  async function broadcast(step) {
    try {
      await rpc.call('eth_sendRawTransaction', [step.raw]);
    } catch (err) {
      if (!(err instanceof BnbRpcError) || !HARMLESS_REBROADCAST.test(err.message)) throw err;
    }
  }

  async function send(name, tx) {
    let step = state.steps[name];
    if (!step) {
      if (tx.to) await waitForCode(tx.to);
      const request = { from: account.address, ...tx, value: `0x${(tx.value ?? 0n).toString(16)}` };
      const gas = (BigInt(await rpc.call('eth_estimateGas', [request])) * 12n) / 10n;
      // RPC nodes can lag behind each other, so never reuse a nonce this launch already signed.
      const lastNonce = Math.max(-1, ...Object.values(state.steps).map((s) => s.nonce));
      const nonce = Math.max(lastNonce + 1, Number(await rpc.call('eth_getTransactionCount', [account.address, 'pending'])));
      const raw = await account.signTransaction({ type: 'legacy', chainId: 97, nonce, gas, gasPrice, ...tx });
      step = { raw, nonce, hash: keccak256(raw) };
      state.steps[name] = step;
      saveState(state);
    }
    if (!step.confirmed) {
      const known = await rpc.call('eth_getTransactionReceipt', [step.hash]);
      if (!known) await broadcast(step);
      const receipt = known ?? (await waitForReceipt(step));
      if (receipt.status !== '0x1') throw new LaunchError(`${name} failed on-chain: ${step.hash}`);
      Object.assign(step, {
        confirmed: true,
        contractAddress: receipt.contractAddress ?? null,
        blockNumber: Number(receipt.blockNumber),
        gasUsed: Number(receipt.gasUsed),
        logs: receipt.logs ?? [],
      });
      saveState(state);
    }
    log(`${name} confirmed in block ${step.blockNumber}: ${step.hash}`);
    return step;
  }

  const pqPublicKeyCommitment = hybridPublicKeyCommitment(signingKeys);
  const deploy = await send('deploy', { data: encodeDeployData({ abi, bytecode }) });
  const to = deploy.contractAddress;
  await send('registerPolicy', {
    to,
    data: encodeFunctionData({
      abi,
      functionName: 'registerPolicy',
      args: [account.address, POLICY.maxPerTxWei, POLICY.dailyLimitWei, true, true, pqPublicKeyCommitment],
    }),
  });

  if (!state.evidence) {
    const evidence = await transport.generateSignedEvidenceReport(signingKeys);
    const { pqAttestation, ...body } = evidence;
    if (evidence.audit.verdict !== 'PASS' || !verifyHybridAttestation(body, pqAttestation).valid) {
      throw new LaunchError('Routing evidence did not pass, so no payment was made.');
    }
    state.evidence = evidence;
    saveState(state);
  }
  const { evidenceHash, pqAttestation } = state.evidence;
  const payData = encodeFunctionData({
    abi,
    functionName: 'executeGuardedPayment',
    args: [recipient, 0n, pqAttestation.pqCommitment, evidenceHash, resourceHash],
  });

  if (!state.overLimitRefusal) {
    const value = POLICY.maxPerTxWei + 1n;
    let refusal;
    try {
      await rpc.call('eth_call', [{ from: account.address, to, data: payData, value: `0x${value.toString(16)}` }, 'latest']);
    } catch (err) {
      if (!(err instanceof BnbRpcError) || typeof err.data !== 'string') throw err;
      refusal = decodeErrorResult({ abi, data: err.data }).errorName;
    }
    if (refusal !== 'ExceedsPerTxCap') throw new LaunchError(`Over-limit payment was not refused as expected (${refusal}).`);
    state.overLimitRefusal = refusal;
    saveState(state);
  }
  log(`Over-limit payment refused by the contract: ${state.overLimitRefusal}`);

  const pay = await send('guardedPayment', { to, data: payData, value: POLICY.paymentWei });
  const anchored = pay.logs
    .filter((l) => l.address.toLowerCase() === to.toLowerCase())
    .map((l) => decodeEventLog({ abi, data: l.data, topics: l.topics }))
    .find((e) => e.eventName === 'AgentPaymentAnchored');
  if (
    anchored?.args.mixnetEvidenceHash !== evidenceHash ||
    anchored?.args.pqCommitment !== pqAttestation.pqCommitment
  ) {
    throw new LaunchError('The on-chain receipt does not match the signed routing evidence.');
  }

  const spentData = encodeFunctionData({ abi, functionName: 'rollingSpentLast24h', args: [account.address] });
  const spent = decodeFunctionResult({
    abi,
    functionName: 'rollingSpentLast24h',
    data: await rpc.call('eth_call', [{ to, data: spentData }, 'latest']),
  });

  const audit = transport.audit({ requireObservedTraffic: true });
  if (audit.clearnetLeakCount !== 0 || audit.verdict !== 'PASS') throw new LaunchError('Routing audit failed.');

  const url = (kind, id) => `https://testnet.bscscan.com/${kind}/${id}`;
  return {
    network: 'bsc-testnet',
    chainId,
    agent: account.address,
    contractAddress: to,
    contractUrl: url('address', to),
    transactions: Object.fromEntries(
      Object.entries(state.steps).map(([k, s]) => [k, { hash: s.hash, url: url('tx', s.hash), blockNumber: s.blockNumber, gasUsed: s.gasUsed }]),
    ),
    policy: { maxPerTxWei: String(POLICY.maxPerTxWei), dailyLimitWei: String(POLICY.dailyLimitWei) },
    overLimitPayment: { attemptedWei: String(POLICY.maxPerTxWei + 1n), refusedWith: state.overLimitRefusal, method: 'eth_call simulation' },
    payment: { recipient, amountWei: String(POLICY.paymentWei), receiptId: anchored.args.receiptId, rollingSpentLast24hWei: String(spent) },
    commitments: { pqPublicKeyCommitment, pqCommitment: pqAttestation.pqCommitment, mixnetEvidenceHash: evidenceHash, resourceHash },
    routing: {
      transport: '@nymproject/mix-fetch',
      mixnetCalls: audit.mixnetRoutedCount,
      failedMixnetTriesRetried: transport.getCallLogs().filter((l) => l.route === 'nym-failed').length,
      clearnetCalls: audit.clearnetLeakCount,
      scope: 'Counts cover the final run of the command. The signed evidence covers calls made before the payment.',
    },
    signedRoutingEvidence: state.evidence,
  };
}
