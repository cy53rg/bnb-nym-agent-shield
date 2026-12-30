// One full journey on BSC Testnet with every request routed through Nym:
// the owner launches a vault and gives the agent gas money, the agent proves it is
// boxed in, asks the checker for a route pass, and pays from the vault with it.
//
// Signing is local. `saveState` runs before every broadcast, so a dropped mixnet
// connection resumes the same signed transaction instead of sending a second one.
import {
  decodeErrorResult, decodeEventLog, decodeFunctionResult, encodeDeployData, encodeFunctionData, keccak256, parseEther,
  recoverTypedDataAddress,
} from 'viem';
import { passRequest, routePass } from '../../checker/route-pass.mjs';
import { BnbRpcError, hybridPublicKeyCommitment, verifyHybridAttestation } from '../../dist/index.js';

export const POLICY = {
  maxPerTxWei: parseEther('0.001'),
  dailyLimitWei: parseEther('0.005'),
  depositWei: parseEther('0.002'),
  agentGasWei: parseEther('0.002'),
  paymentWei: parseEther('0.0001'),
};
const OWNER_MINIMUM = parseEther('0.008');
const CHAIN_ID = 97;
const PASS_MARGIN_SECONDS = 120;
/** A final, explained stop. Every other error is a network problem that is safe to resume. */
export class LaunchError extends Error {}
class PassExpiredError extends Error {}
/** This exit is not on Nym's list. A new session picks another one. */
class RouteRefusedError extends Error {}
const HARMLESS_REBROADCAST = /already known|known transaction|nonce too low|already exists|already imported/i;

export async function runPrivateAgentPayment({
  transport,
  rpc,
  owner,
  agent,
  checker,
  signingKeys,
  contract,
  recipient,
  resourceHash,
  state = {},
  saveState = () => {},
  log = () => {},
  now = Date.now,
  pollMs = 3000,
  receiptTries = 40,
}) {
  const { abi, bytecode } = contract;
  const launchHash = keccak256(encodeDeployData({
    abi, bytecode,
    args: [agent.address, checker.address, POLICY.maxPerTxWei, POLICY.dailyLimitWei, hybridPublicKeyCommitment(signingKeys), recipient],
  }));
  if (state.launchHash && state.launchHash !== launchHash) {
    throw new LaunchError('The contract, wallets or checker changed since this launch began. Start again with --restart.');
  }
  state.launchHash = launchHash;
  state.steps ??= {};
  const seconds = () => Math.floor(now() / 1000);
  const pause = () => new Promise((r) => setTimeout(r, pollMs));

  const chainId = Number(await rpc.call('eth_chainId'));
  if (chainId !== CHAIN_ID) throw new LaunchError(`Refusing to sign: expected BSC Testnet (97), got chain ${chainId}.`);

  const seen = await askChecker('GET');
  if (seen.checker !== checker.address) throw new LaunchError('The checker answered with an unexpected key.');
  if (!seen.throughNym) throw new RouteRefusedError('The checker does not recognise this route as Nym.');
  log(`Checker sees this agent arriving from Nym node ${seen.nymNodeId}.`);

  if (Object.keys(state.steps).length === 0) {
    const balance = BigInt(await rpc.call('eth_getBalance', [owner.address, 'latest']));
    if (balance < OWNER_MINIMUM) {
      throw new LaunchError(`Owner wallet ${owner.address} needs at least 0.008 tBNB (it has ${Number(balance) / 1e18}).`);
    }
  }
  const gasPrice = BigInt(await rpc.call('eth_gasPrice'));

  async function askChecker(method, body) {
    let last;
    for (let i = 0; i < 3; i++) {
      try {
        const res = await transport.fetch(
          checker.url,
          {
            method,
            headers: { accept: 'application/json', ...(body && { 'content-type': 'application/json' }) },
            ...(body && { body: JSON.stringify(body, (_, v) => (typeof v === 'bigint' ? String(v) : v)) }),
            signal: AbortSignal.timeout(40000),
          },
          `checker_${method === 'GET' ? 'status' : 'pass'}`,
        );
        const out = await res.json();
        if (res.ok) return out;
        if (res.status === 403) throw new RouteRefusedError(out.error);
        if (res.status < 500) throw new LaunchError(`The checker refused: ${out.error}`);
        throw new Error(out.error);
      } catch (err) {
        if (err instanceof LaunchError || err instanceof RouteRefusedError || err.name === 'MixnetLeakBlockedError') throw err;
        last = err;
      }
    }
    throw last;
  }

  /** RPC nodes can lag, so never reuse a nonce this launch already signed for the same wallet. */
  async function nextNonce(from) {
    const used = Object.values(state.steps).filter((s) => s.from === from).map((s) => s.nonce);
    return Math.max(...used, -1, Number(await rpc.call('eth_getTransactionCount', [from, 'pending'])) - 1) + 1;
  }

  /** Gas estimated on a node without the contract yet is far too low and would fail on-chain. */
  async function waitForCode(address) {
    for (let i = 0; i < receiptTries; i++) {
      if ((await rpc.call('eth_getCode', [address, 'latest'])) !== '0x') return;
      await pause();
    }
    throw new Error(`The vault is not visible yet at ${address}`);
  }

  async function broadcast(step) {
    try {
      await rpc.call('eth_sendRawTransaction', [step.raw]);
    } catch (err) {
      if (!(err instanceof BnbRpcError) || !HARMLESS_REBROADCAST.test(err.message)) throw err;
    }
  }

  async function waitForReceipt(step) {
    for (let i = 0; i < receiptTries; i++) {
      const receipt = await rpc.call('eth_getTransactionReceipt', [step.hash]);
      if (receipt) return receipt;
      if (i > 0 && i % 10 === 0) await broadcast(step);
      await pause();
    }
    throw new Error(`No receipt yet for ${step.hash}`);
  }

  async function send(name, account, tx, { expiresAt, nonce: fixedNonce, price = gasPrice } = {}) {
    let step = state.steps[name];
    if (!step) {
      const request = { from: account.address, ...tx, value: `0x${(tx.value ?? 0n).toString(16)}` };
      const gas = (BigInt(await rpc.call('eth_estimateGas', [request])) * 12n) / 10n;
      const nonce = fixedNonce ?? (await nextNonce(account.address));
      const raw = await account.signTransaction({ type: 'legacy', chainId: CHAIN_ID, nonce, gas, gasPrice: price, ...tx });
      step = { from: account.address, raw, nonce, hash: keccak256(raw), price: String(price) };
      state.steps[name] = step;
      saveState(state);
    }
    if (!step.confirmed) {
      const known = await rpc.call('eth_getTransactionReceipt', [step.hash]);
      if (!known && expiresAt && expiresAt < seconds()) throw new PassExpiredError();
      if (!known) await broadcast(step);
      const receipt = known ?? (await waitForReceipt(step));
      if (receipt.status !== '0x1') {
        if (expiresAt && expiresAt < seconds()) throw new PassExpiredError();
        throw new LaunchError(`${name} failed on-chain: ${step.hash}`);
      }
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

  // --- the owner sets up the vault
  const pqKeyCommitment = hybridPublicKeyCommitment(signingKeys);
  const deploy = await send('launchVault', owner, {
    data: encodeDeployData({
      abi, bytecode, args: [agent.address, checker.address, POLICY.maxPerTxWei, POLICY.dailyLimitWei, pqKeyCommitment, recipient],
    }),
    value: POLICY.depositWei,
  });
  const vault = deploy.contractAddress;
  await send('fundAgentGas', owner, { to: agent.address, value: POLICY.agentGasWei });
  await waitForCode(vault);

  // --- the agent signs its routing evidence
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
  const details = {
    agent: agent.address, recipient, amountWei: POLICY.paymentWei, nonce: 0n,
    resourceHash, evidenceHash, pqCommitment: pqAttestation.pqCommitment,
  };
  const payCall = (over, expiresAt, pass) => {
    const { agent: _, ...payment } = { ...details, ...over };
    return encodeFunctionData({ abi, functionName: 'pay', args: [{ ...payment, expiresAt: BigInt(expiresAt) }, pass] });
  };

  // --- the live vault refuses everything else (simulated with eth_call, so no gas is spent)
  if (!state.refusals) {
    const refusedWith = async (data) => {
      try {
        await rpc.call('eth_call', [{ from: agent.address, to: vault, data }, 'latest']);
      } catch (err) {
        if (err instanceof BnbRpcError && typeof err.data === 'string') return decodeErrorResult({ abi, data: err.data }).errorName;
        throw err;
      }
      return 'nothing';
    };
    const soon = seconds() + 600;
    const checks = {
      paymentWithoutPass: [payCall({}, soon, '0x'), 'InvalidRoutePass'],
      paymentOverLimit: [payCall({ amountWei: POLICY.maxPerTxWei + 1n }, soon, '0x'), 'ExceedsPerTxCap'],
      unapprovedRecipient: [payCall({ recipient: owner.address }, soon, '0x'), 'RecipientNotAllowed'],
      agentWithdrawal: [encodeFunctionData({ abi, functionName: 'withdraw', args: [agent.address, 1n] }), 'Unauthorized'],
    };
    const refusals = {};
    for (const [name, [data, expected]] of Object.entries(checks)) {
      refusals[name] = await refusedWith(data);
      if (refusals[name] !== expected) throw new LaunchError(`${name} was not refused as expected (${refusals[name]}).`);
    }
    state.refusals = refusals;
    saveState(state);
  }
  for (const [name, reason] of Object.entries(state.refusals)) log(`Vault refused ${name}: ${reason}`);

  // --- the agent gets a pass through Nym and pays
  async function getPass() {
    const scope = { chainId: CHAIN_ID, vault, details };
    const agentSignature = await agent.signTypedData(passRequest(scope));
    const { pass, expiresAt, nymNodeId } = await askChecker('POST', { ...scope, agentSignature });
    const signer = await recoverTypedDataAddress({ ...routePass({ ...scope, expiresAt }), signature: pass });
    if (signer !== checker.address) throw new LaunchError('The route pass is not signed by the chosen checker.');
    state.pass = { pass, expiresAt, nymNodeId };
    saveState(state);
    log(`Route pass received. The checker saw Nym node ${nymNodeId}.`);
  }

  async function payOnce() {
    // A pass can expire while Nym is down. Replace the unsent payment under the same
    // transaction number, so at most one of the two can ever be accepted.
    let options = {};
    for (let i = 0; i < 3; i++) {
      if (!state.steps.payment && !(state.pass?.expiresAt > seconds() + PASS_MARGIN_SECONDS)) await getPass();
      const { pass, expiresAt } = state.pass;
      try {
        return await send('payment', agent, { to: vault, data: payCall({}, expiresAt, pass) }, { ...options, expiresAt });
      } catch (err) {
        if (!(err instanceof PassExpiredError)) throw err;
        const old = state.steps.payment;
        const mined = Number(await rpc.call('eth_getTransactionCount', [agent.address, 'latest']));
        options = { nonce: Math.max(old.nonce, mined), price: (BigInt(old.price) * 5n) / 4n };
        delete state.steps.payment;
        delete state.pass;
        saveState(state);
        log('The route pass expired before the payment was sent. Asking for a new one.');
      }
    }
    throw new Error('The route pass kept expiring');
  }
  const pay = await payOnce();

  const paid = pay.logs
    .filter((l) => l.address.toLowerCase() === vault.toLowerCase())
    .map((l) => decodeEventLog({ abi, data: l.data, topics: l.topics }))
    .find((e) => e.eventName === 'PrivatePayment');
  if (paid?.args.evidenceHash !== evidenceHash || paid?.args.pqCommitment !== pqAttestation.pqCommitment) {
    throw new LaunchError('The on-chain payment does not match the signed routing evidence.');
  }
  const spent = decodeFunctionResult({
    abi,
    functionName: 'spentLast24h',
    data: await rpc.call('eth_call', [{ to: vault, data: encodeFunctionData({ abi, functionName: 'spentLast24h' }) }, 'latest']),
  });

  const audit = transport.audit({ requireObservedTraffic: true });
  if (audit.clearnetLeakCount !== 0 || audit.verdict !== 'PASS') throw new LaunchError('Routing audit failed.');

  const url = (kind, id) => `https://testnet.bscscan.com/${kind}/${id}`;
  return {
    network: 'bsc-testnet',
    chainId,
    owner: owner.address,
    agent: agent.address,
    checker: { address: checker.address, url: checker.url, passFromNymNode: state.pass.nymNodeId },
    contractAddress: vault,
    contractUrl: url('address', vault),
    transactions: Object.fromEntries(
      Object.entries(state.steps).map(([k, s]) => [k, { hash: s.hash, url: url('tx', s.hash), blockNumber: s.blockNumber, gasUsed: s.gasUsed }]),
    ),
    rules: { maxPerTxWei: String(POLICY.maxPerTxWei), dailyLimitWei: String(POLICY.dailyLimitWei), depositWei: String(POLICY.depositWei) },
    refused: { ...state.refusals, method: 'eth_call simulation against the live vault' },
    payment: { recipient, amountWei: String(POLICY.paymentWei), passHash: paid.args.passHash, spentLast24hWei: String(spent) },
    commitments: { agentPqKeyCommitment: pqKeyCommitment, pqCommitment: pqAttestation.pqCommitment, evidenceHash, resourceHash },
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
