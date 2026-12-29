import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';
import { createRequire } from 'node:module';
import { createEVM } from '@ethereumjs/evm';
import { Account, Address, bytesToHex, hexToBytes } from '@ethereumjs/util';
import { decodeErrorResult, decodeFunctionResult, encodeFunctionData } from 'viem';

const require = createRequire(import.meta.url);
const solc = require('solc');

function compileGuard() {
  const source = fs.readFileSync(path.resolve('contracts/BnbPrivateAgentGuard.sol'), 'utf8');
  const input = {
    language: 'Solidity',
    sources: { 'BnbPrivateAgentGuard.sol': { content: source } },
    settings: {
      optimizer: { enabled: true, runs: 200 },
      evmVersion: 'cancun',
      outputSelection: { '*': { '*': ['abi', 'evm.bytecode.object'] } },
    },
  };
  const out = JSON.parse(solc.compile(JSON.stringify(input)));
  const errors = (out.errors || []).filter((e) => e.severity === 'error');
  assert.equal(errors.length, 0, errors.map((e) => e.formattedMessage).join('\n'));
  const c = out.contracts['BnbPrivateAgentGuard.sol'].BnbPrivateAgentGuard;
  return { abi: c.abi, bytecode: `0x${c.evm.bytecode.object}` };
}

async function setupHarness() {
  const { abi, bytecode } = compileGuard();
  const evm = await createEVM();
  const agent = new Address(hexToBytes('0x1111111111111111111111111111111111111111'));
  const guardian = new Address(hexToBytes('0x2222222222222222222222222222222222222222'));
  const attacker = new Address(hexToBytes('0x3333333333333333333333333333333333333333'));
  const merchant = new Address(hexToBytes('0x4444444444444444444444444444444444444444'));
  const rogue = new Address(hexToBytes('0x5555555555555555555555555555555555555555'));

  for (const addr of [agent, guardian, attacker]) {
    await evm.stateManager.putAccount(addr, new Account(0n, 100n * 10n ** 18n));
  }
  await evm.stateManager.putAccount(merchant, new Account(0n, 0n));
  await evm.stateManager.putAccount(rogue, new Account(0n, 0n));

  let currentTimestamp = 1700000000n;
  const makeBlock = () => ({
    header: {
      timestamp: currentTimestamp,
      number: 100n,
      gasLimit: 30_000_000n,
      baseFeePerGas: 1n,
      coinbase: guardian,
      prevRandao: new Uint8Array(32),
      getBlobGasPrice: () => 1n,
    },
  });

  const deployRes = await evm.runCall({
    caller: guardian,
    data: hexToBytes(bytecode),
    gasLimit: 5_000_000n,
    block: makeBlock(),
  });
  assert.equal(deployRes.execResult.exceptionError, undefined, 'Contract deployment must succeed');
  const contractAddr = deployRes.createdAddress;
  assert.ok(contractAddr, 'Created contract address must be defined');

  async function callFn({ caller, fn, args = [], value = 0n, expectRevert = null }) {
    const data = encodeFunctionData({ abi, functionName: fn, args });
    const res = await evm.runCall({
      to: contractAddr,
      caller,
      origin: caller,
      data: hexToBytes(data),
      value,
      gasLimit: 5_000_000n,
      block: makeBlock(),
    });
    if (expectRevert) {
      assert.ok(res.execResult.exceptionError, `Expected revert ${expectRevert} on ${fn}`);
      const retHex = bytesToHex(res.execResult.returnValue);
      const decoded = decodeErrorResult({ abi, data: retHex });
      assert.equal(decoded.errorName, expectRevert);
      return decoded;
    }
    assert.equal(
      res.execResult.exceptionError,
      undefined,
      `Unexpected revert on ${fn}: ${res.execResult.exceptionError?.error}`,
    );
    const retHex = bytesToHex(res.execResult.returnValue);
    if (retHex === '0x') return undefined;
    return decodeFunctionResult({ abi, functionName: fn, data: retHex });
  }

  return {
    evm,
    abi,
    contractAddr,
    agent,
    guardian,
    attacker,
    merchant,
    rogue,
    callFn,
    setTimestamp: (ts) => {
      currentTimestamp = BigInt(ts);
    },
    getBalance: async (addr) => {
      const acct = await evm.stateManager.getAccount(addr);
      return acct ? acct.balance : 0n;
    },
  };
}

const PQ_PK = `0x${'ab'.repeat(32)}`;
const PQ_COMMIT = `0x${'cd'.repeat(32)}`;
const MIXNET_HASH = `0x${'ef'.repeat(32)}`;
const RESOURCE_HASH = `0x${'12'.repeat(32)}`;
const ZERO_BYTES32 = `0x${'00'.repeat(32)}`;

describe('BnbPrivateAgentGuard.sol (Real @ethereumjs/evm Bytecode Execution)', () => {
  it('enforces self-registration anti-front-running and guardian-only updates', async () => {
    const h = await setupHarness();
    const maxPerTx = 6n * 10n ** 17n; // 0.6 BNB
    const dailyLimit = 10n * 10n ** 17n; // 1.0 BNB

    await h.callFn({
      caller: h.agent,
      fn: 'registerPolicy',
      args: [h.guardian.toString(), maxPerTx, dailyLimit, true, true, PQ_PK],
    });

    // Re-registering by agent or attacker reverts with PolicyAlreadyConfigured
    await h.callFn({
      caller: h.agent,
      fn: 'registerPolicy',
      args: [h.attacker.toString(), maxPerTx, dailyLimit, false, false, ZERO_BYTES32],
      expectRevert: 'PolicyAlreadyConfigured',
    });

    // Attacker cannot mutate agent policy
    await h.callFn({
      caller: h.attacker,
      fn: 'updatePolicy',
      args: [h.agent.toString(), maxPerTx, dailyLimit, false, false, ZERO_BYTES32],
      expectRevert: 'Unauthorized',
    });

    // Guardian owner CAN update policy
    await h.callFn({
      caller: h.guardian,
      fn: 'updatePolicy',
      args: [h.agent.toString(), maxPerTx, dailyLimit, true, true, PQ_PK],
    });
  });

  it('rejects missing PQ commitment, missing Nym mixnet evidence, per-tx overflow, and unallowlisted recipients', async () => {
    const h = await setupHarness();
    const maxPerTx = 5n * 10n ** 17n;
    const dailyLimit = 10n * 10n ** 17n;

    await h.callFn({
      caller: h.agent,
      fn: 'registerPolicy',
      args: [h.guardian.toString(), maxPerTx, dailyLimit, true, true, PQ_PK],
    });

    await h.callFn({
      caller: h.agent,
      fn: 'executeGuardedPayment',
      args: [h.merchant.toString(), 0n, ZERO_BYTES32, MIXNET_HASH, RESOURCE_HASH],
      value: 1n * 10n ** 17n,
      expectRevert: 'MissingPqCommitment',
    });

    await h.callFn({
      caller: h.agent,
      fn: 'executeGuardedPayment',
      args: [h.merchant.toString(), 0n, PQ_COMMIT, ZERO_BYTES32, RESOURCE_HASH],
      value: 1n * 10n ** 17n,
      expectRevert: 'MissingMixnetEvidence',
    });

    await h.callFn({
      caller: h.agent,
      fn: 'executeGuardedPayment',
      args: [h.merchant.toString(), 0n, PQ_COMMIT, MIXNET_HASH, RESOURCE_HASH],
      value: 6n * 10n ** 17n,
      expectRevert: 'ExceedsPerTxCap',
    });

    // Enable recipient allowlist and verify rogue recipient is blocked
    await h.callFn({
      caller: h.guardian,
      fn: 'setRecipientRestriction',
      args: [h.agent.toString(), true],
    });
    await h.callFn({
      caller: h.guardian,
      fn: 'setAllowedRecipient',
      args: [h.agent.toString(), h.merchant.toString(), true],
    });

    await h.callFn({
      caller: h.agent,
      fn: 'executeGuardedPayment',
      args: [h.rogue.toString(), 0n, PQ_COMMIT, MIXNET_HASH, RESOURCE_HASH],
      value: 1n * 10n ** 17n,
      expectRevert: 'RecipientNotAllowed',
    });
  });

  it('transfers wei, anchors PQ + mixnet commitments, blocks nonce replay, and enforces true sliding 24h window across midnight UTC', async () => {
    const h = await setupHarness();
    const maxPerTx = 6n * 10n ** 17n; // 0.6 BNB
    const dailyLimit = 10n * 10n ** 17n; // 1.0 BNB

    await h.callFn({
      caller: h.agent,
      fn: 'registerPolicy',
      args: [h.guardian.toString(), maxPerTx, dailyLimit, true, true, PQ_PK],
    });

    // Spend 0.6 BNB at t = 1_700_000_000 (22:13:20 UTC)
    h.setTimestamp(1700000000n);
    const receiptId = await h.callFn({
      caller: h.agent,
      fn: 'executeGuardedPayment',
      args: [h.merchant.toString(), 0n, PQ_COMMIT, MIXNET_HASH, RESOURCE_HASH],
      value: 6n * 10n ** 17n,
    });
    assert.match(String(receiptId), /^0x[0-9a-f]{64}$/i);
    assert.equal(await h.getBalance(h.merchant), 6n * 10n ** 17n);

    // Verify anchored receipt fields on-chain
    const stored = await h.callFn({
      caller: h.guardian,
      fn: 'receipts',
      args: [receiptId],
    });
    assert.equal(stored[5].toLowerCase(), PQ_COMMIT.toLowerCase());
    assert.equal(stored[6].toLowerCase(), MIXNET_HASH.toLowerCase());

    // Replaying nonce 0 fails with NonceMismatch
    await h.callFn({
      caller: h.agent,
      fn: 'executeGuardedPayment',
      args: [h.merchant.toString(), 0n, PQ_COMMIT, MIXNET_HASH, RESOURCE_HASH],
      value: 1n * 10n ** 17n,
      expectRevert: 'NonceMismatch',
    });

    // Advance 12 hours past midnight UTC (same sliding 24h window!): 0.6 + 0.6 = 1.2 > 1.0 MUST REVERT
    h.setTimestamp(1700000000n + 43200n);
    const remBefore = await h.callFn({
      caller: h.guardian,
      fn: 'remainingDailyAllowance',
      args: [h.agent.toString()],
    });
    assert.equal(remBefore, 4n * 10n ** 17n);

    await h.callFn({
      caller: h.agent,
      fn: 'executeGuardedPayment',
      args: [h.merchant.toString(), 1n, PQ_COMMIT, MIXNET_HASH, RESOURCE_HASH],
      value: 6n * 10n ** 17n,
      expectRevert: 'ExceedsRollingDailyLimit',
    });

    // Advance past 24 hours + 1 second: expired spend is pruned and 0.6 BNB succeeds
    h.setTimestamp(1700000000n + 86401n);
    await h.callFn({
      caller: h.agent,
      fn: 'executeGuardedPayment',
      args: [h.merchant.toString(), 1n, PQ_COMMIT, MIXNET_HASH, RESOURCE_HASH],
      value: 6n * 10n ** 17n,
    });
    assert.equal(await h.getBalance(h.merchant), 12n * 10n ** 17n);

    const rollingAfter = await h.callFn({
      caller: h.guardian,
      fn: 'rollingSpentLast24h',
      args: [h.agent.toString()],
    });
    assert.equal(rollingAfter, 6n * 10n ** 17n);
  });
});
