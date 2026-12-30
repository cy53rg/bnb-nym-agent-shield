import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { createEVM } from '@ethereumjs/evm';
import { Account, Address, bytesToHex, hexToBytes } from '@ethereumjs/util';
import { decodeErrorResult, decodeFunctionResult, encodeDeployData, encodeFunctionData, hashTypedData, parseEther } from 'viem';
import { generatePrivateKey, privateKeyToAccount, sign } from 'viem/accounts';
import { routePass } from '../checker/route-pass.mjs';
import { compile } from '../scripts/lib/compile-vault.mjs';

const all = compile({ 'Helpers.sol': 'tests/contracts/Helpers.sol' });
const { abi, bytecode } = all.BnbPrivateAgentVault;
const b32 = (c) => `0x${c.repeat(64)}`;
const CAP = parseEther('0.6');
const DAILY = parseEther('1');
const checkerKey = generatePrivateKey();
const checker = privateKeyToAccount(checkerKey);
const OWNER = '0x2222222222222222222222222222222222222222';
const AGENT = '0x1111111111111111111111111111111111111111';
const SHOP = '0x4444444444444444444444444444444444444444';
const ROGUE = '0x5555555555555555555555555555555555555555';
const N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;

async function harness({ agent = AGENT, checkerAddress = checker.address, value = parseEther('5'), firstRecipient = SHOP } = {}) {
  const evm = await createEVM();
  const chainId = Number(evm.common.chainId());
  let time = 1_700_000_000n;
  const block = () => ({
    header: { timestamp: time, number: 100n, gasLimit: 30_000_000n, baseFeePerGas: 1n, coinbase: new Address(new Uint8Array(20)), prevRandao: new Uint8Array(32), getBlobGasPrice: () => 1n },
  });
  for (const a of [OWNER, AGENT, ROGUE]) await evm.stateManager.putAccount(new Address(hexToBytes(a)), new Account(0n, parseEther('100')));

  const run = async (from, to, data, amount = 0n) => {
    const caller = new Address(hexToBytes(from));
    const res = await evm.runCall({ caller, origin: caller, to: to && new Address(hexToBytes(to)), data: hexToBytes(data), value: amount, gasLimit: 8_000_000n, block: block() });
    return { error: res.execResult.exceptionError, data: bytesToHex(res.execResult.returnValue), created: res.createdAddress?.toString() };
  };
  const deploy = async (c, args = [], from = OWNER, amount = 0n) => run(from, undefined, encodeDeployData({ ...c, args }), amount);
  const call = async (c, address, from, functionName, args = [], amount = 0n) => {
    const r = await run(from, address, encodeFunctionData({ abi: c.abi, functionName, args }), amount);
    if (r.error) throw Object.assign(new Error(r.error.error), { data: r.data });
    return r.data === '0x' ? undefined : decodeFunctionResult({ abi: c.abi, functionName, data: r.data });
  };
  const made = await deploy({ abi, bytecode }, [agent, checkerAddress, CAP, DAILY, b32('a'), firstRecipient], OWNER, value);
  if (made.error) throw Object.assign(new Error('deploy'), { data: made.data });
  const vault = made.created;

  const payment = (over = {}) => ({
    recipient: SHOP, amountWei: parseEther('0.1'), nonce: 0n, resourceHash: b32('1'), evidenceHash: b32('2'), pqCommitment: b32('3'), expiresAt: time + 600n, ...over,
  });
  const typed = (p, { vault: v = vault, chain = chainId, who = agent } = {}) => {
    const { expiresAt, ...d } = p;
    return routePass({ chainId: chain, vault: v, details: { agent: who, ...d }, expiresAt });
  };
  return {
    vault, call, deploy, payment, typed,
    owner: (fn, ...args) => call({ abi }, vault, OWNER, fn, args),
    as: (who, fn, ...args) => call({ abi }, vault, who, fn, args),
    sign: (p, o) => checker.signTypedData(typed(p, o)),
    pay: (p, pass, from = AGENT) => call({ abi }, vault, from, 'pay', [p, pass]),
    balance: async (a) => (await evm.stateManager.getAccount(new Address(hexToBytes(a))))?.balance ?? 0n,
    advance: (s) => { time += BigInt(s); },
  };
}

async function refuses(promise, name) {
  await assert.rejects(promise, (e) => {
    assert.ok(e.data, e.stack);
    assert.equal(decodeErrorResult({ abi, data: e.data }).errorName, name);
    return true;
  });
}

describe('BnbPrivateAgentVault: no route pass, no payment (real EVM bytecode)', () => {
  it('pays from the vault with a valid pass, once', async () => {
    const h = await harness();
    const p = h.payment();
    const pass = await h.sign(p);
    const agentBefore = await h.balance(AGENT);
    assert.equal(await h.pay(p, pass), hashTypedData(h.typed(p)));
    assert.equal(await h.balance(SHOP), p.amountWei);
    assert.equal(await h.balance(h.vault), parseEther('4.9'));
    assert.equal(await h.balance(AGENT), agentBefore, 'the money comes from the vault, not the agent');
    await refuses(h.pay(p, pass), 'NonceMismatch');
  });

  it('refuses a missing, garbage, or self-signed pass', async () => {
    const h = await harness();
    const p = h.payment();
    const fake = await privateKeyToAccount(generatePrivateKey()).signTypedData(h.typed(p));
    for (const pass of ['0x', '0x1234', `0x${'00'.repeat(65)}`, fake]) await refuses(h.pay(p, pass), 'InvalidRoutePass');
    assert.equal(await h.balance(SHOP), 0n);
  });

  it('refuses a pass when any payment detail was changed', async () => {
    const h = await harness();
    const p = h.payment();
    const pass = await h.sign(p);
    await h.owner('setAllowedRecipient', ROGUE, true);
    for (const over of [{ amountWei: 1n }, { recipient: ROGUE }, { resourceHash: b32('9') }, { evidenceHash: b32('9') }, { pqCommitment: b32('9') }, { expiresAt: p.expiresAt + 1n }]) {
      await refuses(h.pay({ ...p, ...over }, pass), 'InvalidRoutePass');
    }
  });

  it('refuses a pass made for another vault, chain or agent', async () => {
    const h = await harness();
    const p = h.payment();
    for (const o of [{ vault: ROGUE }, { chain: 97 }, { who: ROGUE }]) await refuses(h.pay(p, await h.sign(p, o)), 'InvalidRoutePass');
  });

  it('refuses expired passes and passes that last too long', async () => {
    const h = await harness();
    const p = h.payment();
    const pass = await h.sign(p);
    const long = h.payment({ expiresAt: p.expiresAt + 1201n });
    await refuses(h.pay(long, await h.sign(long)), 'PassTooLong');
    h.advance(601);
    await refuses(h.pay(p, pass), 'PassExpired');
  });

  it('refuses the mirrored form of a real signature', async () => {
    const h = await harness();
    const p = h.payment();
    const { r, s, v } = await sign({ hash: hashTypedData(h.typed(p)), privateKey: checkerKey });
    const flipped = `${r}${(N - BigInt(s)).toString(16).padStart(64, '0')}${v === 27n ? '1c' : '1b'}`;
    await refuses(h.pay(p, flipped), 'InvalidRoutePass');
  });

  it('gives the agent no way to take the money or loosen a rule', async () => {
    const h = await harness();
    for (const who of [AGENT, ROGUE, checker.address]) {
      await refuses(h.as(who, 'withdraw', who, 1n), 'Unauthorized');
      await refuses(h.as(who, 'setChecker', ROGUE), 'Unauthorized');
      await refuses(h.as(who, 'setAgent', ROGUE, b32('a')), 'Unauthorized');
      await refuses(h.as(who, 'setLimits', DAILY, DAILY), 'Unauthorized');
      await refuses(h.as(who, 'setPaused', false), 'Unauthorized');
      await refuses(h.as(who, 'setRecipientRestriction', false), 'Unauthorized');
      await refuses(h.as(who, 'setAllowedRecipient', ROGUE, true), 'Unauthorized');
    }
    const p = h.payment();
    const pass = await h.sign(p);
    for (const who of [OWNER, ROGUE, checker.address]) await refuses(h.pay(p, pass, who), 'Unauthorized');
  });

  it('stops the agent moving money to itself or an unapproved wallet, even with a valid pass', async () => {
    const h = await harness();
    const toSelf = h.payment({ recipient: AGENT });
    const toOther = h.payment({ recipient: ROGUE });
    await refuses(h.pay(toSelf, await h.sign(toSelf)), 'InvalidAddress');
    await refuses(h.pay(toOther, await h.sign(toOther)), 'RecipientNotAllowed');
    await refuses(h.owner('setAllowedRecipient', AGENT, true), 'InvalidAddress');
    await refuses(harness({ firstRecipient: AGENT }), 'InvalidAddress');
    // Never the agent, even if the owner opens payments to everyone.
    await h.owner('setRecipientRestriction', false);
    await refuses(h.pay(toSelf, await h.sign(toSelf)), 'InvalidAddress');
    assert.equal(await h.balance(h.vault), parseEther('5'));
  });

  it('refuses setups where the agent would control its own rules', async () => {
    await refuses(harness({ agent: OWNER }), 'AgentCannotControlRules');
    await refuses(harness({ checkerAddress: AGENT }), 'AgentCannotControlRules');
    const h = await harness();
    await refuses(h.owner('setChecker', AGENT), 'AgentCannotControlRules');
    await refuses(h.owner('setAgent', checker.address, b32('a')), 'AgentCannotControlRules');
    await refuses(h.owner('setChecker', `0x${'0'.repeat(40)}`), 'InvalidAddress');
  });

  it('enforces the per-payment cap and a true sliding 24-hour limit, even with valid passes', async () => {
    const h = await harness();
    const over = h.payment({ amountWei: CAP + 1n });
    await refuses(h.pay(over, await h.sign(over)), 'ExceedsPerTxCap');
    const first = h.payment({ amountWei: CAP });
    await h.pay(first, await h.sign(first));
    h.advance(43_200);
    const second = h.payment({ amountWei: CAP, nonce: 1n });
    await refuses(h.pay(second, await h.sign(second)), 'ExceedsRollingDailyLimit');
    assert.equal(await h.owner('remainingDailyAllowance'), DAILY - CAP);
    h.advance(43_200);
    const third = h.payment({ amountWei: CAP, nonce: 1n });
    await h.pay(third, await h.sign(third));
    assert.equal(await h.owner('spentLast24h'), CAP);
  });

  it('lets the owner pause, restrict recipients, replace the checker and withdraw', async () => {
    const h = await harness();
    const p = h.payment();
    const pass = await h.sign(p);
    await h.owner('setPaused', true);
    await refuses(h.pay(p, pass), 'VaultPaused');
    await h.owner('setPaused', false);
    await h.owner('setAllowedRecipient', SHOP, false);
    await refuses(h.pay(p, pass), 'RecipientNotAllowed');
    await h.owner('setAllowedRecipient', SHOP, true);
    await h.owner('setChecker', ROGUE);
    await refuses(h.pay(p, pass), 'InvalidRoutePass');
    await h.owner('setChecker', checker.address);
    await h.pay(p, pass);
    await h.owner('withdraw', SHOP, parseEther('4.9'));
    assert.equal(await h.balance(h.vault), 0n);
    const empty = h.payment({ nonce: 1n });
    await refuses(h.pay(empty, await h.sign(empty)), 'InsufficientVaultBalance');
  });

  it('stops a recipient that calls back to reuse a pass', async () => {
    const h = await harness();
    const helper = (await h.deploy(all.ReentrantAgent)).created;
    await h.owner('setAgent', helper, b32('a'));
    const shop = (await h.deploy(all.CallbackRecipient, [helper])).created;
    await h.owner('setAllowedRecipient', shop, true);
    const p = h.payment({ recipient: shop });
    await h.call(all.ReentrantAgent, helper, ROGUE, 'run', [h.vault, p, await h.sign(p, { who: helper })]);
    assert.equal(await h.balance(shop), p.amountWei, 'paid once');
    const err = await h.call(all.ReentrantAgent, helper, ROGUE, 'reentryError');
    assert.equal(decodeErrorResult({ abi, data: err }).errorName, 'NonceMismatch');
  });

  it('accepts a contract as checker, so the signature scheme can change later', async () => {
    const h = await harness();
    const next = (await h.deploy(all.ContractChecker)).created;
    await h.owner('setChecker', next);
    const p = h.payment();
    await refuses(h.pay(p, '0xabcd'), 'InvalidRoutePass');
    await h.call(all.ContractChecker, next, ROGUE, 'approve', [hashTypedData(h.typed(p))]);
    await h.pay(p, '0xabcd');
    assert.equal(await h.balance(SHOP), p.amountWei);
  });
});
