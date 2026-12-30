import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { recoverTypedDataAddress } from 'viem';
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';
import { createChecker } from '../checker/core.mjs';
import { ExitDirectory, SOURCES, normalizeIp } from '../checker/directory.mjs';
import { passRequest, routePass } from '../checker/route-pass.mjs';

const EXIT = '185.100.86.129';
const HOME = '203.0.113.7';
const checkerKey = privateKeyToAccount(generatePrivateKey());
const agent = privateKeyToAccount(generatePrivateKey());
const b32 = (c) => `0x${c.repeat(64)}`;
const VAULT = '0x00000000000000000000000000000000000000AA';
const details = {
  agent: agent.address, recipient: '0x0EAa4D0e6776d78DEB6569c05563F45F22c16Db5',
  amountWei: 100n, nonce: 0n, resourceHash: b32('1'), evidenceHash: b32('2'), pqCommitment: b32('3'),
};
const filler = Array.from({ length: 60 }, (_, i) => ({ node_id: i, ip_addresses: [`198.51.100.${i}`], supported_roles: { exit_ipr: true } }));
const list = {
  nodes: { data: [...filler,
    { node_id: 2916, ip_addresses: [EXIT, '2001:DB8:0:0::1'], supported_roles: { exit_ipr: true } },
    { node_id: 7, ip_addresses: ['192.0.2.9'], supported_roles: { exit_ipr: false } }] },
};
const directory = (opts) => new ExitDirectory({ fetchFn: async () => Response.json(list), ...opts });
const handle = createChecker({ account: checkerKey, directory: directory() });

async function body({ signer = agent, signed = details, sent = details, chainId = 97 } = {}) {
  return JSON.stringify(
    { chainId, vault: VAULT, details: sent, agentSignature: await signer.signTypedData(passRequest({ chainId, vault: VAULT, details: signed })) },
    (_, v) => (typeof v === 'bigint' ? String(v) : v),
  );
}
const post = async (ip, b, headers = {}, h = handle) => h(new Request('https://checker.test/', { method: 'POST', body: b, headers }), ip);

describe('Route checker: a pass only for requests that arrive through Nym', () => {
  it('signs a pass for a listed exit, for exactly the requested payment', async () => {
    const res = await post(EXIT, await body());
    const out = await res.json();
    assert.equal(res.status, 200);
    assert.equal(out.nymNodeId, 2916);
    const typed = routePass({ chainId: 97, vault: VAULT, details, expiresAt: out.expiresAt });
    assert.equal(await recoverTypedDataAddress({ ...typed, signature: out.pass }), checkerKey.address);
  });

  it('refuses an ordinary address, and forged address headers do not help', async () => {
    const forged = { 'x-forwarded-for': EXIT, 'x-real-ip': EXIT, forwarded: `for=${EXIT}`, 'x-nf-client-connection-ip': EXIT, 'cf-connecting-ip': EXIT };
    const res = await post(HOME, await body(), forged);
    const text = await res.text();
    assert.equal(res.status, 403);
    assert.ok(!text.includes(HOME) && !text.includes('"pass"'));
  });

  it('refuses a Nym node that does not offer exits, and a missing address', async () => {
    assert.equal((await post('192.0.2.9', await body())).status, 403);
    assert.equal((await post(undefined, await body())).status, 403);
  });

  it('refuses requests the agent did not sign, or that were changed after signing', async () => {
    assert.equal((await post(EXIT, await body({ signer: privateKeyToAccount(generatePrivateKey()) }))).status, 401);
    assert.equal((await post(EXIT, await body({ sent: { ...details, amountWei: 999n } }))).status, 401);
  });

  it('refuses other chains and malformed input', async () => {
    assert.equal((await post(EXIT, await body({ chainId: 56 }))).status, 400);
    for (const bad of ['', '{', 'null', '{"details":{}}']) assert.equal((await post(EXIT, bad)).status, 400);
    const neg = (await body()).replace('"amountWei":"100"', '"amountWei":"-1"');
    assert.equal((await post(EXIT, neg)).status, 400);
    assert.equal((await post(EXIT, 'x'.repeat(5000))).status, 413);
  });

  it('refuses everyone when the exit list is missing, too short or too old', async () => {
    const down = createChecker({ account: checkerKey, directory: directory({ fetchFn: async () => new Response('', { status: 500 }) }) });
    assert.equal((await post(EXIT, await body(), {}, down)).status, 503);
    const short = createChecker({ account: checkerKey, directory: directory({ fetchFn: async () => Response.json({ nodes: { data: list.nodes.data.slice(-2) } }) }) });
    assert.equal((await post(EXIT, await body(), {}, short)).status, 503);
    let clock = 0;
    let up = true;
    const dir = directory({ now: () => clock, fetchFn: async () => (up ? Response.json(list) : new Response('', { status: 500 })) });
    assert.equal(await dir.find(EXIT), 2916);
    up = false;
    clock = 30 * 60_000;
    assert.equal(await dir.find(EXIT), 2916);
    clock = 61 * 60_000;
    await assert.rejects(dir.find(EXIT), /unavailable/);
  });

  it('falls back to the second Nym list', async () => {
    const data = list.nodes.data.map((n) => ({ node_id: n.node_id, description: { declared_role: n.supported_roles, host_information: { ip_address: n.ip_addresses } } }));
    const dir = directory({ fetchFn: async (url) => (url === SOURCES[0].url ? new Response('', { status: 404 }) : Response.json({ data })) });
    assert.equal(await dir.find(EXIT), 2916);
    assert.equal(await dir.find('192.0.2.9'), null);
  });

  it('treats different spellings of one address as the same', async () => {
    assert.equal(normalizeIp(`::ffff:${EXIT}`), EXIT);
    assert.equal(await directory().find('2001:0db8::0001'), 2916);
    assert.equal(normalizeIp('not an ip'), null);
    assert.equal(normalizeIp('1.2.3.4, 5.6.7.8'), null);
  });

  it('shows a plain page to people and JSON to agents', async () => {
    const ask = (ip, accept) => handle(new Request('https://checker.test/', { headers: { accept } }), ip);
    assert.match(await (await ask(HOME, 'text/html')).text(), /Refused/);
    assert.match(await (await ask(EXIT, 'text/html')).text(), /Approved/);
    assert.deepEqual(await (await ask(HOME, 'application/json')).json(), { throughNym: false, nymNodeId: null, checker: checkerKey.address });
  });
});
