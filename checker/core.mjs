// The checker: signs a route pass only for requests that arrive from a listed Nym exit.
// It never holds funds, never logs caller addresses, and cannot raise a spending limit.
import { getAddress, isAddress, isHex, recoverTypedDataAddress, size } from 'viem';
import { passRequest, routePass } from './route-pass.mjs';

const CHAINS = new Set([97]); // BSC Testnet only while the vault is unaudited
const PASS_SECONDS = 10 * 60;
const MAX_BODY = 4096;
const UINT = /^(0|[1-9][0-9]{0,77})$/;

const HEADERS = {
  'cache-control': 'no-store',
  'x-content-type-options': 'nosniff',
  'referrer-policy': 'no-referrer',
  'content-security-policy': "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'",
};
const json = (status, body) =>
  new Response(JSON.stringify(body), { status, headers: { ...HEADERS, 'content-type': 'application/json' } });

const REFUSED = 'Not a Nym exit. This request did not come through the Nym mixnet, so no pass was issued.';

function page(nodeId) {
  const ok = nodeId !== null;
  const [title, text] = ok
    ? ['Approved', `This request arrived from Nym exit node ${nodeId}. An agent arriving this way can get a route pass.`]
    : ['Refused', 'You are not coming through Nym. An agent arriving this way gets no pass, so the vault will not pay.'];
  return new Response(
    `<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${title} | Nym route checker</title>
<style>body{margin:0;min-height:100vh;display:grid;place-items:center;background:#070b12;color:#e8eef7;font:18px/1.6 system-ui,sans-serif}main{max-width:34rem;padding:2rem;text-align:center}h1{font-size:3rem;margin:0;color:${ok ? '#34d399' : '#fb7185'}}p{color:#a9b6c9}</style>
<main><h1>${title}</h1><p>${text}</p><p>Your address is not stored by this service.</p></main></html>`,
    { status: 200, headers: { ...HEADERS, 'content-type': 'text/html; charset=utf-8' } },
  );
}

function parseDetails(d) {
  const bytes32 = (v) => isHex(v) && size(v) === 32;
  if (!d || !isAddress(d.agent) || !isAddress(d.recipient)) return null;
  if (![d.amountWei, d.nonce].every((v) => typeof v === 'string' && UINT.test(v))) return null;
  if (![d.resourceHash, d.evidenceHash, d.pqCommitment].every(bytes32)) return null;
  const details = {
    agent: getAddress(d.agent),
    recipient: getAddress(d.recipient),
    amountWei: BigInt(d.amountWei),
    nonce: BigInt(d.nonce),
    resourceHash: d.resourceHash,
    evidenceHash: d.evidenceHash,
    pqCommitment: d.pqCommitment,
  };
  return details.amountWei < 2n ** 256n && details.nonce < 2n ** 64n ? details : null;
}

/** `clientIp` must come from the hosting platform's own connection data, never from a header. */
export function createChecker({ account, directory, now = Date.now }) {
  return async function handle(request, clientIp) {
    let nodeId;
    try {
      nodeId = await directory.find(clientIp);
    } catch {
      return json(503, { error: 'The Nym exit list is unavailable, so no pass can be issued.' });
    }

    if (request.method === 'GET') {
      if (request.headers.get('accept')?.includes('text/html')) return page(nodeId);
      return json(200, { throughNym: nodeId !== null, nymNodeId: nodeId, checker: account.address });
    }
    if (request.method !== 'POST') return json(405, { error: 'Use GET or POST.' });
    if (nodeId === null) return json(403, { error: REFUSED });

    let body;
    try {
      const text = await request.text();
      if (text.length > MAX_BODY) return json(413, { error: 'Request too large.' });
      body = JSON.parse(text);
    } catch {
      return json(400, { error: 'Invalid JSON.' });
    }
    const details = parseDetails(body?.details);
    if (!details || !CHAINS.has(body.chainId) || !isAddress(body.vault) || !isHex(body.agentSignature)) {
      return json(400, { error: 'Invalid pass request.' });
    }
    const scope = { chainId: body.chainId, vault: getAddress(body.vault), details };
    let signer = null;
    try {
      signer = await recoverTypedDataAddress({ ...passRequest(scope), signature: body.agentSignature });
    } catch {
      // Malformed signature: handled as a mismatch below.
    }
    if (signer !== details.agent) return json(401, { error: 'The request is not signed by the agent.' });

    const expiresAt = Math.floor(now() / 1000) + PASS_SECONDS;
    const pass = await account.signTypedData(routePass({ ...scope, expiresAt }));
    return json(200, { pass, expiresAt, checker: account.address, nymNodeId: nodeId });
  };
}
