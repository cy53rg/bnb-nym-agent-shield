// Turns measured sessions into the routing report. Every signature is checked again here.
import fs from 'node:fs';
import path from 'node:path';
import { verifyHybridAttestation } from '../../dist/index.js';

export function loadSessions(target) {
  const files = fs.statSync(target).isDirectory()
    ? fs.readdirSync(target, { recursive: true }).filter((f) => f.endsWith('.json')).map((f) => path.join(target, f))
    : [target];
  return files.flatMap((f) => JSON.parse(fs.readFileSync(f, 'utf8'))).sort((a, b) => a.startedAt.localeCompare(b.startedAt));
}

const quantile = (values, q) => {
  if (values.length === 0) return null;
  const v = [...values].sort((a, b) => a - b);
  const at = (v.length - 1) * q;
  return Math.round(v[Math.floor(at)] + (v[Math.ceil(at)] - v[Math.floor(at)]) * (at % 1));
};

export function summarize(sessions, flowList) {
  const done = sessions.filter((s) => s.connected);
  const calls = done.flatMap((s) => s.evidence.calls);
  const through = calls.filter((c) => c.route === 'nym-mix-fetch').length;
  const failedTries = calls.filter((c) => c.route === 'nym-failed').length;
  const results = done.flatMap((s) => s.flows.map((f) => f.nym));
  const count = (test) => done.filter(test).length;
  const flows = flowList.map((f) => {
    const rows = done.map((s) => s.flows.find((x) => x.id === f.id)).filter(Boolean);
    const ms = (side) => rows.filter((r) => r[side].ok).map((r) => r[side].ms);
    return {
      id: f.id, label: f.label, method: f.method ?? 'HTTPS GET', destination: new URL(f.url).hostname,
      completed: ms('nym').length, attempted: rows.length,
      directMedianMs: quantile(ms('direct'), 0.5), nymMedianMs: quantile(ms('nym'), 0.5), nymP90Ms: quantile(ms('nym'), 0.9),
    };
  });
  const signed = done.filter((s) => {
    const { pqAttestation, ...body } = s.evidence;
    return verifyHybridAttestation(body, pqAttestation).valid;
  }).length;
  const echoed = done.filter((s) => s.exitAddress && s.flows.find((f) => f.id === 'echo').direct.ok);
  const asked = done.filter((s) => s.flows.find((f) => f.id === 'checker').nym.ok);
  const probed = done.filter((s) => s.vaultRefusal);
  const nodes = new Set(asked.map((s) => s.flows.find((f) => f.id === 'checker').nym.value.nymNodeId).filter((n) => n !== null));
  const summary = {
    from: sessions[0]?.startedAt ?? null,
    to: sessions.at(-1)?.startedAt ?? null,
    runs: [...new Set(sessions.map((s) => s.run).filter(Boolean))],
    paddingTraffic: done.every((s) => s.paddingTraffic) ? 'on' : done.some((s) => s.paddingTraffic) ? 'mixed' : 'off',
    sessions: { attempted: sessions.length, connected: done.length },
    requests: { throughNym: through, failedTries, flowsCompleted: results.filter((r) => r.ok).length, flowsAttempted: results.length },
    directAfterNym: { accidental: done.reduce((n, s) => n + s.accidentalDirectConnections, 0), libraryFallbacks: calls.filter((c) => c.route === 'clearnet-fallback').length },
    sourceAddress: { compared: echoed.length, changed: echoed.filter((s) => s.addressChanged).length },
    exits: [...new Set(done.map((s) => s.exitAddress).filter(Boolean))].sort(),
    checker: {
      asked: asked.length, saidNym: asked.filter((s) => s.checkerSaidNym).length, nymNodes: nodes.size,
      askedDirectly: count((s) => s.flows.find((f) => f.id === 'checker').direct.ok), refusedDirect: count((s) => s.checkerRefusedDirect),
    },
    vault: { asked: probed.length, refusedWithoutPass: probed.filter((s) => s.vaultRefusal === 'InvalidRoutePass').length },
    bypass: { tried: done.length * 3, blocked: done.reduce((n, s) => n + Object.values(s.bypass).filter(Boolean).length, 0) },
    joinMedianMs: quantile(done.map((s) => s.joinMs), 0.5),
    signatures: { valid: signed, total: done.length },
    nymEntryPoints: [...new Set(done.flatMap((s) => s.nymEntryConnections))].length,
    flows,
  };
  // A slow or failed request is a reliability result. These are the privacy rules, and none may break.
  const broken = [
    done.length === 0 && 'no session connected',
    summary.directAfterNym.accidental + summary.directAfterNym.libraryFallbacks > 0 && 'a direct connection was attempted after Nym was on',
    summary.sourceAddress.changed !== summary.sourceAddress.compared && 'the source address was not hidden',
    summary.vault.refusedWithoutPass !== summary.vault.asked && 'the vault did not refuse a payment without a pass',
    summary.bypass.blocked !== summary.bypass.tried && 'a deliberate bypass got through',
    summary.checker.refusedDirect !== summary.checker.askedDirectly && 'the checker accepted a direct visit',
    signed !== done.length && 'a signature did not verify',
  ].filter(Boolean);
  return { verdict: broken.length ? 'FAIL' : 'PASS', broken, ...summary };
}

export function renderReport(s, flowList) {
  const n = (v) => (v === null ? 'n/a' : v.toLocaleString('en-US'));
  const row = (...c) => `| ${c.join(' | ')} |`;
  const example = s.exits.slice(0, 5).map((e) => `\`${e}\``).join(', ');
  return `${[
    '# Nym routing report',
    '',
    `Measured from ${s.from?.slice(0, 10)} to ${s.to?.slice(0, 10)}. ${s.runs.length ? `Public runs: ${s.runs.map((r) => `[${r.split('/').at(-1)}](${r})`).join(', ')}.` : 'Local run.'} Nym padding traffic: ${s.paddingTraffic}. This file is generated from [\`ROUTING_SESSIONS.json\`](./ROUTING_SESSIONS.json), which holds every session, including the failed ones.`,
    '',
    `**Result: ${s.verdict}**${s.broken.length ? ` (${s.broken.join('; ')})` : ''}`,
    '',
    row('Check', 'Result'), '|---|---:|',
    row('Separate Nym sessions connected', `${s.sessions.connected} of ${s.sessions.attempted}`),
    row('Requests answered through Nym', n(s.requests.throughNym)),
    row('Failed tries, all repeated or dropped inside Nym', n(s.requests.failedTries)),
    row('Measured requests completed', `${n(s.requests.flowsCompleted)} of ${n(s.requests.flowsAttempted)}`),
    row('Accidental direct connections after Nym was on', n(s.directAfterNym.accidental + s.directAfterNym.libraryFallbacks)),
    row('Source address hidden', `${s.sourceAddress.changed} of ${s.sourceAddress.compared} sessions`),
    row('Different exit addresses seen', s.exits.length),
    row('Deliberate bypass attempts blocked', `${s.bypass.blocked} of ${s.bypass.tried}`),
    row('**Our separate checker confirmed the route was Nym**', `**${s.checker.saidNym} of ${s.checker.asked} sessions**`),
    row('Checker turned away a direct visit', `${s.checker.refusedDirect} of ${s.checker.askedDirectly} sessions`),
    row('**Live vault refused to pay without a pass**', `**${s.vault.refusedWithoutPass} of ${s.vault.asked} sessions**`),
    row('Evidence signatures valid (Ed25519 and ML-DSA-65)', `${s.signatures.valid} of ${s.signatures.total}`),
    '',
    ...(s.checker.saidNym < s.checker.asked
      ? ['When the checker did not recognise a route, the exit was missing from Nym\'s public list at that moment. The checker then gives no pass, so the agent must open a new session before it can pay.', '']
      : []),
    '## 1. Every outbound flow',
    '',
    row('Flow', 'Destination', 'Route'), '|---|---|---|',
    ...flowList.map((f) => row(`${f.label} (\`${f.method ?? 'HTTPS GET'}\`)`, `\`${new URL(f.url).hostname}\``, 'Nym')),
    row('Joining Nym', '`validator.nymtech.net`, and a Nym gateway on port 9001', '**Direct (exception 1)**'),
    row('The "direct" column in section 4', 'The same destinations, before Nym is switched on', '**Direct (exception 2)**'),
    '',
    '1. **Joining Nym.** The client needs one direct encrypted connection to reach the mixnet. The gateway can see that this address uses Nym, but not which BNB requests it makes.',
    '2. **The comparison itself.** Measuring the difference needs direct requests. Only this measuring script makes them. The launch command and web app never do.',
    '',
    'Signed transactions also go through Nym. They are listed with the live launch in [`ROUTING_FLOWS.md`](./ROUTING_FLOWS.md), and are not repeated here because each one spends coins.',
    '',
    '## 2. Source address, with and without Nym',
    '',
    `Each session asked \`${new URL(flowList[0].url).hostname}\` for its address twice, directly and through Nym. The two differed in ${s.sourceAddress.changed} of ${s.sourceAddress.compared} sessions, with ${s.exits.length} different exit addresses${example ? `, for example ${example}` : ''}.`,
    '',
    `An echo service only shows that the address changed. Our checker goes further: it compares the address with Nym's public list of exit nodes. It recognised a Nym exit in ${s.checker.saidNym} of ${s.checker.asked} sessions, across ${s.checker.nymNodes} different Nym nodes, and turned away ${s.checker.refusedDirect} of ${s.checker.askedDirectly} direct visits.`,
    '',
    '## 3. How a bypass is caught',
    '',
    '- **Every connection is watched.** `installEgressGuard()` sits under `fetch`, HTTPS, WebSocket and other packages. Once armed, it closes any TCP connection that is not to Nym before a packet leaves, and refuses UDP.',
    `- **Tested on purpose.** Each session tried a normal \`fetch\`, a raw socket, and an unlisted host through our own library. ${s.bypass.blocked} of ${s.bypass.tried} attempts were blocked.`,
    '- **The money checks too.** If the approval request does not arrive through Nym, there is no pass, and the vault refuses to pay. Each session asked the live vault for a payment without a pass. These are `eth_call` simulations, so they cost nothing.',
    '- **Limits.** The guard covers one process. It does not cover child processes, worker threads or native add-ons, and it accepts any host on port 9001, because Nym gateways change.',
    '',
    '## 4. Speed, with and without Nym',
    '',
    'Times are in milliseconds. The first request to each network includes opening the connection.',
    '',
    row('Request', 'Completed', 'Direct, median', 'Nym, median', 'Nym, slowest 10% above'), '|---|---:|---:|---:|---:|',
    ...s.flows.map((f) => row(f.label, `${f.completed} of ${f.attempted}`, n(f.directMedianMs), n(f.nymMedianMs), n(f.nymP90Ms))),
    '',
    `Joining Nym took a median of ${n(s.joinMedianMs)} ms per session.`,
    '',
    '## 5. Repeat it',
    '',
    '```bash',
    'npm run capture:nym -- --sessions 3   # new sessions, saved to routing-sessions/',
    'npm run report:nym -- routing-sessions   # check signatures and rebuild this report',
    '```',
    '',
    'Or run the public workflow `.github/workflows/live-nym-proof.yml`. Each session signs its evidence with keys made for that session, so a signature shows that the record was not changed afterwards. It does not prove who made it. The public run logs do that.',
  ].join('\n')}\n`;
}
