#!/usr/bin/env node
// npm run capture:nym                         one session, saved to routing-sessions/
// npm run capture:nym -- --sessions 3 --out dir --light
// npm run report:nym -- <dir>                 check every session and write the report
//
// Each session runs in its own process with a new Nym identity. Sessions that fail are kept
// and counted, not hidden.
import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { NymMixnetTransport, installEgressGuard } from '../dist/index.js';
import { compileVault } from './lib/compile-vault.mjs';
import { allowedHosts, buildFlows, measureSession } from './lib/routing-session.mjs';
import { loadSessions, renderReport, summarize } from './lib/routing-report.mjs';

const args = process.argv.slice(2);
const option = (name, fallback) => (args.includes(name) ? args[args.indexOf(name) + 1] : fallback);
const LIGHT = args.includes('--light');
const root = (file) => new URL(`../${file}`, import.meta.url);
const readJson = (file) => JSON.parse(fs.readFileSync(root(file), 'utf8'));
const context = () => ({
  deployment: readJson('docs/BSC_TESTNET_DEPLOYMENT.json'),
  checkerUrl: readJson('docs/checker.json').url,
  abi: compileVault().abi,
});

async function oneSession(file) {
  const base = {
    startedAt: new Date().toISOString(),
    ranOn: process.env.GITHUB_ACTIONS ? 'GitHub Actions' : 'local',
    run: process.env.GITHUB_RUN_ID ? `${process.env.GITHUB_SERVER_URL}/${process.env.GITHUB_REPOSITORY}/actions/runs/${process.env.GITHUB_RUN_ID}` : null,
    paddingTraffic: !LIGHT,
  };
  // The unfinished record is written first, so a crash still counts as a failed session.
  const save = (s) => fs.writeFileSync(file, JSON.stringify({ ...base, ...s }));
  save({ connected: false, error: 'the session stopped before it finished' });
  const ctx = context();
  const guard = installEgressGuard();
  const transport = new NymMixnetTransport({
    mode: 'nym-mix-fetch',
    failClosed: true,
    allowedHosts: allowedHosts(ctx.checkerUrl),
    mixTunnelOpts: { iprAttemptTimeoutMs: 25000, iprMaxAttempts: 4, connectTimeoutMs: 90000, disableCoverTraffic: LIGHT, disablePoissonTraffic: LIGHT },
  });
  try {
    const session = await measureSession({ transport, guard, flows: buildFlows(ctx), showDirectAddress: Boolean(process.env.GITHUB_ACTIONS) });
    save({ connected: true, ...session });
    const ok = session.flows.filter((f) => f.nym.ok).length;
    console.log(`${ok}/${session.flows.length} flows through Nym, exit ${session.exitAddress}, checker says Nym: ${session.checkerSaidNym}, vault: ${session.vaultRefusal}, accidental direct: ${session.accidentalDirectConnections}`);
  } catch (err) {
    save({ connected: false, error: String(err.message).slice(0, 200) });
    console.log(`Session failed: ${String(err.message).slice(0, 200)}`);
  }
}

if (process.env.ROUTING_SESSION_FILE) {
  await oneSession(process.env.ROUTING_SESSION_FILE);
  process.exit(0); // the Nym runtime keeps timers alive
} else if (args[0] === 'report') {
  const sessions = loadSessions(path.resolve(args[1] ?? 'routing-sessions'));
  const flows = buildFlows(context());
  const summary = summarize(sessions, flows);
  fs.writeFileSync(root('docs/ROUTING_SESSIONS.json'), `[\n${sessions.map((s) => JSON.stringify(s)).join(',\n')}\n]\n`);
  fs.writeFileSync(root('docs/ROUTING_SUMMARY.json'), `${JSON.stringify(summary, null, 2)}\n`);
  fs.writeFileSync(root('docs/NYM_ROUTING_REPORT.md'), renderReport(summary, flows));
  console.log(JSON.stringify({ ...summary, flows: summary.flows.length, exits: summary.exits.length }, null, 2));
  process.exit(summary.verdict === 'PASS' ? 0 : 1);
} else {
  const out = path.resolve(option('--out', 'routing-sessions'));
  fs.mkdirSync(out, { recursive: true });
  for (let i = 0; i < Number(option('--sessions', 1)); i++) {
    const file = path.join(out, `session-${Date.now()}-${process.pid}-${i}.json`);
    spawnSync(process.execPath, [fileURLToPath(import.meta.url), ...args], {
      stdio: 'inherit', timeout: 420000, env: { ...process.env, ROUTING_SESSION_FILE: file },
    });
  }
}
