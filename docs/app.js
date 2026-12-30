// Every BNB Chain and echo request on this page goes through Nym. There is no direct path:
// the page CSP allows only this site, the Nym directory and Nym gateways on port 9001,
// so a coding mistake here fails instead of reaching a BNB Chain provider directly.
const $ = (id) => document.getElementById(id);
const RPC = {
  'bsc-testnet': ['https://bsc-testnet-rpc.publicnode.com', 'https://bsc-testnet.drpc.org'],
  'bsc-mainnet': ['https://bsc-dataseed.bnbchain.org', 'https://bsc-rpc.publicnode.com'],
};
const ATTEMPTS = 4;
const TIMEOUT_MS = 40000;
const PROBE_MS = 35000; // the first request of a session is the slowest, about 20 s
const JOIN_MS = 80000; // a dropped gateway can otherwise hang for minutes
const MAX_ROUTES = 4;
const hash = new URLSearchParams(location.hash.slice(1));
const sessionLog = [];
const working = new Map(); // first URL of a list -> the one that last answered
let mixFetch = null;
let connecting = null;

function openTab(id) {
  document.querySelectorAll('.panel').forEach((el) => el.classList.toggle('active', el.id === id));
  document.querySelectorAll('.tab').forEach((el) => el.classList.toggle('active', el.dataset.tab === id));
}

function setBadge(id, kind, text) {
  $(id).className = `badge ${kind}`;
  $(id).textContent = text;
}

function record(entry) {
  sessionLog.push({ at: new Date().toISOString(), ...entry });
  const count = (route) => sessionLog.filter((e) => e.route === route).length;
  $('nymLog').textContent = sessionLog
    .map((e) => `${e.at.slice(11, 19)}  ${e.route.padEnd(8)} ${String(e.ms).padStart(6)} ms  ${e.what}${e.note ? `  (${e.note})` : ''}`)
    .join('\n');
  $('nymCounts').textContent = `${count('nym')} through Nym, ${count('failed')} failed tries, ${count('blocked')} blocked, ${count('direct')} direct`;
}

function setSession(state) {
  const view = { idle: ['WARN', 'NOT CONNECTED'], busy: ['WARN', 'CONNECTING'], ready: ['PASS', 'CONNECTED'], failed: ['FAIL', 'FAILED'] };
  setBadge('nymBadge', ...view[state]);
  $('nymConnect').disabled = state === 'busy' || state === 'ready';
  document.querySelectorAll('[data-needs-nym]').forEach((b) => {
    b.disabled = state !== 'ready';
  });
}

function connectNym() {
  connecting ??= (async () => {
    const route = Number(hash.get('nym-route') ?? 1);
    const light = $('nymLight').checked;
    $('nymLight').disabled = true;
    setSession('busy');
    const t0 = performance.now();
    $('nymStatus').textContent = `${route > 1 ? `Trying another Nym route (${route} of ${MAX_ROUTES}). ` : ''}Loading the Nym client (about 6.5 MB), then joining the mixnet. This can take a minute or two.`;
    try {
      const nym = await import('./vendor/nym/mix-fetch.js');
      // A fresh client id picks a fresh entry gateway.
      const join = nym.setupMixTunnel({ clientId: `web-${crypto.randomUUID()}`, iprAttemptTimeoutMs: 20000, iprMaxAttempts: 4, connectTimeoutMs: 60000, disableCoverTraffic: light, disablePoissonTraffic: light });
      await Promise.race([
        join,
        new Promise((_, reject) => {
          setTimeout(() => reject(new Error('the entry gateway stopped answering')), JOIN_MS);
        }),
      ]);
      $('nymStatus').textContent = 'Joined Nym. Checking that this route answers...';
      await probe(nym.mixFetch);
      mixFetch = nym.mixFetch;
      const ms = Math.round(performance.now() - t0);
      $('nymStatus').textContent = `Joined the Nym mixnet in ${(ms / 1000).toFixed(1)} s. Requests below now leave from a Nym exit, not from your address.${light ? ' Light mode is on, so timing analysis is easier.' : ''}`;
      setSession('ready');
    } catch (err) {
      // The Nym client can only start once per page load, so a new route needs a reload.
      if (route < MAX_ROUTES) {
        location.hash = `nym-route=${route + 1}${light ? '&light=1' : ''}`;
        location.reload();
        return;
      }
      $('nymStatus').textContent = `No Nym route answered (${err.message}). Nothing was sent directly. Reload the page to try again${light ? '' : ', with light mode on if your connection is slow'}.`;
      setSession('failed');
    }
  })();
  return connecting;
}

/** Some Nym exits accept a connection but carry no traffic. Two short tries find out early. */
async function probe(fetchFn) {
  const body = JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'eth_chainId', params: [] });
  await Promise.any(
    RPC['bsc-testnet'].map(async (url) => {
      const t0 = performance.now();
      try {
        const res = await fetchFn(url, { method: 'POST', headers: { 'content-type': 'application/json' }, body, signal: AbortSignal.timeout(PROBE_MS) });
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        record({ route: 'nym', ms: Math.round(performance.now() - t0), what: `route check (${new URL(url).hostname})` });
      } catch (err) {
        record({ route: 'failed', ms: Math.round(performance.now() - t0), what: `route check (${new URL(url).hostname})`, note: err.message });
        throw err;
      }
    }),
  ).catch(() => {
    throw new Error('the exit did not carry any traffic');
  });
}

async function viaNym(what, urls, init, parse) {
  if (!mixFetch) {
    record({ route: 'blocked', ms: 0, what, note: 'Nym is not connected' });
    throw new Error('Connect to Nym first. This page never falls back to a direct request.');
  }
  const start = working.get(urls[0]) ?? 0;
  let last;
  for (let i = 0; i < ATTEMPTS; i++) {
    const t0 = performance.now();
    try {
      const res = await mixFetch(urls[(start + i) % urls.length], { ...init, signal: AbortSignal.timeout(TIMEOUT_MS) });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      working.set(urls[0], (start + i) % urls.length);
      const out = parse(await res.json());
      record({ route: 'nym', ms: Math.round(performance.now() - t0), what });
      return out;
    } catch (err) {
      if (err.rpc) throw err;
      last = err;
      record({ route: 'failed', ms: Math.round(performance.now() - t0), what, note: err.message });
    }
  }
  throw last;
}

const rpc = (net, method, params = []) =>
  viaNym(
    method,
    RPC[net],
    { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }) },
    (j) => {
      if (j.error) throw Object.assign(new Error(j.error.message), { rpc: true });
      return j.result;
    },
  );

async function busy(button, fn) {
  button.disabled = true;
  try {
    await fn();
  } finally {
    button.disabled = false;
  }
}

async function showExitIp() {
  $('nymResult').textContent = 'Asking an outside service which address it sees...';
  try {
    const ip = await viaNym('IP echo (api.ipify.org)', ['https://api.ipify.org?format=json'], {}, (j) => j.ip);
    $('nymResult').textContent = `The outside service sees ${ip}. That is the Nym exit.\nThis page cannot show your own address: its security policy blocks direct requests.`;
  } catch (err) {
    $('nymResult').textContent = err.message;
  }
}

let checkerUrl = '';
async function loadChecker() {
  const res = await fetch('./checker.json').catch(() => null);
  const { url } = res?.ok ? await res.json() : {};
  if (!url?.startsWith('https://')) return;
  checkerUrl = url;
  $('checkerOpen').href = url;
  $('checkerRow').hidden = false;
}

async function askChecker() {
  $('nymResult').textContent = 'Asking the checker through Nym...';
  try {
    const out = await viaNym('route checker', [checkerUrl], { headers: { accept: 'application/json' } }, (j) => j);
    $('nymResult').textContent = out.throughNym
      ? `Approved. The checker saw this request arrive from Nym exit node ${out.nymNodeId}, so an agent here could get a pass and pay.`
      : 'Refused. The checker did not recognise this route as Nym, so an agent here could not pay.';
  } catch (err) {
    $('nymResult').textContent = err.message;
  }
}

/** Tries BNB Chain directly over both routes a page has: fetch and WebSocket. */
async function tryBypass() {
  const t0 = performance.now();
  const blockedUris = [];
  const onViolation = (e) => {
    if (e.effectiveDirective === 'connect-src') blockedUris.push(e.blockedURI);
  };
  document.addEventListener('securitypolicyviolation', onViolation);
  const http = RPC['bsc-testnet'][0];
  const ws = http.replace('https:', 'wss:');
  const results = await Promise.all([
    fetch(http, { method: 'POST', body: '{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}' }).then(() => 'sent', () => 'refused'),
    new Promise((resolve) => {
      try {
        const socket = new WebSocket(ws);
        socket.onopen = () => {
          socket.close();
          resolve('sent');
        };
        socket.onerror = () => resolve('refused');
      } catch {
        resolve('refused');
      }
    }),
  ]);
  await new Promise((r) => setTimeout(r, 100));
  document.removeEventListener('securitypolicyviolation', onViolation);
  const stopped = [http, ws].map((url, i) => results[i] === 'refused' && blockedUris.some((u) => u.replace(/\/$/, '') === url));
  ['fetch', 'WebSocket'].forEach((kind, i) =>
    record({ route: stopped[i] ? 'blocked' : 'direct', ms: Math.round(performance.now() - t0), what: `deliberate direct BNB request (${kind})`, note: stopped[i] ? 'stopped by the browser CSP' : 'NOT stopped by CSP' }),
  );
  $('nymResult').textContent = stopped.every(Boolean)
    ? 'Blocked, twice. This page tried to reach BNB Chain directly by web request and by WebSocket. Your browser refused to send either.'
    : 'Warning: the browser policy did not stop every direct request. Treat this page as leaking.';
}

async function runLiveBscPreflight() {
  const net = $('bscNet').value;
  const address = $('bscAddr').value.trim();
  if (!/^0x[0-9a-fA-F]{40}$/.test(address)) {
    setBadge('bscBadge', 'WARN', 'CHECK ADDRESS');
    $('bscOut').textContent = 'Enter a full BNB Chain address (0x and 40 characters).';
    return;
  }
  setBadge('bscBadge', 'WARN', 'ASKING');
  $('bscOut').textContent = 'Asking BNB Chain through Nym...';
  try {
    const [chain, balance, count, code] = await Promise.all([
      rpc(net, 'eth_chainId'),
      rpc(net, 'eth_getBalance', [address, 'latest']),
      rpc(net, 'eth_getTransactionCount', [address, 'latest']),
      rpc(net, 'eth_getCode', [address, 'latest']),
    ]);
    const nonce = Number(count);
    const isContract = code !== '0x';
    const notes = [];
    let score = 100;
    if (!isContract && nonce > 0) {
      score -= 35;
      notes.push('This account has sent transactions, so its public key is visible on-chain.');
    }
    if (!isContract) {
      score -= 15;
      notes.push('A smart account would let the signing method change later.');
    }
    const verdict = score < 60 ? 'FAIL' : score < 85 ? 'WARN' : 'PASS';
    setBadge('bscBadge', verdict, `${verdict} (${score}/100)`);
    $('bscOut').textContent = JSON.stringify(
      { route: 'nym', network: net, chainId: Number(chain), address, balanceBnb: (Number(BigInt(balance) / 10n ** 12n) / 1e6).toFixed(6), nonce, isContract, quantumReadiness: { verdict, score, notes } },
      null,
      2,
    );
  } catch (err) {
    setBadge('bscBadge', 'WARN', 'NOT SENT DIRECTLY');
    $('bscOut').textContent = err.message;
  }
}

function runPolicyCheck() {
  const mode = $('nymMode').value;
  const csp = $('cspInput').value.toLowerCase();
  const findings = [];
  let score = 100;
  const add = (points, id, severity, detail) => {
    score -= points;
    findings.push({ id, severity, detail });
  };
  if ($('failClosed').checked) add(0, 'FAIL_CLOSED_GUARD_ACTIVE', 'PASS', 'Direct fallback is blocked.');
  else add(40, 'FAIL_OPEN_CLEARNET_RISK', 'FAIL', 'A silent direct fallback can expose the agent address.');
  if (mode === 'nym-socks5' && !$('socksUrl').value.trim().startsWith('socks5h://')) {
    add(30, 'LOCAL_DNS_LEAK_RISK', 'FAIL', 'Use socks5h:// so name lookups also go through Nym.');
  }
  if (csp.includes('connect-src') && !/connect-src[^;]*(\*(?!\.)|https:(?!\/\/))/.test(csp)) add(0, 'CSP_LEAK_GUARD_STRICT', 'PASS', 'connect-src limits direct requests.');
  else add(15, 'CSP_PERMISSIVE_CONNECT_SRC', 'WARN', 'Restrict connect-src to the hosts Nym needs.');
  if ($('simulateLeak').checked) add(50, 'OBSERVED_CLEARNET_LEAK', 'FAIL', 'Simulated: one direct request in the log.');
  score = Math.max(0, score);
  const verdict = findings.some((f) => f.severity === 'FAIL') ? 'FAIL' : score < 90 ? 'WARN' : 'PASS';
  setBadge('auditBadge', verdict, `${verdict} (${score}/100)`);
  $('auditOut').textContent = JSON.stringify({ kind: 'settings check, not measured traffic', verdict, score, mode, findings }, null, 2);
}

async function sha256Hex(text) {
  const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
  return `0x${Array.from(new Uint8Array(buf), (b) => b.toString(16).padStart(2, '0')).join('')}`;
}

async function generateEvidence() {
  const challenge = {
    scheme: 'x402-bnb-nym', cryptoVersion: '1', network: 'bsc-testnet', chainId: 97,
    resource: $('x402Res').value.trim(), recipient: $('x402Recip').value.trim(), amountWei: $('x402Wei').value.trim(),
    requireMixnetRoute: true, generatedAt: new Date().toISOString(),
  };
  const nymCalls = sessionLog.filter((e) => e.route === 'nym').length;
  $('evidenceOut').textContent = JSON.stringify(
    {
      challenge,
      challengeHash: await sha256Hex(JSON.stringify(challenge)),
      sessionLogHash: nymCalls > 0 ? await sha256Hex(JSON.stringify(sessionLog)) : null,
      note: nymCalls > 0
        ? `Hash of this page's own log (${nymCalls} requests through Nym). The command-line report adds Ed25519 and ML-DSA-65 signatures.`
        : 'No requests have gone through Nym in this session, so there is no routing evidence to hash.',
    },
    null,
    2,
  );
}

async function showDeployment() {
  const res = await fetch('./BSC_TESTNET_DEPLOYMENT.json').catch(() => null);
  if (!res?.ok) return;
  const d = await res.json();
  const link = (text, url) => {
    if (!/^https:\/\/testnet\.bscscan\.com\//.test(url)) return;
    const a = document.createElement('a');
    Object.assign(a, { textContent: text, href: url, target: '_blank', rel: 'noopener', className: 'btn' });
    $('deployLinks').append(a);
  };
  link('Vault', d.contractUrl);
  link('Private payment', d.transactions.payment.url);
  $('deployText').textContent = `One full run: ${d.routing.mixnetCalls} requests through Nym, ${d.routing.clearnetCalls} direct. Without a pass the live vault refused to pay (${d.refused.paymentWithoutPass}). The checker saw Nym node ${d.checker.passFromNymNode}, signed a pass, and the vault paid. Nym padding traffic: ${d.nymPaddingTraffic}.`;
  $('deployCard').hidden = false;
}

document.querySelectorAll('[data-tab]').forEach((el) => el.addEventListener('click', () => openTab(el.dataset.tab)));
const on = (id, fn) => $(id).addEventListener('click', (e) => busy(e.currentTarget, fn));
$('nymConnect').addEventListener('click', connectNym);
on('nymIp', showExitIp);
on('nymBypass', tryBypass);
on('checkerAsk', askChecker);
on('bscRun', runLiveBscPreflight);
on('auditRun', runPolicyCheck);
on('evidenceRun', generateEvidence);
setSession('idle');
runPolicyCheck();
showDeployment();
loadChecker();
$('nymLight').checked = hash.has('light');
if (hash.has('nym-route')) connectNym();
