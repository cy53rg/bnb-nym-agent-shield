// The public list of Nym nodes that currently offer mixnet exits.
import { isIP } from 'node:net';

const API = 'https://validator.nymtech.net/api';
export const SOURCES = [
  {
    url: `${API}/v1/unstable/nym-nodes/skimmed/exit-gateways/all?per_page=5000`,
    parse: (j) => j.nodes.data.filter((n) => n.supported_roles.exit_ipr).map((n) => [n.node_id, n.ip_addresses]),
  },
  {
    url: `${API}/v1/nym-nodes/described`,
    parse: (j) =>
      j.data
        .filter((n) => n.description.declared_role.exit_ipr)
        .map((n) => [n.node_id, n.description.host_information.ip_address]),
  },
];
const REFRESH_MS = 10 * 60_000;
const MAX_AGE_MS = 60 * 60_000;
const MIN_NODES = 50; // a much shorter list means a broken or tampered reply

/** One spelling per address: IPv4-mapped IPv6 becomes IPv4, other IPv6 is compressed. */
export function normalizeIp(raw) {
  const ip = String(raw ?? '').trim().replace(/^\[|\]$/g, '');
  const kind = isIP(ip);
  if (kind === 4) return ip;
  if (kind !== 6 || ip.includes('%')) return null;
  const v6 = new URL(`http://[${ip}]/`).hostname.slice(1, -1);
  const mapped = v6.match(/^::ffff:([0-9a-f]+):([0-9a-f]+)$/);
  if (!mapped) return v6;
  const [hi, lo] = mapped.slice(1).map((h) => parseInt(h, 16));
  return [hi >> 8, hi & 255, lo >> 8, lo & 255].join('.');
}

export class ExitDirectory {
  constructor({ fetchFn = fetch, now = Date.now } = {}) {
    this.fetchFn = fetchFn;
    this.now = now;
    this.nodes = null;
    this.loadedAt = 0;
    this.pending = null;
  }

  /** Node id for a listed exit address, or null. Throws when no recent list is available. */
  async find(rawIp) {
    if (!this.nodes || this.now() - this.loadedAt > REFRESH_MS) {
      this.pending ??= this.refresh().finally(() => {
        this.pending = null;
      });
      await this.pending;
    }
    if (!this.nodes || this.now() - this.loadedAt > MAX_AGE_MS) throw new Error('Nym exit list unavailable');
    const ip = normalizeIp(rawIp);
    return ip === null ? null : (this.nodes.get(ip) ?? null);
  }

  async refresh() {
    for (const { url, parse } of SOURCES) {
      try {
        const res = await this.fetchFn(url, { signal: AbortSignal.timeout(6000) });
        if (!res.ok) continue;
        const entries = parse(await res.json());
        if (entries.length < MIN_NODES) continue;
        this.nodes = new Map(entries.flatMap(([id, ips]) => ips.map((ip) => [normalizeIp(ip), id])).filter(([ip]) => ip));
        this.loadedAt = this.now();
        return;
      } catch {
        // Try the next source. find() refuses to answer from a list that is too old.
      }
    }
  }
}
