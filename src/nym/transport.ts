import crypto from 'node:crypto';
import {
  HybridAttestationReceipt,
  HybridSigningKeyPair,
  generateHybridSigningKeys,
  signHybridAttestation,
} from '../pq/index.js';

export type NymTransportMode = 'nym-mix-fetch' | 'nym-socks5' | 'strict-fail-closed';

export type FetchLike = (input: string, init?: RequestInit) => Promise<Response>;

export interface NymMixnetConfig {
  mode: NymTransportMode;
  /** Strictly forbid falling back to clearnet fetch when Nym is unavailable. Default: true. */
  failClosed?: boolean;
  /** Optional pre-configured Nym mixFetch function from @nymproject/mix-fetch. */
  mixFetchFn?: FetchLike;
  /** Optional Nym SOCKS5 proxy URL (MUST use socks5h:// to avoid local DNS leakage). */
  socks5ProxyUrl?: string;
  /** Optional random cover-timing jitter window in milliseconds to resist timing correlation. */
  jitterMs?: number;
  /** Optional explicit allowlist of RPC / API hostnames reachable through the mixnet. */
  allowedHosts?: string[];
  /** Optional browser Content-Security-Policy header string for leak-surface auditing. */
  cspHeader?: string;
  /** Optional custom clearnet fetch (only used when failClosed === false for benchmark comparison). */
  clearnetFetchFn?: FetchLike;
}

export interface MixnetCallLog {
  id: string;
  timestamp: string;
  targetHost: string;
  rpcMethod?: string;
  route: 'nym-mix-fetch' | 'nym-socks5' | 'clearnet-fallback' | 'blocked-fail-closed';
  latencyMs: number;
  jitterAppliedMs: number;
  status?: number;
  blockedReason?: string;
}

export interface MixnetPrivacyAuditFinding {
  id: string;
  severity: 'PASS' | 'WARN' | 'FAIL';
  detail: string;
  remediation: string;
}

export interface MixnetPrivacyAuditReport {
  verdict: 'PASS' | 'WARN' | 'FAIL';
  score: number;
  failClosedEnforced: boolean;
  dnsLeakProtected: boolean;
  cspClearnetBlocked: boolean;
  clearnetLeakCount: number;
  mixnetRoutedCount: number;
  blockedAttemptsCount: number;
  findings: MixnetPrivacyAuditFinding[];
}

export interface SignedMixnetEvidenceReport {
  version: '1.0.0';
  network: 'nym-mixnet';
  generatedAt: string;
  audit: MixnetPrivacyAuditReport;
  telemetrySummary: {
    totalCalls: number;
    mixnetRoutedCalls: number;
    clearnetFallbackCalls: number;
    blockedLeakAttempts: number;
    uniqueRpcMethods: string[];
    avgLatencyMs: number;
  };
  evidenceHash: string;
  pqAttestation: HybridAttestationReceipt;
}

export class MixnetLeakBlockedError extends Error {
  public readonly code = 'NYM_MIXNET_FAIL_CLOSED_BLOCKED';
  public readonly targetUrl: string;

  constructor(message: string, targetUrl: string) {
    super(message);
    this.name = 'MixnetLeakBlockedError';
    this.targetUrl = targetUrl;
  }
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export function auditMixnetLeakSurface(
  config: NymMixnetConfig,
  callLogs: MixnetCallLog[] = [],
): MixnetPrivacyAuditReport {
  const findings: MixnetPrivacyAuditFinding[] = [];
  let score = 100;

  const failClosed = config.failClosed !== false;
  if (!failClosed) {
    score -= 40;
    findings.push({
      id: 'FAIL_OPEN_CLEARNET_RISK',
      severity: 'FAIL',
      detail: 'failClosed is disabled; transport may silently fall back to clearnet and expose agent IP.',
      remediation: 'Set failClosed: true so requests abort instead of leaking to clearnet.',
    });
  } else {
    findings.push({
      id: 'FAIL_CLOSED_GUARD_ACTIVE',
      severity: 'PASS',
      detail: 'Fail-closed leak guard is active: direct clearnet fallback is hard-blocked.',
      remediation: 'Maintain failClosed: true in all production agent deployments.',
    });
  }

  let dnsLeakProtected = true;
  if (config.mode === 'nym-socks5') {
    const proxy = config.socks5ProxyUrl ?? '';
    if (!proxy.startsWith('socks5h://')) {
      dnsLeakProtected = false;
      score -= 30;
      findings.push({
        id: 'LOCAL_DNS_LEAK_RISK',
        severity: 'FAIL',
        detail: `SOCKS5 URL "${proxy || 'unset'}" does not use socks5h://; local OS DNS queries leak RPC hostnames.`,
        remediation: 'Configure socks5h://127.0.0.1:1080 so DNS resolution occurs remotely through the Nym exit gateway.',
      });
    } else {
      findings.push({
        id: 'REMOTE_DNS_SOCKS5H',
        severity: 'PASS',
        detail: 'Nym SOCKS5 uses socks5h:// remote DNS resolution to prevent local DNS leaks.',
        remediation: 'Verify local OS resolver is blocked for RPC domains at firewall level.',
      });
    }
  } else if (config.mode === 'nym-mix-fetch') {
    findings.push({
      id: 'NYM_MIX_FETCH_SPHYNX',
      severity: 'PASS',
      detail: 'Transport targets @nymproject/mix-fetch Sphinx-packetized multi-hop mixnet routing.',
      remediation: 'Pin Nym gateway preferences and keep cover traffic active during agent sessions.',
    });
  }

  let cspClearnetBlocked = false;
  if (config.cspHeader) {
    const normalized = config.cspHeader.toLowerCase();
    const hasConnectSrc = normalized.includes('connect-src');
    const blocksWildcard = !normalized.includes('connect-src *') && !normalized.includes('connect-src https:');
    const allowsOnlyNymOrWss = normalized.includes('wss://') || normalized.includes("'self'");
    if (hasConnectSrc && blocksWildcard && allowsOnlyNymOrWss) {
      cspClearnetBlocked = true;
      findings.push({
        id: 'CSP_LEAK_GUARD_STRICT',
        severity: 'PASS',
        detail: 'Browser CSP connect-src restricts direct clearnet RPC egress.',
        remediation: 'Keep wildcard clearnet origins excluded from connect-src.',
      });
    } else {
      score -= 15;
      findings.push({
        id: 'CSP_PERMISSIVE_CONNECT_SRC',
        severity: 'WARN',
        detail: 'CSP connect-src permits broad clearnet origins or omits connect-src restrictions.',
        remediation: "Set Content-Security-Policy: default-src 'self'; connect-src 'self' wss://*.nymtech.net;",
      });
    }
  } else {
    score -= 5;
    findings.push({
      id: 'CSP_HEADER_NOT_PROVIDED',
      severity: 'WARN',
      detail: 'No browser CSP header supplied for static egress verification.',
      remediation: 'Attach a strict connect-src CSP policy for browser-based agent dashboards.',
    });
  }

  const clearnetLeakCount = callLogs.filter((l) => l.route === 'clearnet-fallback').length;
  const mixnetRoutedCount = callLogs.filter(
    (l) => l.route === 'nym-mix-fetch' || l.route === 'nym-socks5',
  ).length;
  const blockedAttemptsCount = callLogs.filter((l) => l.route === 'blocked-fail-closed').length;

  if (clearnetLeakCount > 0) {
    score -= 50;
    findings.push({
      id: 'OBSERVED_CLEARNET_LEAK',
      severity: 'FAIL',
      detail: `Observed ${clearnetLeakCount} clearnet fallback request(s) in routing telemetry.`,
      remediation: 'Enable failClosed: true and re-verify Nym mixFetch connectivity.',
    });
  }

  const finalScore = Math.max(0, Math.min(100, score));
  const hasFail = findings.some((f) => f.severity === 'FAIL');
  const verdict: 'PASS' | 'WARN' | 'FAIL' = hasFail || finalScore < 60 ? 'FAIL' : finalScore < 85 ? 'WARN' : 'PASS';

  return {
    verdict,
    score: finalScore,
    failClosedEnforced: failClosed,
    dnsLeakProtected,
    cspClearnetBlocked,
    clearnetLeakCount,
    mixnetRoutedCount,
    blockedAttemptsCount,
    findings,
  };
}

export class NymMixnetTransport {
  private readonly config: Required<Pick<NymMixnetConfig, 'mode' | 'failClosed' | 'jitterMs'>> &
    Omit<NymMixnetConfig, 'mode' | 'failClosed' | 'jitterMs'>;
  private readonly logs: MixnetCallLog[] = [];
  private cachedMixFetch: FetchLike | null = null;

  constructor(config: NymMixnetConfig) {
    this.config = {
      ...config,
      failClosed: config.failClosed !== false,
      jitterMs: config.jitterMs ?? 0,
    };
    if (config.mixFetchFn) {
      this.cachedMixFetch = config.mixFetchFn;
    }
  }

  private async resolveMixFetch(): Promise<FetchLike | null> {
    if (this.cachedMixFetch) return this.cachedMixFetch;
    if (this.config.mode !== 'nym-mix-fetch') return null;
    try {
      const nymPkg = '@nymproject/mix-fetch';
      const mod = (await import(nymPkg)) as unknown as {
        mixFetch?: FetchLike;
        default?: { mixFetch?: FetchLike };
      };
      const fn = mod.mixFetch ?? mod.default?.mixFetch ?? null;
      if (fn) {
        this.cachedMixFetch = fn;
      }
      return fn;
    } catch {
      return null;
    }
  }

  public async fetch(url: string, init?: RequestInit, rpcMethod?: string): Promise<Response> {
    const parsed = new URL(url);
    const id = crypto.randomBytes(8).toString('hex');
    const started = Date.now();

    if (this.config.allowedHosts && this.config.allowedHosts.length > 0) {
      if (!this.config.allowedHosts.includes(parsed.hostname)) {
        const reason = `Host "${parsed.hostname}" is not in mixnet allowedHosts policy`;
        this.logs.push({
          id,
          timestamp: new Date().toISOString(),
          targetHost: parsed.hostname,
          rpcMethod,
          route: 'blocked-fail-closed',
          latencyMs: Date.now() - started,
          jitterAppliedMs: 0,
          blockedReason: reason,
        });
        throw new MixnetLeakBlockedError(reason, url);
      }
    }

    let jitterAppliedMs = 0;
    if (this.config.jitterMs > 0) {
      jitterAppliedMs = crypto.randomInt(0, this.config.jitterMs + 1);
      if (jitterAppliedMs > 0) await sleep(jitterAppliedMs);
    }

    if (this.config.mode === 'nym-mix-fetch') {
      const mixFn = await this.resolveMixFetch();
      if (mixFn) {
        const res = await mixFn(url, init);
        this.logs.push({
          id,
          timestamp: new Date().toISOString(),
          targetHost: parsed.hostname,
          rpcMethod,
          route: 'nym-mix-fetch',
          latencyMs: Date.now() - started,
          jitterAppliedMs,
          status: res.status,
        });
        return res;
      }
    }

    if (this.config.mode === 'nym-socks5') {
      const proxy = this.config.socks5ProxyUrl ?? '';
      if (!proxy.startsWith('socks5h://')) {
        const reason = 'Refused SOCKS5 request without socks5h:// remote DNS protection';
        this.logs.push({
          id,
          timestamp: new Date().toISOString(),
          targetHost: parsed.hostname,
          rpcMethod,
          route: 'blocked-fail-closed',
          latencyMs: Date.now() - started,
          jitterAppliedMs,
          blockedReason: reason,
        });
        throw new MixnetLeakBlockedError(reason, url);
      }
      if (this.cachedMixFetch) {
        const res = await this.cachedMixFetch(url, init);
        this.logs.push({
          id,
          timestamp: new Date().toISOString(),
          targetHost: parsed.hostname,
          rpcMethod,
          route: 'nym-socks5',
          latencyMs: Date.now() - started,
          jitterAppliedMs,
          status: res.status,
        });
        return res;
      }
    }

    // Fail-closed guard: NEVER silently leak to clearnet
    if (this.config.failClosed) {
      const reason = `Nym Mixnet transport (${this.config.mode}) unavailable; fail-closed guard blocked clearnet fallback to ${parsed.hostname}`;
      this.logs.push({
        id,
        timestamp: new Date().toISOString(),
        targetHost: parsed.hostname,
        rpcMethod,
        route: 'blocked-fail-closed',
        latencyMs: Date.now() - started,
        jitterAppliedMs,
        blockedReason: reason,
      });
      throw new MixnetLeakBlockedError(reason, url);
    }

    const fallbackFn = this.config.clearnetFetchFn ?? globalThis.fetch;
    const res = await fallbackFn(url, init);
    this.logs.push({
      id,
      timestamp: new Date().toISOString(),
      targetHost: parsed.hostname,
      rpcMethod,
      route: 'clearnet-fallback',
      latencyMs: Date.now() - started,
      jitterAppliedMs,
      status: res.status,
    });
    return res;
  }

  public getCallLogs(): MixnetCallLog[] {
    return [...this.logs];
  }

  public audit(): MixnetPrivacyAuditReport {
    return auditMixnetLeakSurface(this.config, this.logs);
  }

  public generateSignedEvidenceReport(keys?: HybridSigningKeyPair): SignedMixnetEvidenceReport {
    const signingKeys = keys ?? generateHybridSigningKeys();
    const audit = this.audit();
    const totalCalls = this.logs.length;
    const mixnetRoutedCalls = audit.mixnetRoutedCount;
    const clearnetFallbackCalls = audit.clearnetLeakCount;
    const blockedLeakAttempts = audit.blockedAttemptsCount;
    const uniqueRpcMethods = Array.from(
      new Set(this.logs.map((l) => l.rpcMethod).filter((m): m is string => Boolean(m))),
    ).sort();
    const avgLatencyMs =
      totalCalls > 0
        ? Math.round(this.logs.reduce((acc, l) => acc + l.latencyMs, 0) / totalCalls)
        : 0;

    const generatedAt = new Date().toISOString();
    const body = {
      version: '1.0.0' as const,
      network: 'nym-mixnet' as const,
      generatedAt,
      audit,
      telemetrySummary: {
        totalCalls,
        mixnetRoutedCalls,
        clearnetFallbackCalls,
        blockedLeakAttempts,
        uniqueRpcMethods,
        avgLatencyMs,
      },
    };
    const evidenceHash = `0x${crypto.createHash('sha3-256').update(JSON.stringify(body)).digest('hex')}`;
    const pqAttestation = signHybridAttestation({ ...body, evidenceHash }, signingKeys);

    return {
      ...body,
      evidenceHash,
      pqAttestation,
    };
  }
}
