import { MixnetLeakBlockedError, NymMixnetTransport } from '../nym/transport.js';

export const BNB_NETWORKS = ['bsc-mainnet', 'bsc-testnet', 'opbnb-mainnet', 'greenfield-mainnet'] as const;
export type BnbNetwork = (typeof BNB_NETWORKS)[number];
/** The networks a payment or vault can use. Greenfield is BNB Chain's storage network. */
export type BscNetwork = 'bsc-mainnet' | 'bsc-testnet';

export const BNB_RPC_DEFAULTS: Record<BnbNetwork, { chainId: number; rpcUrl: string; explorer: string }> = {
  'bsc-mainnet': {
    chainId: 56,
    rpcUrl: 'https://bsc-dataseed.bnbchain.org',
    explorer: 'https://bscscan.com',
  },
  'bsc-testnet': {
    chainId: 97,
    rpcUrl: 'https://data-seed-prebsc-1-s1.bnbchain.org:8545',
    explorer: 'https://testnet.bscscan.com',
  },
  'opbnb-mainnet': {
    chainId: 204,
    rpcUrl: 'https://opbnb-mainnet-rpc.bnbchain.org',
    explorer: 'https://opbnbscan.com',
  },
  'greenfield-mainnet': {
    chainId: 1017,
    rpcUrl: 'https://greenfield-chain.bnbchain.org',
    explorer: 'https://greenfieldscan.com',
  },
};

export interface BnbAccountPreflightResult {
  verdict: 'PASS' | 'WARN' | 'FAIL';
  network: BnbNetwork;
  chainId: number;
  address: string;
  balanceWei: string;
  balanceBnb: string;
  nonce: number;
  isContract: boolean;
  codeSizeBytes: number;
  pubkeyExposedOnChain: boolean;
  warnings: string[];
}

export interface BnbContractPreflightResult {
  verdict: 'PASS' | 'WARN' | 'FAIL';
  network: BnbNetwork;
  address: string;
  deployed: boolean;
  codeSizeBytes: number;
  codeHashPrefix: string;
  warnings: string[];
}

export function isValidEvmAddress(addr: string): boolean {
  return /^0x[0-9a-fA-F]{40}$/.test(addr);
}

export function formatWeiToBnb(wei: bigint): string {
  const whole = wei / 10n ** 18n;
  const frac = (wei % 10n ** 18n).toString().padStart(18, '0').slice(0, 6);
  return `${whole.toString()}.${frac}`;
}

/** JSON-RPC level error (the node answered). Never retried by the client. */
export class BnbRpcError extends Error {
  public readonly code: number;
  public readonly data?: unknown;

  constructor(method: string, error: { code: number; message: string; data?: unknown }) {
    super(`BNB RPC error ${error.code} on ${method}: ${error.message}`);
    this.name = 'BnbRpcError';
    this.code = error.code;
    this.data = error.data;
  }
}

export interface BnbMixnetRetryPolicy {
  /** Total tries per call, always through the mixnet. Default: 1. */
  attempts?: number;
  /** Abort one try after this many ms. Default: no limit. */
  timeoutMs?: number;
  /** Extra RPC endpoints to rotate through on retry. */
  fallbackRpcUrls?: string[];
  onRetry?: (info: { method: string; attempt: number; reason: string }) => void;
}

export class BnbMixnetRpcClient {
  public readonly network: BnbNetwork;
  public readonly rpcUrl: string;
  public readonly expectedChainId: number;
  private readonly transport: NymMixnetTransport;
  private readonly retry: BnbMixnetRetryPolicy;
  private urlIndex = 0;
  private nextId = 1;

  constructor(params: {
    network: BnbNetwork;
    rpcUrl?: string;
    transport: NymMixnetTransport;
    retry?: BnbMixnetRetryPolicy;
  }) {
    this.network = params.network;
    this.rpcUrl = params.rpcUrl ?? BNB_RPC_DEFAULTS[params.network].rpcUrl;
    this.expectedChainId = BNB_RPC_DEFAULTS[params.network].chainId;
    this.transport = params.transport;
    this.retry = params.retry ?? {};
  }

  /**
   * Sends one JSON-RPC call through the mixnet. Transport failures are retried
   * through the mixnet only. A fail-closed block or a node error is final.
   */
  public async call<T = unknown>(method: string, params: unknown[] = []): Promise<T> {
    const urls = [this.rpcUrl, ...(this.retry.fallbackRpcUrls ?? [])];
    const attempts = Math.max(1, this.retry.attempts ?? 1);
    let lastError: unknown;
    for (let attempt = 1; attempt <= attempts; attempt++) {
      try {
        return await this.callOnce<T>(urls[this.urlIndex % urls.length], method, params);
      } catch (err) {
        if (err instanceof BnbRpcError || err instanceof MixnetLeakBlockedError) throw err;
        lastError = err;
        this.urlIndex++; // stay on whichever endpoint answers next
        if (attempt < attempts) {
          this.retry.onRetry?.({ method, attempt, reason: err instanceof Error ? err.message : String(err) });
        }
      }
    }
    throw lastError;
  }

  private async callOnce<T>(url: string, method: string, params: unknown[]): Promise<T> {
    const id = this.nextId++;
    const init: RequestInit = {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id, method, params }),
    };
    if (this.retry.timeoutMs) init.signal = AbortSignal.timeout(this.retry.timeoutMs);
    const res = await this.transport.fetch(url, init, method);
    if (!res.ok) {
      throw new Error(`BNB RPC HTTP ${res.status} on ${method}`);
    }
    const json = (await res.json()) as { result?: T; error?: { code: number; message: string; data?: unknown } };
    if (json.error) throw new BnbRpcError(method, json.error);
    return json.result as T;
  }

  public async preflightAccount(address: string, minBalanceWei = 0n): Promise<BnbAccountPreflightResult> {
    if (!isValidEvmAddress(address)) {
      throw new Error(`Invalid EVM address: ${address}`);
    }
    const [chainHex, balanceHex, nonceHex, codeHex] = await Promise.all([
      this.call<string>('eth_chainId'),
      this.call<string>('eth_getBalance', [address, 'latest']),
      this.call<string>('eth_getTransactionCount', [address, 'latest']),
      this.call<string>('eth_getCode', [address, 'latest']),
    ]);

    const chainId = Number.parseInt(chainHex, 16);
    const balanceWei = BigInt(balanceHex);
    const nonce = Number.parseInt(nonceHex, 16);
    const isContract = Boolean(codeHex && codeHex !== '0x' && codeHex.length > 2);
    const codeSizeBytes = isContract ? (codeHex.length - 2) / 2 : 0;
    const pubkeyExposedOnChain = !isContract && nonce > 0;
    const warnings: string[] = [];

    if (chainId !== this.expectedChainId) {
      warnings.push(`Chain ID mismatch: expected ${this.expectedChainId}, got ${chainId}`);
    }
    if (balanceWei < minBalanceWei) {
      warnings.push(
        `Insufficient BNB balance: ${formatWeiToBnb(balanceWei)} BNB < required ${formatWeiToBnb(minBalanceWei)} BNB`,
      );
    }
    if (pubkeyExposedOnChain) {
      warnings.push(
        'EOA has nonce > 0: raw secp256k1 public key is exposed on-chain; plan migration to ERC-4337 PQ-agile vault.',
      );
    }

    let verdict: 'PASS' | 'WARN' | 'FAIL' = 'PASS';
    if (chainId !== this.expectedChainId || balanceWei < minBalanceWei) {
      verdict = 'FAIL';
    } else if (warnings.length > 0) {
      verdict = 'WARN';
    }

    return {
      verdict,
      network: this.network,
      chainId,
      address,
      balanceWei: balanceWei.toString(),
      balanceBnb: formatWeiToBnb(balanceWei),
      nonce,
      isContract,
      codeSizeBytes,
      pubkeyExposedOnChain,
      warnings,
    };
  }

  public async preflightContract(address: string): Promise<BnbContractPreflightResult> {
    if (!isValidEvmAddress(address)) {
      throw new Error(`Invalid contract address: ${address}`);
    }
    const codeHex = await this.call<string>('eth_getCode', [address, 'latest']);
    const deployed = Boolean(codeHex && codeHex !== '0x' && codeHex.length > 2);
    const codeSizeBytes = deployed ? (codeHex.length - 2) / 2 : 0;
    const warnings: string[] = [];
    if (!deployed) {
      warnings.push('No bytecode deployed at target address on this BNB network.');
    }
    return {
      verdict: deployed ? 'PASS' : 'FAIL',
      network: this.network,
      address,
      deployed,
      codeSizeBytes,
      codeHashPrefix: deployed ? codeHex.slice(0, 18) : '0x',
      warnings,
    };
  }
}
