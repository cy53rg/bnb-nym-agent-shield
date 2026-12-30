import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { BnbMixnetRpcClient, BscNetwork, isValidEvmAddress } from '../bnb/preflight.js';
import { HybridSigningKeyPair, signHybridAttestation } from '../pq/index.js';

export interface BnbX402Challenge {
  scheme: 'x402-bnb-nym';
  cryptoVersion: '1';
  network: BscNetwork;
  chainId: number;
  resource: string;
  recipient: string;
  amountWei: string;
  challengeId: string;
  memoTag: string;
  expiresAt: string;
  requireMixnetRoute: boolean;
}

export interface BnbX402VerificationResult {
  verified: boolean;
  reason?: string;
  txHash?: string;
  payer?: string;
  recipient?: string;
  valueWei?: string;
  blockNumber?: number;
  pqCommitment?: string;
  pqReceipt?: ReturnType<typeof signHybridAttestation>;
}

export interface ReplayStore {
  has(key: string): boolean;
  mark(key: string, meta: Record<string, unknown>): void;
}

export class FileReplayStore implements ReplayStore {
  private readonly filePath: string;
  private entries: Record<string, Record<string, unknown>> = {};

  constructor(filePath: string) {
    this.filePath = filePath;
    if (fs.existsSync(filePath)) {
      const raw = fs.readFileSync(filePath, 'utf8');
      this.entries = JSON.parse(raw) as Record<string, Record<string, unknown>>;
    }
  }

  public has(key: string): boolean {
    return Object.prototype.hasOwnProperty.call(this.entries, key);
  }

  public mark(key: string, meta: Record<string, unknown>): void {
    this.entries[key] = { ...meta, recordedAt: new Date().toISOString() };
    const dir = path.dirname(this.filePath);
    fs.mkdirSync(dir, { recursive: true });
    const tmp = `${this.filePath}.${crypto.randomBytes(6).toString('hex')}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(this.entries, null, 2), 'utf8');
    fs.renameSync(tmp, this.filePath);
  }
}

const inFlightVerifications = new Set<string>();

export function createBnbX402Challenge(params: {
  network: BscNetwork;
  resource: string;
  recipient: string;
  amountWei: string | bigint;
  ttlSeconds?: number;
  requireMixnetRoute?: boolean;
}): BnbX402Challenge {
  if (!isValidEvmAddress(params.recipient)) {
    throw new Error(`Invalid recipient address: ${params.recipient}`);
  }
  const amount = typeof params.amountWei === 'bigint' ? params.amountWei : BigInt(params.amountWei);
  if (amount <= 0n) {
    throw new Error('Challenge amountWei must be positive');
  }
  const chainId = params.network === 'bsc-mainnet' ? 56 : 97;
  const nonce = crypto.randomBytes(12).toString('hex');
  const challengeId = `bnb402_${nonce}`;
  const memoTag = `0x${crypto
    .createHash('sha3-256')
    .update(`${chainId}:${params.resource}:${params.recipient.toLowerCase()}:${amount.toString()}:${challengeId}`)
    .digest('hex')
    .slice(0, 24)}`;

  return {
    scheme: 'x402-bnb-nym',
    cryptoVersion: '1',
    network: params.network,
    chainId,
    resource: params.resource,
    recipient: params.recipient,
    amountWei: amount.toString(),
    challengeId,
    memoTag,
    expiresAt: new Date(Date.now() + (params.ttlSeconds ?? 300) * 1000).toISOString(),
    requireMixnetRoute: params.requireMixnetRoute !== false,
  };
}

export async function verifyBnbX402Payment(params: {
  rpc: BnbMixnetRpcClient;
  challenge: BnbX402Challenge;
  txHash: string;
  replayStore: ReplayStore;
  signingKeys?: HybridSigningKeyPair;
}): Promise<BnbX402VerificationResult> {
  const { rpc, challenge, txHash, replayStore, signingKeys } = params;

  if (!/^0x[0-9a-fA-F]{64}$/.test(txHash)) {
    return { verified: false, reason: 'Invalid transaction hash format' };
  }
  if (Date.now() > Date.parse(challenge.expiresAt)) {
    return { verified: false, reason: 'x402 challenge expired' };
  }

  const replayKey = `${challenge.network}:${txHash.toLowerCase()}`;
  if (replayStore.has(replayKey)) {
    return { verified: false, reason: 'Replay detected: transaction already consumed' };
  }
  if (inFlightVerifications.has(replayKey)) {
    return { verified: false, reason: 'Concurrent verification already in progress (TOCTOU guard)' };
  }

  inFlightVerifications.add(replayKey);
  try {
    const [tx, receipt] = await Promise.all([
      rpc.call<{ from: string; to: string | null; value: string; input: string } | null>(
        'eth_getTransactionByHash',
        [txHash],
      ),
      rpc.call<{ status: string; blockNumber: string } | null>('eth_getTransactionReceipt', [txHash]),
    ]);

    if (!tx || !receipt) {
      return { verified: false, reason: 'Transaction not found or still pending on BNB Chain' };
    }
    if (receipt.status !== '0x1') {
      return { verified: false, reason: 'Transaction reverted on-chain' };
    }
    if (!tx.to || tx.to.toLowerCase() !== challenge.recipient.toLowerCase()) {
      return { verified: false, reason: 'Recipient mismatch' };
    }
    const paidWei = BigInt(tx.value);
    const requiredWei = BigInt(challenge.amountWei);
    if (paidWei < requiredWei) {
      return {
        verified: false,
        reason: `Underpayment: paid ${paidWei.toString()} wei < required ${requiredWei.toString()} wei`,
      };
    }

    // Check optional memoTag binding if calldata carries it
    if (tx.input && tx.input !== '0x' && !tx.input.toLowerCase().includes(challenge.memoTag.slice(2).toLowerCase())) {
      return { verified: false, reason: 'Transaction calldata does not match challenge memoTag (cross-resource guard)' };
    }

    replayStore.mark(replayKey, {
      challengeId: challenge.challengeId,
      resource: challenge.resource,
      payer: tx.from,
      valueWei: paidWei.toString(),
    });

    const resultPayload = {
      txHash,
      network: challenge.network,
      resource: challenge.resource,
      payer: tx.from,
      recipient: tx.to,
      valueWei: paidWei.toString(),
      blockNumber: Number.parseInt(receipt.blockNumber, 16),
    };

    const pqReceipt = signingKeys ? signHybridAttestation(resultPayload, signingKeys) : undefined;

    return {
      verified: true,
      txHash,
      payer: tx.from,
      recipient: tx.to,
      valueWei: paidWei.toString(),
      blockNumber: resultPayload.blockNumber,
      pqCommitment: pqReceipt?.pqCommitment,
      pqReceipt,
    };
  } finally {
    inFlightVerifications.delete(replayKey);
  }
}
