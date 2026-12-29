import crypto from 'node:crypto';

export interface PqRuntimeCapabilities {
  nodeVersion: string;
  opensslVersion: string;
  nativeMlKem768: boolean;
  nativeMlDsa65: boolean;
  nativeSlhDsa: boolean;
  supportedKemAlgs: string[];
  supportedSigAlgs: string[];
}

export interface HybridEncryptionEnvelope {
  header: {
    cryptoVersion: '1';
    kemAlg: 'X25519+ML-KEM-768';
    aead: 'AES-256-GCM';
    kdf: 'HKDF-SHA-256';
  };
  ephemeralX25519Pub: string;
  mlKemCiphertext: string;
  salt: string;
  iv: string;
  tag: string;
  ciphertext: string;
}

export interface HybridSigningKeyPair {
  ed25519PublicKeyDer: string;
  ed25519PrivateKeyDer: string;
  mlDsa65PublicKeyDer?: string;
  mlDsa65PrivateKeyDer?: string;
  sigAlg: 'Ed25519+ML-DSA-65' | 'Ed25519+WOTS-SHA3-256';
}

export interface HybridAttestationReceipt {
  cryptoVersion: '1';
  sigAlg: 'Ed25519+ML-DSA-65' | 'Ed25519+WOTS-SHA3-256';
  payloadHash: string;
  pqCommitment: string;
  timestamp: string;
  ed25519PublicKeyDer: string;
  ed25519Signature: string;
  mlDsa65PublicKeyDer?: string;
  mlDsa65Signature?: string;
  wotsPublicKeyHash?: string;
  wotsSignature?: string[];
}

export interface PqReadinessFinding {
  id: string;
  severity: 'INFO' | 'WARN' | 'FAIL';
  message: string;
  recommendation: string;
}

export interface BnbPqReadinessReport {
  verdict: 'PASS' | 'WARN' | 'FAIL';
  score: number;
  chain: 'bsc-mainnet' | 'bsc-testnet';
  target: string;
  cryptoVersion: '1';
  findings: PqReadinessFinding[];
  migrationPath: string[];
}

export interface PqPayloadBudgetReport {
  serializedBytes: number;
  headerCommitmentBytes: number;
  fitsCookie4KB: boolean;
  fitsHttpHeader8KB: boolean;
  withinEvmCalldataCommitment: boolean;
  guidance: string;
}

function sha3Hex(input: Buffer | string): string {
  return crypto.createHash('sha3-256').update(input).digest('hex');
}

function canonicalStringify(value: unknown): string {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((v) => canonicalStringify(v)).join(',')}]`;
  }
  const entries = Object.entries(value as Record<string, unknown>).sort(([a], [b]) =>
    a.localeCompare(b),
  );
  return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${canonicalStringify(v)}`).join(',')}}`;
}

export function detectPqCapabilities(): PqRuntimeCapabilities {
  let nativeMlKem768 = false;
  let nativeMlDsa65 = false;
  let nativeSlhDsa = false;

  try {
    const kp = crypto.generateKeyPairSync('ml-kem-768' as never);
    nativeMlKem768 = Boolean(kp.publicKey && kp.privateKey);
  } catch {
    nativeMlKem768 = false;
  }

  try {
    const kp = crypto.generateKeyPairSync('ml-dsa-65' as never);
    nativeMlDsa65 = Boolean(kp.publicKey && kp.privateKey);
  } catch {
    nativeMlDsa65 = false;
  }

  try {
    const kp = crypto.generateKeyPairSync('slh-dsa-sha2-128s' as never);
    nativeSlhDsa = Boolean(kp.publicKey && kp.privateKey);
  } catch {
    nativeSlhDsa = false;
  }

  return {
    nodeVersion: process.version,
    opensslVersion: process.versions.openssl ?? 'unknown',
    nativeMlKem768,
    nativeMlDsa65,
    nativeSlhDsa,
    supportedKemAlgs: nativeMlKem768 ? ['X25519+ML-KEM-768'] : ['X25519-only-fallback'],
    supportedSigAlgs: nativeMlDsa65
      ? ['Ed25519+ML-DSA-65', 'Ed25519+WOTS-SHA3-256']
      : ['Ed25519+WOTS-SHA3-256'],
  };
}

export function generateHybridKemKeys(): {
  x25519PublicKeyDer: string;
  x25519PrivateKeyDer: string;
  mlKem768PublicKeyDer: string;
  mlKem768PrivateKeyDer: string;
} {
  const x = crypto.generateKeyPairSync('x25519');
  const kem = crypto.generateKeyPairSync('ml-kem-768' as never);
  return {
    x25519PublicKeyDer: x.publicKey.export({ type: 'spki', format: 'der' }).toString('base64'),
    x25519PrivateKeyDer: x.privateKey.export({ type: 'pkcs8', format: 'der' }).toString('base64'),
    mlKem768PublicKeyDer: kem.publicKey.export({ type: 'spki', format: 'der' }).toString('base64'),
    mlKem768PrivateKeyDer: kem.privateKey.export({ type: 'pkcs8', format: 'der' }).toString('base64'),
  };
}

export function encryptHybridHndl(
  plaintext: Buffer | string,
  recipientX25519PublicKeyDer: string,
  recipientMlKem768PublicKeyDer: string,
): HybridEncryptionEnvelope {
  const data = typeof plaintext === 'string' ? Buffer.from(plaintext, 'utf8') : plaintext;
  const recipientXPub = crypto.createPublicKey({
    key: Buffer.from(recipientX25519PublicKeyDer, 'base64'),
    format: 'der',
    type: 'spki',
  });
  const recipientKemPub = crypto.createPublicKey({
    key: Buffer.from(recipientMlKem768PublicKeyDer, 'base64'),
    format: 'der',
    type: 'spki',
  });

  const ephX = crypto.generateKeyPairSync('x25519');
  const classicalSecret = crypto.diffieHellman({
    privateKey: ephX.privateKey,
    publicKey: recipientXPub,
  });

  const cryptoAny = crypto as unknown as {
    encapsulate: (pub: crypto.KeyObject) => { ciphertext: Buffer; sharedKey: Buffer };
  };
  const { ciphertext: kemCt, sharedKey: pqSecret } = cryptoAny.encapsulate(recipientKemPub);

  const header: HybridEncryptionEnvelope['header'] = {
    cryptoVersion: '1',
    kemAlg: 'X25519+ML-KEM-768',
    aead: 'AES-256-GCM',
    kdf: 'HKDF-SHA-256',
  };
  const aad = Buffer.from(canonicalStringify(header), 'utf8');
  const salt = crypto.randomBytes(32);
  const ikm = Buffer.concat([classicalSecret, pqSecret]);
  const key = Buffer.from(
    crypto.hkdfSync(
      'sha256',
      ikm,
      salt,
      Buffer.concat([Buffer.from('meshfront-bnb-nym-kem-v1:', 'utf8'), aad]),
      32,
    ),
  );
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(aad);
  const ciphertext = Buffer.concat([cipher.update(data), cipher.final()]);
  const tag = cipher.getAuthTag();

  return {
    header,
    ephemeralX25519Pub: ephX.publicKey.export({ type: 'spki', format: 'der' }).toString('base64'),
    mlKemCiphertext: kemCt.toString('base64'),
    salt: salt.toString('base64'),
    iv: iv.toString('base64'),
    tag: tag.toString('base64'),
    ciphertext: ciphertext.toString('base64'),
  };
}

export function decryptHybridHndl(
  envelope: HybridEncryptionEnvelope,
  recipientX25519PrivateKeyDer: string,
  recipientMlKem768PrivateKeyDer: string,
): Buffer {
  if (
    envelope.header?.cryptoVersion !== '1' ||
    envelope.header?.kemAlg !== 'X25519+ML-KEM-768' ||
    envelope.header?.aead !== 'AES-256-GCM' ||
    envelope.header?.kdf !== 'HKDF-SHA-256'
  ) {
    throw new Error('Rejected unsupported or downgraded hybrid KEM envelope header');
  }

  const ephPub = crypto.createPublicKey({
    key: Buffer.from(envelope.ephemeralX25519Pub, 'base64'),
    format: 'der',
    type: 'spki',
  });
  const xPriv = crypto.createPrivateKey({
    key: Buffer.from(recipientX25519PrivateKeyDer, 'base64'),
    format: 'der',
    type: 'pkcs8',
  });
  const kemPriv = crypto.createPrivateKey({
    key: Buffer.from(recipientMlKem768PrivateKeyDer, 'base64'),
    format: 'der',
    type: 'pkcs8',
  });

  const classicalSecret = crypto.diffieHellman({ privateKey: xPriv, publicKey: ephPub });
  const cryptoAny = crypto as unknown as {
    decapsulate: (priv: crypto.KeyObject, ct: Buffer) => Buffer;
  };
  const pqSecret = cryptoAny.decapsulate(kemPriv, Buffer.from(envelope.mlKemCiphertext, 'base64'));

  const aad = Buffer.from(canonicalStringify(envelope.header), 'utf8');
  const salt = Buffer.from(envelope.salt, 'base64');
  const ikm = Buffer.concat([classicalSecret, pqSecret]);
  const key = Buffer.from(
    crypto.hkdfSync(
      'sha256',
      ikm,
      salt,
      Buffer.concat([Buffer.from('meshfront-bnb-nym-kem-v1:', 'utf8'), aad]),
      32,
    ),
  );

  const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(envelope.iv, 'base64'));
  decipher.setAAD(aad);
  decipher.setAuthTag(Buffer.from(envelope.tag, 'base64'));
  return Buffer.concat([
    decipher.update(Buffer.from(envelope.ciphertext, 'base64')),
    decipher.final(),
  ]);
}

// Zero-dependency WOTS-SHA3-256 fallback (16-nibble checksummed chain)
const WOTS_W = 16;

function hashChain(seed: Buffer, steps: number): Buffer {
  let acc = seed;
  for (let i = 0; i < steps; i++) {
    acc = crypto.createHash('sha3-256').update(acc).digest();
  }
  return acc;
}

function wotsNibbles(digest: Buffer): number[] {
  const nibbles: number[] = [];
  let checksum = 0;
  for (const byte of digest) {
    const hi = (byte >> 4) & 0x0f;
    const lo = byte & 0x0f;
    nibbles.push(hi, lo);
    checksum += (WOTS_W - 1 - hi) + (WOTS_W - 1 - lo);
  }
  nibbles.push((checksum >> 8) & 0x0f, (checksum >> 4) & 0x0f, checksum & 0x0f);
  return nibbles;
}

export function generateHybridSigningKeys(): HybridSigningKeyPair {
  const ed = crypto.generateKeyPairSync('ed25519');
  const caps = detectPqCapabilities();
  if (caps.nativeMlDsa65) {
    const dsa = crypto.generateKeyPairSync('ml-dsa-65' as never);
    return {
      ed25519PublicKeyDer: ed.publicKey.export({ type: 'spki', format: 'der' }).toString('base64'),
      ed25519PrivateKeyDer: ed.privateKey.export({ type: 'pkcs8', format: 'der' }).toString('base64'),
      mlDsa65PublicKeyDer: dsa.publicKey.export({ type: 'spki', format: 'der' }).toString('base64'),
      mlDsa65PrivateKeyDer: dsa.privateKey.export({ type: 'pkcs8', format: 'der' }).toString('base64'),
      sigAlg: 'Ed25519+ML-DSA-65',
    };
  }
  return {
    ed25519PublicKeyDer: ed.publicKey.export({ type: 'spki', format: 'der' }).toString('base64'),
    ed25519PrivateKeyDer: ed.privateKey.export({ type: 'pkcs8', format: 'der' }).toString('base64'),
    sigAlg: 'Ed25519+WOTS-SHA3-256',
  };
}

/** SHA3-256 commitment to the real public keys, for `pqPublicKeyCommitment` on-chain. */
export function hybridPublicKeyCommitment(keys: {
  ed25519PublicKeyDer: string;
  mlDsa65PublicKeyDer?: string;
}): string {
  return `0x${sha3Hex(
    canonicalStringify({
      ed25519PublicKeyDer: keys.ed25519PublicKeyDer,
      mlDsa65PublicKeyDer: keys.mlDsa65PublicKeyDer ?? null,
    }),
  )}`;
}

export function signHybridAttestation(
  payload: unknown,
  keys: HybridSigningKeyPair,
): HybridAttestationReceipt {
  const timestamp = new Date().toISOString();
  const payloadHash = sha3Hex(canonicalStringify(payload));
  const envelopeInput = canonicalStringify({
    cryptoVersion: '1',
    sigAlg: keys.sigAlg,
    payloadHash,
    timestamp,
  });
  const msg = Buffer.from(envelopeInput, 'utf8');

  const edPriv = crypto.createPrivateKey({
    key: Buffer.from(keys.ed25519PrivateKeyDer, 'base64'),
    format: 'der',
    type: 'pkcs8',
  });
  const edSig = crypto.sign(null, msg, edPriv).toString('base64');

  if (keys.sigAlg === 'Ed25519+ML-DSA-65' && keys.mlDsa65PrivateKeyDer && keys.mlDsa65PublicKeyDer) {
    const dsaPriv = crypto.createPrivateKey({
      key: Buffer.from(keys.mlDsa65PrivateKeyDer, 'base64'),
      format: 'der',
      type: 'pkcs8',
    });
    const dsaSig = crypto.sign(null, msg, dsaPriv).toString('base64');
    const pqCommitment = `0x${sha3Hex(`${envelopeInput}:${edSig}:${dsaSig}`)}`;
    return {
      cryptoVersion: '1',
      sigAlg: 'Ed25519+ML-DSA-65',
      payloadHash,
      pqCommitment,
      timestamp,
      ed25519PublicKeyDer: keys.ed25519PublicKeyDer,
      ed25519Signature: edSig,
      mlDsa65PublicKeyDer: keys.mlDsa65PublicKeyDer,
      mlDsa65Signature: dsaSig,
    };
  }

  // Zero-dependency WOTS-SHA3-256 one-time hash-based fallback
  const msgDigest = crypto.createHash('sha3-256').update(msg).digest();
  const nibbles = wotsNibbles(msgDigest);
  const masterSeed = crypto.randomBytes(32);
  const pubBlocks: Buffer[] = [];
  const sigBlocks: string[] = [];
  for (let i = 0; i < nibbles.length; i++) {
    const sk = crypto.createHash('sha3-256').update(masterSeed).update(Buffer.from([i])).digest();
    const pk = hashChain(sk, WOTS_W - 1);
    const sig = hashChain(sk, nibbles[i]);
    pubBlocks.push(pk);
    sigBlocks.push(sig.toString('hex'));
  }
  const wotsPublicKeyHash = sha3Hex(Buffer.concat(pubBlocks));
  const pqCommitment = `0x${sha3Hex(`${envelopeInput}:${edSig}:${wotsPublicKeyHash}`)}`;

  return {
    cryptoVersion: '1',
    sigAlg: 'Ed25519+WOTS-SHA3-256',
    payloadHash,
    pqCommitment,
    timestamp,
    ed25519PublicKeyDer: keys.ed25519PublicKeyDer,
    ed25519Signature: edSig,
    wotsPublicKeyHash,
    wotsSignature: sigBlocks,
  };
}

export function verifyHybridAttestation(
  payload: unknown,
  receipt: HybridAttestationReceipt,
): { valid: boolean; reason?: string } {
  if (receipt.cryptoVersion !== '1') {
    return { valid: false, reason: 'Unsupported cryptoVersion' };
  }
  const expectedPayloadHash = sha3Hex(canonicalStringify(payload));
  if (expectedPayloadHash !== receipt.payloadHash) {
    return { valid: false, reason: 'Payload hash mismatch' };
  }

  const envelopeInput = canonicalStringify({
    cryptoVersion: receipt.cryptoVersion,
    sigAlg: receipt.sigAlg,
    payloadHash: receipt.payloadHash,
    timestamp: receipt.timestamp,
  });
  const msg = Buffer.from(envelopeInput, 'utf8');

  let edOk = false;
  try {
    const edPub = crypto.createPublicKey({
      key: Buffer.from(receipt.ed25519PublicKeyDer, 'base64'),
      format: 'der',
      type: 'spki',
    });
    edOk = crypto.verify(null, msg, edPub, Buffer.from(receipt.ed25519Signature, 'base64'));
  } catch {
    edOk = false;
  }
  if (!edOk) {
    return { valid: false, reason: 'Classical Ed25519 signature verification failed' };
  }

  if (receipt.sigAlg === 'Ed25519+ML-DSA-65') {
    if (!receipt.mlDsa65PublicKeyDer || !receipt.mlDsa65Signature) {
      return { valid: false, reason: 'Missing ML-DSA-65 signature or public key (possible downgrade)' };
    }
    let dsaOk = false;
    try {
      const dsaPub = crypto.createPublicKey({
        key: Buffer.from(receipt.mlDsa65PublicKeyDer, 'base64'),
        format: 'der',
        type: 'spki',
      });
      dsaOk = crypto.verify(null, msg, dsaPub, Buffer.from(receipt.mlDsa65Signature, 'base64'));
    } catch {
      dsaOk = false;
    }
    if (!dsaOk) {
      return { valid: false, reason: 'ML-DSA-65 signature verification failed' };
    }
    const expectedCommit = `0x${sha3Hex(`${envelopeInput}:${receipt.ed25519Signature}:${receipt.mlDsa65Signature}`)}`;
    if (expectedCommit !== receipt.pqCommitment) {
      return { valid: false, reason: 'pqCommitment mismatch' };
    }
    return { valid: true };
  }

  if (receipt.sigAlg === 'Ed25519+WOTS-SHA3-256') {
    if (!receipt.wotsPublicKeyHash || !receipt.wotsSignature) {
      return { valid: false, reason: 'Missing WOTS signature material' };
    }
    const msgDigest = crypto.createHash('sha3-256').update(msg).digest();
    const nibbles = wotsNibbles(msgDigest);
    if (receipt.wotsSignature.length !== nibbles.length) {
      return { valid: false, reason: 'Invalid WOTS signature chain count' };
    }
    const pubBlocks = receipt.wotsSignature.map((hex, i) =>
      hashChain(Buffer.from(hex, 'hex'), WOTS_W - 1 - nibbles[i]),
    );
    const derivedPkHash = sha3Hex(Buffer.concat(pubBlocks));
    if (derivedPkHash !== receipt.wotsPublicKeyHash) {
      return { valid: false, reason: 'WOTS-SHA3-256 verification failed' };
    }
    const expectedCommit = `0x${sha3Hex(`${envelopeInput}:${receipt.ed25519Signature}:${receipt.wotsPublicKeyHash}`)}`;
    if (expectedCommit !== receipt.pqCommitment) {
      return { valid: false, reason: 'pqCommitment mismatch' };
    }
    return { valid: true };
  }

  return { valid: false, reason: 'Rejected unknown or downgraded sigAlg' };
}

export function checkPqPayloadBudget(receipt: HybridAttestationReceipt): PqPayloadBudgetReport {
  const serializedBytes = Buffer.byteLength(JSON.stringify(receipt), 'utf8');
  const headerCommitmentBytes = Buffer.byteLength(`X-PQ-Commitment: ${receipt.pqCommitment}`, 'utf8');
  return {
    serializedBytes,
    headerCommitmentBytes,
    fitsCookie4KB: serializedBytes < 4096,
    fitsHttpHeader8KB: headerCommitmentBytes < 8192,
    withinEvmCalldataCommitment: /^0x[0-9a-f]{64}$/i.test(receipt.pqCommitment),
    guidance:
      'Transmit the compact 32-byte X-PQ-Commitment in HTTP headers and on-chain calldata; deliver the full hybrid ML-DSA-65 envelope in JSON response bodies or detached evidence artifacts.',
  };
}

export function evaluateBnbPqReadiness(params: {
  chain: 'bsc-mainnet' | 'bsc-testnet';
  target: string;
  isContract: boolean;
  nonce: number;
  usesSmartAccount?: boolean;
  anchorsPqCommitments?: boolean;
  routesViaNymMixnet?: boolean;
}): BnbPqReadinessReport {
  const findings: PqReadinessFinding[] = [];
  let score = 100;

  if (!params.isContract && params.nonce > 0) {
    score -= 35;
    findings.push({
      id: 'EVM_EOA_PUBKEY_EXPOSED',
      severity: 'WARN',
      message: `EOA ${params.target} has nonce=${params.nonce} (>0), meaning its raw secp256k1 public key is permanently exposed on-chain.`,
      recommendation:
        'Migrate treasury and agent signing authority to an ERC-4337 smart account or BnbPrivateAgentGuard policy vault with key rotation and EIP-7932 agility.',
    });
  } else if (!params.isContract && params.nonce === 0) {
    findings.push({
      id: 'EVM_EOA_UNSPENT',
      severity: 'INFO',
      message: `EOA ${params.target} has nonce=0; raw secp256k1 public key is still shielded behind its Keccak-256 address hash.`,
      recommendation: 'Avoid reusing this EOA once outbound spends begin; route spends via BnbPrivateAgentGuard.',
    });
  }

  if (!params.usesSmartAccount && !params.isContract) {
    score -= 15;
    findings.push({
      id: 'NO_SMART_ACCOUNT_AGILITY',
      severity: 'WARN',
      message: 'Account relies on hardcoded secp256k1 ECDSA without smart-account signature agility.',
      recommendation: 'Adopt ERC-4337 account abstraction and anchor 32-byte ML-DSA-65 commitments on-chain.',
    });
  }

  if (!params.anchorsPqCommitments) {
    score -= 20;
    findings.push({
      id: 'NO_PQ_RECEIPT_COMMITMENTS',
      severity: 'WARN',
      message: 'Off-chain payment receipts and routing evidence are not anchored with SHA3-256 / ML-DSA-65 commitments.',
      recommendation: 'Enable X-PQ-Commitment headers and anchor pqCommitment hashes in BnbPrivateAgentGuard.',
    });
  }

  if (!params.routesViaNymMixnet) {
    score -= 25;
    findings.push({
      id: 'CLEARNET_RPC_HNDL_METADATA',
      severity: 'FAIL',
      message: 'RPC and x402 traffic traverses clearnet, exposing agent IP, timing, and wallet graph correlation to passive collectors.',
      recommendation: 'Enforce NymMixnetTransport in fail-closed mode with X25519+ML-KEM-768 HNDL log encryption.',
    });
  }

  const finalScore = Math.max(0, Math.min(100, score));
  const hasFail = findings.some((f) => f.severity === 'FAIL');
  const verdict: 'PASS' | 'WARN' | 'FAIL' = hasFail || finalScore < 50 ? 'FAIL' : finalScore < 85 ? 'WARN' : 'PASS';

  return {
    verdict,
    score: finalScore,
    chain: params.chain,
    target: params.target,
    cryptoVersion: '1',
    findings,
    migrationPath: [
      'Phase 1 (Immediate HNDL): Enforce Nym Mixnet fail-closed RPC routing + X25519+ML-KEM-768 encrypted telemetry logs.',
      'Phase 2 (2026-2027): Sign x402 receipts and mixnet evidence with hybrid Ed25519+ML-DSA-65 and anchor 32-byte pqCommitment hashes in BnbPrivateAgentGuard.',
      'Phase 3 (2028-2030): Rotate agent signing authority to ERC-4337 / EIP-7932 PQ-agile smart accounts.',
    ],
  };
}
