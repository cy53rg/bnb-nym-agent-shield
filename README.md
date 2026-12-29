# bnb-nym-agent-shield

**Fail-closed Nym Mixnet network privacy, post-quantum (NIST FIPS 203/204) security, HTTP 402 (x402) payment guard, Solidity commitment vault, and 8-tool MCP server for autonomous AI agents on BNB Smart Chain.**

Built by **MeshFrontLab** (`cy53rg`) for the **BNB Chain Privacy Hackathon** (Nym Track: *Network Privacy for Wallets, Apps and Agents*).

- **Live Interactive Workbench:** https://cy53rg.github.io/bnb-nym-agent-shield/
- **Playable Demo Walkthrough:** https://cy53rg.github.io/bnb-nym-agent-shield/#demo
- **Cryptographic Bill of Materials:** [`cbom.json`](./cbom.json) (CycloneDX 1.6)
- **Solidity Policy & Commitment Guard:** [`contracts/BnbPrivateAgentGuard.sol`](./contracts/BnbPrivateAgentGuard.sol)

## Problem Statement

Autonomous AI agents interacting with BNB Smart Chain (reading balances, simulating contract calls, broadcasting transactions, and paying for HTTP 402 / x402 APIs) suffer from two compounding security gaps:

1. **Clearnet RPC & Metadata Leakage:** Direct JSON-RPC calls expose the agent's IP address, request timing, wallet address graph, and counterparties to clearnet RPC providers and passive network observers. Even when privacy proxies are configured, naive fallback-to-clearnet behavior or local OS DNS resolution (`socks5://` instead of `socks5h://`) silently breaks anonymity.
2. **Harvest-Now-Decrypt-Later (HNDL) & Quantum Exposure:** Recorded agent telemetry, settlement logs, and EOAs with `nonce > 0` (whose raw secp256k1 public keys are permanently exposed on-chain) face long-term cryptographic compromise, while naive post-quantum migration breaks HTTP 8 KB header and EVM gas budgets.

## Architecture & Key Capabilities

| Layer | Implementation | Security Guarantee |
| - | - | - |
| **Nym Mixnet Transport** | `src/nym/transport.ts`, `src/nym/socks5.ts` | Calls `@nymproject/mix-fetch` `createMixFetch()` / `setupMixTunnel()` / `disconnectMixTunnel()` for live Sphinx-packetized mixnet routing, plus a real RFC 1928 `socks5h://` (`ATYP=0x03` remote DNS) TCP/TLS client |
| **Fail-Closed Leak Guard** | `MixnetLeakBlockedError`, `auditMixnetLeakSurface` | Refuses silent clearnet fallback by default (`failClosed: true`), rejects `socks5://` local DNS leaks, audits browser CSP `connect-src`, and FAILS any evidence report with `0` observed mixnet calls (`NO_MIXNET_TRAFFIC_OBSERVED`) |
| **Signed Routing Evidence** | `generateSignedEvidenceReport()` | Emits verifiable JSON proof of live mixnet tunnel state, per-call routing telemetry, zero clearnet leaks, and hybrid PQ co-signatures (`Ed25519+ML-DSA-65`) |
| **BNB Preflight & x402 Guard** | `src/bnb/preflight.ts`, `src/x402/index.ts` | Live BSC Mainnet (`56`) / Testnet (`97`) account & bytecode preflight, `createBnbX402Challenge`, `verifyBnbX402Payment`, atomic crash-safe `FileReplayStore`, TOCTOU concurrent lock, and cross-resource `memoTag` binding |
| **Post-Quantum Security** | `src/pq/index.ts`, `cbom.json` | Native NIST FIPS 203 (`X25519+ML-KEM-768` + `AES-256-GCM`) HNDL envelope encryption, hybrid NIST FIPS 204 (`Ed25519+ML-DSA-65`) + zero-dep `WOTS-SHA3-256` fallback, compact 32-byte `X-PQ-Commitment` HTTP headers, and deterministic BNB PQ readiness scoring (`PASS / WARN / FAIL`) |
| **On-Chain Policy Vault** | `contracts/BnbPrivateAgentGuard.sol` | Anti-front-running agent self-registration (`registerPolicy`), true sliding 24-hour rolling spend ledger (`rollingSpentLast24h`), per-tx caps, recipient allowlists, replay-safe nonces, and 32-byte `pqCommitment` + `mixnetEvidenceHash` anchoring (Solidity 0.8.28) |
| **8-Tool stdio MCP Server** | `src/mcp/server.ts` | Plug-and-play tools for Claude Desktop, Cursor, and autonomous agent frameworks |

## MCP Tools (8)

- `bnb_nym_audit_privacy`: Audits transport mode, `failClosed`, `socks5h://` DNS protection, and CSP `connect-src` rules.
- `bnb_nym_routing_report`: Produces a hybrid PQ-signed Nym Mixnet Routing Evidence Report + 8 KB header payload budget verification.
- `bnb_nym_rpc_call`: Dispatches any BNB Smart Chain JSON-RPC method strictly over `NymMixnetTransport`.
- `bnb_preflight_account`: Checks chainId, balance, nonce, contract status, and on-chain secp256k1 pubkey exposure over Nym Mixnet.
- `bnb_preflight_contract`: Verifies live deployed bytecode at a BSC contract address over Nym Mixnet.
- `bnb_x402_challenge`: Generates a deterministic `x402-bnb-nym` HTTP 402 payment challenge with `memoTag` binding.
- `bnb_pq_readiness`: Computes a deterministic `PASS / WARN / FAIL` post-quantum readiness score + phased migration roadmap.
- `bnb_pq_attest_receipt`: Co-signs payloads with `Ed25519+ML-DSA-65` (or `WOTS-SHA3-256`) and returns `X-PQ-Commitment`.

## Quick Start

```bash
npm install
npm run build
npm test
npm run check:sol
```

### CLI Usage

```bash
# Audit mixnet leak surface (fail-closed + strict CSP)
node dist/cli/index.js audit-privacy --mode nym-mix-fetch

# Audit BNB Smart Chain post-quantum readiness
node dist/cli/index.js pq-readiness 0x0EAa4D0e6776d78DEB6569c05563F45F22c16Db5 --chain bsc-testnet --nonce 2

# Generate a live Nym Mixnet Routing Evidence Report against BSC Testnet (0-call reports fail)
node dist/cli/index.js evidence-report --live --network bsc-testnet

# Generate an HTTP 402 BNB + Nym payment challenge
node dist/cli/index.js x402-challenge /api/v1/oracle 0x0EAa4D0e6776d78DEB6569c05563F45F22c16Db5 1000000000000000
```

## Post-Quantum Security & Cryptographic Agility

Every security artifact in `bnb-nym-agent-shield` is versioned (`cryptoVersion: "1"`) and cataloged in [`cbom.json`](./cbom.json):

- **HNDL Defense:** Sensitive agent logs and mixnet routing telemetry are encrypted with hybrid `X25519+ML-KEM-768` + `HKDF-SHA-256` + `AES-256-GCM` with algorithm headers bound via AAD to block downgrade attacks.
- **Hybrid Attestations Within Transport Budgets:** Full `Ed25519+ML-DSA-65` envelopes (~4.7 KB) are carried in JSON response bodies or detached evidence artifacts, while HTTP headers and `BnbPrivateAgentGuard.sol` on-chain calldata carry fixed 32-byte `SHA3-256` commitments (`X-PQ-Commitment`), staying well within 8 KB proxy header ceilings and low EVM gas budgets.
- **CI Verification:** Automated Node 24 test suite (`13/13` passing, failing loudly if native `ML-KEM-768` or `ML-DSA-65` is missing) verifies fail-closed clearnet blocking, zero-traffic evidence rejection, real RFC 1928 `socks5h://` (`ATYP=0x03`) tunneling, DNS-leak rejection, valid hybrid KEM/DSA round-trips, independent classical and PQ tamper rejection, downgrade rejection, atomic cross-restart replay rejection, and InMemoryTransport MCP E2E execution.

## License

MIT
