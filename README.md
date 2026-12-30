# bnb-nym-agent-shield

**Fail-closed Nym Mixnet network privacy, post-quantum (NIST FIPS 203/204) security, HTTP 402 (x402) payment guard, Solidity commitment vault, and 8-tool MCP server for autonomous AI agents on BNB Smart Chain.**

Built by **MeshFrontLab** (`cy53rg`) for the **BNB Chain Privacy Hackathon** (Nym Track: *Network Privacy for Wallets, Apps and Agents*).

- **Live app (runs the Nym client in your browser):** https://cy53rg.github.io/bnb-nym-agent-shield/
- **Routing map (every flow and direct exception):** [`docs/ROUTING_FLOWS.md`](./docs/ROUTING_FLOWS.md)
- **Verified Live Nym Routing Report (4-Flow Benchmarks + IP Masking):** [`docs/NYM_ROUTING_REPORT.md`](./docs/NYM_ROUTING_REPORT.md)
- **Signed Live Mixnet Evidence JSON (`Ed25519+ML-DSA-65`):** [`docs/LIVE_NYM_EVIDENCE.json`](./docs/LIVE_NYM_EVIDENCE.json)
- **Public Reproducible Live Mixnet Run (GitHub Actions):** https://github.com/cy53rg/bnb-nym-agent-shield/actions/runs/52529228984
- **Cryptographic Bill of Materials:** [`cbom.json`](./cbom.json) (CycloneDX 1.6)
- **Solidity Policy & Commitment Guard:** [`contracts/BnbPrivateAgentGuard.sol`](./contracts/BnbPrivateAgentGuard.sol)

## Problem Statement

Autonomous AI agents interacting with BNB Smart Chain (reading balances, simulating contract calls, broadcasting transactions, and paying for HTTP 402 / x402 APIs) suffer from two compounding security gaps:

1. **Clearnet RPC & Metadata Leakage:** Direct JSON-RPC calls expose the agent's IP address, request timing, wallet address graph, and counterparties to clearnet RPC providers and passive network observers. Even when privacy proxies are configured, naive fallback-to-clearnet behavior or local OS DNS resolution (`socks5://` instead of `socks5h://`) silently breaks anonymity.
2. **Harvest-Now-Decrypt-Later (HNDL) & Quantum Exposure:** Recorded agent telemetry, settlement logs, and EOAs with `nonce > 0` (whose raw secp256k1 public keys are permanently exposed on-chain) face long-term cryptographic compromise, while naive post-quantum migration breaks HTTP 8 KB header and EVM gas budgets.

## Live Verified Nym Mixnet Routing Evidence (BSC Testnet)

Captured on a clean Ubuntu Node 24 runner via [`.github/workflows/live-nym-proof.yml`](./.github/workflows/live-nym-proof.yml) (public run [`52529228984`](https://github.com/cy53rg/bnb-nym-agent-shield/actions/runs/52529228984)) routing real `@nymproject/mix-fetch@3.1.2` Sphinx packets over Nym Mainnet IPRs to BNB Smart Chain Testnet (Chain ID `97`, Block `151308545`):

- **Source IP Echo Masking (`api.ipify.org`):** Clearnet `20.169.113.172` -> Live Nym Mixnet Exit `185.254.197.241` (**`sourceIpChanged = true`**)
- **Privacy Audit Verdict:** `PASS` (`100/100`), `8` mixnet-routed calls, `0` clearnet fallbacks, `1` unauthorized egress attempt hard-blocked
- **Post-Quantum Attestation:** `Ed25519+ML-DSA-65` verified = `true` (`pqCommitment`: `0xe3dd17f92850e0f86c1efdbdcda676492fde317b1397b4602c43a9a743c79c8c`)

| Real Outbound Flow | Clearnet (ms) | Live Nym Mixnet (ms) | Overhead |
| - | -: | -: | -: |
| IP Echo (`api.ipify.org`) | 145.5 | 5,285.3 | +5,139.8 ms (36.33x) |
| BSC Testnet Chain Head (`eth_chainId` + `eth_blockNumber`) | 319.9 | 12,897.7 | +12,577.8 ms (40.32x) |
| BSC Testnet Account Preflight (`balance` + `nonce` + `code` + `gasPrice`) | 236.7 | 12,299.2 | +12,062.5 ms (51.96x) |
| BSC Testnet WBNB Contract Read (`eth_call totalSupply`) | 58.9 | 1,231.3 | +1,172.4 ms (20.90x) |

See the complete 4-part Nym Track Routing Report (including clearnet bootstrap exception rationale and bypass-prevention negative proofs) in [`docs/NYM_ROUTING_REPORT.md`](./docs/NYM_ROUTING_REPORT.md).

## Private Launch and Payment on BSC Testnet

**Live:** [contract](https://testnet.bscscan.com/address/0xa4b955b62a24dc47122c5633663b1cc30169bedf), [launch](https://testnet.bscscan.com/tx/0x3c0b273bd2512adcec5521dab230c0ce5ba4a63ea2caebff893c0827cc625c35), [policy](https://testnet.bscscan.com/tx/0xe1f74dcd185c2de85b58942254d3d3aa49ebd2cb7392bd550749900905be1c14), [guarded payment](https://testnet.bscscan.com/tx/0x4f530288b74206d1a42fd2a72ea04973bc72361f13e0f038dae962fbd8982c0e). The run made 24 requests through Nym and 0 direct, in light mode. Full record: [`docs/BSC_TESTNET_DEPLOYMENT.json`](./docs/BSC_TESTNET_DEPLOYMENT.json).

`npm run launch:testnet` runs one full agent journey with every request routed through Nym:

1. Creates a test wallet outside this repo on first run and prints only its address. Fund it with test BNB, then run the command again.
2. Launches `BnbPrivateAgentGuard`, then registers spending limits and a commitment to the agent's real `Ed25519` and `ML-DSA-65` public keys.
3. Confirms with `eth_call` that the live contract refuses an over-limit payment.
4. Pays, anchoring the hash of the signed routing report, and checks that the on-chain event matches it.

Transactions are signed locally and saved before broadcast. If a Nym session drops, a new one resumes the same signed transaction, so a payment is not sent twice. The command refuses to sign on any chain except BSC Testnet (`97`).

**Slow connection?** Nym's padding traffic can fill a slow uplink until requests time out. `npm run launch:testnet -- --light` turns the padding off. Requests still go through the mixnet, but timing analysis becomes easier. Light mode is never enabled automatically and is recorded in the output file.

**What this does not hide:** amounts and addresses remain public on BNB Chain. The contract checks that a routing hash is present; it cannot prove on-chain that Nym was used.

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
- **CI Verification:** Automated Node 24 test suite (`27/27` passing, failing loudly if native `ML-KEM-768` or `ML-DSA-65` is missing) verifies fail-closed clearnet blocking, zero-traffic evidence rejection, real RFC 1928 `socks5h://` (`ATYP=0x03`) tunneling, DNS-leak rejection, valid hybrid KEM/DSA round-trips, independent classical and PQ tamper rejection, downgrade rejection, atomic cross-restart replay rejection, InMemoryTransport MCP E2E execution, and **real `@ethereumjs/evm` bytecode execution of `BnbPrivateAgentGuard.sol`** (proving anti-front-running self-registration, recipient allowlist enforcement, mandatory PQ + mixnet commitments, nonce replay blocking, and true sliding 24-hour rolling spend window across midnight UTC).

## License

MIT
