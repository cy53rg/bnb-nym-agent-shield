# bnb-nym-agent-shield

**An AI agent wallet on BNB Chain that needs a Nym-checked approval for every payment.** The money sits in a vault with spending limits the agent cannot change. The vault pays only with a pass from a separate checker, which signs only when the request reaches it from a listed Nym exit.

The pass covers the approval request. It does not prove that the payment itself, or the agent's other traffic, went through Nym. See [Limits](#limits).

Built by **MeshFrontLab** (`cy53rg`) for the **BNB Chain Privacy Hackathon** (Nym Track: *Network Privacy for Wallets, Apps and Agents*).

- **Live app (runs the Nym client in your browser):** https://cy53rg.github.io/bnb-nym-agent-shield/
- **Routing map (every flow and direct exception):** [`docs/ROUTING_FLOWS.md`](./docs/ROUTING_FLOWS.md)
- **Nym routing report (four flows timed, source address compared):** [`docs/NYM_ROUTING_REPORT.md`](./docs/NYM_ROUTING_REPORT.md)
- **Signed evidence from that session (`Ed25519+ML-DSA-65`):** [`docs/LIVE_NYM_EVIDENCE.json`](./docs/LIVE_NYM_EVIDENCE.json)
- **Public GitHub Actions run behind the report (29 December 2026):** https://github.com/cy53rg/bnb-nym-agent-shield/actions/runs/52529228984
- **Cryptographic Bill of Materials:** [`cbom.json`](./cbom.json) (CycloneDX 1.6)
- **Vault contract:** [`contracts/BnbPrivateAgentVault.sol`](./contracts/BnbPrivateAgentVault.sol)
- **Route checker:** [`checker/`](./checker/README.md)

## Problem Statement

Autonomous AI agents interacting with BNB Smart Chain (reading balances, simulating contract calls, broadcasting transactions, and paying for HTTP 402 / x402 APIs) suffer from two compounding security gaps:

1. **Clearnet RPC & Metadata Leakage:** Direct JSON-RPC calls expose the agent's IP address, request timing, wallet address graph, and counterparties to clearnet RPC providers and passive network observers. Even when privacy proxies are configured, naive fallback-to-clearnet behavior or local OS DNS resolution (`socks5://` instead of `socks5h://`) silently breaks anonymity.
2. **Harvest-Now-Decrypt-Later (HNDL) & Quantum Exposure:** Recorded agent telemetry, settlement logs, and EOAs with `nonce > 0` (whose raw secp256k1 public keys are permanently exposed on-chain) face long-term cryptographic compromise, while naive post-quantum migration breaks HTTP 8 KB header and EVM gas budgets.

## Measured Nym Routing (BSC Testnet)

These figures come from one session on 29 December 2026. A larger run of 48 sessions on 30 December [recorded nothing](https://github.com/cy53rg/bnb-nym-agent-shield/actions/runs/52828793470), because our own connection guard crashed the program on Node 24. The guard is fixed and has a test for it. The large run has not been repeated yet.

Captured on a clean Ubuntu Node 24 runner via [`.github/workflows/live-nym-proof.yml`](./.github/workflows/live-nym-proof.yml) (public run [`52529228984`](https://github.com/cy53rg/bnb-nym-agent-shield/actions/runs/52529228984)) routing real `@nymproject/mix-fetch@3.1.2` Sphinx packets over Nym Mainnet IPRs to BNB Smart Chain Testnet (Chain ID `97`, Block `151308545`):

- **Source IP Echo Masking (`api.ipify.org`):** Clearnet `20.169.113.172` -> Live Nym Mixnet Exit `185.254.197.241` (**`sourceIpChanged = true`**)
- **Privacy Audit Verdict:** `PASS` (`100/100`), `8` mixnet-routed calls, `0` clearnet fallbacks, `1` unauthorized egress attempt hard-blocked (counted by the program itself, not from outside it)
- **Post-Quantum Attestation:** `Ed25519+ML-DSA-65` verified = `true` (`pqCommitment`: `0xe3dd17f92850e0f86c1efdbdcda676492fde317b1397b4602c43a9a743c79c8c`)

| Real Outbound Flow | Clearnet (ms) | Live Nym Mixnet (ms) | Overhead |
| - | -: | -: | -: |
| IP Echo (`api.ipify.org`) | 145.5 | 5,285.3 | +5,139.8 ms (36.33x) |
| BSC Testnet Chain Head (`eth_chainId` + `eth_blockNumber`) | 319.9 | 12,897.7 | +12,577.8 ms (40.32x) |
| BSC Testnet Account Preflight (`balance` + `nonce` + `code` + `gasPrice`) | 236.7 | 12,299.2 | +12,062.5 ms (51.96x) |
| BSC Testnet WBNB Contract Read (`eth_call totalSupply`) | 58.9 | 1,231.3 | +1,172.4 ms (20.90x) |

See the complete 4-part Nym Track Routing Report (including clearnet bootstrap exception rationale and bypass-prevention negative proofs) in [`docs/NYM_ROUTING_REPORT.md`](./docs/NYM_ROUTING_REPORT.md).

## No Nym-Checked Approval, No Payment

**Live on BSC Testnet:** [vault](https://testnet.bscscan.com/address/0x9d70e2ad9ddd5d3d608760694a6480670338f2db), [launch](https://testnet.bscscan.com/tx/0x92cec25037d61869b3d49a40cae7c9cd67dd8ecdfd5fe3a90f61ec9e1eed5ce7), [agent gas money](https://testnet.bscscan.com/tx/0x6a91c43176162407eda4d89ae2d81264925da8ab95e46042e8d744bb6e180b8b), [private payment](https://testnet.bscscan.com/tx/0x1a06e5661c5c862b8b68b65ef5e7eef9d5f079786d93c637e63d42a81c77829c). By the command's own log, the run made 28 requests through Nym and 0 direct, in light mode. No outside recording was made. Full record: [`docs/BSC_TESTNET_DEPLOYMENT.json`](./docs/BSC_TESTNET_DEPLOYMENT.json).

**Try the checker:** [open it normally](https://meshfront-nym-checker.netlify.app/) and it refuses you. Ask it through Nym from the [live app](https://cy53rg.github.io/bnb-nym-agent-shield/) and it approves.

```mermaid
flowchart LR
  O[Owner] -- deposits, sets limits and checker --> V[Vault on BNB Chain]
  A[AI agent] -- request through Nym --> C[Route checker]
  C -- pass, only for a listed Nym exit --> A
  A -- payment and pass, through Nym --> V
  V -- pays --> M[Recipient]
```

- **The vault holds the money.** The agent's own wallet has gas money only, and the vault pays only recipients the owner approved, never the agent itself. So the agent cannot pay around the rules. Only the owner can withdraw, change limits, approve recipients or change the checker.
- **The checker decides from the connection it sees,** not from what the agent says about itself. It compares the source address with Nym's public list of exit nodes. A forged address header does not help.
- **A pass covers one exact payment.** Changing the recipient, amount, evidence, vault, chain or agent makes it useless. It lasts ten minutes and works once.

`npm run launch:testnet` runs the full journey on BSC Testnet with every request routed through Nym:

1. Creates test wallets outside this repo on first run and prints only the owner's address. Fund it with test BNB, then run the command again.
2. The owner launches the vault with a deposit and sends the agent gas money.
3. The agent signs its routing evidence with `Ed25519` and `ML-DSA-65`.
4. Four `eth_call` simulations confirm that the live vault refuses a payment without a pass, a payment over the limit, a payment to an unapproved recipient, and a withdrawal by the agent.
5. The agent gets a pass through Nym and the vault pays. The command checks that the on-chain event matches the signed evidence.

Transactions are signed locally and saved before broadcast. If a Nym session drops, a new one resumes the same signed transaction. If the pass expires first, the replacement reuses the same transaction number, so a payment is not sent twice. The command refuses to sign on any chain except BSC Testnet (`97`).

**Slow connection?** Nym's padding traffic can fill a slow uplink until requests time out. `npm run launch:testnet -- --light` turns the padding off. Requests still go through the mixnet, but timing analysis becomes easier. Light mode is never enabled automatically and is recorded in the output file.

### Limits

- Amounts and addresses remain public on BNB Chain.
- A pass proves that the approval request arrived from a listed Nym exit. An agent could get a pass through Nym and then send the payment directly, and the vault would still pay. Our command sends both through Nym, but the vault cannot check that.
- The checker compares addresses with Nym's exit list. Someone who runs an exit node could get a pass from that machine, and Nym's faster VPN route may pass the same check. We have not tested either.
- A pass is not theft protection. Someone who steals the agent's key could also use Nym. The spending limits and approved recipients are what protect the money.
- The four refusals on the live vault are simulated calls, not failed transactions on the chain.
- The owner trusts the checker they choose.
- In this demo one command plays both owner and agent, with separate keys.
- The pass signature is classical `secp256k1`; the evidence it commits to is signed with the post-quantum hybrid.
- The contracts have tests but no outside audit, so use them on testnet only.

## Architecture & Key Capabilities

| Layer | Implementation | Security Guarantee |
| - | - | - |
| **Nym Mixnet Transport** | `src/nym/transport.ts`, `src/nym/socks5.ts` | Calls `@nymproject/mix-fetch` `createMixFetch()` / `setupMixTunnel()` / `disconnectMixTunnel()` for live Sphinx-packetized mixnet routing, plus a real RFC 1928 `socks5h://` (`ATYP=0x03` remote DNS) TCP/TLS client |
| **Fail-Closed Leak Guard** | `MixnetLeakBlockedError`, `auditMixnetLeakSurface` | Refuses silent clearnet fallback by default (`failClosed: true`), rejects `socks5://` local DNS leaks, audits browser CSP `connect-src`, and FAILS any evidence report with `0` observed mixnet calls (`NO_MIXNET_TRAFFIC_OBSERVED`) |
| **Signed Routing Evidence** | `generateSignedEvidenceReport()` | Signs the program's own record of tunnel state, each routed call and any direct fallback with `Ed25519+ML-DSA-65`. The signature shows the record was not edited, not that it is complete |
| **BNB Preflight & x402 Guard** | `src/bnb/preflight.ts`, `src/x402/index.ts` | Live BSC Mainnet (`56`) / Testnet (`97`) account & bytecode preflight, `createBnbX402Challenge`, `verifyBnbX402Payment`, atomic crash-safe `FileReplayStore`, TOCTOU concurrent lock, and cross-resource `memoTag` binding |
| **Post-Quantum Security** | `src/pq/index.ts`, `cbom.json` | Native NIST FIPS 203 (`X25519+ML-KEM-768` + `AES-256-GCM`) HNDL envelope encryption, hybrid NIST FIPS 204 (`Ed25519+ML-DSA-65`) + zero-dep `WOTS-SHA3-256` fallback, compact 32-byte `X-PQ-Commitment` HTTP headers, and deterministic BNB PQ readiness scoring (`PASS / WARN / FAIL`) |
| **On-Chain Vault** | `contracts/BnbPrivateAgentVault.sol` | Holds the funds. Pays only with a matching EIP-712 route pass from the owner's checker (key or ERC-1271 contract), within per-payment and sliding 24-hour limits. Recipient allowlist on from the start, pause, owner-only withdrawal |
| **Route Checker** | `checker/` | Signs a pass only when the connection comes from a listed Nym exit. Refuses everyone when the list is missing or stale |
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
- **Hybrid Attestations Within Transport Budgets:** Full `Ed25519+ML-DSA-65` envelopes (~4.7 KB) are carried in JSON response bodies or detached evidence artifacts, while HTTP headers and `BnbPrivateAgentVault.sol` on-chain calldata carry fixed 32-byte `SHA3-256` commitments (`X-PQ-Commitment`), staying well within 8 KB proxy header ceilings and low EVM gas budgets.
- **CI Verification:** 60 automated tests (`npm test`, Node 24.7 or newer, failing loudly if native `ML-KEM-768` or `ML-DSA-65` is missing) use a stand-in for the Nym network. They cover fail-closed clearnet blocking, zero-traffic evidence rejection, real RFC 1928 `socks5h://` (`ATYP=0x03`) tunneling, DNS-leak rejection, valid hybrid KEM/DSA round-trips, independent classical and PQ tamper rejection, downgrade rejection, atomic cross-restart replay rejection, InMemoryTransport MCP E2E execution, and **real `@ethereumjs/evm` bytecode execution of `BnbPrivateAgentVault.sol`**, including missing, forged, altered, expired, replayed and wrong-vault passes, a recipient that calls back mid-payment, and every owner function tried by the agent. The full journey test runs the real vault and the real checker together.

## License

MIT
