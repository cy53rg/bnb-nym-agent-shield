# HackQuest Submission Pack: BNB Chain Privacy Hackathon (Nym Track)

## Project Name
`bnb-nym-agent-shield`

## Target Track
- **Primary Track:** Nym ($10,000) - Network Privacy for Wallets, Apps and Agents
- **Hackathon:** BNB Chain Privacy Hackathon ($65,000 Base Prize Pool, closes Jan 15, 2027 23:59 UTC)

## One-Liner / Tagline
Fail-closed Nym Mixnet privacy transport, live verified routing evidence, post-quantum (NIST FIPS 203/204) attestation, HTTP 402 (x402) payment guard, Solidity rolling-window policy vault, and 8-tool MCP server for autonomous AI agents on BNB Smart Chain.

## Required HackQuest Links (4 Links)
1. **Project Codebase:** `https://github.com/cy53rg/bnb-nym-agent-shield`
2. **App Website (Live Workbench + Live Evidence):** `https://cy53rg.github.io/bnb-nym-agent-shield/`
3. **Introductory X Post:** *(publish from `@o_optiq` using the copy below and paste the post URL)*
4. **Video Pitch:** *(record uncut 90-second terminal + browser walkthrough using the script below and upload to YouTube/Loom)*

## Direct Nym Track Verification Links
- **Complete 4-Part Nym Routing Report:** `https://github.com/cy53rg/bnb-nym-agent-shield/blob/main/docs/NYM_ROUTING_REPORT.md`
- **Machine-Verifiable Signed Evidence JSON (`Ed25519+ML-DSA-65`):** `https://github.com/cy53rg/bnb-nym-agent-shield/blob/main/docs/LIVE_NYM_EVIDENCE.json`
- **Public GitHub Actions Live Mixnet Run (`#52529228984`):** `https://github.com/cy53rg/bnb-nym-agent-shield/actions/runs/52529228984`
- **CycloneDX 1.6 Post-Quantum CBOM:** `https://github.com/cy53rg/bnb-nym-agent-shield/blob/main/cbom.json`
- **Solidity Policy & Commitment Guard (EVM-verified):** `https://github.com/cy53rg/bnb-nym-agent-shield/blob/main/contracts/BnbPrivateAgentGuard.sol`

## Nym Track Rubric Highlights (For HackQuest Description Field)
1. **Outbound Flow Coverage (30%):** All 4 real agent flows (IP echo, BSC Testnet chain head, BSC Testnet account preflight, and BSC Testnet WBNB `eth_call`) route through `@nymproject/mix-fetch@3.1.2` over Nym Mainnet IPRs (plus a real RFC 1928 `socks5h://` `ATYP=0x03` remote-DNS TCP/TLS client for `nym-socks5-client`). The only clearnet exception is the encrypted Nym directory bootstrap and entry gateway WebSocket (`wss://*:9001/`) required by `@nymproject/mix-tunnel`, carrying zero BNB RPC payloads or wallet metadata.
2. **Verified Live Routing Report (25%):** Public GitHub Actions run `#52529228984` proved live source IP masking (`20.169.113.172` clearnet -> `185.254.197.241` Nym Exit IPR, `sourceIpChanged = true`), measured real latency across 4 flows (IP echo `145.5 ms` vs `5,285.3 ms`, BSC Chain Head `319.9 ms` vs `12,897.7 ms`, Account Preflight `236.7 ms` vs `12,299.2 ms`, WBNB `eth_call` `58.9 ms` vs `1,231.3 ms`), and signed the entire telemetry bundle with hybrid `Ed25519+ML-DSA-65`.
3. **Accidental Bypass Detection & Prevention:** Enforces `failClosed: true` (hard-blocking clearnet fallback when Nym is unavailable), `allowedHosts` egress allowlisting (blocking `example.com` before socket creation), `socks5h://` remote-DNS enforcement, CSP `connect-src` auditing, and `NO_MIXNET_TRAFFIC_OBSERVED -> FAIL` report gating so 0-call reports cannot pass.
4. **End-to-End BNB Stack & EVM Verification (45%):** Live BSC Testnet RPC (`Chain ID 97`, Block `151308545`), HTTP 402 (`x402`) payment guard with atomic replay protection, 8-tool MCP server, and `BnbPrivateAgentGuard.sol` (`solc 0.8.28`, `5,717` deployed bytes) verified by `16/16` Node 24 CI tests including real `@ethereumjs/evm` bytecode execution (anti-front-running self-registration + true sliding 24-hour rolling spend window across midnight UTC).

## Introductory X Post Copy (Publish from `@o_optiq`)
```text
Built bnb-nym-agent-shield for the @BNBCHAIN Privacy Hackathon (@nymproject Network Privacy track).

Autonomous AI agents on BNB Chain leak source IPs, timing, and wallet graphs on clearnet RPCs. bnb-nym-agent-shield fixes this end-to-end:
- Real @nymproject/mix-fetch + RFC 1928 socks5h:// remote-DNS client (fail-closed, zero silent clearnet fallback)
- Live verified IP masking on BSC Testnet (20.169.113.172 -> 185.254.197.241) + 4-flow latency report signed with hybrid Ed25519+ML-DSA-65
- Solidity 0.8.28 BnbPrivateAgentGuard (sliding 24h spend window + 32B PQ & mixnet commitment anchoring, 16/16 tests incl. real EVM execution)
- HTTP 402 (x402) guard + 8-tool MCP server

Live workbench & verified proof: https://cy53rg.github.io/bnb-nym-agent-shield/
GitHub: https://github.com/cy53rg/bnb-nym-agent-shield
```

## 90-Second Uncut Live Video Pitch Script
1. **0:00-0:15 (Hook & Problem):** Open `https://cy53rg.github.io/bnb-nym-agent-shield/`. Explain that autonomous BNB Chain AI agents leak source IPs, DNS lookups, and wallet graphs over clearnet RPCs, and naive fallbacks silently break privacy.
2. **0:15-0:40 (Live Verified Nym Mixnet Proof):** Point to the **Verified Live Nym Mixnet Proof** panel and click **Public CI Log** (`actions/runs/52529228984`) and **Full Routing Report** (`docs/NYM_ROUTING_REPORT.md`). Show the real source IP change (`20.169.113.172` -> `185.254.197.241`), BSC Testnet Block `151308545`, the 4-flow Clearnet vs Nym latency table, and the 2 live bypass-prevention negative checks.
3. **0:40-1:05 (Live Terminal Tests):** Switch to terminal in `bnb-nym-agent-shield` and run `npm test`. Show all `16/16` tests passing in ~10s, highlighting: fail-closed blocking, real RFC 1928 `socks5h://` handshake, native `X25519+ML-KEM-768` & `Ed25519+ML-DSA-65` tamper/downgrade rejection, and real `@ethereumjs/evm` execution of `BnbPrivateAgentGuard.sol` enforcing the sliding 24-hour rolling window across midnight UTC.
4. **1:05-1:30 (Interactive Workbench & Close):** Return to the live workbench, click **Evaluate Leak Surface** (toggle `Simulate 1 accidental clearnet RPC fallback` to show instant `FAIL`), show the 8 MCP tools and `cbom.json`, and close with the GitHub URL.

## Builder
Genesis Solomon (`cy53rg` / MeshFrontLab) | Contact: `genesissolomondwh@gmail.com` | X: `@o_optiq`
