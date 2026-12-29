# Nym Mixnet Routing & Privacy Verification Report (Live Capture)

- **Captured At (UTC):** `2026-12-29T13:20:22.205Z`
- **Transport Mode:** `nym-mix-fetch` (`@nymproject/mix-fetch@3.1.2` over Nym Mainnet IPR)
- **BNB Chain Target:** BSC Testnet (Chain ID `97`, Block `151308545`, RPC `https://data-seed-prebsc-1-s1.bnbchain.org:8545`)
- **Audit Verdict:** `PASS` (Score `100/100`, Mixnet Calls: `8`, Clearnet Fallbacks: `0`, Blocked Bypass Attempts: `1`)
- **Post-Quantum Attestation:** `Ed25519+ML-DSA-65` verified = `true` (`pqCommitment`: `0xe3dd17f92850e0f86c1efdbdcda676492fde317b1397b4602c43a9a743c79c8c`)

## 1. Outbound Flow Inventory (Mixnet vs Clearnet)

| Outbound Flow | Destination | Route | Clearnet Exception Rationale |
|---|---|---|---|
| Nym directory bootstrap & entry gateway WebSocket (wss://*:9001/) | `Nym validator API / entry gateway` | `clearnet` | Required encrypted transport bootstrap for @nymproject/mix-tunnel to discover topology, register keys, and inject Sphinx packets into the Nym mixnet. Zero BNB RPC payloads or wallet metadata travel on clearnet. |
| Source IP verification echo (GET https://api.ipify.org?format=json) | `api.ipify.org` | `mixnet` | None (routed over @nymproject/mix-fetch IPR tunnel). |
| BSC Testnet chain head (eth_chainId, eth_blockNumber) | `data-seed-prebsc-1-s1.bnbchain.org:8545` | `mixnet` | None (routed over @nymproject/mix-fetch IPR tunnel). |
| BSC Testnet account preflight (eth_getBalance, eth_getTransactionCount, eth_getCode, eth_gasPrice) | `data-seed-prebsc-1-s1.bnbchain.org:8545` | `mixnet` | None (routed over @nymproject/mix-fetch IPR tunnel). |
| BSC Testnet WBNB contract read (eth_call totalSupply) | `data-seed-prebsc-1-s1.bnbchain.org:8545` | `mixnet` | None (routed over @nymproject/mix-fetch IPR tunnel). |
| Unauthorized host egress probe (https://example.com/) | `example.com` | `blocked-fail-closed` | Hard-blocked by allowedHosts egress policy before socket creation. |

## 2. Source IP Comparison (Echo Service: With vs Without Nym Mixnet)

| Measurement | Echo Endpoint | Observed Source IP | Result |
|---|---|---|---|
| Direct Clearnet Baseline | `https://api.ipify.org?format=json` | `20.169.113.172` | Exposed runner IP |
| Live Nym Mixnet (`@nymproject/mix-fetch`) | `https://api.ipify.org?format=json` | `185.254.197.241` | Nym Exit IPR IP (masked) |
| **Source IP Changed?** | | **`true`** | **PASS: Origin IP hidden from remote endpoint** |

## 3. Accidental Routing Bypass Detection & Prevention Checks

1. **Fail-Closed Clearnet Block (`failClosed: true`):** When Nym transport is unavailable (`strict-fail-closed`), attempting `eth_chainId` against BSC Testnet threw:
   - `Nym Mixnet transport (strict-fail-closed) unavailable; fail-closed guard blocked clearnet fallback to data-seed-prebsc-1-s1.bnbchain.org`
2. **Egress Host Allowlist Enforcement (`allowedHosts`):** Attempting `GET https://example.com/` threw before any packet left the client:
   - `Host "example.com" is not in mixnet allowedHosts policy`
3. **Remote DNS Enforcement (`socks5h://` RFC 1928 `ATYP=0x03`):** Plain `socks5://` without remote DNS fails the privacy audit (`DNS_LEAK_RISK`) and is rejected.
4. **Zero-Traffic Report Gate (`NO_MIXNET_TRAFFIC_OBSERVED`):** Evidence reports with `mixnetRoutedCalls === 0` automatically evaluate to `FAIL` so dry runs cannot pass.

## 4. Real-Flow Latency Comparison (Clearnet vs Live Nym Mixnet)

| Real Flow | Clearnet Latency (ms) | Nym Mixnet Latency (ms) | Overhead (ms) | Overhead Ratio |
|---|---:|---:|---:|---:|
| IP Echo (api.ipify.org) | 145.5 | 5285.3 | +5139.8 | 36.33x |
| BSC Testnet Chain Head (eth_chainId + eth_blockNumber) | 319.9 | 12897.7 | +12577.8 | 40.32x |
| BSC Testnet Account Preflight (balance + nonce + code + gasPrice) | 236.7 | 12299.2 | +12062.5 | 51.96x |
| BSC Testnet WBNB Contract Call (eth_call totalSupply) | 58.9 | 1231.3 | +1172.4 | 20.9x |

## 5. Reproducibility

Run locally or inspect the public GitHub Actions workflow `.github/workflows/live-nym-proof.yml`:

```bash
npm run capture:nym
```

Full machine-verifiable signed JSON evidence is stored at [`docs/LIVE_NYM_EVIDENCE.json`](LIVE_NYM_EVIDENCE.json).
