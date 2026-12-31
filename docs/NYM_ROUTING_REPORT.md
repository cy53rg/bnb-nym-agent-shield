# Nym routing report

Measured from 2026-12-31 to 2026-12-31. Public runs: [53056660587](https://github.com/cy53rg/bnb-nym-agent-shield/actions/runs/53056660587). Nym padding traffic: on. This file is generated from [`ROUTING_SESSIONS.json`](./ROUTING_SESSIONS.json), which holds every session, including the failed ones.

**Result: PASS**

| Check | Result |
|---|---:|
| Separate Nym sessions connected | 45 of 48 |
| Requests answered through Nym | 720 |
| Failed tries, all repeated or dropped inside Nym | 0 |
| Measured requests completed | 720 of 720 |
| Accidental direct connections after Nym was on | 0 |
| Source address hidden | 45 of 45 sessions |
| Different exit addresses seen | 44 |
| Deliberate bypass attempts blocked | 135 of 135 |
| **Our separate checker confirmed the route was Nym** | **45 of 45 sessions** |
| Checker turned away a direct visit | 45 of 45 sessions |
| **Live vault refused to pay without a pass** | **45 of 45 sessions** |
| Evidence signatures valid (Ed25519 and ML-DSA-65) | 45 of 45 |

## 1. Every outbound flow

| Flow | Destination | Route |
|---|---|---|
| Source address echo (`HTTPS GET`) | `api.ipify.org` | Nym |
| Route checker: "am I arriving through Nym?" (`HTTPS GET`) | `meshfront-nym-checker.netlify.app` | Nym |
| BSC Testnet: network check (`eth_chainId`) | `bsc-testnet-rpc.publicnode.com` | Nym |
| BSC Testnet: gas price (`eth_gasPrice`) | `bsc-testnet-rpc.publicnode.com` | Nym |
| BSC Testnet: agent balance (`eth_getBalance`) | `bsc-testnet-rpc.publicnode.com` | Nym |
| BSC Testnet: agent transaction count (`eth_getTransactionCount`) | `bsc-testnet-rpc.publicnode.com` | Nym |
| BSC Testnet: receipt of the live private payment (`eth_getTransactionReceipt`) | `bsc-testnet-rpc.publicnode.com` | Nym |
| BSC Testnet: vault payment counter (`eth_call`) | `bsc-testnet-rpc.publicnode.com` | Nym |
| BSC Testnet: vault refuses a payment without a pass (`eth_call`) | `bsc-testnet-rpc.publicnode.com` | Nym |
| BSC Mainnet: network check (`eth_chainId`) | `bsc-dataseed.bnbchain.org` | Nym |
| BSC Mainnet: latest block (`eth_blockNumber`) | `bsc-dataseed.bnbchain.org` | Nym |
| BSC Mainnet: WBNB contract read (`eth_call`) | `bsc-dataseed.bnbchain.org` | Nym |
| opBNB: network check (`eth_chainId`) | `opbnb-mainnet-rpc.bnbchain.org` | Nym |
| opBNB: latest block (`eth_blockNumber`) | `opbnb-mainnet-rpc.bnbchain.org` | Nym |
| Greenfield: network check (`eth_chainId`) | `greenfield-chain.bnbchain.org` | Nym |
| Greenfield: latest block (`eth_blockNumber`) | `greenfield-chain.bnbchain.org` | Nym |
| Joining Nym | `validator.nymtech.net`, and a Nym gateway on port 9001 | **Direct (exception 1)** |
| The "direct" column in section 4 | The same destinations, before Nym is switched on | **Direct (exception 2)** |

1. **Joining Nym.** The client needs one direct encrypted connection to reach the mixnet. The gateway can see that this address uses Nym, but not which BNB requests it makes.
2. **The comparison itself.** Measuring the difference needs direct requests. Only this measuring script makes them. The launch command and web app never do.

Signed transactions also go through Nym. They are listed with the live launch in [`ROUTING_FLOWS.md`](./ROUTING_FLOWS.md), and are not repeated here because each one spends coins.

## 2. Source address, with and without Nym

Each session asked `api.ipify.org` for its address twice, directly and through Nym. The two differed in 45 of 45 sessions, with 44 different exit addresses, for example `103.82.101.77`, `128.127.180.122`, `128.127.180.191`, `128.127.180.251`, `13.140.190.166`.

An echo service only shows that the address changed. Our checker goes further: it compares the address with Nym's public list of exit nodes. It recognised a Nym exit in 45 of 45 sessions, across 44 different Nym nodes, and turned away 45 of 45 direct visits.

## 3. How a bypass is caught

- **Every connection is watched.** `installEgressGuard()` sits under `fetch`, HTTPS, WebSocket and other packages. Once armed, it closes any TCP connection that is not to Nym before a packet leaves, and refuses UDP.
- **Tested on purpose.** Each session tried a normal `fetch`, a raw socket, and an unlisted host through our own library. 135 of 135 attempts were blocked.
- **The money checks too.** If the approval request does not arrive through Nym, there is no pass, and the vault refuses to pay. Each session asked the live vault for a payment without a pass. These are `eth_call` simulations, so they cost nothing.
- **Limits.** The guard covers one process. It does not cover child processes, worker threads or native add-ons, and it accepts any host on port 9001, because Nym gateways change.

## 4. Speed, with and without Nym

Times are in milliseconds. The first request to each network includes opening the connection.

| Request | Completed | Direct, median | Nym, median | Nym, slowest 10% above |
|---|---:|---:|---:|---:|
| Source address echo | 45 of 45 | 121 | 5,628 | 7,745 |
| Route checker: "am I arriving through Nym?" | 45 of 45 | 162 | 5,290 | 7,425 |
| BSC Testnet: network check | 45 of 45 | 106 | 9,641 | 13,015 |
| BSC Testnet: gas price | 45 of 45 | 100 | 624 | 872 |
| BSC Testnet: agent balance | 45 of 45 | 87 | 687 | 948 |
| BSC Testnet: agent transaction count | 45 of 45 | 85 | 637 | 882 |
| BSC Testnet: receipt of the live private payment | 45 of 45 | 91 | 665 | 874 |
| BSC Testnet: vault payment counter | 45 of 45 | 87 | 681 | 896 |
| BSC Testnet: vault refuses a payment without a pass | 45 of 45 | 88 | 706 | 982 |
| BSC Mainnet: network check | 45 of 45 | 243 | 5,207 | 7,393 |
| BSC Mainnet: latest block | 45 of 45 | 56 | 666 | 929 |
| BSC Mainnet: WBNB contract read | 45 of 45 | 56 | 637 | 938 |
| opBNB: network check | 45 of 45 | 257 | 5,471 | 8,613 |
| opBNB: latest block | 45 of 45 | 60 | 775 | 1,048 |
| Greenfield: network check | 45 of 45 | 252 | 5,123 | 7,034 |
| Greenfield: latest block | 45 of 45 | 59 | 635 | 923 |

Joining Nym took a median of 6,027 ms per session.

## 5. Repeat it

```bash
npm run capture:nym -- --sessions 3   # new sessions, saved to routing-sessions/
npm run report:nym -- routing-sessions   # check signatures and rebuild this report
```

Or run the public workflow `.github/workflows/live-nym-proof.yml`. Each session signs its evidence with keys made for that session, so a signature shows that the record was not changed afterwards. It does not prove who made it. The public run logs do that.
