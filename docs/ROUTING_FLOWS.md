# Routing map: every outbound flow

What leaves the machine, where it goes and which route it takes. Signed measurements from a public CI run are in [`NYM_ROUTING_REPORT.md`](./NYM_ROUTING_REPORT.md).

## Web app (`docs/index.html`, `docs/app.js`)

| Flow | Destination | Route |
|---|---|---|
| Account check: `eth_chainId`, `eth_getBalance`, `eth_getTransactionCount`, `eth_getCode` | BSC RPC (publicnode, dRPC, bnbchain.org) | Nym |
| Route check: `eth_chainId` | BSC Testnet RPC | Nym |
| Source address check | `api.ipify.org` | Nym |
| "Try to bypass Nym": one web request and one WebSocket | BSC Testnet RPC | Refused by the browser |
| "Ask the checker through Nym" | Route checker | Nym |
| Page files, Nym client, launch record, checker address | This site | Direct (exception 1) |
| Joining Nym | `validator.nymtech.net`, Nym gateways on port 9001 | Direct (exception 2) |

## Launch command (`npm run launch:testnet`)

| Flow | RPC methods | Route |
|---|---|---|
| Network and balance checks | `eth_chainId`, `eth_getBalance`, `eth_gasPrice` | Nym |
| Vault launch, agent gas money, payment | `eth_estimateGas`, `eth_getTransactionCount`, `eth_sendRawTransaction`, `eth_getTransactionReceipt`, `eth_getCode` | Nym |
| Refusal checks and spend total | `eth_call` | Nym |
| Route check and route pass | HTTPS to the route checker | Nym |
| Joining Nym | Nym directory and gateway | Direct (exception 2) |

Transactions are signed on the machine. Private keys are never sent.

### Measured on 30 December 2026

One run on BSC Testnet, in light mode: 28 requests through Nym, 0 direct, 1 failed try repeated through Nym. On-chain: [vault](https://testnet.bscscan.com/address/0x9d70e2ad9ddd5d3d608760694a6480670338f2db), [launch](https://testnet.bscscan.com/tx/0x92cec25037d61869b3d49a40cae7c9cd67dd8ecdfd5fe3a90f61ec9e1eed5ce7), [agent gas money](https://testnet.bscscan.com/tx/0x6a91c43176162407eda4d89ae2d81264925da8ab95e46042e8d744bb6e180b8b), [private payment](https://testnet.bscscan.com/tx/0x1a06e5661c5c862b8b68b65ef5e7eef9d5f079786d93c637e63d42a81c77829c).

- The checker saw the agent arrive from Nym exit node 3422 and signed the pass.
- Before that, the live vault refused a payment without a pass, one over the limit, one to an unapproved recipient, and a withdrawal by the agent (`eth_call` simulations).

The 17 successful requests below were made before the evidence was signed, so the signed evidence in [`BSC_TESTNET_DEPLOYMENT.json`](./BSC_TESTNET_DEPLOYMENT.json) covers them. The payment records that evidence's hash on-chain. There is no direct comparison for this run, because the command never connects directly.

| Request | Count | Time through Nym (ms) |
|---|---:|---:|
| `eth_chainId` | 2 | 4,207 to 15,730 |
| Route checker: "am I arriving through Nym?" | 1 | 21,903 |
| `eth_getBalance` | 1 | 2,254 |
| `eth_gasPrice` | 1 | 691 |
| `eth_estimateGas` | 2 | 902 to 4,773 |
| `eth_getTransactionCount` | 2 | 789 to 881 |
| `eth_getTransactionReceipt` | 5 | 745 to 4,266 |
| `eth_sendRawTransaction` | 2 | 2,533 to 4,571 |
| `eth_getCode` | 1 | 1,867 |

## Direct exceptions

1. **Loading the page.** The site host sees a visit, as with any website. No wallet address or BNB request is sent to it.
2. **Joining Nym.** The client needs a direct encrypted connection to reach the mixnet. The directory and entry gateway can see that this address uses Nym, but not which BNB requests it makes.
3. **Links you click.** BscScan, GitHub and "Open the checker normally" open in your browser, outside Nym. The checker link does this on purpose, to show a refusal.
4. **The evidence capture script** (`npm run capture:nym`) deliberately makes direct requests to measure the difference. Nothing else runs it.

## How a bypass is prevented or detected

- **Web app:** the Content Security Policy allows connections only to this site, the Nym directory and port 9001 for Nym gateways. A BNB provider is refused by the browser itself. The limit of this rule: it would not stop a connection to some other server on port 9001.
- **Library and command:** a request to a host outside the allowlist throws, and so does any request when Nym is down. No code path retries directly.
- **Vault:** the checker signs a pass only for a connection from a listed Nym exit, and the vault pays only with that pass. An approval request sent directly gets no payment. A pass does not cover the agent's other traffic.
- **Tests:** the full launch runs with the normal `fetch` replaced by one that throws. Failed tries are logged as `nym-failed`.

## Light mode

Nym sends constant padding traffic to hide when real requests happen. On a slow uplink this can crowd out the requests themselves. Light mode turns it off. Requests still pass through the mixnet and the source address stays hidden, but an observer of the network can match timing more easily. It is off by default, never enabled automatically, and written into the launch record.
