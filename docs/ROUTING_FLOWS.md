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
