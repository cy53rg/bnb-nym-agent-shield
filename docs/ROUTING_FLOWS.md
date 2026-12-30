# Routing map: every outbound flow

What leaves the machine, where it goes and which route it takes. Signed measurements from a public CI run are in [`NYM_ROUTING_REPORT.md`](./NYM_ROUTING_REPORT.md).

## Web app (`docs/index.html`, `docs/app.js`)

| Flow | Destination | Route |
|---|---|---|
| Account check: `eth_chainId`, `eth_getBalance`, `eth_getTransactionCount`, `eth_getCode` | BSC RPC (publicnode, dRPC, bnbchain.org) | Nym |
| Route check: `eth_chainId` | BSC Testnet RPC | Nym |
| Source address check | `api.ipify.org` | Nym |
| "Try to bypass Nym": one web request and one WebSocket | BSC Testnet RPC | Refused by the browser |
| Page files, Nym client, launch record | This site | Direct (exception 1) |
| Joining Nym | `validator.nymtech.net`, Nym gateways on port 9001 | Direct (exception 2) |

## Launch command (`npm run launch:testnet`)

| Flow | RPC methods | Route |
|---|---|---|
| Network and balance checks | `eth_chainId`, `eth_getBalance`, `eth_gasPrice` | Nym |
| Contract launch, policy setup, payment | `eth_estimateGas`, `eth_getTransactionCount`, `eth_sendRawTransaction`, `eth_getTransactionReceipt`, `eth_getCode` | Nym |
| Over-limit refusal and spend total | `eth_call` | Nym |
| Joining Nym | Nym directory and gateway | Direct (exception 2) |

Transactions are signed on the machine. Private keys are never sent.

### Measured on 30 December 2026

One run on BSC Testnet, in light mode: 24 requests through Nym, 0 direct, 0 failed tries. On-chain: [contract](https://testnet.bscscan.com/address/0xa4b955b62a24dc47122c5633663b1cc30169bedf), [launch](https://testnet.bscscan.com/tx/0x3c0b273bd2512adcec5521dab230c0ce5ba4a63ea2caebff893c0827cc625c35), [policy](https://testnet.bscscan.com/tx/0xe1f74dcd185c2de85b58942254d3d3aa49ebd2cb7392bd550749900905be1c14), [guarded payment](https://testnet.bscscan.com/tx/0x4f530288b74206d1a42fd2a72ea04973bc72361f13e0f038dae962fbd8982c0e).

These are the 16 requests made before the payment, covered by the signed evidence in [`BSC_TESTNET_DEPLOYMENT.json`](./BSC_TESTNET_DEPLOYMENT.json). The payment records that evidence's hash on-chain. There is no direct comparison for this run, because the command never connects directly.

| RPC method | Requests | Time through Nym (ms) |
|---|---:|---:|
| `eth_chainId` | 2 | 554 to 19,474 (the first request of a session is slowest) |
| `eth_getBalance` | 1 | 474 |
| `eth_gasPrice` | 1 | 485 |
| `eth_estimateGas` | 2 | 899 to 1,846 |
| `eth_getTransactionCount` | 2 | 484 to 602 |
| `eth_sendRawTransaction` | 2 | 724 to 3,296 |
| `eth_getTransactionReceipt` | 5 | 431 to 795 |
| `eth_getCode` | 1 | 2,726 |

## Direct exceptions

1. **Loading the page.** The site host sees a visit, as with any website. No wallet address or BNB request is sent to it.
2. **Joining Nym.** The client needs a direct encrypted connection to reach the mixnet. The directory and entry gateway can see that this address uses Nym, but not which BNB requests it makes.
3. **Links you click.** BscScan and GitHub links open normally in your browser, outside Nym.
4. **The evidence capture script** (`npm run capture:nym`) deliberately makes direct requests to measure the difference. Nothing else runs it.

## How a bypass is prevented or detected

- **Web app:** the Content Security Policy allows connections only to this site, the Nym directory and port 9001 for Nym gateways. A BNB provider is refused by the browser itself. The limit of this rule: it would not stop a connection to some other server on port 9001.
- **Library and command:** a request to a host outside the allowlist throws, and so does any request when Nym is down. No code path retries directly.
- **Tests:** the full launch runs with the normal `fetch` replaced by one that throws. Failed tries are logged as `nym-failed`.

## Light mode

Nym sends constant padding traffic to hide when real requests happen. On a slow uplink this can crowd out the requests themselves. Light mode turns it off. Requests still pass through the mixnet and the source address stays hidden, but an observer of the network can match timing more easily. It is off by default, never enabled automatically, and written into the launch record.
