# HackQuest submission pack: BNB Chain Privacy Hackathon, Nym track

Closes 15 January 2027, 23:59 UTC. Portal: https://www.hackquest.io/hackathons/BNB-Privacy-Hackathon

## Fields to paste

**Name:** bnb-nym-agent-shield

**Tagline:** Private BNB Chain access for AI agents, or no access at all.

**Description:**

> An AI agent that uses BNB Chain tells its RPC provider where it is, when it acts and which wallet it controls. Adding a proxy helps until the proxy drops and the software quietly reconnects directly.
>
> bnb-nym-agent-shield sends an agent's BNB Chain traffic through the Nym mixnet and refuses to send anything when Nym is unavailable. The same transport covers balance checks, contract launch, policy setup and payment. Transactions are signed locally and broadcast through Nym.
>
> You can test this in the browser. The page runs the Nym client itself, shows the exit address an outside service sees, and has a "Try to bypass Nym" button. The browser's security policy blocks that request.
>
> On-chain, BnbPrivateAgentGuard limits what an agent can spend per payment and over a sliding 24 hours. Each payment records a hash of the signed routing report, so anyone can match the payment to the published evidence.

**Links**
1. Code: https://github.com/cy53rg/bnb-nym-agent-shield
2. App: https://cy53rg.github.io/bnb-nym-agent-shield/
3. X post: https://x.com/O_optiq/status/2137913954877984978
4. Video: *(paste after recording)*

## How it meets the Nym judging points

| Judged on | Weight | What to look at |
|---|---:|---|
| Network-flow coverage | 30% | Reads, launch, policy setup, payment and IP check all use one Nym transport. A test replaces the normal `fetch` with one that throws and completes the whole journey. The one direct connection is joining Nym itself. |
| Routing report | 25% | [`ROUTING_FLOWS.md`](./ROUTING_FLOWS.md) lists every flow and every direct exception in the app and the launch command. [`NYM_ROUTING_REPORT.md`](./NYM_ROUTING_REPORT.md) has the signed measurements: source address with and without Nym, bypass checks, latency for four flows. Measured by a [public CI run](https://github.com/cy53rg/bnb-nym-agent-shield/actions/runs/52529228984). |
| End-to-end BNB Chain function | 25% | `npm run launch:testnet` launches the guard, sets limits, shows an over-limit payment refused, then pays. Results: `BSC_TESTNET_DEPLOYMENT.json` *(created by the launch)*. |
| BNB stack use | 20% | BSC Testnet contract, BNB payments, x402 payment checks and an 8-tool MCP server for agents. |

## Limits to state openly if asked
- Nym hides where requests come from. It does not hide amounts or addresses on BNB Chain.
- The contract checks that a routing hash is present. It cannot prove on-chain that Nym was used; the signed report is checked off-chain.
- The over-limit refusal is an `eth_call` simulation against the live contract, so it costs no gas.
- Light mode turns off Nym's padding traffic for slow connections. Requests still use Nym, but timing analysis is easier. It is opt-in and recorded.
- Requests are slower. The measured figures are in the report.
- The contract has tests but no outside audit.

## Video script (about 90 seconds, your own voice)

Before recording: close other tabs and downloads, open the app, tick **Light mode**, and press **Connect to Nym**. Start recording once it says CONNECTED, because joining can take a minute.

| Time | Show | Say |
|---|---|---|
| 0:00 | Top of the page | "I'm Genesis from MeshFrontLab. When an AI agent uses BNB Chain, its provider learns where it is, when it acts and which wallet it owns. This project hides the agent's location, and stops if it can't." |
| 0:15 | Tab 1, press **Show the address others see** | "Nym is running inside this page. An outside service sees this address, which is a Nym exit, not mine." |
| 0:32 | Press **Try to bypass Nym** | "If a private route drops, software can quietly reconnect directly. So I'm forcing direct requests now, two different ways, and the browser refuses to send either." |
| 0:48 | Tab 2, press **Check through Nym** | "This is a live BNB Chain account check over the same private route. It's slower, and the log shows exactly how much." |
| 1:02 | Tab 4, open **Guarded payment** | "The agent also launched this contract and paid through Nym. The contract limits what it can spend, and a test payment over the limit is refused." |
| 1:18 | GitHub, routing report | "Every type of request and every exception is listed here, with signed measurements beside it. It's open source, and any BNB agent can use it today." |

If a request is still loading, keep talking and wait. Do not cut to a fake result.
