# HackQuest submission pack: BNB Chain Privacy Hackathon, Nym track

Closes 15 January 2027, 23:59 UTC. Portal: https://www.hackquest.io/hackathons/BNB-Privacy-Hackathon

## Fields to paste

**Name:** bnb-nym-agent-shield

**Tagline:** No privacy proof, no payment: a BNB Chain vault that pays only when your AI agent arrives through Nym.

**Description:**

> An AI agent that uses BNB Chain tells its RPC provider where it is, when it acts and which wallet it controls. Tools can route that traffic through Nym, but the wallet still pays whether or not the agent used it. Privacy stays a promise.
>
> Here it is a condition of payment. The owner's money sits in a vault on BNB Chain. To spend it, the agent asks a separate checker for a pass. The checker looks at the connection itself and signs only if it comes from a listed Nym exit node. The vault refuses any payment without a pass for that exact recipient and amount. The agent holds only gas money, and the vault pays only recipients the owner approved, so the agent cannot pay around the rules. Spending limits still apply.
>
> You can test this in the browser. The page runs the Nym client itself. Ask the checker through Nym and it approves; open the same link in a normal tab and it refuses. A "Try to bypass Nym" button shows the browser blocking direct requests.
>
> Balance checks, vault launch, passes and payments all use one Nym transport that never falls back to a direct connection. Each payment records a hash of routing evidence signed with a post-quantum hybrid (Ed25519 and ML-DSA-65).

**Links**
1. Code: https://github.com/cy53rg/bnb-nym-agent-shield
2. App: https://cy53rg.github.io/bnb-nym-agent-shield/
3. X post: https://x.com/O_optiq/status/2137913954877984978
4. Video: *(paste after recording)*

## How it meets the Nym judging points

| Judged on | Weight | What to look at |
|---|---:|---|
| Network-flow coverage | 30% | Reads, vault launch, route pass, payment and IP check all use one Nym transport. A test replaces the normal `fetch` with one that throws and completes the whole journey. The one direct connection is joining Nym itself. |
| Routing report | 25% | [`ROUTING_FLOWS.md`](./ROUTING_FLOWS.md) lists every flow and every direct exception in the app and the launch command. [`NYM_ROUTING_REPORT.md`](./NYM_ROUTING_REPORT.md) has the signed measurements: source address with and without Nym, bypass checks, latency for four flows. Measured by a [public CI run](https://github.com/cy53rg/bnb-nym-agent-shield/actions/runs/52529228984). |
| End-to-end BNB Chain function | 25% | `npm run launch:testnet` launches the vault, shows it refusing a payment without a pass, gets a pass through Nym, then pays. *(Add the live links after the new launch.)* |
| BNB stack use | 20% | BSC Testnet vault, BNB payments, x402 payment checks and an 8-tool MCP server for agents. |

## Limits to state openly if asked
- Nym hides where requests come from. It does not hide amounts or addresses on BNB Chain.
- A pass proves that the approval request came through Nym, not that all of the agent's traffic did. Someone running a Nym exit node could get a pass from that machine.
- The checker is a separate service, but we run this one. A vault owner can choose or run another.
- The pass signature is not post-quantum. The evidence it commits to is.
- In the demo, one command plays both owner and agent, with separate keys.
- The refusals are `eth_call` simulations against the live vault, so they cost no gas.
- Light mode turns off Nym's padding traffic for slow connections. Requests still use Nym, but timing analysis is easier. It is opt-in and recorded.
- Requests are slower. The measured figures are in the report.
- The contract has tests but no outside audit.

## Video script (about 90 seconds)

Before recording: close other tabs and downloads, open the app, tick **Light mode**, and press **Connect to Nym**. Start recording once it says CONNECTED, because joining can take a minute.

| Time | Show | Say |
|---|---|---|
| 0:00 | Top of the page | "Would you give an AI agent your wallet? On BNB Chain, every request it makes can reveal where it is and what it owns. So we made privacy a condition of payment." |
| 0:14 | Tab 1, press **Open the checker normally** | "This checker looks at where a request comes from. I open it normally, and it refuses." |
| 0:26 | Press **Ask the checker through Nym** | "Now the same checker, through the Nym mixnet running inside this page. Approved. It names the Nym exit it saw." |
| 0:42 | Press **Try to bypass Nym** | "Software can quietly fall back to a direct connection. Here I force one, two different ways, and the browser blocks both." |
| 0:56 | Tab 4 | "The money sits in this vault on BNB Chain. The agent holds only gas. No pass, no payment, and it can never change its own limits." |
| 1:10 | Open **Private payment** | "This is a real test payment. The vault refused it without a pass, then paid once the checker approved the route." |
| 1:22 | GitHub, routing report | "Every request and every exception is listed here. It's open source, from MeshFrontLab. No privacy proof, no payment." |

If a request is still loading, keep talking and wait. Do not cut to a fake result.
