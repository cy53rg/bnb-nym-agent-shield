# HackQuest submission pack: BNB Chain Privacy Hackathon, Nym track

Closes 15 January 2027, 23:59 UTC. Portal: https://www.hackquest.io/hackathons/BNB-Privacy-Hackathon

## Fields to paste

**Name:** bnb-nym-agent-shield

**Tagline:** An AI agent wallet on BNB Chain that needs a Nym-checked approval for every payment.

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
4. Video: https://cy53rg.github.io/bnb-nym-agent-shield/demo.mp4

## How it meets the Nym judging points

| Judged on | Weight | What to look at |
|---|---:|---|
| Network-flow coverage | 30% | Reads, vault launch, route pass, payment and IP check all use one Nym transport. A test replaces the normal `fetch` with one that throws and completes the whole journey. The one direct connection is joining Nym itself. |
| Routing report | 25% | [`ROUTING_FLOWS.md`](./ROUTING_FLOWS.md) lists every flow and every direct exception in the app and the launch command. [`NYM_ROUTING_REPORT.md`](./NYM_ROUTING_REPORT.md) has the signed measurements: source address with and without Nym, bypass checks and speed for 16 requests. 48 sessions in a [public run](https://github.com/cy53rg/bnb-nym-agent-shield/actions/runs/53056660587): 45 connected, 720 of 720 requests completed through Nym, 135 of 135 bypass attempts blocked. |
| End-to-end BNB Chain function | 25% | `npm run launch:testnet` launches the vault, shows it refusing a payment without a pass, gets a pass through Nym, then pays. Done on 30 December 2026 with 28 requests through Nym and 0 direct: [vault](https://testnet.bscscan.com/address/0x9d70e2ad9ddd5d3d608760694a6480670338f2db), [launch](https://testnet.bscscan.com/tx/0x92cec25037d61869b3d49a40cae7c9cd67dd8ecdfd5fe3a90f61ec9e1eed5ce7), [agent gas money](https://testnet.bscscan.com/tx/0x6a91c43176162407eda4d89ae2d81264925da8ab95e46042e8d744bb6e180b8b), [private payment](https://testnet.bscscan.com/tx/0x1a06e5661c5c862b8b68b65ef5e7eef9d5f079786d93c637e63d42a81c77829c). Record: [`BSC_TESTNET_DEPLOYMENT.json`](./BSC_TESTNET_DEPLOYMENT.json). |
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

## Video

[`demo.mp4`](./demo.mp4), 1 minute 38 seconds, with captions on screen and no voice. App, checker, explorer and GitHub shots were recorded on 1 January 2027. Waiting time is sped up and labelled. The vault refusal is a simulated call, the payment shown is from 30 December 2026, and the request counts come from our own program.
