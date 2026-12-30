# Route checker

A small service that signs a short-lived route pass when, and only when, a request reaches it from a listed Nym exit node. `BnbPrivateAgentVault` refuses to pay without that pass.

- `GET /` says whether the caller arrives through Nym. Open it in a normal tab and it says "Refused".
- `POST /` takes a payment request signed by the agent and returns a pass for exactly that payment. It lasts ten minutes.

## How it decides

1. It reads the caller's address from the hosting platform's own connection data. Headers such as `X-Forwarded-For` are ignored.
2. It looks for that address in Nym's public list of exit nodes, refreshed every ten minutes, with a second Nym list as backup.
3. If the list is missing, unusually short, or more than an hour old, nobody gets a pass.

## What a pass does and does not prove

- It proves that this approval request came from a listed Nym exit. It does not prove that all of the agent's traffic did.
- Someone who runs a Nym exit node could ask for a pass from that machine.
- The vault owner trusts the checker they choose. A stolen checker key removes the privacy check, but the spending limits still hold and the key cannot move funds. The owner can replace it at any time.
- The pass signature is `secp256k1`, which is not post-quantum. The vault also accepts a contract as checker (ERC-1271), so the scheme can change without moving funds.

The service does not log or store caller addresses. The hosting provider may keep its own access logs.

## Run your own

Deploy this folder to Netlify with `checker` as the base directory. Set `CHECKER_PRIVATE_KEY` to a new key that holds no funds and is used for nothing else. Then put the service address and the key's public address in `docs/checker.json`.
