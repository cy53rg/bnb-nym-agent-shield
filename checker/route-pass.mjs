// EIP-712 shapes shared by the agent, the checker and the tests.
// They must match PASS_TYPEHASH and the domain in contracts/BnbPrivateAgentVault.sol.
const DETAILS = [
  { name: 'agent', type: 'address' },
  { name: 'recipient', type: 'address' },
  { name: 'amountWei', type: 'uint256' },
  { name: 'nonce', type: 'uint64' },
  { name: 'resourceHash', type: 'bytes32' },
  { name: 'evidenceHash', type: 'bytes32' },
  { name: 'pqCommitment', type: 'bytes32' },
];

const domain = (chainId, vault) => ({ name: 'BnbPrivateAgentVault', version: '1', chainId, verifyingContract: vault });

/** Signed by the agent, so only the agent can ask for its own pass. */
export const passRequest = ({ chainId, vault, details }) => ({
  domain: domain(chainId, vault),
  types: { RoutePassRequest: DETAILS },
  primaryType: 'RoutePassRequest',
  message: details,
});

/** Signed by the checker and verified by the vault. */
export const routePass = ({ chainId, vault, details, expiresAt }) => ({
  domain: domain(chainId, vault),
  types: { RoutePass: [...DETAILS, { name: 'expiresAt', type: 'uint64' }] },
  primaryType: 'RoutePass',
  message: { ...details, expiresAt: BigInt(expiresAt) },
});
