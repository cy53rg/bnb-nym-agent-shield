import { compileVault } from './lib/compile-vault.mjs';

const { abi, bytecode, deployedBytes } = compileVault();
const eip170LimitOk = deployedBytes <= 24576;
console.log(
  JSON.stringify({ contract: 'BnbPrivateAgentVault', abiItems: abi.length, creationBytes: bytecode.length / 2 - 1, deployedBytes, eip170LimitOk }, null, 2),
);
if (!eip170LimitOk) process.exit(1);
