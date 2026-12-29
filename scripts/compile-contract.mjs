import fs from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const solcPaths = [
  'solc',
  'C:/Users/USER/.gemini/antigravity/scratch/celo-preflight/node_modules/solc',
];

let solc = null;
for (const p of solcPaths) {
  try {
    solc = require(p);
    break;
  } catch {
    // continue
  }
}

if (!solc) {
  console.error('solc not found');
  process.exit(1);
}

const contractPath = path.resolve('contracts/BnbPrivateAgentGuard.sol');
const source = fs.readFileSync(contractPath, 'utf8');

const input = {
  language: 'Solidity',
  sources: {
    'BnbPrivateAgentGuard.sol': { content: source },
  },
  settings: {
    optimizer: { enabled: true, runs: 200 },
    outputSelection: {
      '*': {
        '*': ['abi', 'evm.bytecode.object', 'evm.deployedBytecode.object'],
      },
    },
  },
};

const output = JSON.parse(solc.compile(JSON.stringify(input)));
const errors = (output.errors || []).filter((e) => e.severity === 'error');
if (errors.length > 0) {
  console.error(errors.map((e) => e.formattedMessage).join('\n'));
  process.exit(1);
}

const contract = output.contracts['BnbPrivateAgentGuard.sol'].BnbPrivateAgentGuard;
const bytecodeBytes = contract.evm.bytecode.object.length / 2;
const deployedBytes = contract.evm.deployedBytecode.object.length / 2;
console.log(
  JSON.stringify(
    {
      compiler: solc.version(),
      contract: 'BnbPrivateAgentGuard',
      abiItems: contract.abi.length,
      creationBytecodeBytes: bytecodeBytes,
      deployedBytecodeBytes: deployedBytes,
      eip170LimitOk: deployedBytes <= 24576,
    },
    null,
    2,
  ),
);
