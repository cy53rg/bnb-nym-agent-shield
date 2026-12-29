import fs from 'node:fs';
import { createRequire } from 'node:module';

const solc = createRequire(import.meta.url)('solc');
const SOURCE = new URL('../../contracts/BnbPrivateAgentGuard.sol', import.meta.url);

export function compileGuard(evmVersion = 'paris') {
  const input = {
    language: 'Solidity',
    sources: { 'BnbPrivateAgentGuard.sol': { content: fs.readFileSync(SOURCE, 'utf8') } },
    settings: {
      optimizer: { enabled: true, runs: 200 },
      evmVersion,
      outputSelection: { '*': { '*': ['abi', 'evm.bytecode.object'] } },
    },
  };
  const out = JSON.parse(solc.compile(JSON.stringify(input)));
  const errors = (out.errors || []).filter((e) => e.severity === 'error');
  if (errors.length > 0) throw new Error(errors.map((e) => e.formattedMessage).join('\n'));
  const c = out.contracts['BnbPrivateAgentGuard.sol'].BnbPrivateAgentGuard;
  return { abi: c.abi, bytecode: `0x${c.evm.bytecode.object}` };
}
