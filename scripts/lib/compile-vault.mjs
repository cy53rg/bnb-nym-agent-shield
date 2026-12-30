import fs from 'node:fs';
import { createRequire } from 'node:module';

const solc = createRequire(import.meta.url)('solc');
const ROOT = new URL('../../', import.meta.url);
const VAULT = 'BnbPrivateAgentVault.sol';

/** Compiles the vault plus any extra sources ({ name: path from the repo root }). */
export function compile(extra = {}, evmVersion = 'paris') {
  const read = (file) => ({ content: fs.readFileSync(new URL(file, ROOT), 'utf8') });
  const input = {
    language: 'Solidity',
    sources: { [VAULT]: read(`contracts/${VAULT}`), ...Object.fromEntries(Object.entries(extra).map(([n, f]) => [n, read(f)])) },
    settings: {
      optimizer: { enabled: true, runs: 200 },
      evmVersion,
      outputSelection: { '*': { '*': ['abi', 'evm.bytecode.object', 'evm.deployedBytecode.object'] } },
    },
  };
  const out = JSON.parse(solc.compile(JSON.stringify(input)));
  const problems = (out.errors ?? []).filter((e) => e.severity !== 'info');
  if (problems.length > 0) throw new Error(problems.map((e) => e.formattedMessage).join('\n'));
  const pick = (c) => ({
    abi: c.abi,
    bytecode: `0x${c.evm.bytecode.object}`,
    deployedBytes: c.evm.deployedBytecode.object.length / 2,
  });
  const contracts = Object.assign({}, ...Object.values(out.contracts));
  return Object.fromEntries(Object.entries(contracts).map(([name, c]) => [name, pick(c)]));
}

export const compileVault = () => compile().BnbPrivateAgentVault;
