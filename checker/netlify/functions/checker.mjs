import { privateKeyToAccount } from 'viem/accounts';
import { createChecker } from '../../core.mjs';
import { ExitDirectory } from '../../directory.mjs';

const handle = createChecker({
  account: privateKeyToAccount(process.env.CHECKER_PRIVATE_KEY),
  directory: new ExitDirectory(),
});

// context.ip is the connection address seen by Netlify. Request headers are never consulted.
export default (request, context) => handle(request, context.ip);
export const config = { path: '/' };
