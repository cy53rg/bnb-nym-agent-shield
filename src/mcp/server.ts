#!/usr/bin/env node
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { z } from 'zod';
import {
  auditMixnetLeakSurface,
  NymMixnetTransport,
  NymTransportMode,
} from '../nym/transport.js';
import { BNB_NETWORKS, BnbMixnetRpcClient, BnbNetwork, BscNetwork } from '../bnb/preflight.js';
import {
  checkPqPayloadBudget,
  detectPqCapabilities,
  evaluateBnbPqReadiness,
  generateHybridSigningKeys,
  signHybridAttestation,
} from '../pq/index.js';
import { createBnbX402Challenge } from '../x402/index.js';

export function createBnbNymMcpServer(options?: {
  transport?: NymMixnetTransport;
  allowClearnetForPublicRead?: boolean;
}) {
  const server = new McpServer({
    name: 'bnb-nym-agent-shield',
    version: '1.0.0',
  });

  const defaultTransport =
    options?.transport ??
    new NymMixnetTransport({
      mode: 'nym-mix-fetch',
      failClosed: !options?.allowClearnetForPublicRead,
      cspHeader: "default-src 'self'; connect-src 'self' wss://*.nymtech.net;",
    });

  const signingKeys = generateHybridSigningKeys();

  server.tool(
    'bnb_nym_audit_privacy',
    'Audit an agent network configuration (mode, failClosed, socks5h DNS leak guard, CSP header) for Nym Mixnet metadata privacy.',
    {
      mode: z.enum(['nym-mix-fetch', 'nym-socks5', 'strict-fail-closed']).default('nym-mix-fetch'),
      failClosed: z.boolean().default(true),
      socks5ProxyUrl: z.string().optional(),
      cspHeader: z.string().optional(),
    },
    async (args) => {
      const report = auditMixnetLeakSurface(
        {
          mode: args.mode as NymTransportMode,
          failClosed: args.failClosed,
          socks5ProxyUrl: args.socks5ProxyUrl,
          cspHeader: args.cspHeader,
        },
        defaultTransport.getCallLogs(),
      );
      return { content: [{ type: 'text', text: JSON.stringify(report, null, 2) }] };
    },
  );

  server.tool(
    'bnb_nym_routing_report',
    'Generate a post-quantum signed Nym Mixnet Routing Evidence Report proving mixnet coverage and zero clearnet fallback.',
    {},
    async () => {
      const report = await defaultTransport.generateSignedEvidenceReport(signingKeys);
      const budget = checkPqPayloadBudget(report.pqAttestation);
      return {
        content: [{ type: 'text', text: JSON.stringify({ report, payloadBudget: budget }, null, 2) }],
      };
    },
  );

  server.tool(
    'bnb_nym_rpc_call',
    'Execute a JSON-RPC call on BNB Smart Chain, opBNB or BNB Greenfield strictly through NymMixnetTransport (fail-closed by default).',
    {
      network: z.enum(BNB_NETWORKS).default('bsc-testnet'),
      method: z.string().min(1),
      params: z.array(z.unknown()).default([]),
      rpcUrl: z.string().url().optional(),
    },
    async (args) => {
      const rpc = new BnbMixnetRpcClient({
        network: args.network as BnbNetwork,
        rpcUrl: args.rpcUrl,
        transport: defaultTransport,
      });
      try {
        const result = await rpc.call(args.method, args.params);
        return { content: [{ type: 'text', text: JSON.stringify({ ok: true, result }, null, 2) }] };
      } catch (err) {
        const message = err instanceof Error ? err.message : String(err);
        return {
          content: [{ type: 'text', text: JSON.stringify({ ok: false, error: message }, null, 2) }],
          isError: true,
        };
      }
    },
  );

  server.tool(
    'bnb_preflight_account',
    'Preflight a BNB Smart Chain or opBNB address over NymMixnetTransport (chainId, balance, nonce, contract detection, exposed secp256k1 pubkey check).',
    {
      network: z.enum(['bsc-mainnet', 'bsc-testnet', 'opbnb-mainnet']).default('bsc-testnet'),
      address: z.string().regex(/^0x[0-9a-fA-F]{40}$/),
      minBalanceWei: z.string().default('0'),
      rpcUrl: z.string().url().optional(),
    },
    async (args) => {
      const rpc = new BnbMixnetRpcClient({
        network: args.network as BnbNetwork,
        rpcUrl: args.rpcUrl,
        transport: defaultTransport,
      });
      const res = await rpc.preflightAccount(args.address, BigInt(args.minBalanceWei));
      return { content: [{ type: 'text', text: JSON.stringify(res, null, 2) }] };
    },
  );

  server.tool(
    'bnb_preflight_contract',
    'Verify deployed bytecode at a BNB Smart Chain contract address over NymMixnetTransport.',
    {
      network: z.enum(['bsc-mainnet', 'bsc-testnet', 'opbnb-mainnet']).default('bsc-testnet'),
      address: z.string().regex(/^0x[0-9a-fA-F]{40}$/),
      rpcUrl: z.string().url().optional(),
    },
    async (args) => {
      const rpc = new BnbMixnetRpcClient({
        network: args.network as BnbNetwork,
        rpcUrl: args.rpcUrl,
        transport: defaultTransport,
      });
      const res = await rpc.preflightContract(args.address);
      return { content: [{ type: 'text', text: JSON.stringify(res, null, 2) }] };
    },
  );

  server.tool(
    'bnb_x402_challenge',
    'Generate a deterministic HTTP 402 (x402-bnb-nym) payment challenge bound to a resource and mixnet requirement.',
    {
      network: z.enum(['bsc-mainnet', 'bsc-testnet']).default('bsc-testnet'),
      resource: z.string().min(1),
      recipient: z.string().regex(/^0x[0-9a-fA-F]{40}$/),
      amountWei: z.string().regex(/^\d+$/),
      ttlSeconds: z.number().int().positive().default(300),
    },
    async (args) => {
      const challenge = createBnbX402Challenge({
        network: args.network as BscNetwork,
        resource: args.resource,
        recipient: args.recipient,
        amountWei: args.amountWei,
        ttlSeconds: args.ttlSeconds,
      });
      return { content: [{ type: 'text', text: JSON.stringify(challenge, null, 2) }] };
    },
  );

  server.tool(
    'bnb_pq_readiness',
    'Evaluate deterministic post-quantum readiness (PASS/WARN/FAIL) for a BNB Smart Chain account or contract plus runtime FIPS 203/204 capabilities.',
    {
      chain: z.enum(['bsc-mainnet', 'bsc-testnet']).default('bsc-testnet'),
      target: z.string().regex(/^0x[0-9a-fA-F]{40}$/),
      isContract: z.boolean().default(false),
      nonce: z.number().int().min(0).default(0),
      usesSmartAccount: z.boolean().default(false),
      anchorsPqCommitments: z.boolean().default(true),
      routesViaNymMixnet: z.boolean().default(true),
    },
    async (args) => {
      const readiness = evaluateBnbPqReadiness(args);
      const capabilities = detectPqCapabilities();
      return {
        content: [{ type: 'text', text: JSON.stringify({ readiness, capabilities }, null, 2) }],
      };
    },
  );

  server.tool(
    'bnb_pq_attest_receipt',
    'Co-sign an arbitrary payment or routing payload with hybrid Ed25519+ML-DSA-65 (or WOTS-SHA3-256) and return compact 32-byte X-PQ-Commitment + payload budget.',
    {
      payload: z.record(z.unknown()),
    },
    async (args) => {
      const receipt = signHybridAttestation(args.payload, signingKeys);
      const budget = checkPqPayloadBudget(receipt);
      return { content: [{ type: 'text', text: JSON.stringify({ receipt, budget }, null, 2) }] };
    },
  );

  return server;
}

if (import.meta.url === `file://${process.argv[1]?.replace(/\\/g, '/')}`) {
  const server = createBnbNymMcpServer();
  const transport = new StdioServerTransport();
  await server.connect(transport);
}
