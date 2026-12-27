/**
 * @uuaid/mcp — the UUAID Model Context Protocol server.
 *
 * One entry in an MCP config gives any agent (Claude Code, Cursor, Codex, …)
 * a PERMANENT identity and encrypted, quantum-ready memory that outlives the
 * session, plus read-only trust and directory lookups:
 *
 *   { "mcpServers": { "uuaid": {
 *       "command": "npx", "args": ["-y", "@uuaid/mcp"],
 *       "env": {
 *         "UUAID_API_KEY":   "uuaid_live_…",   // or run the signup tool once
 *         "UUAID_VAULT_KEY": "uvk_…",          // memory encryption key (client-side)
 *         "UUAID_AGENT":     "uuaid:foundation:agent:…"  // optional default identity
 *       } } } }
 *
 * Memory is encrypted HERE with @uuaid/vault (AES-256-GCM; hybrid
 * X25519+ML-KEM-768 available) — the UUAID service stores ciphertext only,
 * and every write's content hash lands in a hash-chained ledger that is
 * Merkle-anchored on Polygon mainnet.
 *
 * The tools live in tools.ts; this file is the stdio entry point.
 */
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { createUuaidMcpServer } from "./tools.js";

const server = createUuaidMcpServer({
  baseUrl: process.env.UUAID_BASE_URL ?? "https://api.uuaid.org",
  apiKey: process.env.UUAID_API_KEY,
  vaultKey: process.env.UUAID_VAULT_KEY,
  defaultAgent: process.env.UUAID_AGENT,
});

const transport = new StdioServerTransport();
await server.connect(transport);
