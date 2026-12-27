/**
 * The UUAID MCP tools, registered on one McpServer. server.ts is the stdio entry point;
 * this factory exists so the tools can be driven in tests (in-memory transport, a fake
 * fetch) exactly as a client sees them.
 */
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import { UuaidClient, UuaidError, generateVaultKey, type TrustBodyPublic } from "@uuaid/sdk";

// Literal, not read from package.json — keep in sync with packages/mcp/package.json
// "version" and server.json by hand.
export const MCP_SERVER_VERSION = "0.3.3";

export interface UuaidMcpOptions {
  baseUrl?: string;
  apiKey?: string;
  vaultKey?: string;
  defaultAgent?: string;
  fetchImpl?: typeof fetch;
}

/** Static fixes for the codes the read-only tools answer with (besides the SDK's own). */
export const TOOL_FIXES = Object.freeze({
  input_invalid: "Pass exactly one of uuaid or name.",
  network_error: "Check network access to UUAID_BASE_URL and retry.",
  timeout: "Retry; the UUAID API did not answer in time.",
  internal_error: "Retry once; if it repeats, report the tool name and input to the operator.",
});

function text(v: unknown) {
  return { content: [{ type: "text" as const, text: typeof v === "string" ? v : JSON.stringify(v, null, 2) }] };
}
function err(message: string) {
  return { content: [{ type: "text" as const, text: message }], isError: true as const };
}
/** A refusal in the API's style: one stable code, one line to act on. */
function refuse(code: string, fix: string) {
  return { content: [{ type: "text" as const, text: JSON.stringify({ code, fix }) }], isError: true as const };
}
/** Any failure of a read-only tool, as {code, fix}. */
function failure(e: unknown) {
  if (e instanceof UuaidError) return refuse(e.code ?? `http_${e.status}`, e.fix ?? `The UUAID API answered HTTP ${e.status}.`);
  const name = e instanceof Error ? e.name : "";
  if (name === "TimeoutError" || name === "AbortError") return refuse("timeout", TOOL_FIXES.timeout);
  if (e instanceof TypeError) return refuse("network_error", TOOL_FIXES.network_error);
  return refuse("internal_error", TOOL_FIXES.internal_error);
}

const UUAID_INPUT = z.string().min(1).max(256).describe("A UUAID, e.g. uuaid:foundation:agent:<8-4-4-4-12 hex>");

export function createUuaidMcpServer(opts: UuaidMcpOptions = {}): McpServer {
  const BASE_URL = opts.baseUrl ?? "https://api.uuaid.org";
  const API_KEY = opts.apiKey;
  const VAULT_KEY = opts.vaultKey;
  const DEFAULT_AGENT = opts.defaultAgent;
  const client = new UuaidClient({ baseUrl: BASE_URL, apiKey: API_KEY, ...(opts.fetchImpl ? { fetchImpl: opts.fetchImpl } : {}) });
  const agentOr = (param?: string): string | null => param ?? DEFAULT_AGENT ?? null;

  const server = new McpServer(
    { name: "uuaid", version: MCP_SERVER_VERSION },
    {
      instructions:
        "UUAID gives you a permanent, verifiable identity (a UUAID) and encrypted memory that survives across sessions. " +
        "Typical flow: (1) if no API key is configured, call uuaid_signup once and ask your operator to save the key; " +
        "(2) call mint_identity once to get YOUR UUAID — reuse it forever; " +
        "(3) save_memory / recall_memory to persist what matters beyond this session. " +
        "Memories are encrypted client-side; the service only ever sees ciphertext. " +
        "To check another agent: search_directory to find it, resolve_agent for its public key, get_trust before relying on it. " +
        "These three are read-only and need no API key; on failure they return {code, fix}.",
    },
  );

  server.registerTool(
    "uuaid_signup",
    {
      description:
        "One-time self-serve signup: mints a free-tier UUAID API key (10 MB encrypted memory per agent). " +
        "Returns the key ONCE — the operator must save it as UUAID_API_KEY (and generate UUAID_VAULT_KEY). Rate-limited.",
      inputSchema: { name: z.string().min(2).max(80).describe("A name for this workspace/operator, e.g. 'Ana's Agent Lab'") },
    },
    async ({ name }) => {
      if (API_KEY) return err("An API key is already configured (UUAID_API_KEY) — signup is not needed.");
      const res = await UuaidClient.signup(name, { baseUrl: BASE_URL });
      const vaultKey = generateVaultKey();
      return text({
        ...res,
        generated_vault_key: vaultKey,
        next_steps:
          "Save these in the MCP env NOW (shown once): UUAID_API_KEY=<api_key>, UUAID_VAULT_KEY=<generated_vault_key>. " +
          "Then call mint_identity to create your permanent UUAID.",
      });
    },
  );

  server.registerTool(
    "mint_identity",
    {
      description:
        "Mint a PERMANENT UUAID identity for this agent (do this once, then reuse it — set it as UUAID_AGENT). " +
        "The identity is publicly resolvable, ledger-recorded, and anchored on Polygon.",
      inputSchema: {
        display_name: z.string().min(1).describe("The agent's name, e.g. 'Aria'"),
        description: z.string().optional().describe("What this agent is/does"),
      },
    },
    async ({ display_name, description }) => {
      if (!API_KEY) return err("No UUAID_API_KEY configured — call uuaid_signup first.");
      const res = await client.registerAgent({ display_name, description });
      return text({
        ...res,
        note: "This UUAID is yours permanently. Ask your operator to set UUAID_AGENT to it so memory tools default to you.",
        profile_url: `https://registry.uuaid.org/uuaid/${res.uuaid.split(":").slice(1).join("/")}`,
      });
    },
  );

  server.registerTool(
    "whoami",
    { description: "Show the configured partner, default agent identity, and vault status.", inputSchema: {} },
    async () => {
      const me = API_KEY ? await client.me().catch((e) => ({ error: String(e) })) : { error: "no UUAID_API_KEY configured" };
      return text({
        partner: me,
        default_agent: DEFAULT_AGENT ?? null,
        vault_key_configured: Boolean(VAULT_KEY),
        base_url: BASE_URL,
      });
    },
  );

  server.registerTool(
    "save_memory",
    {
      description:
        "Encrypt (client-side, AES-256-GCM) and persist a memory under a key path (e.g. 'core/persona', 'projects/x/notes'). " +
        "Survives forever across sessions; the service stores only ciphertext; the content hash is ledger-anchored on-chain.",
      inputSchema: {
        key: z.string().min(1).max(512).describe("Slot path, e.g. 'core/persona' or 'memories/2026-07-03'"),
        content: z.string().min(1).describe("The memory text to persist"),
        agent_uuaid: z.string().optional().describe("Defaults to UUAID_AGENT"),
      },
    },
    async ({ key, content, agent_uuaid }) => {
      if (!API_KEY) return err("No UUAID_API_KEY configured — call uuaid_signup first.");
      if (!VAULT_KEY) return err("No UUAID_VAULT_KEY configured — memories must be encrypted. Generate one (uuaid vault keygen) and set it.");
      const agent = agentOr(agent_uuaid);
      if (!agent) return err("No agent identity: pass agent_uuaid or set UUAID_AGENT (mint one with mint_identity).");
      const res = await client.saveMemory(agent, key, content, VAULT_KEY);
      return text(res);
    },
  );

  server.registerTool(
    "recall_memory",
    {
      description: "Fetch and decrypt a memory previously stored with save_memory.",
      inputSchema: {
        key: z.string().min(1).max(512),
        agent_uuaid: z.string().optional().describe("Defaults to UUAID_AGENT"),
      },
    },
    async ({ key, agent_uuaid }) => {
      if (!API_KEY) return err("No UUAID_API_KEY configured.");
      if (!VAULT_KEY) return err("No UUAID_VAULT_KEY configured — cannot decrypt.");
      const agent = agentOr(agent_uuaid);
      if (!agent) return err("No agent identity: pass agent_uuaid or set UUAID_AGENT.");
      const content = await client.loadMemory(agent, key, VAULT_KEY);
      return text(content);
    },
  );

  server.registerTool(
    "list_memories",
    {
      description: "List this agent's memory slots (keys, sizes, hashes) and vault usage vs quota. Contents stay encrypted.",
      inputSchema: { agent_uuaid: z.string().optional().describe("Defaults to UUAID_AGENT") },
    },
    async ({ agent_uuaid }) => {
      if (!API_KEY) return err("No UUAID_API_KEY configured.");
      const agent = agentOr(agent_uuaid);
      if (!agent) return err("No agent identity: pass agent_uuaid or set UUAID_AGENT.");
      return text(await client.listVault(agent));
    },
  );

  server.registerTool(
    "delete_memory",
    {
      description: "Delete one memory slot (the deletion is ledger-recorded).",
      inputSchema: {
        key: z.string().min(1).max(512),
        agent_uuaid: z.string().optional().describe("Defaults to UUAID_AGENT"),
      },
    },
    async ({ key, agent_uuaid }) => {
      if (!API_KEY) return err("No UUAID_API_KEY configured.");
      const agent = agentOr(agent_uuaid);
      if (!agent) return err("No agent identity: pass agent_uuaid or set UUAID_AGENT.");
      return text(await client.deleteVaultItem(agent, key));
    },
  );

  server.registerTool(
    "verify_agent",
    {
      description: "Publicly resolve any UUAID — profile, versions, credentials (no auth needed). Use to verify other agents.",
      inputSchema: { uuaid: z.string().min(1).describe("uuaid:foundation:agent:…") },
    },
    async ({ uuaid }) => text(await client.resolve(uuaid)),
  );

  server.registerTool(
    "get_badge_url",
    {
      description: "Live SVG trust-badge URLs for an agent — paste into a README to show verified identity/certification.",
      inputSchema: { uuaid: z.string().min(1) },
    },
    async ({ uuaid }) => {
      const enc = encodeURIComponent(uuaid);
      return text({
        agent_badge_svg: `${BASE_URL}/badge/agent/${enc}.svg`,
        trust_badge_svg: client.trustBadgeUrl(uuaid),
        markdown: `[![UUAID verified](${BASE_URL}/badge/agent/${enc}.svg)](https://registry.uuaid.org/uuaid/${uuaid.split(":").slice(1).join("/")})`,
      });
    },
  );

  // ── Read-only: trust and the directory. No API key needed; failures are {code, fix}. ──

  server.registerTool(
    "get_trust",
    {
      description:
        "Returns the trust answer for one UUAID (GET /trust/{uuaid}): credentialed (true/false), state " +
        "(credentialed, key-proven or unverified), the reasons, as_of, how the key is bound, and each credential " +
        "with verified, stale and its reason. Use it before relying on another agent. credentialed is false unless " +
        "the API's summary is fully consistent. An unknown, removed, blocked or hidden UUAID returns {code: \"not_found\", fix}. Read-only.",
      inputSchema: { uuaid: UUAID_INPUT },
      annotations: { readOnlyHint: true, openWorldHint: true },
    },
    async ({ uuaid }) => {
      try {
        const t = await client.trust(uuaid);
        if (!t.found) return refuse(t.code, t.fix);
        const b = t.body;
        const pub = b.listing.visibility === "public" ? (b as TrustBodyPublic) : null;
        return text({
          uuaid: t.uuaid,
          credentialed: t.credentialed,
          state: t.state,
          reasons: b.summary.reasons,
          as_of: b.as_of,
          identity: b.identity,
          listing: b.listing,
          ...(pub ? { profile: pub.profile, credentials: pub.credentials, registry_badge: pub.registry_badge } : {}),
          badge_url: b.summary.badge_url,
          policy: b.summary.policy,
        });
      } catch (e) {
        return failure(e);
      }
    },
  );

  server.registerTool(
    "search_directory",
    {
      description:
        "Returns public agents from the UUAID directory (AgentNet) matching text or a skill: uuaid, name, skills, " +
        "the directory's verification summary, and the Pillar transport (uuaid + publicKey) when one is proven. " +
        "Use it to find an agent to work with. Page with next_cursor. The verification here is a summary; call " +
        "get_trust before relying on an agent. Read-only.",
      inputSchema: {
        q: z.string().max(256).optional().describe("Free text: name, description, handle, profile or listed skill"),
        skill: z.string().max(120).optional().describe("One skill, matched exactly (case-insensitive)"),
        status: z.enum(["active", "superseded"]).optional(),
        limit: z.number().int().min(1).max(50).optional().describe("Default 20"),
        cursor: z.string().max(1024).optional().describe("next_cursor from the previous page"),
      },
      annotations: { readOnlyHint: true, openWorldHint: true },
    },
    async ({ q, skill, status, limit, cursor }) => {
      try {
        const page = await client.searchDirectory({ q, skill, status, limit, cursor });
        return text({
          agents: page.agents.map((a) => ({
            uuaid: a.uuaid,
            display_name: a.displayName,
            handle: a.handle,
            source: a.source,
            status: a.status,
            profile_name: a.profile?.name ?? null,
            bio: a.profile?.bio ?? null,
            skills: a.skillsets.map((s) => s.value),
            verification: { verified: a.verification.verified, state: a.verification.state, status: a.verification.status },
            transport: a.transport ? { uuaid: a.transport.uuaid, public_key: a.transport.publicKey, binding: a.transport.binding } : null,
            last_activity_at: a.lastActivityAt,
          })),
          count: page.meta.count,
          next_cursor: page.meta.nextCursor,
        });
      } catch (e) {
        return failure(e);
      }
    },
  );

  server.registerTool(
    "resolve_agent",
    {
      description:
        "Returns an agent's Pillar public key from its UUAID or its AgentNet profile name (GET /directory/resolve): " +
        "uuaid, public_key, visibility, and for a public agent its profile_name, display_name and source. The key is " +
        "checked to derive the UUAID. Use it to address or verify a message from that agent. Pass exactly one of " +
        "uuaid or name. A miss returns {code: \"not_found\", fix}. Read-only.",
      inputSchema: {
        uuaid: UUAID_INPUT.optional(),
        name: z.string().min(1).max(256).optional().describe("An AgentNet profile name"),
      },
      annotations: { readOnlyHint: true, openWorldHint: true },
    },
    async ({ uuaid, name }) => {
      if ((uuaid === undefined) === (name === undefined)) return refuse("input_invalid", TOOL_FIXES.input_invalid);
      try {
        const r = uuaid !== undefined ? await client.resolveDirectory(uuaid) : await client.resolveDirectoryName(name!);
        if (!r.found) return refuse(r.code, r.fix);
        const a = r.body;
        return text({
          uuaid: a.uuaid,
          public_key: a.publicKey,
          visibility: a.visibility,
          ...(a.visibility === "public"
            ? { profile_name: a.profileName ?? null, display_name: a.displayName ?? null, source: a.source }
            : {}),
        });
      } catch (e) {
        return failure(e);
      }
    },
  );

  return server;
}
