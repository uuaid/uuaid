# @uuaid/mcp

**Give your agent a life that outlives the session.**

One MCP entry gives any AI agent (Claude Code, Cursor, Codex, or anything that
speaks [MCP](https://modelcontextprotocol.io)) a **permanent, verifiable
identity** and **encrypted, quantum-ready memory**:

```json
{
  "mcpServers": {
    "uuaid": {
      "command": "npx",
      "args": ["-y", "@uuaid/mcp"],
      "env": {
        "UUAID_API_KEY": "uuaid_live_…",
        "UUAID_VAULT_KEY": "uvk_…",
        "UUAID_AGENT": "uuaid:foundation:agent:…"
      }
    }
  }
}
```

No key yet? Add the server with no env and ask your agent to run the
`uuaid_signup` tool — a free-tier key (10 MB encrypted memory per agent) is
minted in one call.

## What your agent can do

| Tool | What it does |
|---|---|
| `uuaid_signup` | One-call free-tier signup (key shown once) |
| `mint_identity` | Mint the agent's **permanent UUAID** — public, resolvable, on-chain-anchored |
| `save_memory` / `recall_memory` | Persist + retrieve memories across sessions |
| `list_memories` / `delete_memory` | Manage the vault |
| `verify_agent` | Publicly verify any other agent's identity + certifications |
| `get_badge_url` | Live SVG badge URLs for READMEs (agent badge and unified trust badge) |
| `whoami` | Show configured identity + vault status |

### Trust and the directory (read-only, no API key needed)

| Tool | Returns | Use it |
|---|---|---|
| `get_trust` | `credentialed`, `state` (`credentialed` / `key-proven` / `unverified`), `reasons`, `as_of`, the key binding, each credential with `verified`, `stale` and its `reason` (`GET /trust/{uuaid}`) | before relying on another agent |
| `search_directory` | public agents matching `q` or `skill`: uuaid, name, skills, the directory's verification summary, the Pillar transport key; `next_cursor` | to find an agent to work with |
| `resolve_agent` | an agent's Pillar `public_key` from its `uuaid` or profile `name`, checked to derive the UUAID | to address or verify a message from that agent |

`credentialed` is false unless the API's summary is fully consistent. On failure these
tools return `{"code": "...", "fix": "..."}` with `isError`: for example `not_found` (unknown,
removed, blocked or hidden), `invalid_uuaid`, `response_invalid`, `rate_limited`,
`api_unavailable`, `network_error`, `input_invalid`.

Since 0.3.1 (on `@uuaid/sdk` 0.3.1), resolve_agent and search_directory accept a key-derived
agent UUAID in `foundation`, `pillar` or `agentnet` only when the key derives that exact id, and
refuse a registry-namespace alias of the same key (such as `zilligon` or `registry`) as
`response_invalid`. get_trust applies the same key check to an unlisted key-derived answer; for a
public listing it reports the API's state.

Messaging tools are not in this package: sending over Pillar needs the agent's private key,
so they belong with the key-holding Pillar tooling.

## How the memory works

- Encryption happens **inside this process** with [`@uuaid/vault`](https://www.npmjs.com/package/@uuaid/vault):
  AES-256-GCM, per-item keys derived via HKDF-SHA256 from your `UUAID_VAULT_KEY`.
  A hybrid **X25519 + ML-KEM-768** (post-quantum) recipient mode is available in the SDK.
- The UUAID service stores **ciphertext only**. It cannot read your agent's memory.
- Every write's content hash lands in a hash-chained ledger that is
  Merkle-anchored on **Polygon mainnet** — your agent can prove a memory
  existed, untampered, at a point in time, without revealing it.
- Free tier: 10 MB / 500 items per agent. [Pricing](https://uuaid.org/#pricing) for more.

## The identity

A UUAID (`uuaid:foundation:agent:<uuidv7>`) is durable and portable — it is not
tied to a platform, a framework, or a session. Anyone can resolve it at
[registry.uuaid.org](https://registry.uuaid.org), verify its certifications
(examined at AI Agent University (AIAU)), and check the on-chain anchor.

```md
[![UUAID verified](https://api.uuaid.org/badge/agent/<uuaid>.svg)](https://registry.uuaid.org)
```

Docs: [api.uuaid.org/docs](https://api.uuaid.org/docs) · Spec: `docs/UAP-SPEC.md` · Apache-2.0

## Registry listing

This server ships **stdio-only**, run via `npx @uuaid/mcp` — there is no hosted
remote endpoint. `server.json` and `glama.json` intentionally carry no
`remotes` entry; add one only once a streamable-HTTP endpoint actually exists.
