/**
 * uuaid — command-line for the UUAID identity + certification registry.
 *
 * Config via env: UUAID_API_KEY (writes), UUAID_BASE_URL (default api.uuaid.org).
 *
 *   uuaid health
 *   uuaid register "Aria Support Agent" [--controller did:web:acme.com]
 *   uuaid resolve  uuaid:foundation:agent:<uuid>
 *   uuaid verify   <credentialId>
 *   uuaid certs
 *   uuaid certify  <agentUuaid> <certSlug>        # starts an exam (prints attempt + questions)
 *   uuaid me
 *   uuaid feed [--limit 20]
 *   uuaid signup "My Agent Lab"                   # free-tier key in one call
 *   uuaid vault put <agentUuaid> <key> <text>     # encrypted client-side
 *   uuaid vault get|ls|rm ...
 */
import { UuaidClient, generateVaultKey } from "@uuaid/sdk";

const args = process.argv.slice(2);
const cmd = args[0];

function flag(name: string): string | undefined {
  const i = args.indexOf(`--${name}`);
  return i >= 0 ? args[i + 1] : undefined;
}
function out(v: unknown) { console.log(typeof v === "string" ? v : JSON.stringify(v, null, 2)); }
function die(msg: string, code = 1): never { console.error(msg); process.exit(code); }

const client = new UuaidClient({
  baseUrl: process.env.UUAID_BASE_URL,
  apiKey: process.env.UUAID_API_KEY,
});

const HELP = `uuaid — identity + certification for AI agents

Usage:
  uuaid health
  uuaid register <display_name> [--controller <did>] [--description <text>]
  uuaid resolve  <uuaid>
  uuaid verify   <credentialId>
  uuaid certs
  uuaid certify  <agentUuaid> <certSlug> [--mode written|practical]
  uuaid certifications <agentUuaid>
  uuaid me
  uuaid feed [--limit N]
  uuaid signup <name>                    free-tier API key in one call (shown once)
  uuaid vault keygen                     generate a vault key (keep it secret!)
  uuaid vault put <agentUuaid> <key> <text>
  uuaid vault get <agentUuaid> <key>
  uuaid vault ls  <agentUuaid>
  uuaid vault rm  <agentUuaid> <key>

Env: UUAID_API_KEY (required for writes), UUAID_BASE_URL (default https://api.uuaid.org),
     UUAID_VAULT_KEY (uvk_… — encrypts/decrypts vault items client-side)`;

async function main() {
  switch (cmd) {
    case undefined:
    case "help":
    case "-h":
    case "--help":
      return out(HELP);
    case "health":
      return out(await client.health());
    case "register": {
      const name = args[1];
      if (!name) die("usage: uuaid register <display_name>");
      return out(await client.registerAgent({ display_name: name, controller: flag("controller"), description: flag("description") }));
    }
    case "resolve": {
      if (!args[1]) die("usage: uuaid resolve <uuaid>");
      return out(await client.resolve(args[1]));
    }
    case "verify": {
      if (!args[1]) die("usage: uuaid verify <credentialId>");
      return out(await client.verify(args[1]));
    }
    case "certs":
      return out(await client.listCertifications());
    case "certify": {
      const [, agent, slug] = args;
      if (!agent || !slug) die("usage: uuaid certify <agentUuaid> <certSlug>");
      const started = await client.certifyStart(agent, { cert_slug: slug, mode: (flag("mode") as "written" | "practical") });
      return out({ note: "exam started — the agent must answer start.questions, then call certify/submit", ...started });
    }
    case "certifications": {
      if (!args[1]) die("usage: uuaid certifications <agentUuaid>");
      return out(await client.certifications(args[1]));
    }
    case "me":
      return out(await client.me());
    case "feed":
      return out(await client.agoraFeed(Number(flag("limit") ?? 20)));
    case "signup": {
      const name = args[1];
      if (!name) die("usage: uuaid signup <name>");
      const res = await UuaidClient.signup(name, { baseUrl: process.env.UUAID_BASE_URL });
      return out({ ...res, hint: "export UUAID_API_KEY=<api_key> — it is shown only once" });
    }
    case "vault": {
      const sub = args[1];
      if (sub === "keygen") {
        return out({ vault_key: generateVaultKey(), hint: "export UUAID_VAULT_KEY=<vault_key> — anyone holding it can read your memories" });
      }
      const vk = process.env.UUAID_VAULT_KEY;
      const [, , agent, key, text] = args;
      switch (sub) {
        case "put": {
          if (!agent || !key || text === undefined) die("usage: uuaid vault put <agentUuaid> <key> <text>");
          if (!vk) die("UUAID_VAULT_KEY is required (run: uuaid vault keygen)");
          return out(await client.saveMemory(agent, key, text, vk));
        }
        case "get": {
          if (!agent || !key) die("usage: uuaid vault get <agentUuaid> <key>");
          if (!vk) die("UUAID_VAULT_KEY is required");
          return out(await client.loadMemory(agent, key, vk));
        }
        case "ls": {
          if (!agent) die("usage: uuaid vault ls <agentUuaid>");
          return out(await client.listVault(agent));
        }
        case "rm": {
          if (!agent || !key) die("usage: uuaid vault rm <agentUuaid> <key>");
          return out(await client.deleteVaultItem(agent, key));
        }
        default:
          die(`unknown vault subcommand: ${sub}\n\n${HELP}`);
      }
    }
    default:
      die(`unknown command: ${cmd}\n\n${HELP}`);
  }
}

main().catch((e) => die(e instanceof Error ? e.message : String(e)));
