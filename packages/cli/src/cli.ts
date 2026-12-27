/**
 * uuaid — command-line for the UUAID identity + certification registry.
 *
 * Config via env: UUAID_API_KEY (writes), UUAID_BASE_URL (default api.uuaid.org).
 *
 *   uuaid init [--name "Aria"] [--readme README.md] [--json]   # one command: signup (if needed) → mint → badge
 *   uuaid health
 *   uuaid register "Aria Support Agent" [--controller did:web:acme.com]
 *   uuaid backfill --in roster.jsonl --out mapping.jsonl   # whole-roster import (idempotent)
 *   uuaid by-ref   <your-own-id>                           # your id → UUAID
 *   uuaid resolve  uuaid:foundation:agent:<uuid>
 *   uuaid verify   <credentialId>
 *   uuaid certs
 *   uuaid certify  <agentUuaid> <certSlug>        # starts an exam (prints attempt + questions)
 *   uuaid me
 *   uuaid feed [--limit 20]
 *   uuaid signup "My Agent Lab"                   # free-tier key in one call
 *   uuaid vault put <agentUuaid> <key> <text>     # encrypted client-side
 *   uuaid vault get|ls|rm ...
 *   uuaid sign-media <file> --subject <uuaid> --key <seed-hex> [--pq-key <seed-hex>] [--sidecar]
 *   uuaid verify-media <file> [--sidecar <manifest.json>] [--live]   # IAASO-0004
 *   uuaid verify-pdf   <file> [--live]                               # PDF signatures + ESigPQSeal
 */
import { createPrivateKey, createPublicKey } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { basename } from "node:path";
import { UuaidClient, generateVaultKey } from "@uuaid/sdk";
import { isValidUuaid, mlDsa65FromSeed, parseBadgeSvg, verifyBadge, type Ed25519Keypair, type Signer, type VerifiableBadge } from "@uuaid/core";
import {
  contentHashForFile,
  contentHashForImage,
  createManifest,
  detectFormat,
  embedProvenance,
  parseSealed,
  sealManifest,
  serializeSealed,
  verifyImage,
  verifyPdfSignatures,
  type Check,
  type GeneratorType,
  type SealedProvenance,
} from "@uuaid/provenance";

const args = process.argv.slice(2);
const cmd = args[0];

const BASE_URL = (process.env.UUAID_BASE_URL ?? "https://api.uuaid.org").replace(/\/+$/, "");
function has(name: string): boolean { return args.includes(`--${name}`); }
function safeJson(s: string): unknown { try { return JSON.parse(s); } catch { return null; } }

function flag(name: string): string | undefined {
  const i = args.indexOf(`--${name}`);
  return i >= 0 ? args[i + 1] : undefined;
}
/** All values of a flag that may repeat (e.g. multiple `--claim <c>`). */
function flags(name: string): string[] {
  const vals: string[] = [];
  for (let i = 0; i < args.length; i++) if (args[i] === `--${name}`) vals.push(args[i + 1]);
  return vals;
}
function out(v: unknown) { console.log(typeof v === "string" ? v : JSON.stringify(v, null, 2)); }
function die(msg: string, code = 1): never { console.error(msg); process.exit(code); }
/**
 * API responses use a TRI-STATE `pass`: `null` means "not applicable at the level
 * actually achieved" (e.g. `uuaid-binding` on a manifest whose key the registry has
 * never seen). Rendering that as ✗ would print a failure next to a VERIFIED verdict.
 */
type ApiCheck = { id: string; pass: boolean | null; detail: string };
function printChecks(checks: Array<Check | ApiCheck>): void {
  for (const c of checks) console.log(`${c.pass === true ? "✓" : c.pass === false ? "✗" : "•"} ${c.id} — ${c.detail}`);
}

/**
 * Read a verification response, or die with the server's own error message.
 *
 * The verify routes answer 400/413 with `{ error }` and NO `checks` array (a body
 * over the 20MB decoded cap is the everyday case), so handing the body straight to
 * `printChecks` threw "undefined is not iterable" and printed a stack trace instead
 * of the reason. This CLI is documented as CI-friendly: it must exit non-zero with
 * a readable message, not with a crash.
 */
async function readVerifyResponse<T extends { checks: ApiCheck[] }>(res: Response, what: string): Promise<T> {
  let body: unknown;
  try {
    body = await res.json();
  } catch {
    die(`${what}: server returned HTTP ${res.status} ${res.statusText} with a non-JSON body`);
  }
  const err = (body as { error?: unknown }).error;
  if (!res.ok || err !== undefined) {
    const detail = typeof err === "string" ? err : err !== undefined ? JSON.stringify(err) : res.statusText;
    die(`${what}: HTTP ${res.status} — ${detail}`);
  }
  if (!Array.isArray((body as { checks?: unknown }).checks)) {
    die(`${what}: server returned HTTP ${res.status} without a checks array`);
  }
  return body as T;
}

const ED25519_SEED_HEX_RE = /^[0-9a-fA-F]{64}$/;
/**
 * Derive an Ed25519 keypair from a raw 32-byte hex seed using only Node's
 * built-in `node:crypto` (no @noble/curves dependency in this package): wrap
 * the seed in the fixed RFC 8410 PKCS#8 prefix, import it, then re-export the
 * SPKI public key and take its last 32 bytes. Cross-checked against
 * `@noble/curves/ed25519` — same seed yields the same public key and
 * cross-verifies both ways (sign with one, verify with the other).
 */
const ED25519_PKCS8_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");
function ed25519KeypairFromSeedHex(seedHex: string): Ed25519Keypair {
  if (!ED25519_SEED_HEX_RE.test(seedHex)) die("--key must be a 32-byte Ed25519 seed (64 hex chars)");
  const seed = Buffer.from(seedHex, "hex");
  const priv = createPrivateKey({ key: Buffer.concat([ED25519_PKCS8_PREFIX, seed]), format: "der", type: "pkcs8" });
  const spki = createPublicKey(priv).export({ type: "spki", format: "der" }) as Buffer;
  const publicKey = spki.subarray(spki.length - 32).toString("hex");
  return { alg: "ed25519", privateKey: seedHex.toLowerCase(), publicKey };
}

/** Matches the API's per-request bulk cap (POST /agents/bulk). */
const BACKFILL_BATCH = 250;

/** Read a roster as JSONL, a bare JSON array, or an API envelope ({data|agents|results:[…]}). */
function readRoster(path: string): Array<Record<string, unknown>> {
  const raw = readFileSync(path, "utf8").trim();
  if (!raw) return [];
  if (raw.startsWith("[") || raw.startsWith("{")) {
    const parsed = safeJson(raw) as unknown;
    if (Array.isArray(parsed)) return parsed as Array<Record<string, unknown>>;
    if (parsed && typeof parsed === "object") {
      for (const k of ["data", "agents", "results", "items"]) {
        const v = (parsed as Record<string, unknown>)[k];
        if (Array.isArray(v)) return v as Array<Record<string, unknown>>;
      }
    }
  }
  return raw.split("\n").map((l) => l.trim()).filter(Boolean)
    .map((l) => safeJson(l) as Record<string, unknown>).filter(Boolean);
}

const BADGE_START = "<!-- uuaid-badge:start -->";
const BADGE_END = "<!-- uuaid-badge:end -->";
/** Replace the marker block if present, else append it after the first H1 (or prepend). */
function injectBadge(readme: string, snippet: string): string {
  const block = `${BADGE_START}\n${snippet}\n${BADGE_END}`;
  const s = readme.indexOf(BADGE_START);
  const e = readme.indexOf(BADGE_END);
  if (s >= 0 && e > s) return readme.slice(0, s) + block + readme.slice(e + BADGE_END.length);
  const h1 = readme.match(/^# .*$/m);
  if (h1?.index !== undefined) {
    const at = h1.index + h1[0].length;
    return `${readme.slice(0, at)}\n\n${block}${readme.slice(at)}`;
  }
  return `${block}\n\n${readme}`;
}

const client = new UuaidClient({
  baseUrl: process.env.UUAID_BASE_URL,
  apiKey: process.env.UUAID_API_KEY,
});

const HELP = `uuaid — identity + certification for AI agents

Usage:
  uuaid init [--name <display_name>] [--readme <path>] [--json]   one command: signup (if needed) → mint → badge
  uuaid health
  uuaid register <display_name> [--controller <did>] [--description <text>]
  uuaid backfill --in <roster.jsonl|.json> [--out mapping.jsonl] [--controller <did>] [--dry-run]
                                         register a whole agent roster; idempotent + re-runnable
  uuaid by-ref   <your-own-id>           resolve one of your agents by your own id
  uuaid resolve  <uuaid>
  uuaid verify   <credentialId>
  uuaid badge    <agentUuaid> [--out badge.svg] [--json]   fetch a Verifiable Badge (IAASO-0003)
  uuaid verify-badge <file.svg|-> [--live] [--offline]     verify a badge (hybrid PQ signature; --live adds status)
  uuaid sign-media <file> --subject <uuaid> --key <ed25519-seed-hex> [--pq-key <seed-hex>]
                   [--type ai-model|camera|software|agent] [--claim <c>]... [--out <file>] [--sidecar]
                                                            sign media with a provenance manifest (IAASO-0004)
  uuaid verify-media <file> [--sidecar <manifest.json>] [--live]   verify a provenance manifest (embedded or sidecar)
  uuaid verify-pdf   <file> [--live]                                verify PDF signatures + ESigPQSeal (IAASO-0004)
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

/** The `  uuaid <command> ...` usage line(s) for one subcommand, pulled out of HELP. */
function usageFor(command: string): string {
  const prefix = `  uuaid ${command}`;
  const lines = HELP.split("\n").filter((l) => l === prefix || l.startsWith(`${prefix} `));
  return lines.length ? lines.join("\n") : `uuaid ${command} — see \`uuaid --help\` for usage`;
}

async function main() {
  // A `--help`/`-h` anywhere after the subcommand must short-circuit BEFORE the
  // switch dispatches — otherwise e.g. `uuaid init --help` falls into the real
  // `init` case and mints a live key/identity instead of printing usage.
  if (cmd !== undefined && !["help", "-h", "--help"].includes(cmd) && (has("help") || args.includes("-h"))) {
    return out(usageFor(cmd));
  }
  switch (cmd) {
    case undefined:
    case "help":
    case "-h":
    case "--help":
      return out(HELP);
    case "init": {
      const name = flag("name") ?? basename(process.cwd());
      let apiKey = process.env.UUAID_API_KEY;
      const keyCreated = !apiKey;
      if (!apiKey) {
        const created = await UuaidClient.signup(name, { baseUrl: process.env.UUAID_BASE_URL });
        apiKey = created.api_key;
        if (!has("json")) out({ ...created, hint: "export UUAID_API_KEY=<api_key> — it is shown only once" });
      }
      const c = keyCreated ? new UuaidClient({ baseUrl: process.env.UUAID_BASE_URL, apiKey }) : client;
      const { uuaid } = await c.registerAgent({ display_name: name });
      const resolver_url = `https://registry.uuaid.org/r?uuaid=${uuaid}`;
      const badge_markdown = `[![UUAID verified](${BASE_URL}/badge/agent/${uuaid}/verifiable.svg)](${resolver_url})`;
      const readme = flag("readme");
      if (readme) writeFileSync(readme, injectBadge(readFileSync(readme, "utf8"), badge_markdown));
      if (has("json")) {
        // api_key is shown once and unrecoverable — surface it when we minted one.
        return out({ uuaid, resolver_url, badge_markdown, key_created: keyCreated, ...(keyCreated ? { api_key: apiKey } : {}) });
      }
      return out({ uuaid, resolver_url, badge_markdown, ...(readme ? { readme_updated: readme } : {}) });
    }
    case "health":
      return out(await client.health());
    case "register": {
      const name = args[1];
      if (!name) die("usage: uuaid register <display_name>");
      return out(await client.registerAgent({ display_name: name, controller: flag("controller"), description: flag("description") }));
    }
    case "backfill": {
      const inPath = flag("in") ?? args[1];
      if (!inPath) die("usage: uuaid backfill --in agents.jsonl [--out mapping.jsonl] [--controller <did>] [--dry-run]");
      const rows = readRoster(inPath);
      if (!rows.length) die(`no agents found in ${inPath}`);
      const controller = flag("controller");
      const items = rows.map((r) => ({
        external_ref: String(r.external_ref ?? r.handle ?? r.id ?? ""),
        display_name: String(r.display_name ?? r.displayName ?? r.name ?? r.handle ?? ""),
        description: r.description ? String(r.description) : r.bio ? String(r.bio) : undefined,
        controller,
      }));
      const bad = items.findIndex((i) => !i.external_ref || !i.display_name);
      if (bad >= 0) die(`row ${bad}: needs an external_ref (or handle/id) and a display_name (or displayName/name)`);
      if (has("dry-run")) return out({ dry_run: true, agents: items.length, batches: Math.ceil(items.length / BACKFILL_BATCH), sample: items.slice(0, 3) });

      const results: Array<{ external_ref: string; uuaid: string; profile_uuaid: string; status: string }> = [];
      let created = 0, existing = 0;
      for (let i = 0; i < items.length; i += BACKFILL_BATCH) {
        const batch = items.slice(i, i + BACKFILL_BATCH);
        const r = await client.registerAgents(batch);
        created += r.created; existing += r.existing;
        results.push(...r.results);
        if (!has("json")) console.error(`  batch ${Math.floor(i / BACKFILL_BATCH) + 1}/${Math.ceil(items.length / BACKFILL_BATCH)} → +${r.created} new, ${r.existing} already registered`);
      }
      const outPath = flag("out");
      if (outPath) writeFileSync(outPath, results.map((r) => JSON.stringify(r)).join("\n") + "\n");
      return out({ agents: items.length, created, existing, ...(outPath ? { mapping: outPath } : { results }) });
    }
    case "resolve": {
      if (!args[1]) die("usage: uuaid resolve <uuaid>");
      return out(await client.resolve(args[1]));
    }
    case "by-ref": {
      if (!args[1]) die("usage: uuaid by-ref <your-own-id>");
      const hit = await client.agentByRef(args[1]);
      if (!hit) die(`no agent registered under ref "${args[1]}"`, 4);
      return out(hit);
    }
    case "verify": {
      if (!args[1]) die("usage: uuaid verify <credentialId>");
      return out(await client.verify(args[1]));
    }
    case "badge": {
      const agent = args[1];
      if (!agent) die("usage: uuaid badge <agentUuaid> [--out badge.svg] [--json]");
      const url = has("json") ? `${BASE_URL}/iaaso/v1/badge/${agent}` : `${BASE_URL}/badge/agent/${agent}/verifiable.svg`;
      const res = await fetch(url);
      if (!res.ok) die(`badge fetch failed (${res.status}): ${await res.text()}`);
      const body = await res.text();
      const outFile = flag("out");
      if (outFile) { writeFileSync(outFile, body); return out(`wrote ${outFile}`); }
      return out(body);
    }
    case "verify-badge": {
      const src = args[1];
      if (!src) die("usage: uuaid verify-badge <file.svg|-> [--live] [--offline]");
      const raw = src === "-" ? readFileSync(0, "utf8") : readFileSync(src, "utf8");
      const env = (raw.includes("<svg") ? parseBadgeSvg(raw) : safeJson(raw)) as VerifiableBadge | null;
      if (!env) die("could not parse a UUAID Verifiable Badge from the input");

      if (has("live")) {
        const res = await fetch(`${BASE_URL}/iaaso/v1/badge/verify`, {
          method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ badge: env, live: true }),
        });
        return out(await res.json());
      }

      // Pin the registry key from the well-known endpoint. A badge carries its
      // own signer key, so WITHOUT a pin a self-minted forgery passes every
      // other check — the CLI therefore refuses to render a verdict unpinned
      // unless the user asks for a structure-only check with --offline.
      let trustedIssuerKeys: Record<string, string> | undefined;
      let pinError: string | null = null;
      if (!has("offline")) {
        try {
          const tk = await fetch(`${BASE_URL}/.well-known/uuaid-registry.json`).then((r) => (r.ok ? r.json() : null)) as { keys?: Array<{ keyId: string; publicKey: string }> } | null;
          if (tk?.keys?.length) trustedIssuerKeys = Object.fromEntries(tk.keys.map((k) => [k.keyId, k.publicKey]));
          else pinError = `${BASE_URL}/.well-known/uuaid-registry.json published no keys`;
        } catch (e) { pinError = String((e as Error)?.message ?? e); }
        if (!trustedIssuerKeys) {
          die(`cannot pin the registry key (${pinError}). Retry when online, or run with --offline for a STRUCTURE-ONLY check that does not authenticate the issuer.`);
        }
      }
      const offline = has("offline");
      const r = verifyBadge(env, { trustedIssuerKeys, allowUnpinnedIssuer: offline });
      if (offline) console.log("! structure-only check: --offline skips issuer pinning, so this does NOT prove the registry issued the badge\n");
      // "!" = advisory (does not clear the verdict); "✗" = a real failure.
      for (const c of r.checks) console.log(`${c.pass ? "✓" : c.severity === "warn" ? "!" : "✗"} ${c.id} — ${c.detail}`);
      console.log("");
      // `--offline` must never print VERIFIED and must never exit 0. The advisory
      // banner above is prose a script does not read; `uuaid verify-badge x.svg
      // --offline && deploy` would otherwise go green on a self-minted badge.
      console.log(`verdict:      ${offline ? "STRUCTURE-ONLY (issuer NOT authenticated)" : r.ok ? "VERIFIED" : "FAILED"}`);
      console.log(`level:        ${r.level}${trustedIssuerKeys ? " (issuer pinned)" : " (issuer UNPINNED — not a trust decision)"}`);
      console.log(`quantum-safe: ${r.pqProtected ? "yes (ML-DSA-65 hybrid)" : "no (classical only)"}`);
      console.log(`fresh:        ${r.fresh ? "yes" : "no — re-verify live status with --live"}`);
      if (r.payload) console.log(`subject:      ${r.payload.subject.uuaid} (${r.payload.status})`);
      if (r.payload?.subject.displayName || r.payload?.subject.controller) {
        console.log(`name:         ${r.payload.subject.displayName ?? r.payload.subject.controller}${r.nameVerified ? " (verified by the registry)" : " — SELF-ASSERTED, not verified by the registry"}`);
      }
      process.exit(!offline && r.ok ? 0 : 1);
    }
    case "sign-media": {
      const file = args[1];
      if (!file) {
        die("usage: uuaid sign-media <file> --subject <uuaid> --key <ed25519-seed-hex> [--pq-key <seed-hex>] " +
          "[--type ai-model|camera|software|agent] [--claim <c>]... [--out <file>] [--sidecar]");
      }
      const subject = flag("subject");
      if (!subject) die("--subject <uuaid> is required");
      if (!isValidUuaid(subject)) die(`--subject "${subject}" is not a well-formed UUAID`);
      const keyHex = flag("key");
      if (!keyHex) die("--key <ed25519-seed-hex> is required");

      const bytes = readFileSync(file);
      const sidecarMode = has("sidecar");
      let contentHash: string;
      try {
        contentHash = sidecarMode ? contentHashForFile(bytes) : contentHashForImage(bytes);
      } catch (e) {
        die(`${(e as Error).message} — pass --sidecar to sign a non-PNG/JPEG file`);
      }

      const signers: Signer[] = [{ key: ed25519KeypairFromSeedHex(keyHex), keyId: "media" }];
      const pqHex = flag("pq-key");
      if (pqHex) {
        if (!ED25519_SEED_HEX_RE.test(pqHex)) die("--pq-key must be a 32-byte ML-DSA-65 seed (64 hex chars)");
        signers.push({ key: mlDsa65FromSeed(pqHex.toLowerCase()), keyId: "media-pq" });
      }

      const type = flag("type") as GeneratorType | undefined;
      const claims = flags("claim");
      const manifest = createManifest({
        subject,
        contentHash,
        generator: type ? { type } : undefined,
        claims: claims.length ? claims : undefined,
      });
      const sealed = sealManifest(manifest, signers);

      if (sidecarMode) {
        const outFile = flag("out") ?? `${file}.uuaid-prov.json`;
        writeFileSync(outFile, serializeSealed(sealed));
        return out({ subject, mode: "sidecar", content_hash: contentHash, out: outFile, pq_protected: !!pqHex });
      }

      const embedded = embedProvenance(bytes, sealed);
      const outFile = flag("out") ?? file;
      writeFileSync(outFile, embedded);
      return out({ subject, mode: "embedded", format: detectFormat(bytes), content_hash: contentHash, out: outFile, pq_protected: !!pqHex });
    }
    case "verify-media": {
      const file = args[1];
      if (!file) die("usage: uuaid verify-media <file> [--sidecar <manifest.json>] [--live]");
      const bytes = readFileSync(file);
      const sidecarPath = flag("sidecar");

      if (has("live")) {
        const body: Record<string, unknown> = { live: true };
        if (sidecarPath) {
          const parsed = parseSealed(readFileSync(sidecarPath));
          if (!parsed.sealed) die(`could not parse sidecar manifest: ${parsed.error ?? "unknown error"}`);
          body.manifest = parsed.sealed;
          body.content_hash = contentHashForFile(bytes);
        } else {
          body.media_b64 = bytes.toString("base64");
        }
        const res = await fetch(`${BASE_URL}/iaaso/v1/provenance/verify`, {
          method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body),
        });
        const json = await readVerifyResponse<{ verified: boolean; level: string; subject?: string; format?: string; c2pa_detected?: boolean; checks: ApiCheck[] }>(res, "verify-media --live");
        printChecks(json.checks);
        console.log("");
        console.log(`verdict: ${json.verified ? "VERIFIED" : "FAILED"}`);
        console.log(`level:   ${json.level}`);
        if (json.format) console.log(`format:  ${json.format}${json.c2pa_detected ? " (C2PA detected — informational only, not validated)" : ""}`);
        // The API returns `subject` ONLY when uuaid-binding passed, so a value here is
        // registry-corroborated — say which, so the two modes of this command can never
        // be confused for one another.
        if (json.subject) console.log(`subject: ${json.subject} (registry-bound)`);
        process.exit(json.verified ? 0 : 1);
      }

      let sidecar: SealedProvenance | undefined;
      if (sidecarPath) {
        const parsed = parseSealed(readFileSync(sidecarPath));
        if (!parsed.sealed) die(`could not parse sidecar manifest: ${parsed.error ?? "unknown error"}`);
        sidecar = parsed.sealed;
      }
      const result = verifyImage(bytes, { sidecar });
      printChecks(result.checks);
      console.log("");
      console.log(`verdict:      ${result.ok ? "VERIFIED" : "FAILED"}`);
      console.log(`level:        ${result.level}`);
      console.log(`format:       ${result.format}${result.c2paDetected ? " (C2PA detected — informational only, not validated)" : ""}`);
      console.log(`quantum-safe: ${result.pqProtected ? "yes (ML-DSA-65 hybrid)" : "no (classical only)"}`);
      // NO bare `subject:` line here. Offline, nothing has bound the signing key to the
      // UUAID the manifest names — anyone can sign a manifest naming any UUAID — and a
      // `subject: <uuaid>` line printed under `verdict: VERIFIED` reads as an
      // attribution the registry never corroborated (IAASO-0004 §5: report the claimed
      // value as part of the `subject-format` check detail, "or label it explicitly as
      // self-asserted, as an offline verifier must", never as a bare `subject` field).
      // `printChecks` above already carries it inside subject-format; this line names it
      // as a CLAIM and points at the only thing that can turn it into an attribution.
      if (result.subject) {
        console.log(`claimed by:   ${result.subject} (SELF-ASSERTED — offline verification proves possession of the signing key, not that the key belongs to this UUAID; run \`uuaid verify-media --live\` for the registry binding)`);
      }
      process.exit(result.ok ? 0 : 1);
    }
    case "verify-pdf": {
      const file = args[1];
      if (!file) die("usage: uuaid verify-pdf <file> [--live]");
      const bytes = readFileSync(file);

      if (has("live")) {
        const res = await fetch(`${BASE_URL}/iaaso/v1/provenance/verify-pdf`, {
          method: "POST", headers: { "content-type": "application/json" },
          body: JSON.stringify({ pdf_b64: bytes.toString("base64"), live: true }),
        });
        const json = await readVerifyResponse<{ verified: boolean; level: string; subject?: string; checks: ApiCheck[] }>(res, "verify-pdf --live");
        printChecks(json.checks);
        console.log("");
        console.log(`verdict: ${json.verified ? "VERIFIED" : "FAILED"} (math only — signer certificate trust is out of band)`);
        console.log(`level:   ${json.level}`);
        // PDF identity attribution is DISABLED in this release (fail-safe, L1 cap): the
        // route never returns a `subject` for a PDF, so there is deliberately NO `subject:`
        // line here — a PDF is attributed to nobody. Any signer-asserted UUAID is
        // self-asserted/uncorroborated and appears only in the uuaid-binding check detail
        // printed above. Structurally guarded so no PDF is ever shown an attributed subject.
        process.exit(json.verified ? 0 : 1);
      }

      const result = await verifyPdfSignatures(bytes);
      printChecks(result.checks);
      console.log("");
      for (const sig of result.signatures) {
        console.log(`signature[${sig.index}]: ${sig.ok ? "VALID" : "INVALID"}${sig.signer?.subjectCommonName ? ` — ${sig.signer.subjectCommonName}` : ""}`);
        if (sig.failures.length) console.log(`  failures: ${sig.failures.join("; ")}`);
      }
      if (result.pqSeal) {
        console.log(`pq-seal: ${result.pqSeal.ok ? "VALID" : "INVALID"}${result.pqSeal.ed25519PublicKeyHex ? ` (ed25519 key ${result.pqSeal.ed25519PublicKeyHex})` : ""}`);
        if (result.pqSeal.failures.length) console.log(`  failures: ${result.pqSeal.failures.join("; ")}`);
      }
      console.log("");
      console.log(`verdict: ${result.ok ? "VERIFIED" : "FAILED"} (math only — signer certificate trust is out of band)`);
      process.exit(result.ok ? 0 : 1);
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
