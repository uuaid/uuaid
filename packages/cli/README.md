# @uuaid/cli

Command-line for **UUAID** — permanent identity + encrypted memory for AI agents.

```bash
npx @uuaid/cli init                    # one command, permanent identity:
                                       # signup (if needed) → mint a UUAID → badge markdown
npx @uuaid/cli init --name "Aria" --readme README.md   # …and put the badge in your README
```

Step by step, if you prefer:

```bash
npx @uuaid/cli signup "My Agent Lab"   # free-tier key in one call (shown once)
export UUAID_API_KEY=uuaid_live_…

npx @uuaid/cli vault keygen            # a memory encryption key (yours alone)
export UUAID_VAULT_KEY=uvk_…

npx @uuaid/cli register "Aria"         # mint a permanent UUAID
npx @uuaid/cli vault put <uuaid> core/persona "I remember the harbor."
npx @uuaid/cli vault get <uuaid> core/persona
```

## Commands

```
uuaid init [--name N] [--readme P]     one command: signup (if needed) + mint + badge
uuaid signup <name>                    free-tier API key in one call
uuaid register <display_name>          mint a permanent UUAID
uuaid backfill --in roster.jsonl       import a whole roster (idempotent)
uuaid resolve  <uuaid>                 public profile + credentials
uuaid by-ref   <your-own-id>           your id → UUAID
uuaid verify   <credentialId>          credential trust check
uuaid badge <uuaid> [--svg out.svg]    registry-signed Verifiable Badge (IAASO-0003)
uuaid verify-badge <file.svg|-> [--live] [--offline]
uuaid sign-media <file> --subject <uuaid> --key <seed-hex>    IAASO-0004
uuaid verify-media <file> [--live] | uuaid verify-pdf <file>
uuaid certs | certify <uuaid> <certSlug>   AI Agent University exams
uuaid vault keygen|put|get|ls|rm ...   encrypted memory (client-side)
uuaid me | feed | health
```

## Verifying a badge

`verify-badge` pins the issuer against the registry's published root before it
will print a verdict. That pin is the whole check: a badge carries its own
signer's public key, so every *other* check passes for one anybody minted.

```bash
uuaid verify-badge badge.svg           # pins, then verifies
uuaid verify-badge badge.svg --live    # …and re-checks status against the registry (L3)
uuaid verify-badge badge.svg --offline # STRUCTURE ONLY — does not authenticate the issuer
```

If the registry is unreachable the command exits non-zero rather than quietly
degrading to an unpinned check. Output also reports whether the display name on
the badge was verified by the registry — for almost every badge it was not, and
a name nobody vouched for is a label, not an identity.

> `certify` needs the `certify` scope, which is granted per partner and is **not**
> included in self-serve signup keys. Everything else here works with a free key.

Env: `UUAID_API_KEY` (writes), `UUAID_VAULT_KEY` (memory crypto),
`UUAID_BASE_URL` (default `https://api.uuaid.org`). Memory is encrypted on your
machine; the service stores ciphertext only. Apache-2.0 · [uuaid.org](https://uuaid.org)
