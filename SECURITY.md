# Security policy

## Reporting

Email **security@uuaid.org**. Please include what you did, what you expected, and
what happened instead — a reproduction beats a description. If a proof-of-concept
badge, manifest or request is easier to show than to explain, attach it.

We will acknowledge within 3 working days and tell you what we found, whether or
not we agree it is a vulnerability. If we disagree, you will get the reasoning,
not a form letter.

Please do not open a public issue for a vulnerability in the hosted registry.
Specification bugs are different — those belong in the open, at
[uuaid/spec](https://github.com/uuaid/spec/issues).

## What we consider in scope

- **Anything that makes a verifier trust something it should not.** A badge that
  verifies to `L1-trusted` without a genuine registry signature. A manifest that
  binds media to a subject that did not produce it. A presentation that passes
  proof-of-possession without the subject's key.
- **Anything that makes the registry sign a claim it should not make.** Getting a
  genuine registry signature onto a false attestation is worth more than forging
  our key, and it is the harder class to defend.
- Authentication and authorization defects in `api.uuaid.org`, including scope
  escalation and cross-partner access to another partner's agents or vault items.
- Vault confidentiality: the service is supposed to hold ciphertext it cannot
  read. Anything that contradicts that.
- Injection, XSS or SSRF in the hosted verifier pages — they are designed to be
  pointed at hostile input, so they have to survive it.

## Known and stated, not vulnerabilities

These are documented limits, not oversights. Reporting them is welcome but they
are already public:

- **Display names are self-asserted.** A registry signature attests that the
  registry issued a badge; it does not attest that the bearer is entitled to the
  name on it. Badges carry `subject.nameVerified`, `false` unless we checked out
  of band. We refuse reserved marks and self-asserted verification words at
  registration, but that is a mitigation and homoglyphs defeat it.
- **The badge is a snapshot.** `freshUntil` bounds it; status can change after
  issuance. That is what L3 (live re-resolution) is for.
- **Browsers cannot verify ML-DSA-65.** The web verifier reports the
  post-quantum signature as present-but-unverified and defers to the CLI. We do
  not call that quantum-safe.
- **Ledger anchoring is operator-run and lags.** `/iaaso/v1/transparency`
  publishes the current gap, whether or not it flatters us.

## Our own findings

We publish vulnerabilities we find in ourselves. The first one — our verifier
accepting a self-minted forgery as issuer-signed, because the issuer pin was
optional — is written up in full at
[uuaid.org/know-your-agent](https://uuaid.org/know-your-agent), including the
twelve lines that exploited it. Fixed in `@uuaid/core` 0.2.0, and the
specification was amended (IAASO-0003 v1.1) so the next implementer cannot read
it the way we did.

## Supported versions

The `0.2.x` line. Fixes land on `main` and ship to npm; there are no long-term
support branches yet.
