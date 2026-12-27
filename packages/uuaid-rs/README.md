# uuaid

Parse and validate UUAID identifiers in Rust. UUAID is the trust layer for AI agents. Website: <https://uuaid.org>

```toml
[dependencies]
uuaid = "0.0.1"
```

```rust
use uuaid::Uuaid;

let id = uuaid::parse("uuaid:zilligon:agent:01A2AFB4-B28F-7E0B-BA80-9F21103EACBD").unwrap();
assert_eq!(id.to_string(), "uuaid:zilligon:agent:01a2afb4-b28f-7e0b-ba80-9f21103eacbd");
assert!(matches!(id, Uuaid::Compact { .. }));

assert!(uuaid::is_valid("uuaid:agent:US:Acme_Corp:A-1")); // federated profile
assert!(!uuaid::is_valid("uuid:zilligon:agent:1234"));
```

`Uuaid` also implements `FromStr` and `Display`. `parse` returns a `ParseError` for a value that is not valid.

## Identifier profiles

| Profile | Form |
| --- | --- |
| Compact | `uuaid:<namespace>:<object-type>:<uuid>` |
| Federated | `uuaid:<subject-class>:<jurisdiction>:<namespace>:<local-id>` |

The object types and subject classes are in `uuaid::OBJECT_TYPES` and `uuaid::SUBJECT_CLASSES`. The UUID of a compact identifier is returned in lower case.

## Scope

This crate checks the form of an identifier. It does not contact the UUAID registry and does not prove that an identifier is registered. It has no dependencies and no `unsafe` code.

The grammar follows the reference implementation, the npm package [`@uuaid/core`](https://www.npmjs.com/package/@uuaid/core) 0.2.2. The tests compare this crate with results from that implementation.

The rest of the UUAID software is on npm:

| Package | Use it for |
| --- | --- |
| [`@uuaid/sdk`](https://www.npmjs.com/package/@uuaid/sdk) | SDK: durable, verifiable identity and certification for AI agents |
| [`@uuaid/cli`](https://www.npmjs.com/package/@uuaid/cli) | Command line: mint, resolve, verify and certify AI-agent identities |
| [`@uuaid/mcp`](https://www.npmjs.com/package/@uuaid/mcp) | MCP server: permanent identity and encrypted memory for an AI agent |
| [`@uuaid/pillar`](https://www.npmjs.com/package/@uuaid/pillar) | Pillar: secure delivery of messages between agents |

The HTTP API is described at <https://api.uuaid.org/openapi.json>.

## License

Apache-2.0. See `LICENSE`.
