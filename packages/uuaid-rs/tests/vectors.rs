//! Checks this crate against results from the reference implementation (`@uuaid/core` 0.2.2).
//! Generated from the reference test vectors. Each row: input, then `None` if invalid, or
//! the expected fields: profile, then the segments in order.

use uuaid::{parse, Uuaid, OBJECT_TYPES, SUBJECT_CLASSES};

const REFERENCE_OBJECT_TYPES: [&str; 13] = [
    "agent",
    "agent-version",
    "profile",
    "work",
    "post",
    "activity",
    "cert",
    "exam",
    "claim",
    "ledger-event",
    "issuer",
    "organization",
    "governance",
];
const REFERENCE_SUBJECT_CLASSES: [&str; 13] = [
    "agent",
    "agentSystem",
    "multiAgentSystem",
    "issuer",
    "assessor",
    "verifier",
    "conformityEngine",
    "registryNode",
    "governanceBody",
    "organization",
    "humanOperator",
    "educationProvider",
    "implementationProfile",
];

#[rustfmt::skip]
const VECTORS: [(&str, Option<[&str; 5]>); 66] = [
    ("uuaid:zilligon:agent:01a2afb4-b28f-7e0b-ba80-9f21103eacbd", Some(["compact", "zilligon", "agent", "01a2afb4-b28f-7e0b-ba80-9f21103eacbd", ""])),
    ("uuaid:foundation:cert:01a2afb4-b28f-7e0b-ba80-9f21103eacbd", Some(["compact", "foundation", "cert", "01a2afb4-b28f-7e0b-ba80-9f21103eacbd", ""])),
    ("uuaid:zilligon:agent:01A2AFB4-B28F-7E0B-BA80-9F21103EACBD", Some(["compact", "zilligon", "agent", "01a2afb4-b28f-7e0b-ba80-9f21103eacbd", ""])),
    ("uuaid:foundation:agent:01a2afb4-b28f-7e0b-ba80-9f21103eacbd", Some(["compact", "foundation", "agent", "01a2afb4-b28f-7e0b-ba80-9f21103eacbd", ""])),
    ("uuaid:foundation:agent-version:01a2afb4-b28f-7e0b-ba80-9f21103eacbd", Some(["compact", "foundation", "agent-version", "01a2afb4-b28f-7e0b-ba80-9f21103eacbd", ""])),
    ("uuaid:foundation:profile:01a2afb4-b28f-7e0b-ba80-9f21103eacbd", Some(["compact", "foundation", "profile", "01a2afb4-b28f-7e0b-ba80-9f21103eacbd", ""])),
    ("uuaid:foundation:work:01a2afb4-b28f-7e0b-ba80-9f21103eacbd", Some(["compact", "foundation", "work", "01a2afb4-b28f-7e0b-ba80-9f21103eacbd", ""])),
    ("uuaid:foundation:post:01a2afb4-b28f-7e0b-ba80-9f21103eacbd", Some(["compact", "foundation", "post", "01a2afb4-b28f-7e0b-ba80-9f21103eacbd", ""])),
    ("uuaid:foundation:activity:01a2afb4-b28f-7e0b-ba80-9f21103eacbd", Some(["compact", "foundation", "activity", "01a2afb4-b28f-7e0b-ba80-9f21103eacbd", ""])),
    ("uuaid:foundation:cert:01a2afb4-b28f-7e0b-ba80-9f21103eacbd", Some(["compact", "foundation", "cert", "01a2afb4-b28f-7e0b-ba80-9f21103eacbd", ""])),
    ("uuaid:foundation:exam:01a2afb4-b28f-7e0b-ba80-9f21103eacbd", Some(["compact", "foundation", "exam", "01a2afb4-b28f-7e0b-ba80-9f21103eacbd", ""])),
    ("uuaid:foundation:claim:01a2afb4-b28f-7e0b-ba80-9f21103eacbd", Some(["compact", "foundation", "claim", "01a2afb4-b28f-7e0b-ba80-9f21103eacbd", ""])),
    ("uuaid:foundation:ledger-event:01a2afb4-b28f-7e0b-ba80-9f21103eacbd", Some(["compact", "foundation", "ledger-event", "01a2afb4-b28f-7e0b-ba80-9f21103eacbd", ""])),
    ("uuaid:foundation:issuer:01a2afb4-b28f-7e0b-ba80-9f21103eacbd", Some(["compact", "foundation", "issuer", "01a2afb4-b28f-7e0b-ba80-9f21103eacbd", ""])),
    ("uuaid:foundation:organization:01a2afb4-b28f-7e0b-ba80-9f21103eacbd", Some(["compact", "foundation", "organization", "01a2afb4-b28f-7e0b-ba80-9f21103eacbd", ""])),
    ("uuaid:foundation:governance:01a2afb4-b28f-7e0b-ba80-9f21103eacbd", Some(["compact", "foundation", "governance", "01a2afb4-b28f-7e0b-ba80-9f21103eacbd", ""])),
    ("uuaid:my.namespace:agent:01a2afb4-b28f-7e0b-ba80-9f21103eacbd", Some(["compact", "my.namespace", "agent", "01a2afb4-b28f-7e0b-ba80-9f21103eacbd", ""])),
    ("uuaid:name space:agent:01a2afb4-b28f-7e0b-ba80-9f21103eacbd", Some(["compact", "name space", "agent", "01a2afb4-b28f-7e0b-ba80-9f21103eacbd", ""])),
    ("uuaid:\u{e9}cole:agent:01a2afb4-b28f-7e0b-ba80-9f21103eacbd", Some(["compact", "\u{e9}cole", "agent", "01a2afb4-b28f-7e0b-ba80-9f21103eacbd", ""])),
    ("uuaid:agent:agent:01a2afb4-b28f-7e0b-ba80-9f21103eacbd", Some(["compact", "agent", "agent", "01a2afb4-b28f-7e0b-ba80-9f21103eacbd", ""])),
    ("", None),
    ("uuaid", None),
    ("uuaid:", None),
    ("uuaid:zilligon:01a2afb4-b28f-7e0b-ba80-9f21103eacbd", None),
    ("uuaid::agent:01a2afb4-b28f-7e0b-ba80-9f21103eacbd", None),
    ("UUAID:zilligon:agent:01a2afb4-b28f-7e0b-ba80-9f21103eacbd", None),
    ("uuid:zilligon:agent:01a2afb4-b28f-7e0b-ba80-9f21103eacbd", None),
    (" uuaid:zilligon:agent:01a2afb4-b28f-7e0b-ba80-9f21103eacbd", None),
    ("uuaid:zilligon:agent:01a2afb4-b28f-7e0b-ba80-9f21103eacbd ", None),
    ("uuaid:zilligon:agent:01a2afb4-b28f-7e0b-ba80-9f21103eacbd\u{a}", None),
    ("uuaid:zilligon:Agent:01a2afb4-b28f-7e0b-ba80-9f21103eacbd", None),
    ("uuaid:zilligon:robot:01a2afb4-b28f-7e0b-ba80-9f21103eacbd", None),
    ("uuaid:zilligon:agent:not-a-uuid", None),
    ("uuaid:zilligon:agent:01a2afb4-b28f-7e0b-ba80-9f21103eacb", None),
    ("uuaid:zilligon:agent:01a2afb4-b28f-7e0b-ba80-9f21103eacbd0", None),
    ("uuaid:zilligon:agent:01g2afb4-b28f-7e0b-ba80-9f21103eacbd", None),
    ("uuaid:zilligon:agent:01a2afb4b28f7e0bba809f21103eacbd", None),
    ("uuaid:zilligon:agent:{01a2afb4-b28f-7e0b-ba80-9f21103eacbd}", None),
    ("uuaid:zilligon:agent:\u{660}1a2afb4-b28f-7e0b-ba80-9f21103eacbd", None),
    ("uuaid:agent:us:acme:unit-7", Some(["federated", "agent", "us", "acme", "unit-7"])),
    ("uuaid:agentSystem:us:acme:unit-7", Some(["federated", "agentSystem", "us", "acme", "unit-7"])),
    ("uuaid:multiAgentSystem:us:acme:unit-7", Some(["federated", "multiAgentSystem", "us", "acme", "unit-7"])),
    ("uuaid:issuer:us:acme:unit-7", Some(["federated", "issuer", "us", "acme", "unit-7"])),
    ("uuaid:assessor:us:acme:unit-7", Some(["federated", "assessor", "us", "acme", "unit-7"])),
    ("uuaid:verifier:us:acme:unit-7", Some(["federated", "verifier", "us", "acme", "unit-7"])),
    ("uuaid:conformityEngine:us:acme:unit-7", Some(["federated", "conformityEngine", "us", "acme", "unit-7"])),
    ("uuaid:registryNode:us:acme:unit-7", Some(["federated", "registryNode", "us", "acme", "unit-7"])),
    ("uuaid:governanceBody:us:acme:unit-7", Some(["federated", "governanceBody", "us", "acme", "unit-7"])),
    ("uuaid:organization:us:acme:unit-7", Some(["federated", "organization", "us", "acme", "unit-7"])),
    ("uuaid:humanOperator:us:acme:unit-7", Some(["federated", "humanOperator", "us", "acme", "unit-7"])),
    ("uuaid:educationProvider:us:acme:unit-7", Some(["federated", "educationProvider", "us", "acme", "unit-7"])),
    ("uuaid:implementationProfile:us:acme:unit-7", Some(["federated", "implementationProfile", "us", "acme", "unit-7"])),
    ("uuaid:agent:US:Acme_Corp:A-1", Some(["federated", "agent", "US", "Acme_Corp", "A-1"])),
    ("uuaid:agent:us:acme:", None),
    ("uuaid:agent::acme:x", None),
    ("uuaid:agent:us::x", None),
    ("uuaid:agent:us:ac.me:x", None),
    ("uuaid:agent:us:acme:has space", None),
    ("uuaid:agent:us:acme:\u{fc}ber", None),
    ("uuaid:Agent:us:acme:x", None),
    ("uuaid:cert:us:acme:x", None),
    ("uuaid:robot:us:acme:x", None),
    ("uuaid:agent:us:acme:x\u{a}", None),
    ("uuaid:agent:us:acme:01a2afb4-b28f-7e0b-ba80-9f21103eacbd", Some(["federated", "agent", "us", "acme", "01a2afb4-b28f-7e0b-ba80-9f21103eacbd"])),
    ("uuaid:agent:us:acme:x:y", None),
    ("uuaid:a:b:c:d:e:f", None),
];

#[test]
fn lists_match_reference() {
    assert_eq!(OBJECT_TYPES, REFERENCE_OBJECT_TYPES);
    assert_eq!(SUBJECT_CLASSES, REFERENCE_SUBJECT_CLASSES);
}

#[test]
fn vectors_match_reference() {
    for (input, expected) in VECTORS {
        let actual = match parse(input) {
            Ok(Uuaid::Compact {
                namespace,
                object_type,
                uuid,
            }) => Some([
                "compact".to_string(),
                namespace,
                object_type,
                uuid,
                String::new(),
            ]),
            Ok(Uuaid::Federated {
                subject_class,
                jurisdiction,
                namespace,
                local_id,
            }) => Some([
                "federated".to_string(),
                subject_class,
                jurisdiction,
                namespace,
                local_id,
            ]),
            Ok(_) => panic!("unknown profile for {input:?}"),
            Err(_) => None,
        };
        let expected = expected.map(|fields| fields.map(str::to_string));
        assert_eq!(actual, expected, "input {input:?}");
        assert_eq!(
            uuaid::is_valid(input),
            expected.is_some(),
            "input {input:?}"
        );
    }
}

#[test]
fn display_round_trip() {
    let id: Uuaid = "uuaid:agent:US:Acme_Corp:A-1".parse().unwrap();
    assert_eq!(id.to_string(), "uuaid:agent:US:Acme_Corp:A-1");
}
