//! Parse and validate UUAID identifiers.
//!
//! UUAID is the trust layer for AI agents (<https://uuaid.org>). This crate follows
//! the identifier grammar of the reference implementation, the npm package
//! `@uuaid/core` 0.2.2. It has no dependencies and makes no network call.
//!
//! Two identifier profiles exist:
//!
//! * compact: `uuaid:<namespace>:<object-type>:<uuid>`
//! * federated: `uuaid:<subject-class>:<jurisdiction>:<namespace>:<local-id>`
//!
//! ```
//! use uuaid::Uuaid;
//!
//! let id = uuaid::parse("uuaid:zilligon:agent:01A2AFB4-B28F-7E0B-BA80-9F21103EACBD").unwrap();
//! assert_eq!(id.to_string(), "uuaid:zilligon:agent:01a2afb4-b28f-7e0b-ba80-9f21103eacbd");
//! assert!(matches!(id, Uuaid::Compact { .. }));
//!
//! assert!(uuaid::is_valid("uuaid:agent:US:Acme_Corp:A-1"));
//! assert!(!uuaid::is_valid("uuid:zilligon:agent:1234"));
//! ```
//!
//! This crate checks the form of an identifier. It does not contact the UUAID
//! registry and does not prove that an identifier is registered.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::fmt;
use std::str::FromStr;

/// Website of the UUAID project.
pub const HOMEPAGE: &str = "https://uuaid.org";

/// Object types of the compact profile.
pub const OBJECT_TYPES: [&str; 13] = [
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

/// Subject classes of the federated profile.
pub const SUBJECT_CLASSES: [&str; 13] = [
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

/// A parsed UUAID identifier.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Uuaid {
    /// Compact profile: `uuaid:<namespace>:<object-type>:<uuid>`.
    Compact {
        /// Namespace of the issuer.
        namespace: String,
        /// One of [`OBJECT_TYPES`].
        object_type: String,
        /// UUID in lower case.
        uuid: String,
    },
    /// Federated profile: `uuaid:<subject-class>:<jurisdiction>:<namespace>:<local-id>`.
    Federated {
        /// One of [`SUBJECT_CLASSES`].
        subject_class: String,
        /// Jurisdiction segment.
        jurisdiction: String,
        /// Namespace segment.
        namespace: String,
        /// Local identifier segment.
        local_id: String,
    },
}

/// Why a value is not a UUAID identifier.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ParseError {
    /// The value does not start with `uuaid:`.
    BadScheme,
    /// The namespace of a compact identifier is empty.
    MissingNamespace,
    /// The object type is not in [`OBJECT_TYPES`].
    BadObjectType,
    /// The last segment of a compact identifier is not a UUID.
    BadUuid,
    /// The subject class is not in [`SUBJECT_CLASSES`].
    BadSubjectClass,
    /// A federated segment is empty or has a character outside `A-Z a-z 0-9 _ -`.
    BadSegment(&'static str),
    /// The value does not have four or five segments.
    Malformed,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ParseError::BadScheme => f.write_str("bad scheme"),
            ParseError::MissingNamespace => f.write_str("missing namespace"),
            ParseError::BadObjectType => f.write_str("bad object type"),
            ParseError::BadUuid => f.write_str("bad uuid"),
            ParseError::BadSubjectClass => f.write_str("bad subject class"),
            ParseError::BadSegment(name) => write!(f, "bad {name} segment"),
            ParseError::Malformed => f.write_str("malformed UUAID"),
        }
    }
}

impl std::error::Error for ParseError {}

fn is_uuid(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len() == 36
        && bytes.iter().enumerate().all(|(index, byte)| match index {
            8 | 13 | 18 | 23 => *byte == b'-',
            _ => byte.is_ascii_hexdigit(),
        })
}

fn is_segment(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
}

/// Parses a UUAID identifier in either profile.
///
/// The UUID of a compact identifier is returned in lower case.
pub fn parse(value: &str) -> Result<Uuaid, ParseError> {
    let parts: Vec<&str> = value.split(':').collect();
    if parts[0] != "uuaid" {
        return Err(ParseError::BadScheme);
    }
    match parts.as_slice() {
        [_, namespace, object_type, uuid] => {
            if namespace.is_empty() {
                return Err(ParseError::MissingNamespace);
            }
            if !OBJECT_TYPES.contains(object_type) {
                return Err(ParseError::BadObjectType);
            }
            if !is_uuid(uuid) {
                return Err(ParseError::BadUuid);
            }
            Ok(Uuaid::Compact {
                namespace: (*namespace).to_string(),
                object_type: (*object_type).to_string(),
                uuid: uuid.to_ascii_lowercase(),
            })
        }
        [_, subject_class, jurisdiction, namespace, local_id] => {
            if !SUBJECT_CLASSES.contains(subject_class) {
                return Err(ParseError::BadSubjectClass);
            }
            for (name, segment) in [
                ("jurisdiction", jurisdiction),
                ("namespace", namespace),
                ("local id", local_id),
            ] {
                if !is_segment(segment) {
                    return Err(ParseError::BadSegment(name));
                }
            }
            Ok(Uuaid::Federated {
                subject_class: (*subject_class).to_string(),
                jurisdiction: (*jurisdiction).to_string(),
                namespace: (*namespace).to_string(),
                local_id: (*local_id).to_string(),
            })
        }
        _ => Err(ParseError::Malformed),
    }
}

/// Returns `true` if the value is a UUAID identifier in either profile.
pub fn is_valid(value: &str) -> bool {
    parse(value).is_ok()
}

impl FromStr for Uuaid {
    type Err = ParseError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        parse(value)
    }
}

impl fmt::Display for Uuaid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Uuaid::Compact {
                namespace,
                object_type,
                uuid,
            } => write!(f, "uuaid:{namespace}:{object_type}:{uuid}"),
            Uuaid::Federated {
                subject_class,
                jurisdiction,
                namespace,
                local_id,
            } => write!(
                f,
                "uuaid:{subject_class}:{jurisdiction}:{namespace}:{local_id}"
            ),
        }
    }
}
