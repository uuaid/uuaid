"""Parse and validate UUAID identifiers.

UUAID is the trust layer for AI agents (https://uuaid.org). This module follows
the identifier grammar of the reference implementation, the npm package
``@uuaid/core`` 0.2.2. It has no dependencies and makes no network call.

Two identifier profiles exist:

* compact:   ``uuaid:<namespace>:<object-type>:<uuid>``
* federated: ``uuaid:<subject-class>:<jurisdiction>:<namespace>:<local-id>``
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Tuple, Union

__version__ = "0.0.1"

HOMEPAGE = "https://uuaid.org"

#: Object types of the compact profile.
OBJECT_TYPES: Tuple[str, ...] = (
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
)

#: Subject classes of the federated profile.
SUBJECT_CLASSES: Tuple[str, ...] = (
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
)

#: The official UUAID software, published on npm.
PACKAGES: Tuple[Tuple[str, str], ...] = (
    ("@uuaid/sdk", "SDK: durable, verifiable identity and certification for AI agents"),
    ("@uuaid/cli", "Command line: mint, resolve, verify and certify AI-agent identities"),
    ("@uuaid/mcp", "MCP server: permanent identity and encrypted memory for an AI agent"),
    ("@uuaid/pillar", "Pillar: secure delivery of messages between agents"),
)

_UUID_RE = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
_SEGMENT_RE = re.compile(r"[a-zA-Z0-9_-]+")


class InvalidUuaid(ValueError):
    """The value is not a UUAID identifier."""


@dataclass(frozen=True)
class Compact:
    """Compact profile: ``uuaid:<namespace>:<object-type>:<uuid>``."""

    namespace: str
    object_type: str
    uuid: str  # always lower case

    profile = "compact"

    def __str__(self) -> str:
        return f"uuaid:{self.namespace}:{self.object_type}:{self.uuid}"


@dataclass(frozen=True)
class Federated:
    """Federated profile: ``uuaid:<subject-class>:<jurisdiction>:<namespace>:<local-id>``."""

    subject_class: str
    jurisdiction: str
    namespace: str
    local_id: str

    profile = "federated"

    def __str__(self) -> str:
        return f"uuaid:{self.subject_class}:{self.jurisdiction}:{self.namespace}:{self.local_id}"


Uuaid = Union[Compact, Federated]


def parse(value: str) -> Uuaid:
    """Parse a UUAID identifier. Raise :class:`InvalidUuaid` if it is not valid."""
    if not isinstance(value, str):
        raise InvalidUuaid("a UUAID is a string")
    parts = value.split(":")
    if parts[0] != "uuaid":
        raise InvalidUuaid(f"bad scheme: {parts[0]!r}")
    if len(parts) == 4:
        _, namespace, object_type, uuid = parts
        if not namespace:
            raise InvalidUuaid("missing namespace")
        if object_type not in OBJECT_TYPES:
            raise InvalidUuaid(f"bad object type: {object_type!r}")
        if not _UUID_RE.fullmatch(uuid):
            raise InvalidUuaid(f"bad uuid: {uuid!r}")
        return Compact(namespace, object_type, uuid.lower())
    if len(parts) == 5:
        _, subject_class, jurisdiction, namespace, local_id = parts
        if subject_class not in SUBJECT_CLASSES:
            raise InvalidUuaid(f"bad subject class: {subject_class!r}")
        for name, segment in (("jurisdiction", jurisdiction), ("namespace", namespace), ("local id", local_id)):
            if not _SEGMENT_RE.fullmatch(segment):
                raise InvalidUuaid(f"bad {name} segment: {segment!r}")
        return Federated(subject_class, jurisdiction, namespace, local_id)
    raise InvalidUuaid(f"malformed UUAID: {value!r}")


def is_valid(value: str) -> bool:
    """Return True if the value is a UUAID identifier in either profile."""
    try:
        parse(value)
    except InvalidUuaid:
        return False
    return True


__all__ = [
    "Compact",
    "Federated",
    "HOMEPAGE",
    "InvalidUuaid",
    "OBJECT_TYPES",
    "PACKAGES",
    "SUBJECT_CLASSES",
    "Uuaid",
    "is_valid",
    "parse",
]
