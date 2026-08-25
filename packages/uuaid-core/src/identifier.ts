import { uuidv7 } from "uuidv7";

/** Genesis namespace for foundation-issued records. */
export const UUAID_NAMESPACE = "foundation" as const;

/** Canonical UUAID object types (blueprint §"Identifier object types" + IAASO ADR-001). */
export const OBJECT_TYPES = [
  "agent", "agent-version", "profile", "work", "post",
  "activity", "cert", "exam", "claim", "ledger-event",
  "issuer", "organization", "governance",
] as const;
export type ObjectType = (typeof OBJECT_TYPES)[number];

/** IAASO registered subject classes (subject-document v1.1 `subjectClass` enum). */
export const SUBJECT_CLASSES = [
  "agent", "agentSystem", "multiAgentSystem", "issuer", "assessor", "verifier",
  "conformityEngine", "registryNode", "governanceBody", "organization",
  "humanOperator", "educationProvider", "implementationProfile",
] as const;
export type SubjectClass = (typeof SUBJECT_CLASSES)[number];

/** Profile A — UUAID compact form (live production grammar, 4 segments). */
export interface UuaidCompact {
  scheme: "uuaid";
  profile: "compact";
  namespace: string;
  objectType: ObjectType;
  uuid: string;
}

/** Profile B — IAASO federated form (ADR-001, 5 segments). */
export interface UuaidFederated {
  scheme: "uuaid";
  profile: "federated";
  subjectClass: SubjectClass;
  jurisdiction: string;
  namespace: string;
  localId: string;
}

export type ParsedUuaid = UuaidCompact | UuaidFederated;

/** Back-compat alias: the pre-ADR-001 parse result was always the compact profile. */
export type Uuaid = UuaidCompact;

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
// Profile B segment charset (subject-document v1.1 Profile B pattern).
const FEDERATED_SEGMENT_RE = /^[a-zA-Z0-9_-]+$/;

/** New time-sortable UUIDv7. */
export function newUuid(): string {
  return uuidv7();
}

export function formatUuaid(
  objectType: ObjectType,
  uuid: string,
  namespace: string = UUAID_NAMESPACE,
): string {
  if (!OBJECT_TYPES.includes(objectType)) throw new Error(`invalid object type: ${objectType}`);
  if (!UUID_RE.test(uuid)) throw new Error(`invalid uuid: ${uuid}`);
  return `uuaid:${namespace}:${objectType}:${uuid.toLowerCase()}`;
}

/** Mint a fresh UUAID of the given type. */
export function mintUuaid(
  objectType: ObjectType,
  namespace: string = UUAID_NAMESPACE,
): { uuaid: string; uuid: string } {
  const uuid = newUuid();
  return { uuaid: formatUuaid(objectType, uuid, namespace), uuid };
}

/**
 * Parse either conformant identifier profile (ADR-001; discriminator = segment count):
 *  - Profile A (compact):   uuaid:<namespace>:<object-type>:<uuid>            → profile "compact"
 *  - Profile B (federated): uuaid:<subject-class>:<jurisdiction>:<ns>:<local> → profile "federated"
 */
export function parseUuaid(value: string): ParsedUuaid {
  const parts = value.split(":");
  const scheme = parts[0];
  if (scheme !== "uuaid") throw new Error(`bad scheme: ${scheme}`);
  if (parts.length === 4) {
    const [, namespace, objectType, uuid] = parts;
    if (!namespace) throw new Error("missing namespace");
    if (!OBJECT_TYPES.includes(objectType as ObjectType)) throw new Error(`bad object type: ${objectType}`);
    if (!UUID_RE.test(uuid)) throw new Error(`bad uuid: ${uuid}`);
    return { scheme: "uuaid", profile: "compact", namespace, objectType: objectType as ObjectType, uuid: uuid.toLowerCase() };
  }
  if (parts.length === 5) {
    const [, subjectClass, jurisdiction, namespace, localId] = parts;
    if (!SUBJECT_CLASSES.includes(subjectClass as SubjectClass)) throw new Error(`bad subject class: ${subjectClass}`);
    for (const [name, seg] of [["jurisdiction", jurisdiction], ["namespace", namespace], ["localId", localId]] as const) {
      if (!FEDERATED_SEGMENT_RE.test(seg)) throw new Error(`bad ${name} segment: ${seg}`);
    }
    return { scheme: "uuaid", profile: "federated", subjectClass: subjectClass as SubjectClass, jurisdiction, namespace, localId };
  }
  throw new Error(`malformed UUAID: ${value}`);
}

/** True when the value is a conformant UUAID in either profile (ADR-001). */
export function isValidUuaid(value: string): boolean {
  try { parseUuaid(value); return true; } catch { return false; }
}

/** Back-compat name for isValidUuaid. */
export function isUuaid(value: string): boolean {
  return isValidUuaid(value);
}

/** Resolver path form: /uuaid/<ns>/<type>/<uuid> (under registry.uuaid.org).
 *  Defined for the compact profile only — federated IDs resolve via the IAASO facade. */
export function resolverPath(u: Uuaid | string): string {
  const p = typeof u === "string" ? parseUuaid(u) : u;
  if (p.profile !== "compact") throw new Error("resolver path is defined for the compact profile only");
  return `/uuaid/${p.namespace}/${p.objectType}/${p.uuid}`;
}
