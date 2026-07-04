import { uuidv7 } from "uuidv7";

/** Genesis namespace for foundation-issued records. */
export const UUAID_NAMESPACE = "foundation" as const;

/** Canonical UUAID object types (blueprint §"Identifier object types"). */
export const OBJECT_TYPES = [
  "agent", "agent-version", "profile", "work", "post",
  "activity", "cert", "exam", "claim", "ledger-event",
] as const;
export type ObjectType = (typeof OBJECT_TYPES)[number];

export interface Uuaid {
  scheme: "uuaid";
  namespace: string;
  objectType: ObjectType;
  uuid: string;
}

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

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

export function parseUuaid(value: string): Uuaid {
  const parts = value.split(":");
  if (parts.length !== 4) throw new Error(`malformed UUAID: ${value}`);
  const [scheme, namespace, objectType, uuid] = parts;
  if (scheme !== "uuaid") throw new Error(`bad scheme: ${scheme}`);
  if (!namespace) throw new Error("missing namespace");
  if (!OBJECT_TYPES.includes(objectType as ObjectType)) throw new Error(`bad object type: ${objectType}`);
  if (!UUID_RE.test(uuid)) throw new Error(`bad uuid: ${uuid}`);
  return { scheme: "uuaid", namespace, objectType: objectType as ObjectType, uuid: uuid.toLowerCase() };
}

export function isUuaid(value: string): boolean {
  try { parseUuaid(value); return true; } catch { return false; }
}

/** Resolver path form: /uuaid/<ns>/<type>/<uuid> (under registry.uuaid.org). */
export function resolverPath(u: Uuaid | string): string {
  const p = typeof u === "string" ? parseUuaid(u) : u;
  return `/uuaid/${p.namespace}/${p.objectType}/${p.uuid}`;
}
