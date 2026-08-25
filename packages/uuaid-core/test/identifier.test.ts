import { describe, it, expect } from "vitest";
import { mintUuaid, parseUuaid, isUuaid, isValidUuaid, formatUuaid, resolverPath, OBJECT_TYPES, SUBJECT_CLASSES } from "../src/index";

describe("uuaid identifier", () => {
  it("mints and round-trips", () => {
    const { uuaid, uuid } = mintUuaid("agent");
    const p = parseUuaid(uuaid);
    expect(p.scheme).toBe("uuaid");
    expect(p.profile).toBe("compact");
    if (p.profile !== "compact") throw new Error("expected compact");
    expect(p.namespace).toBe("foundation");
    expect(p.objectType).toBe("agent");
    expect(p.uuid).toBe(uuid);
    expect(isUuaid(uuaid)).toBe(true);
  });

  it("rejects malformed input", () => {
    expect(isUuaid("nope")).toBe(false);
    expect(isUuaid("uuaid:foundation:agent:not-a-uuid")).toBe(false);
    expect(() => formatUuaid("bogus" as never, "x")).toThrow();
  });

  it("builds a resolver path", () => {
    const { uuaid, uuid } = mintUuaid("work");
    expect(resolverPath(uuaid)).toBe(`/uuaid/foundation/work/${uuid}`);
  });
});

describe("ADR-001 dual identifier profiles", () => {
  it("mints the IAASO object types (issuer, organization, governance)", () => {
    for (const t of ["issuer", "organization", "governance"] as const) {
      expect(OBJECT_TYPES).toContain(t);
      const { uuaid } = mintUuaid(t);
      const p = parseUuaid(uuaid);
      expect(p.profile).toBe("compact");
      if (p.profile === "compact") expect(p.objectType).toBe(t);
      expect(isValidUuaid(uuaid)).toBe(true);
    }
  });

  it("parses a Profile B federated identifier into its 5 segments", () => {
    const p = parseUuaid("uuaid:issuer:global:aaua:main-examiner");
    expect(p.profile).toBe("federated");
    if (p.profile !== "federated") throw new Error("expected federated");
    expect(p.scheme).toBe("uuaid");
    expect(p.subjectClass).toBe("issuer");
    expect(p.jurisdiction).toBe("global");
    expect(p.namespace).toBe("aaua");
    expect(p.localId).toBe("main-examiner");
  });

  it("accepts every registered subject class in Profile B", () => {
    for (const sc of SUBJECT_CLASSES) {
      expect(isValidUuaid(`uuaid:${sc}:us:example:id-1`)).toBe(true);
    }
  });

  it("isValidUuaid accepts both profiles", () => {
    const { uuaid } = mintUuaid("agent");
    expect(isValidUuaid(uuaid)).toBe(true); // Profile A
    expect(isValidUuaid("uuaid:governanceBody:eu:iaaso:board")).toBe(true); // Profile B
    expect(isUuaid("uuaid:governanceBody:eu:iaaso:board")).toBe(true); // back-compat name
  });

  it("rejects malformed federated identifiers", () => {
    expect(isValidUuaid("uuaid:banana:us:x:y")).toBe(false); // unregistered subject class
    expect(isValidUuaid("uuaid:agent:us:x:y:z")).toBe(false); // 6 segments
    expect(isValidUuaid("uuaid:agent::x:y")).toBe(false); // empty jurisdiction
    expect(isValidUuaid("uuaid:agent:us$:x:y")).toBe(false); // bad charset
    expect(isValidUuaid("uuaid:agent:us:x:")).toBe(false); // empty local id
    expect(isValidUuaid("iaaso:agent:us:x:y")).toBe(false); // bad scheme
  });

  it("keeps the compact profile strict (uuid grammar unchanged)", () => {
    expect(isValidUuaid("uuaid:foundation:agent:not-a-uuid")).toBe(false);
    expect(isValidUuaid("uuaid:foundation:bogus-type:0190a8f0-0000-7000-8000-000000000000")).toBe(false);
  });

  it("resolver paths remain compact-only", () => {
    expect(() => resolverPath("uuaid:issuer:global:aaua:main")).toThrow(/compact/);
  });
});
