import { describe, it, expect } from "vitest";
import { mintUuaid, parseUuaid, isUuaid, formatUuaid, resolverPath } from "../src/index";

describe("uuaid identifier", () => {
  it("mints and round-trips", () => {
    const { uuaid, uuid } = mintUuaid("agent");
    const p = parseUuaid(uuaid);
    expect(p.scheme).toBe("uuaid");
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
