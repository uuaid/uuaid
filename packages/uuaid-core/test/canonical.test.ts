import { describe, it, expect } from "vitest";
import { canonicalize, contentHash, sha256Hex } from "../src/index";

describe("canonical hashing (JCS / RFC 8785)", () => {
  it("is key-order independent", () => {
    expect(canonicalize({ b: 1, a: 2 })).toBe(canonicalize({ a: 2, b: 1 }));
    expect(contentHash({ b: 1, a: 2 })).toBe(contentHash({ a: 2, b: 1 }));
  });

  it("produces a stable 0x-prefixed hash", () => {
    const h = contentHash({ hello: "world" });
    expect(h.startsWith("0x")).toBe(true);
    expect(h).toBe("0x" + sha256Hex(canonicalize({ hello: "world" })));
  });
});
