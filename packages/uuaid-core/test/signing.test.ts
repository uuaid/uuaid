import { describe, it, expect } from "vitest";
import { generateEd25519, signEd25519, verifyEd25519, sealEnvelope, verifyEnvelope } from "../src/index";

describe("crypto-agile signing", () => {
  it("signs and verifies a payload, rejects tampering", () => {
    const k = generateEd25519();
    const payload = { uuaid: "uuaid:foundation:agent:018f9f7a-7b4c-7cc2-9b7f-7b7d6d16a001", name: "demo" };
    const sig = signEd25519(payload, k, "did:web:registry.uuaid.org#key-1");
    expect(verifyEd25519(payload, sig)).toBe(true);
    expect(verifyEd25519({ ...payload, name: "tampered" }, sig)).toBe(false);
  });

  it("seals and verifies an envelope", () => {
    const k = generateEd25519();
    const env = sealEnvelope({ x: 1, y: "z" }, [{ key: k, keyId: "did:web:registry.uuaid.org#key-1" }]);
    const r = verifyEnvelope(env);
    expect(r.valid).toBe(true);
    expect(r.verified).toBe(1);
    expect(r.total).toBe(1);
  });

  it("detects payload tampering via payloadHash", () => {
    const k = generateEd25519();
    const env = sealEnvelope<{ x: number }>({ x: 1 }, [{ key: k, keyId: "k1" }]);
    env.payload.x = 2;
    expect(verifyEnvelope(env).valid).toBe(false);
  });
});
