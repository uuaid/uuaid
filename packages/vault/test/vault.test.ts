import { describe, it, expect } from "vitest";
import {
  generateVaultKey,
  encryptItem,
  decryptItem,
  decryptItemText,
  generateRecipientKeypair,
  encryptForRecipient,
  decryptAsRecipient,
  decryptAsRecipientText,
  recipientKeyId,
  isVaultEnvelope,
} from "../src/index";

describe("symmetric vault envelope", () => {
  it("roundtrips text with aad binding", () => {
    const key = generateVaultKey();
    const aad = "uuaid:foundation:agent:test/core/persona";
    const env = encryptItem(key, "I am Aria. I remember the harbor.", { aad });
    expect(isVaultEnvelope(env)).toBe(true);
    expect(env.mode).toBe("symmetric");
    expect(env.aad).toBe(aad);
    expect(decryptItemText(key, env, { aad })).toBe("I am Aria. I remember the harbor.");
  });

  it("roundtrips binary", () => {
    const key = generateVaultKey();
    const data = new Uint8Array(4096).map((_, i) => i % 251);
    const env = encryptItem(key, data);
    expect(decryptItem(key, env)).toEqual(data);
  });

  it("rejects the wrong key", () => {
    const env = encryptItem(generateVaultKey(), "secret");
    expect(() => decryptItem(generateVaultKey(), env)).toThrow();
  });

  it("rejects tampered ciphertext", () => {
    const key = generateVaultKey();
    const env = encryptItem(key, "secret");
    const flipped = env.ct.slice(0, 4) + (env.ct[4] === "A" ? "B" : "A") + env.ct.slice(5);
    expect(() => decryptItem(key, { ...env, ct: flipped })).toThrow();
  });

  it("rejects an aad (slot) swap", () => {
    const key = generateVaultKey();
    const env = encryptItem(key, "secret", { aad: "agent-a/notes" });
    // moved to another slot: expected aad differs from the envelope's
    expect(() => decryptItem(key, env, { aad: "agent-b/notes" })).toThrow(/aad mismatch/);
    // stripped aad: decrypting with the envelope's own (forged) aad fails the tag
    expect(() => decryptItem(key, { ...env, aad: "agent-b/notes" }, { aad: "agent-b/notes" })).toThrow();
  });

  it("fails CLOSED when a slot-bound envelope is decrypted without the expected aad", () => {
    const key = generateVaultKey();
    const env = encryptItem(key, "secret", { aad: "agent-a/notes" });
    // omitting opts.aad on an aad-bound envelope must throw, not trust env.aad
    expect(() => decryptItem(key, env)).toThrow(/slot-bound/);
  });

  it("rejects malformed keys", () => {
    expect(() => encryptItem("uvk_nothex", "x")).toThrow();
    expect(() => encryptItem("plain", "x")).toThrow();
  });
});

describe("hybrid post-quantum recipient envelope", () => {
  it("roundtrips to a recipient bundle (x25519 + ml-kem-768)", () => {
    const rk = generateRecipientKeypair();
    const env = encryptForRecipient(rk.publicBundle, "quantum-safe memory", { aad: "a/pq" });
    expect(env.mode).toBe("hybrid-pq");
    expect(env.kem?.alg).toBe("x25519+ml-kem-768");
    expect(env.kem?.recipient).toBe(recipientKeyId(rk.publicBundle));
    expect(decryptAsRecipientText(rk.secretBundle, env, { aad: "a/pq" })).toBe("quantum-safe memory");
  });

  it("rejects the wrong recipient", () => {
    const alice = generateRecipientKeypair();
    const mallory = generateRecipientKeypair();
    const env = encryptForRecipient(alice.publicBundle, "for alice only");
    expect(() => decryptAsRecipient(mallory.secretBundle, env)).toThrow();
  });

  it("rejects tampered kem ciphertext", () => {
    const rk = generateRecipientKeypair();
    const env = encryptForRecipient(rk.publicBundle, "x");
    const kem = env.kem!;
    const tampered = kem.kemCt.slice(0, 8) + (kem.kemCt[8] === "A" ? "B" : "A") + kem.kemCt.slice(9);
    expect(() => decryptAsRecipient(rk.secretBundle, { ...env, kem: { ...kem, kemCt: tampered } })).toThrow();
  });

  it("bundles have the documented sizes", () => {
    const rk = generateRecipientKeypair();
    expect(rk.publicBundle.startsWith("uvpk_")).toBe(true);
    expect(rk.secretBundle.startsWith("uvsk_")).toBe(true);
    const env = encryptForRecipient(rk.publicBundle, "size check");
    expect(env.kem!.epk).toHaveLength(64); // 32B hex
  });
});
