import { describe, it, expect } from "vitest";
import { generateRandomToken, hashPassword, sha256Hex, verifyPassword } from "../../src/core/index.js";

describe("password & hash utilities", () => {
    it("hashes with scrypt and verifies matching password while rejecting wrong or malformed hashes", async () => {
        const hashed = await hashPassword("P@ssword123!");
        expect(hashed).toMatch(/^scrypt\$16384\$8\$1\$[0-9a-f]{32}\$[0-9a-f]{128}$/);
        expect(await verifyPassword("P@ssword123!", hashed)).toBe(true);
        expect(await verifyPassword("wrong", hashed)).toBe(false);
        expect(await verifyPassword("P@ssword123!", "not-a-valid-hash")).toBe(false);
    });

    it("produces unique salt per hash, deterministic sha256Hex, and random URL-safe tokens", async () => {
        const h1 = await hashPassword("SamePass123");
        const h2 = await hashPassword("SamePass123");
        expect(h1).not.toBe(h2);

        const digest = sha256Hex("abc");
        expect(digest).toBe(sha256Hex("abc"));
        expect(digest).toMatch(/^[0-9a-f]{64}$/);
        expect(digest).not.toBe(sha256Hex("abcd"));

        const token1 = generateRandomToken(32);
        const token2 = generateRandomToken(32);
        expect(token1.length).toBeGreaterThanOrEqual(40);
        expect(token1).not.toBe(token2);
        expect(token1).toMatch(/^[A-Za-z0-9_-]+$/);
    });
});
