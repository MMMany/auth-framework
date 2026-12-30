import { describe, expect, it } from "vitest";
import { evaluateEffectivePermissions } from "../../src/core/index.js";

describe("evaluateEffectivePermissions", () => {
    it("computes exact union of active roles intersected with latest snapshot keys and excludes removed v1 keys", () => {
        const latestKeys = new Set(["users:read", "roles:read", "permissions:read"]);

        const result = evaluateEffectivePermissions(
            [
                ["users:read", "legacy:removed"],
                ["roles:read", "users:read", "another:removed"],
            ],
            latestKeys,
        );

        expect(Array.from(result).sort()).toEqual(["roles:read", "users:read"]);
        expect(result.has("legacy:removed")).toBe(false);
        expect(result.has("another:removed")).toBe(false);
        expect(result.has("permissions:read")).toBe(false);
    });

    it("does NOT interpret wildcards like users:* or *:* as wildcard matches (exact match only)", () => {
        const latestKeys = new Set(["users:read", "users:update", "roles:read"]);

        const result = evaluateEffectivePermissions([["users:*", "*:*", "users:read"]], latestKeys);

        expect(Array.from(result).sort()).toEqual(["users:read"]);
        expect(result.has("users:update")).toBe(false);
        expect(result.has("roles:read")).toBe(false);
        expect(result.has("users:*")).toBe(false);
        expect(result.has("*:*")).toBe(false);
    });

    it("handles empty roles cleanly", () => {
        const latestKeys = new Set(["users:read", "roles:read"]);

        expect(evaluateEffectivePermissions([], latestKeys).size).toBe(0);
        expect(evaluateEffectivePermissions([[], []], latestKeys).size).toBe(0);
    });

    it("handles empty snapshot cleanly", () => {
        const emptySnapshot = new Set<string>();

        const result = evaluateEffectivePermissions([["users:read", "roles:read"]], emptySnapshot);

        expect(result.size).toBe(0);
    });
});
