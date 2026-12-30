import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { clearMemoryMongo, startMemoryMongo, stopMemoryMongo } from "../setup/mongo-memory.js";
import type { RefreshTokenStore } from "../../src/core/index.js";
import { createMongooseModels, MongooseRefreshTokenStore } from "../../src/mongoose/index.js";

const { RefreshTokenModel } = createMongooseModels();

describe("MongoRefreshTokenStore (RefreshTokenStore contract)", () => {
    const store: RefreshTokenStore = new MongooseRefreshTokenStore(RefreshTokenModel);

    beforeAll(async () => {
        await startMemoryMongo();
        await RefreshTokenModel.syncIndexes();
    });

    beforeEach(async () => {
        await clearMemoryMongo();
    });

    afterAll(async () => {
        await stopMemoryMongo();
    });

    it("creates and finds a refresh token record by tokenHash", async () => {
        const expiresAt = new Date(Date.now() + 60_000);
        const created = await store.create({
            tokenId: "t1",
            userId: "u1",
            familyId: "f1",
            tokenHash: "h1",
            userAgent: "Mozilla/5.0",
            ip: "127.0.0.1",
            expiresAt,
        });

        expect(created).toMatchObject({
            tokenId: "t1",
            userId: "u1",
            familyId: "f1",
            tokenHash: "h1",
            revokedAt: null,
            replacedByTokenId: null,
            userAgent: "Mozilla/5.0",
            ip: "127.0.0.1",
            expiresAt,
        });
        expect(created.createdAt).toBeInstanceOf(Date);

        const found = await store.findByTokenHash("h1");
        expect(found).toEqual(created);
        expect(await store.findByTokenHash("non-existent")).toBeNull();
    });

    it("rotates a token by revoking old token with replacedByTokenId and creating next token, and rejects double rotation", async () => {
        const expiresAt = new Date(Date.now() + 60_000);
        await store.create({
            tokenId: "t1",
            userId: "u1",
            familyId: "f1",
            tokenHash: "h1",
            userAgent: "ua",
            ip: "127.0.0.1",
            expiresAt,
        });

        const rotated = await store.rotate("t1", {
            tokenId: "t2",
            userId: "u1",
            familyId: "f1",
            tokenHash: "h2",
            userAgent: "ua",
            ip: "127.0.0.1",
            expiresAt,
        });

        expect(rotated.tokenId).toBe("t2");
        expect(rotated.revokedAt).toBeNull();
        expect(rotated.replacedByTokenId).toBeNull();

        const oldRec = await store.findByTokenHash("h1");
        expect(oldRec?.revokedAt).toBeInstanceOf(Date);
        expect(oldRec?.replacedByTokenId).toBe("t2");

        // Attempting to rotate an already-revoked token must fail
        await expect(
            store.rotate("t1", {
                tokenId: "t3",
                userId: "u1",
                familyId: "f1",
                tokenHash: "h3",
                userAgent: "ua",
                ip: "127.0.0.1",
                expiresAt,
            }),
        ).rejects.toThrow();
        expect(await store.findByTokenHash("h3")).toBeNull();
    });

    it("revokes single token by tokenId, revokes family by familyId, and revokes all by userId", async () => {
        const expiresAt = new Date(Date.now() + 60_000);

        await store.create({
            tokenId: "t1",
            userId: "u1",
            familyId: "f1",
            tokenHash: "h1",
            userAgent: null,
            ip: null,
            expiresAt,
        });
        await store.create({
            tokenId: "t2",
            userId: "u1",
            familyId: "f1",
            tokenHash: "h2",
            userAgent: null,
            ip: null,
            expiresAt,
        });
        await store.create({
            tokenId: "t3",
            userId: "u1",
            familyId: "f2",
            tokenHash: "h3",
            userAgent: null,
            ip: null,
            expiresAt,
        });
        await store.create({
            tokenId: "t4",
            userId: "u2",
            familyId: "f3",
            tokenHash: "h4",
            userAgent: null,
            ip: null,
            expiresAt,
        });

        const t1RevokedAt = new Date("2026-12-30T00:00:00.000Z");
        await store.revokeByTokenId("t1", t1RevokedAt);
        expect((await store.findByTokenHash("h1"))?.revokedAt).toEqual(t1RevokedAt);
        expect((await store.findByTokenHash("h2"))?.revokedAt).toBeNull();

        // Revoke family f1: t2 revoked, t1 keeps original revokedAt, t3 unaffected
        await store.revokeFamily("f1");
        expect((await store.findByTokenHash("h1"))?.revokedAt).toEqual(t1RevokedAt);
        expect((await store.findByTokenHash("h2"))?.revokedAt).toBeInstanceOf(Date);
        expect((await store.findByTokenHash("h3"))?.revokedAt).toBeNull();

        // Revoke all for u1: t3 revoked, u2's t4 unaffected
        await store.revokeAllByUserId("u1");
        expect((await store.findByTokenHash("h3"))?.revokedAt).toBeInstanceOf(Date);
        expect((await store.findByTokenHash("h4"))?.revokedAt).toBeNull();
    });
});
