import mongoose from "mongoose";
import request from "supertest";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { createApp } from "../../examples/reference-app/src/app.js";
import { loadEnv, type AppEnv } from "../../examples/reference-app/src/config/env.js";
import { PERMISSION_CATALOG } from "../../examples/reference-app/src/permissions/catalog.js";
import { initPermissionSnapshot } from "../../examples/reference-app/src/scripts/permissions-init.js";
import { seedInitialRoles } from "../../examples/reference-app/src/scripts/seed-roles.js";
import { createReferenceRepositories } from "../../examples/reference-app/src/users/reference-user.js";
import { ErrorCode, hashPassword, signAccessToken, type RefreshTokenStore } from "../../src/core/index.js";
import { clearMemoryMongo, startMemoryMongo, stopMemoryMongo } from "../setup/mongo-memory.js";

const {
    models: { RefreshTokenModel, RoleModel, UserModel },
} = createReferenceRepositories();

function makeTestEnv(overrides: Record<string, string | undefined> = {}): AppEnv {
    return loadEnv({
        NODE_ENV: "test",
        PORT: "3000",
        MONGODB_URI: "mongodb://localhost:27017/auth_test",
        JWT_ACCESS_SECRET: "s".repeat(32),
        JWT_ACCESS_EXPIRES_IN: "15m",
        REFRESH_TOKEN_TTL_DAYS: "7",
        REFRESH_TOKEN_TRANSPORT: "body",
        REFRESH_TOKEN_COOKIE_NAME: "refresh_token",
        COOKIE_SECURE: "false",
        COOKIE_SAME_SITE: "lax",
        MAIL_FIXED_DOMAIN: "corp.internal",
        ENABLE_SWAGGER: "true",
        ...overrides,
    });
}

function getSetCookies(res: request.Response): string[] {
    const header = res.headers["set-cookie"];
    if (!header) {
        return [];
    }
    return Array.isArray(header) ? header : [header];
}

function extractCookiePair(setCookies: string[], cookieName: string): string {
    const match = setCookies.find((cookie) => cookie.startsWith(`${cookieName}=`));
    if (!match) {
        throw new Error(`Cookie ${cookieName} not found in Set-Cookie header`);
    }
    return match.split(";")[0];
}

async function createActiveUser(
    overrides: {
        userId?: string;
        password?: string;
        org?: string;
        partname?: string;
        status?: "PENDING" | "ACTIVE" | "REJECTED";
        deletedAt?: Date | null;
        roleIds?: mongoose.Types.ObjectId[];
    } = {},
) {
    const passwordHash = await hashPassword(overrides.password ?? "Password123!");
    return UserModel.create({
        userId: overrides.userId ?? "jdoe",
        org: overrides.org ?? "ENG",
        partname: overrides.partname ?? "Platform",
        passwordHash,
        status: overrides.status ?? "ACTIVE",
        roleIds: overrides.roleIds ?? [],
        tokenVersion: 0,
        deletedAt: overrides.deletedAt ?? null,
    });
}

describe("Auth endpoints (/api/v1/auth)", () => {
    let bodyEnv: AppEnv;
    let bodyApp: ReturnType<typeof createApp>;
    let store: RefreshTokenStore;

    beforeAll(async () => {
        await startMemoryMongo();
    });

    beforeEach(async () => {
        await clearMemoryMongo();
        await initPermissionSnapshot(PERMISSION_CATALOG);
        await seedInitialRoles();

        store = createReferenceRepositories().refreshTokenStore;
        bodyEnv = makeTestEnv({ REFRESH_TOKEN_TRANSPORT: "body" });
        bodyApp = createApp({ env: bodyEnv, refreshTokenStore: store });
    });

    afterAll(async () => {
        await stopMemoryMongo();
    });

    describe("POST /api/v1/auth/signup", () => {
        it("creates PENDING user with userId, org, partname and omits passwordHash and email", async () => {
            const res = await request(bodyApp).post("/api/v1/auth/signup").send({
                userId: "  Jane.Doe_01  ",
                password: "Password123",
                org: "Engineering",
                partname: "Core Platform",
            });

            expect(res.status).toBe(201);
            expect(res.body.success).toBe(true);
            expect(res.body.data).toMatchObject({
                userId: "jane.doe_01",
                org: "Engineering",
                partname: "Core Platform",
                status: "PENDING",
            });
            expect(res.body.data.id).toBeTypeOf("string");
            expect(res.body.data.passwordHash).toBeUndefined();
            expect(res.body.data.email).toBeUndefined();

            const saved = await UserModel.findOne({ userId: "jane.doe_01" }).lean();
            expect(saved).not.toBeNull();
            expect(saved?.status).toBe("PENDING");
            expect(saved?.passwordHash.startsWith("scrypt$")).toBe(true);
        });

        it("rejects duplicate userId with 409 CONFLICT, including soft-deleted userId", async () => {
            const firstRes = await request(bodyApp).post("/api/v1/auth/signup").send({
                userId: "dup.user",
                password: "Password123",
                org: "ENG",
                partname: "Platform",
            });
            expect(firstRes.status).toBe(201);

            const dupRes = await request(bodyApp).post("/api/v1/auth/signup").send({
                userId: "DUP.USER",
                password: "Password123",
                org: "ENG",
                partname: "Platform",
            });
            expect(dupRes.status).toBe(409);
            expect(dupRes.body).toMatchObject({
                success: false,
                error: { code: ErrorCode.CONFLICT },
            });

            await createActiveUser({
                userId: "deleted.user",
                deletedAt: new Date(),
            });

            const deletedDupRes = await request(bodyApp).post("/api/v1/auth/signup").send({
                userId: "deleted.user",
                password: "Password123",
                org: "ENG",
                partname: "Platform",
            });
            expect(deletedDupRes.status).toBe(409);
            expect(deletedDupRes.body).toMatchObject({
                success: false,
                error: { code: ErrorCode.CONFLICT },
            });
        });

        it("validates userId pattern and password complexity (min 8 chars, letter + digit)", async () => {
            const badUserId = await request(bodyApp).post("/api/v1/auth/signup").send({
                userId: "a!",
                password: "Password123",
                org: "ENG",
                partname: "Platform",
            });
            expect(badUserId.status).toBe(400);
            expect(badUserId.body.error.code).toBe(ErrorCode.VALIDATION_ERROR);

            const weakPasswords = ["short1a", "onlyletters", "12345678"];
            for (const password of weakPasswords) {
                const res = await request(bodyApp).post("/api/v1/auth/signup").send({
                    userId: "valid.user",
                    password,
                    org: "ENG",
                    partname: "Platform",
                });
                expect(res.status).toBe(400);
                expect(res.body.error.code).toBe(ErrorCode.VALIDATION_ERROR);
            }
        });
    });

    describe("POST /api/v1/auth/login", () => {
        it("blocks PENDING and REJECTED accounts with 403 AUTH_ACCOUNT_NOT_ACTIVE", async () => {
            await createActiveUser({ userId: "pending.user", status: "PENDING", password: "Password123" });
            await createActiveUser({ userId: "rejected.user", status: "REJECTED", password: "Password123" });

            const pendingRes = await request(bodyApp).post("/api/v1/auth/login").send({
                userId: "pending.user",
                password: "Password123",
            });
            expect(pendingRes.status).toBe(403);
            expect(pendingRes.body).toMatchObject({
                success: false,
                error: { code: ErrorCode.AUTH_ACCOUNT_NOT_ACTIVE },
            });

            const rejectedRes = await request(bodyApp).post("/api/v1/auth/login").send({
                userId: "rejected.user",
                password: "Password123",
            });
            expect(rejectedRes.status).toBe(403);
            expect(rejectedRes.body).toMatchObject({
                success: false,
                error: { code: ErrorCode.AUTH_ACCOUNT_NOT_ACTIVE },
            });
        });

        it("blocks soft-deleted users, wrong password, and unknown users with 401 AUTH_INVALID_CREDENTIALS", async () => {
            await createActiveUser({
                userId: "active.user",
                status: "ACTIVE",
                password: "Password123",
            });
            await createActiveUser({
                userId: "soft.deleted",
                status: "ACTIVE",
                password: "Password123",
                deletedAt: new Date(),
            });

            const wrongPassRes = await request(bodyApp).post("/api/v1/auth/login").send({
                userId: "active.user",
                password: "WrongPassword123",
            });
            expect(wrongPassRes.status).toBe(401);
            expect(wrongPassRes.body).toMatchObject({
                success: false,
                error: { code: ErrorCode.AUTH_INVALID_CREDENTIALS },
            });

            const deletedRes = await request(bodyApp).post("/api/v1/auth/login").send({
                userId: "soft.deleted",
                password: "Password123",
            });
            expect(deletedRes.status).toBe(401);
            expect(deletedRes.body).toMatchObject({
                success: false,
                error: { code: ErrorCode.AUTH_INVALID_CREDENTIALS },
            });

            const unknownRes = await request(bodyApp).post("/api/v1/auth/login").send({
                userId: "nobody",
                password: "Password123",
            });
            expect(unknownRes.status).toBe(401);
            expect(unknownRes.body).toMatchObject({
                success: false,
                error: { code: ErrorCode.AUTH_INVALID_CREDENTIALS },
            });
        });

        it("succeeds for ACTIVE user and returns accessToken, refreshToken (body mode), and safe user summary", async () => {
            const userRole = await RoleModel.findOne({ code: "USER" }).lean();
            await createActiveUser({
                userId: "active.user",
                status: "ACTIVE",
                password: "Password123",
                org: "ENG",
                partname: "Platform",
                roleIds: userRole ? [userRole._id] : [],
            });

            const res = await request(bodyApp).post("/api/v1/auth/login").send({
                userId: "ACTIVE.USER",
                password: "Password123",
            });

            expect(res.status).toBe(200);
            expect(res.body.success).toBe(true);
            expect(res.body.data.accessToken).toBeTypeOf("string");
            expect(res.body.data.refreshToken).toBeTypeOf("string");
            expect(res.body.data.user).toMatchObject({
                userId: "active.user",
                org: "ENG",
                partname: "Platform",
                status: "ACTIVE",
            });
            expect(res.body.data.user.passwordHash).toBeUndefined();
            expect(res.body.data.user.email).toBeUndefined();
            expect(getSetCookies(res)).toHaveLength(0);
        });
    });

    describe("POST /api/v1/auth/refresh & Replay detection (Review Focus #1)", () => {
        it("rotates refresh token and revokes entire family on replay detection", async () => {
            await createActiveUser({ userId: "replay.user", password: "Password123" });

            const loginRes = await request(bodyApp).post("/api/v1/auth/login").send({
                userId: "replay.user",
                password: "Password123",
            });
            expect(loginRes.status).toBe(200);
            const rt1: string = loginRes.body.data.refreshToken;

            const refresh1Res = await request(bodyApp).post("/api/v1/auth/refresh").send({ refreshToken: rt1 });
            expect(refresh1Res.status).toBe(200);
            const rt2: string = refresh1Res.body.data.refreshToken;
            expect(rt2).toBeTypeOf("string");
            expect(rt2).not.toBe(rt1);

            // Replay rt1 -> 401 AUTH_TOKEN_REUSE_DETECTED and revoke entire family
            const replayRes = await request(bodyApp).post("/api/v1/auth/refresh").send({ refreshToken: rt1 });
            expect(replayRes.status).toBe(401);
            expect(replayRes.body).toMatchObject({
                success: false,
                error: { code: ErrorCode.AUTH_TOKEN_REUSE_DETECTED },
            });

            // Subsequent refresh with rt2 must ALSO fail with 401 because the family was revoked
            const afterReplayRes = await request(bodyApp).post("/api/v1/auth/refresh").send({ refreshToken: rt2 });
            expect(afterReplayRes.status).toBe(401);
            expect(afterReplayRes.body).toMatchObject({
                success: false,
                error: { code: ErrorCode.AUTH_TOKEN_REUSE_DETECTED },
            });
        });

        it("revokes entire family when store.rotate detects concurrent replay race", async () => {
            await createActiveUser({ userId: "race.user", password: "Password123" });

            const loginRes = await request(bodyApp).post("/api/v1/auth/login").send({
                userId: "race.user",
                password: "Password123",
            });
            const rt1: string = loginRes.body.data.refreshToken;

            // Legitimate request rotates rt1 -> rt2
            const winnerRes = await request(bodyApp).post("/api/v1/auth/refresh").send({ refreshToken: rt1 });
            expect(winnerRes.status).toBe(200);
            const rt2: string = winnerRes.body.data.refreshToken;

            // Simulate a concurrent racer that saw rt1 with revokedAt: null right before rotate() ran
            const racingStore: RefreshTokenStore = {
                create: (rec) => store.create(rec),
                findByTokenHash: async (hash) => {
                    const rec = await store.findByTokenHash(hash);
                    return rec ? { ...rec, revokedAt: null } : null;
                },
                rotate: (oldTokenId, nextRecord) => store.rotate(oldTokenId, nextRecord),
                revokeByTokenId: (tokenId, revokedAt) => store.revokeByTokenId(tokenId, revokedAt),
                revokeFamily: (familyId, revokedAt) => store.revokeFamily(familyId, revokedAt),
                revokeAllByUserId: (userId, revokedAt) => store.revokeAllByUserId(userId, revokedAt),
            };
            const racingApp = createApp({ env: bodyEnv, refreshTokenStore: racingStore });

            const loserRes = await request(racingApp).post("/api/v1/auth/refresh").send({ refreshToken: rt1 });
            expect(loserRes.status).toBe(401);
            expect(loserRes.body.error.code).toBe(ErrorCode.AUTH_TOKEN_REUSE_DETECTED);

            // The rotated token from the winner must now also be revoked because the family was revoked
            const followUpRes = await request(bodyApp).post("/api/v1/auth/refresh").send({ refreshToken: rt2 });
            expect(followUpRes.status).toBe(401);
            expect(followUpRes.body.error.code).toBe(ErrorCode.AUTH_TOKEN_REUSE_DETECTED);
        });

        it("rejects invalid, expired, and inactive-user refresh tokens with 401", async () => {
            const user = await createActiveUser({ userId: "expire.user", password: "Password123" });

            const invalidRes = await request(bodyApp)
                .post("/api/v1/auth/refresh")
                .send({ refreshToken: "not-a-real-refresh-token" });
            expect(invalidRes.status).toBe(401);
            expect(invalidRes.body.error.code).toBe(ErrorCode.AUTH_TOKEN_INVALID);

            const loginRes = await request(bodyApp).post("/api/v1/auth/login").send({
                userId: "expire.user",
                password: "Password123",
            });
            const rt1: string = loginRes.body.data.refreshToken;

            // Force expiration in DB
            await RefreshTokenModel.updateMany(
                { userId: user._id.toString() },
                { $set: { expiresAt: new Date(Date.now() - 1000) } },
            );

            const expiredRes = await request(bodyApp).post("/api/v1/auth/refresh").send({ refreshToken: rt1 });
            expect(expiredRes.status).toBe(401);
            expect(expiredRes.body.error.code).toBe(ErrorCode.AUTH_TOKEN_EXPIRED);

            // New login then soft-delete user
            const login2Res = await request(bodyApp).post("/api/v1/auth/login").send({
                userId: "expire.user",
                password: "Password123",
            });
            const rt2: string = login2Res.body.data.refreshToken;
            await UserModel.updateOne({ _id: user._id }, { $set: { deletedAt: new Date() } });

            const inactiveRes = await request(bodyApp).post("/api/v1/auth/refresh").send({ refreshToken: rt2 });
            expect(inactiveRes.status).toBe(401);
            expect(inactiveRes.body.error.code).toBe(ErrorCode.AUTH_USER_INACTIVE);
        });
    });

    describe("REFRESH_TOKEN_TRANSPORT=cookie mode", () => {
        it("sets HttpOnly cookie on login, rotates cookie on refresh, and clears cookie on logout without exposing refreshToken in JSON body", async () => {
            await createActiveUser({ userId: "cookie.user", password: "Password123" });

            const cookieEnv = makeTestEnv({
                REFRESH_TOKEN_TRANSPORT: "cookie",
                REFRESH_TOKEN_COOKIE_NAME: "corp_rt",
                COOKIE_SECURE: "true",
                COOKIE_SAME_SITE: "strict",
            });
            const cookieApp = createApp({ env: cookieEnv, refreshTokenStore: store });

            const loginRes = await request(cookieApp).post("/api/v1/auth/login").send({
                userId: "cookie.user",
                password: "Password123",
            });
            expect(loginRes.status).toBe(200);
            expect(loginRes.body.data.accessToken).toBeTypeOf("string");
            expect(loginRes.body.data.refreshToken).toBeUndefined();

            const loginCookies = getSetCookies(loginRes);
            const rawLoginCookie = loginCookies.find((c) => c.startsWith("corp_rt="));
            expect(rawLoginCookie).toBeDefined();
            expect(rawLoginCookie).toContain("HttpOnly");
            expect(rawLoginCookie).toContain("Path=/api/v1/auth");
            expect(rawLoginCookie).toContain("SameSite=Strict");
            expect(rawLoginCookie).toContain("Secure");

            const cookiePair1 = extractCookiePair(loginCookies, "corp_rt");

            // Refresh using cookie (no body needed)
            const refreshRes = await request(cookieApp).post("/api/v1/auth/refresh").set("Cookie", [cookiePair1]);
            expect(refreshRes.status).toBe(200);
            expect(refreshRes.body.data.accessToken).toBeTypeOf("string");
            expect(refreshRes.body.data.refreshToken).toBeUndefined();

            const refreshCookies = getSetCookies(refreshRes);
            const cookiePair2 = extractCookiePair(refreshCookies, "corp_rt");
            expect(cookiePair2).not.toBe(cookiePair1);

            // Logout using rotated cookie -> revokes token and clears cookie
            const logoutRes = await request(cookieApp).post("/api/v1/auth/logout").set("Cookie", [cookiePair2]);
            expect(logoutRes.status).toBe(200);
            const logoutCookies = getSetCookies(logoutRes);
            const clearedCookie = logoutCookies.find((c) => c.startsWith("corp_rt="));
            expect(clearedCookie).toBeDefined();
            expect(clearedCookie).toContain("Path=/api/v1/auth");
            expect(clearedCookie).toMatch(/Expires=Thu, 01 Jan 1970 00:00:00 GMT|Max-Age=0/);

            // Trying to refresh with the logged-out cookie fails and clears the cookie
            const postLogoutRefresh = await request(cookieApp)
                .post("/api/v1/auth/refresh")
                .set("Cookie", [cookiePair2]);
            expect(postLogoutRefresh.status).toBe(401);
            const postLogoutClear = getSetCookies(postLogoutRefresh).find((c) => c.startsWith("corp_rt="));
            expect(postLogoutClear).toBeDefined();
            expect(postLogoutClear).toContain("Path=/api/v1/auth");
            expect(postLogoutClear).toMatch(/Expires=Thu, 01 Jan 1970 00:00:00 GMT|Max-Age=0/);
        });

        it("clears refresh cookie on 401 AUTH_TOKEN_INVALID and AUTH_TOKEN_REUSE_DETECTED, but not on AUTH_TOKEN_MISSING", async () => {
            await createActiveUser({ userId: "cookie.fail", password: "Password123" });

            const cookieEnv = makeTestEnv({
                REFRESH_TOKEN_TRANSPORT: "cookie",
                REFRESH_TOKEN_COOKIE_NAME: "corp_rt",
                COOKIE_SECURE: "true",
                COOKIE_SAME_SITE: "strict",
            });
            const cookieApp = createApp({ env: cookieEnv, refreshTokenStore: store });

            // Missing cookie -> 401 AUTH_TOKEN_MISSING without Set-Cookie clear header
            const missingRes = await request(cookieApp).post("/api/v1/auth/refresh");
            expect(missingRes.status).toBe(401);
            expect(missingRes.body.error.code).toBe(ErrorCode.AUTH_TOKEN_MISSING);
            expect(getSetCookies(missingRes)).toHaveLength(0);

            // Invalid cookie -> 401 AUTH_TOKEN_INVALID and clears cookie
            const invalidRes = await request(cookieApp)
                .post("/api/v1/auth/refresh")
                .set("Cookie", ["corp_rt=bogus-invalid-token"]);
            expect(invalidRes.status).toBe(401);
            expect(invalidRes.body.error.code).toBe(ErrorCode.AUTH_TOKEN_INVALID);
            const invalidCleared = getSetCookies(invalidRes).find((c) => c.startsWith("corp_rt="));
            expect(invalidCleared).toBeDefined();
            expect(invalidCleared).toContain("Path=/api/v1/auth");
            expect(invalidCleared).toMatch(/Expires=Thu, 01 Jan 1970 00:00:00 GMT|Max-Age=0/);

            // Reuse detected -> 401 AUTH_TOKEN_REUSE_DETECTED and clears cookie
            const loginRes = await request(cookieApp).post("/api/v1/auth/login").send({
                userId: "cookie.fail",
                password: "Password123",
            });
            const cookiePair1 = extractCookiePair(getSetCookies(loginRes), "corp_rt");

            const rotateRes = await request(cookieApp).post("/api/v1/auth/refresh").set("Cookie", [cookiePair1]);
            expect(rotateRes.status).toBe(200);

            const replayRes = await request(cookieApp).post("/api/v1/auth/refresh").set("Cookie", [cookiePair1]);
            expect(replayRes.status).toBe(401);
            expect(replayRes.body.error.code).toBe(ErrorCode.AUTH_TOKEN_REUSE_DETECTED);
            const replayCleared = getSetCookies(replayRes).find((c) => c.startsWith("corp_rt="));
            expect(replayCleared).toBeDefined();
            expect(replayCleared).toContain("Path=/api/v1/auth");
            expect(replayCleared).toMatch(/Expires=Thu, 01 Jan 1970 00:00:00 GMT|Max-Age=0/);
        });
    });

    describe("Multi-device logout vs logout-all", () => {
        it("allows single-device logout without/with expired Access Token (idempotent) while keeping other devices active, and logout-all revokes all devices", async () => {
            const user = await createActiveUser({ userId: "multi.user", password: "Password123" });

            // Device A login
            const loginA = await request(bodyApp).post("/api/v1/auth/login").send({
                userId: "multi.user",
                password: "Password123",
            });
            const rtA: string = loginA.body.data.refreshToken;

            // Device B login
            const loginB = await request(bodyApp).post("/api/v1/auth/login").send({
                userId: "multi.user",
                password: "Password123",
            });
            const atB: string = loginB.body.data.accessToken;
            const rtB: string = loginB.body.data.refreshToken;

            // Logout Device A with an EXPIRED Access Token header (must still succeed)
            const expiredEnv = makeTestEnv({ JWT_ACCESS_EXPIRES_IN: "-1s" });
            const expiredAt = signAccessToken(
                { sub: user._id.toString(), userId: user.userId, tv: user.tokenVersion },
                {
                    accessSecret: expiredEnv.JWT_ACCESS_SECRET,
                    accessExpiresIn: expiredEnv.JWT_ACCESS_EXPIRES_IN,
                },
            );

            const logoutA1 = await request(bodyApp)
                .post("/api/v1/auth/logout")
                .set("Authorization", `Bearer ${expiredAt}`)
                .send({ refreshToken: rtA });
            expect(logoutA1.status).toBe(200);

            // Idempotent second logout for Device A without any Authorization header
            const logoutA2 = await request(bodyApp).post("/api/v1/auth/logout").send({ refreshToken: rtA });
            expect(logoutA2.status).toBe(200);

            // Device A refresh is now rejected
            const refreshA = await request(bodyApp).post("/api/v1/auth/refresh").send({ refreshToken: rtA });
            expect(refreshA.status).toBe(401);

            // Device B refresh still works!
            const refreshB = await request(bodyApp).post("/api/v1/auth/refresh").send({ refreshToken: rtB });
            expect(refreshB.status).toBe(200);
            const rtB2: string = refreshB.body.data.refreshToken;

            // logout-all requires authenticate
            const unauthLogoutAll = await request(bodyApp).post("/api/v1/auth/logout-all");
            expect(unauthLogoutAll.status).toBe(401);

            // logout-all with Device B access token
            const logoutAllRes = await request(bodyApp)
                .post("/api/v1/auth/logout-all")
                .set("Authorization", `Bearer ${atB}`);
            expect(logoutAllRes.status).toBe(200);

            // Device B's access token is now immediately rejected (tokenVersion incremented)
            const meAfterLogoutAll = await request(bodyApp)
                .get("/api/v1/users/me")
                .set("Authorization", `Bearer ${atB}`);
            expect(meAfterLogoutAll.status).toBe(401);
            expect(meAfterLogoutAll.body.error.code).toBe(ErrorCode.AUTH_TOKEN_REVOKED);

            // Device B's refresh token is also revoked
            const refreshBAfterLogoutAll = await request(bodyApp)
                .post("/api/v1/auth/refresh")
                .send({ refreshToken: rtB2 });
            expect(refreshBAfterLogoutAll.status).toBe(401);
        });
    });

    describe("OpenAPI documentation registration", () => {
        it("exposes auth and self-service paths in /api-docs.json without duplication across createApp calls", async () => {
            const secondApp = createApp({ env: bodyEnv, refreshTokenStore: store });
            const res = await request(secondApp).get("/api-docs.json");

            expect(res.status).toBe(200);
            expect(res.body.paths["/api/v1/auth/signup"]?.post).toBeDefined();
            expect(res.body.paths["/api/v1/auth/login"]?.post).toBeDefined();
            expect(res.body.paths["/api/v1/auth/refresh"]?.post).toBeDefined();
            expect(res.body.paths["/api/v1/auth/logout"]?.post).toBeDefined();
            expect(res.body.paths["/api/v1/auth/logout-all"]?.post).toBeDefined();
            expect(res.body.paths["/api/v1/users/me"]?.get).toBeDefined();
            expect(res.body.paths["/api/v1/users/me/password"]?.patch).toBeDefined();
        });
    });
});
