import express from "express";
import jwt from "jsonwebtoken";
import mongoose from "mongoose";
import request from "supertest";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { loadEnv, type AppEnv } from "../../examples/reference-app/src/config/env.js";
import { createLogger } from "../../examples/reference-app/src/logger/winston-logger.js";
import { PERMISSION_CATALOG } from "../../examples/reference-app/src/permissions/catalog.js";
import { appendPermissionSnapshot } from "../../examples/reference-app/src/scripts/permissions-append.js";
import { initPermissionSnapshot } from "../../examples/reference-app/src/scripts/permissions-init.js";
import {
    createReferenceRepositories,
    type ReferenceUser,
} from "../../examples/reference-app/src/users/reference-user.js";
import { ErrorCode, RbacEngine, signAccessToken, type JwtConfig, type PermissionItem } from "../../src/core/index.js";
import {
    createAuthenticateMiddleware,
    createErrorHandler,
    createRequirePermission,
    getAuthContext,
    requestIdMiddleware,
    sendSerializedSuccess,
} from "../../src/express/index.js";
import { clearMemoryMongo, startMemoryMongo, stopMemoryMongo } from "../setup/mongo-memory.js";

const {
    models: { RoleModel, UserModel },
} = createReferenceRepositories();

function toJwtConfig(env: AppEnv): JwtConfig {
    return {
        accessSecret: env.JWT_ACCESS_SECRET,
        accessExpiresIn: env.JWT_ACCESS_EXPIRES_IN,
    };
}

function makeTestEnv(overrides: Record<string, string | undefined> = {}): AppEnv {
    return loadEnv({
        NODE_ENV: "test",
        PORT: "3000",
        MONGODB_URI: "mongodb://localhost:27017/auth_test",
        JWT_ACCESS_SECRET: "s".repeat(32),
        JWT_ACCESS_EXPIRES_IN: "15m",
        MAIL_FIXED_DOMAIN: "corp.internal",
        ...overrides,
    });
}

function createAuthTestApp(env: AppEnv) {
    const logger = createLogger({ nodeEnv: "test" });
    const repos = createReferenceRepositories();
    const rbac = new RbacEngine<ReferenceUser>({
        permissionSnapshots: repos.permissionSnapshots,
        roles: repos.roles,
    });
    const authenticate = createAuthenticateMiddleware<ReferenceUser>({
        jwt: toJwtConfig(env),
        users: repos.users,
        rbac,
    });
    const app = express();

    app.use(express.json());
    app.use(requestIdMiddleware);

    app.get("/protected/me", authenticate, (req, res) => {
        const auth = getAuthContext<ReferenceUser>(req);
        sendSerializedSuccess(res, {
            id: auth?.id,
            userId: auth?.userId,
            org: auth?.user.org,
            partname: auth?.user.partname,
            roleCodes: auth?.roleCodes,
            permissions: Array.from(auth?.permissions ?? []).sort(),
        });
    });

    app.get("/protected/users-read", authenticate, createRequirePermission("users:read"), (_req, res) => {
        sendSerializedSuccess(res, { allowed: true });
    });

    app.get("/protected/roles-read", authenticate, createRequirePermission("roles:read"), (_req, res) => {
        sendSerializedSuccess(res, { allowed: true });
    });

    app.get("/protected/legacy-perm", authenticate, createRequirePermission("legacy:perm"), (_req, res) => {
        sendSerializedSuccess(res, { allowed: true });
    });

    app.get("/protected/without-auth-middleware", createRequirePermission("users:read"), (_req, res) => {
        sendSerializedSuccess(res, { allowed: true });
    });

    app.use(createErrorHandler(logger));
    return app;
}

describe("authenticate & requirePermission middleware", () => {
    const env = makeTestEnv();
    const app = createAuthTestApp(env);

    beforeAll(async () => {
        await startMemoryMongo();
    });

    beforeEach(async () => {
        await clearMemoryMongo();
    });

    afterAll(async () => {
        await stopMemoryMongo();
    });

    it("rejects missing or malformed Authorization headers with 401", async () => {
        const missingRes = await request(app).get("/protected/me");
        expect(missingRes.status).toBe(401);
        expect(missingRes.body).toMatchObject({
            success: false,
            error: { code: ErrorCode.AUTH_UNAUTHORIZED },
        });

        const malformedHeaders = [
            "Basic dXNlcjpwYXNz",
            "Bearer",
            "Bearer   ",
            "Bearer token-one token-two",
            "just-a-raw-token",
        ];

        for (const header of malformedHeaders) {
            const res = await request(app).get("/protected/me").set("Authorization", header);
            expect(res.status).toBe(401);
            expect(res.body).toMatchObject({
                success: false,
                error: { code: ErrorCode.AUTH_TOKEN_INVALID },
            });
        }
    });

    it("rejects expired, tampered, wrong-type, and wrong-secret Access Tokens with 401", async () => {
        const expiredEnv = makeTestEnv({ JWT_ACCESS_EXPIRES_IN: "-1s" });
        const expiredToken = signAccessToken(
            { sub: new mongoose.Types.ObjectId().toString(), userId: "jdoe", tv: 0 },
            toJwtConfig(expiredEnv),
        );

        const expiredRes = await request(app).get("/protected/me").set("Authorization", `Bearer ${expiredToken}`);
        expect(expiredRes.status).toBe(401);
        expect(expiredRes.body).toMatchObject({
            success: false,
            error: { code: ErrorCode.AUTH_TOKEN_EXPIRED },
        });

        const validToken = signAccessToken(
            { sub: new mongoose.Types.ObjectId().toString(), userId: "jdoe", tv: 0 },
            toJwtConfig(env),
        );
        const tamperedToken = `${validToken.slice(0, -4)}xxxx`;

        const tamperedRes = await request(app).get("/protected/me").set("Authorization", `Bearer ${tamperedToken}`);
        expect(tamperedRes.status).toBe(401);
        expect(tamperedRes.body).toMatchObject({
            success: false,
            error: { code: ErrorCode.AUTH_TOKEN_INVALID },
        });

        const wrongSecretToken = jwt.sign(
            { sub: new mongoose.Types.ObjectId().toString(), userId: "jdoe", tv: 0, type: "access" },
            "z".repeat(32),
            { algorithm: "HS256", expiresIn: "15m" },
        );
        const wrongSecretRes = await request(app)
            .get("/protected/me")
            .set("Authorization", `Bearer ${wrongSecretToken}`);
        expect(wrongSecretRes.status).toBe(401);
        expect(wrongSecretRes.body).toMatchObject({
            success: false,
            error: { code: ErrorCode.AUTH_TOKEN_INVALID },
        });

        const wrongTypeToken = jwt.sign(
            { sub: new mongoose.Types.ObjectId().toString(), userId: "jdoe", tv: 0, type: "refresh" },
            env.JWT_ACCESS_SECRET,
            { algorithm: "HS256", expiresIn: "15m" },
        );
        const wrongTypeRes = await request(app).get("/protected/me").set("Authorization", `Bearer ${wrongTypeToken}`);
        expect(wrongTypeRes.status).toBe(401);
        expect(wrongTypeRes.body).toMatchObject({
            success: false,
            error: { code: ErrorCode.AUTH_TOKEN_INVALID },
        });

        const wrongAlgToken = jwt.sign(
            { sub: new mongoose.Types.ObjectId().toString(), userId: "jdoe", tv: 0, type: "access" },
            env.JWT_ACCESS_SECRET,
            { algorithm: "HS384", expiresIn: "15m" },
        );
        const wrongAlgRes = await request(app).get("/protected/me").set("Authorization", `Bearer ${wrongAlgToken}`);
        expect(wrongAlgRes.status).toBe(401);
        expect(wrongAlgRes.body).toMatchObject({
            success: false,
            error: { code: ErrorCode.AUTH_TOKEN_INVALID },
        });
    });

    it("injects req.auth for valid ACTIVE user and enforces requirePermission exact matching", async () => {
        await initPermissionSnapshot(PERMISSION_CATALOG);

        const viewerRole = await RoleModel.create({
            code: "USER_VIEWER",
            name: "User Viewer",
            permissionKeys: ["users:read", "users:*", "*:*"],
        });

        const user = await UserModel.create({
            userId: "jdoe",
            org: "ENG",
            partname: "Platform",
            passwordHash: "hash",
            status: "ACTIVE",
            roleIds: [viewerRole._id],
            tokenVersion: 0,
        });

        const accessToken = signAccessToken(
            { sub: user._id.toString(), userId: user.userId, tv: user.tokenVersion },
            toJwtConfig(env),
        );

        const meRes = await request(app).get("/protected/me").set("Authorization", `Bearer ${accessToken}`);
        expect(meRes.status).toBe(200);
        expect(meRes.body).toMatchObject({
            success: true,
            data: {
                id: user._id.toString(),
                userId: "jdoe",
                org: "ENG",
                partname: "Platform",
                roleCodes: ["USER_VIEWER"],
                permissions: ["users:read"],
            },
        });

        const allowedRes = await request(app)
            .get("/protected/users-read")
            .set("Authorization", `Bearer ${accessToken}`);
        expect(allowedRes.status).toBe(200);

        const forbiddenRes = await request(app)
            .get("/protected/roles-read")
            .set("Authorization", `Bearer ${accessToken}`);
        expect(forbiddenRes.status).toBe(403);
        expect(forbiddenRes.body).toMatchObject({
            success: false,
            error: { code: ErrorCode.AUTH_FORBIDDEN },
        });

        const noAuthMiddlewareRes = await request(app).get("/protected/without-auth-middleware");
        expect(noAuthMiddlewareRes.status).toBe(401);
        expect(noAuthMiddlewareRes.body).toMatchObject({
            success: false,
            error: { code: ErrorCode.AUTH_UNAUTHORIZED },
        });
    });

    it("immediately rejects unexpired Access Token on role soft-delete, tokenVersion bump, soft-delete, or status change (Review Focus #3)", async () => {
        await initPermissionSnapshot(PERMISSION_CATALOG);

        const role = await RoleModel.create({
            code: "ROLE_READER",
            name: "Role Reader",
            permissionKeys: ["roles:read"],
        });

        const user = await UserModel.create({
            userId: "alice",
            org: "SEC",
            partname: "IAM",
            passwordHash: "hash",
            status: "ACTIVE",
            roleIds: [role._id],
            tokenVersion: 1,
        });

        const token = signAccessToken(
            { sub: user._id.toString(), userId: user.userId, tv: user.tokenVersion },
            toJwtConfig(env),
        );

        // 1. Initially passes requirePermission('roles:read')
        const initialRes = await request(app).get("/protected/roles-read").set("Authorization", `Bearer ${token}`);
        expect(initialRes.status).toBe(200);

        // 2. Role soft-deleted -> immediately 403 AUTH_FORBIDDEN
        await RoleModel.updateOne({ _id: role._id }, { $set: { deletedAt: new Date() } });
        const afterRoleDeleteRes = await request(app)
            .get("/protected/roles-read")
            .set("Authorization", `Bearer ${token}`);
        expect(afterRoleDeleteRes.status).toBe(403);
        expect(afterRoleDeleteRes.body).toMatchObject({
            success: false,
            error: { code: ErrorCode.AUTH_FORBIDDEN },
        });

        // 3. User tokenVersion incremented -> immediately 401 AUTH_TOKEN_REVOKED
        await UserModel.updateOne({ _id: user._id }, { $inc: { tokenVersion: 1 } });
        const afterTvBumpRes = await request(app).get("/protected/me").set("Authorization", `Bearer ${token}`);
        expect(afterTvBumpRes.status).toBe(401);
        expect(afterTvBumpRes.body).toMatchObject({
            success: false,
            error: { code: ErrorCode.AUTH_TOKEN_REVOKED },
        });

        // Reset tokenVersion back to 1 so status/deletedAt checks are tested in isolation
        await UserModel.updateOne({ _id: user._id }, { $set: { tokenVersion: 1 } });

        // 4. User status changed to REJECTED -> immediately 401 AUTH_USER_INACTIVE
        await UserModel.updateOne({ _id: user._id }, { $set: { status: "REJECTED" } });
        const rejectedRes = await request(app).get("/protected/me").set("Authorization", `Bearer ${token}`);
        expect(rejectedRes.status).toBe(401);
        expect(rejectedRes.body).toMatchObject({
            success: false,
            error: { code: ErrorCode.AUTH_USER_INACTIVE },
        });

        // 5. User status changed to PENDING -> immediately 401 AUTH_USER_INACTIVE
        await UserModel.updateOne({ _id: user._id }, { $set: { status: "PENDING" } });
        const pendingRes = await request(app).get("/protected/me").set("Authorization", `Bearer ${token}`);
        expect(pendingRes.status).toBe(401);
        expect(pendingRes.body).toMatchObject({
            success: false,
            error: { code: ErrorCode.AUTH_USER_INACTIVE },
        });

        // 6. User soft-deleted while status is ACTIVE -> immediately 401 AUTH_USER_INACTIVE
        await UserModel.updateOne({ _id: user._id }, { $set: { status: "ACTIVE", deletedAt: new Date() } });
        const softDeletedRes = await request(app).get("/protected/me").set("Authorization", `Bearer ${token}`);
        expect(softDeletedRes.status).toBe(401);
        expect(softDeletedRes.body).toMatchObject({
            success: false,
            error: { code: ErrorCode.AUTH_USER_INACTIVE },
        });
    });

    it("excludes permissions removed in snapshot v2 even when Role still contains them (Review Focus #2)", async () => {
        const legacyPermission: PermissionItem = {
            key: "legacy:perm",
            resource: "legacy",
            action: "perm",
            category: "legacy",
            description: "Legacy permission to be removed in v2",
        };

        // v1 snapshot includes legacy:perm
        const v1Catalog = [...PERMISSION_CATALOG, legacyPermission];
        await initPermissionSnapshot(v1Catalog, "v1 with legacy:perm");

        const role = await RoleModel.create({
            code: "MIXED_ROLE",
            name: "Mixed Role",
            permissionKeys: ["legacy:perm", "users:read"],
        });

        const user = await UserModel.create({
            userId: "bob",
            org: "OPS",
            partname: "SRE",
            passwordHash: "hash",
            status: "ACTIVE",
            roleIds: [role._id],
            tokenVersion: 0,
        });

        const token = signAccessToken(
            { sub: user._id.toString(), userId: user.userId, tv: user.tokenVersion },
            toJwtConfig(env),
        );

        // Under v1 snapshot, both legacy:perm and users:read pass
        const v1LegacyRes = await request(app).get("/protected/legacy-perm").set("Authorization", `Bearer ${token}`);
        expect(v1LegacyRes.status).toBe(200);

        const v1UsersRes = await request(app).get("/protected/users-read").set("Authorization", `Bearer ${token}`);
        expect(v1UsersRes.status).toBe(200);

        // Append v2 snapshot removing legacy:perm
        const appendResult = await appendPermissionSnapshot(PERMISSION_CATALOG, "v2 removes legacy:perm");
        expect(appendResult.appended).toBe(true);
        expect(appendResult.snapshot.version).toBe(2);

        // Under v2 snapshot, users:read still passes (200), but legacy:perm is rejected (403 AUTH_FORBIDDEN)
        const v2UsersRes = await request(app).get("/protected/users-read").set("Authorization", `Bearer ${token}`);
        expect(v2UsersRes.status).toBe(200);

        const v2LegacyRes = await request(app).get("/protected/legacy-perm").set("Authorization", `Bearer ${token}`);
        expect(v2LegacyRes.status).toBe(403);
        expect(v2LegacyRes.body).toMatchObject({
            success: false,
            error: { code: ErrorCode.AUTH_FORBIDDEN },
        });
    });
});
