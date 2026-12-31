import request from "supertest";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { createApp } from "../../examples/reference-app/src/app.js";
import { loadEnv, type AppEnv } from "../../examples/reference-app/src/config/env.js";
import { PERMISSION_CATALOG } from "../../examples/reference-app/src/permissions/catalog.js";
import { initPermissionSnapshot } from "../../examples/reference-app/src/scripts/permissions-init.js";
import { seedInitialRoles } from "../../examples/reference-app/src/scripts/seed-roles.js";
import { createReferenceRepositories } from "../../examples/reference-app/src/users/reference-user.js";
import { ErrorCode, hashPassword } from "../../src/core/index.js";
import { clearMemoryMongo, startMemoryMongo, stopMemoryMongo } from "../setup/mongo-memory.js";

const {
    models: { RoleModel, UserModel },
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
        MAIL_FIXED_DOMAIN: "corp.internal",
        ...overrides,
    });
}

describe("User self-service endpoints (/api/v1/users/me)", () => {
    let env: AppEnv;
    let app: ReturnType<typeof createApp>;

    beforeAll(async () => {
        await startMemoryMongo();
    });

    beforeEach(async () => {
        await clearMemoryMongo();
        await initPermissionSnapshot(PERMISSION_CATALOG);
        await seedInitialRoles();

        env = makeTestEnv();
        app = createApp({
            env,
            refreshTokenStore: createReferenceRepositories().refreshTokenStore,
        });
    });

    afterAll(async () => {
        await stopMemoryMongo();
    });

    it("GET /api/v1/users/me requires authenticate and returns safe profile without passwordHash or email", async () => {
        const unauthRes = await request(app).get("/api/v1/users/me");
        expect(unauthRes.status).toBe(401);
        expect(unauthRes.body).toMatchObject({
            success: false,
            error: { code: ErrorCode.AUTH_UNAUTHORIZED },
        });

        const viewerRole = await RoleModel.create({
            code: "PROFILE_TESTER",
            name: "Profile Tester",
            permissionKeys: ["users:read", "roles:read"],
        });
        const userRole = await RoleModel.findOne({ code: "USER" }).lean();

        const user = await UserModel.create({
            userId: "self.user",
            org: "Security",
            partname: "IAM Team",
            passwordHash: await hashPassword("InitialPass1"),
            status: "ACTIVE",
            roleIds: userRole ? [userRole._id, viewerRole._id] : [viewerRole._id],
            tokenVersion: 0,
        });

        const loginRes = await request(app).post("/api/v1/auth/login").send({
            userId: "self.user",
            password: "InitialPass1",
        });
        expect(loginRes.status).toBe(200);
        const accessToken: string = loginRes.body.data.accessToken;

        const meRes = await request(app).get("/api/v1/users/me").set("Authorization", `Bearer ${accessToken}`);

        expect(meRes.status).toBe(200);
        expect(meRes.body.success).toBe(true);
        expect(meRes.body.data).toMatchObject({
            id: user._id.toString(),
            userId: "self.user",
            org: "Security",
            partname: "IAM Team",
            status: "ACTIVE",
            roles: ["PROFILE_TESTER", "USER"],
            permissions: ["roles:read", "users:read"],
        });
        expect(meRes.body.data.createdAt).toBeTypeOf("string");
        expect(meRes.body.data.updatedAt).toBeTypeOf("string");
        expect(meRes.body.data.passwordHash).toBeUndefined();
        expect(meRes.body.data.email).toBeUndefined();
    });

    it("PATCH /api/v1/users/me/password rejects unauthenticated, weak password, and wrong currentPassword", async () => {
        const unauthRes = await request(app).patch("/api/v1/users/me/password").send({
            currentPassword: "InitialPass1",
            newPassword: "UpdatedPass2",
        });
        expect(unauthRes.status).toBe(401);

        await UserModel.create({
            userId: "pw.user",
            org: "ENG",
            partname: "Backend",
            passwordHash: await hashPassword("InitialPass1"),
            status: "ACTIVE",
            roleIds: [],
            tokenVersion: 0,
        });

        const loginRes = await request(app).post("/api/v1/auth/login").send({
            userId: "pw.user",
            password: "InitialPass1",
        });
        const accessToken: string = loginRes.body.data.accessToken;

        const weakRes = await request(app)
            .patch("/api/v1/users/me/password")
            .set("Authorization", `Bearer ${accessToken}`)
            .send({
                currentPassword: "InitialPass1",
                newPassword: "weak",
            });
        expect(weakRes.status).toBe(400);
        expect(weakRes.body.error.code).toBe(ErrorCode.VALIDATION_ERROR);

        const wrongCurrentRes = await request(app)
            .patch("/api/v1/users/me/password")
            .set("Authorization", `Bearer ${accessToken}`)
            .send({
                currentPassword: "WrongPassword1",
                newPassword: "UpdatedPass2",
            });
        expect([400, 401]).toContain(wrongCurrentRes.status);
        expect(wrongCurrentRes.body).toMatchObject({
            success: false,
            error: { code: ErrorCode.AUTH_INVALID_CREDENTIALS },
        });
    });

    it("PATCH /api/v1/users/me/password updates passwordHash, bumps tokenVersion, revokes all refresh tokens, and allows login with new password", async () => {
        const user = await UserModel.create({
            userId: "rotate.pw",
            org: "ENG",
            partname: "Backend",
            passwordHash: await hashPassword("InitialPass1"),
            status: "ACTIVE",
            roleIds: [],
            tokenVersion: 0,
        });

        // Two active sessions on two devices
        const login1 = await request(app).post("/api/v1/auth/login").send({
            userId: "rotate.pw",
            password: "InitialPass1",
        });
        const login2 = await request(app).post("/api/v1/auth/login").send({
            userId: "rotate.pw",
            password: "InitialPass1",
        });
        const at1: string = login1.body.data.accessToken;
        const rt1: string = login1.body.data.refreshToken;
        const at2: string = login2.body.data.accessToken;
        const rt2: string = login2.body.data.refreshToken;

        const changeRes = await request(app)
            .patch("/api/v1/users/me/password")
            .set("Authorization", `Bearer ${at1}`)
            .send({
                currentPassword: "InitialPass1",
                newPassword: "NewStrongPass9",
            });

        expect(changeRes.status).toBe(200);
        expect(changeRes.body.success).toBe(true);

        const updatedUser = await UserModel.findById(user._id).lean();
        expect(updatedUser?.tokenVersion).toBe(1);

        // Old access tokens on both devices immediately fail with 401
        const oldAt1Res = await request(app).get("/api/v1/users/me").set("Authorization", `Bearer ${at1}`);
        expect(oldAt1Res.status).toBe(401);
        expect(oldAt1Res.body.error.code).toBe(ErrorCode.AUTH_TOKEN_REVOKED);

        const oldAt2Res = await request(app).get("/api/v1/users/me").set("Authorization", `Bearer ${at2}`);
        expect(oldAt2Res.status).toBe(401);
        expect(oldAt2Res.body.error.code).toBe(ErrorCode.AUTH_TOKEN_REVOKED);

        // Old refresh tokens on both devices immediately fail with 401
        const oldRt1Res = await request(app).post("/api/v1/auth/refresh").send({ refreshToken: rt1 });
        expect(oldRt1Res.status).toBe(401);

        const oldRt2Res = await request(app).post("/api/v1/auth/refresh").send({ refreshToken: rt2 });
        expect(oldRt2Res.status).toBe(401);

        // Old password no longer works
        const oldPwLogin = await request(app).post("/api/v1/auth/login").send({
            userId: "rotate.pw",
            password: "InitialPass1",
        });
        expect(oldPwLogin.status).toBe(401);

        // New password logs in cleanly and accesses /users/me
        const newPwLogin = await request(app).post("/api/v1/auth/login").send({
            userId: "rotate.pw",
            password: "NewStrongPass9",
        });
        expect(newPwLogin.status).toBe(200);
        const newAt: string = newPwLogin.body.data.accessToken;

        const newMeRes = await request(app).get("/api/v1/users/me").set("Authorization", `Bearer ${newAt}`);
        expect(newMeRes.status).toBe(200);
        expect(newMeRes.body.data.userId).toBe("rotate.pw");
    });

    it("PATCH /api/v1/users/me/password clears refresh cookie in cookie transport mode", async () => {
        await UserModel.create({
            userId: "cookie.pw",
            org: "ENG",
            partname: "Backend",
            passwordHash: await hashPassword("InitialPass1"),
            status: "ACTIVE",
            roleIds: [],
            tokenVersion: 0,
        });

        const cookieEnv = makeTestEnv({
            REFRESH_TOKEN_TRANSPORT: "cookie",
            REFRESH_TOKEN_COOKIE_NAME: "corp_rt",
            COOKIE_SECURE: "true",
            COOKIE_SAME_SITE: "strict",
        });
        const cookieApp = createApp({
            env: cookieEnv,
            refreshTokenStore: createReferenceRepositories().refreshTokenStore,
        });

        const loginRes = await request(cookieApp).post("/api/v1/auth/login").send({
            userId: "cookie.pw",
            password: "InitialPass1",
        });
        expect(loginRes.status).toBe(200);
        const accessToken: string = loginRes.body.data.accessToken;

        const changeRes = await request(cookieApp)
            .patch("/api/v1/users/me/password")
            .set("Authorization", `Bearer ${accessToken}`)
            .send({
                currentPassword: "InitialPass1",
                newPassword: "UpdatedPass9",
            });
        expect(changeRes.status).toBe(200);

        const rawSetCookie = changeRes.headers["set-cookie"];
        let setCookies: string[];
        if (Array.isArray(rawSetCookie)) {
            setCookies = rawSetCookie;
        } else if (rawSetCookie) {
            setCookies = [rawSetCookie];
        } else {
            setCookies = [];
        }
        const clearedCookie = setCookies.find((c) => c.startsWith("corp_rt="));
        expect(clearedCookie).toBeDefined();
        expect(clearedCookie).toContain("Path=/api/v1/auth");
        expect(clearedCookie).toMatch(/Expires=Thu, 01 Jan 1970 00:00:00 GMT|Max-Age=0/);
    });
});
