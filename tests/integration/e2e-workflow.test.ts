import request from "supertest";
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { createApp } from "../../examples/reference-app/src/app.js";
import { loadEnv, type AppEnv } from "../../examples/reference-app/src/config/env.js";
import { PERMISSION_CATALOG } from "../../examples/reference-app/src/permissions/catalog.js";
import { appendPermissionSnapshot } from "../../examples/reference-app/src/scripts/permissions-append.js";
import { initPermissionSnapshot } from "../../examples/reference-app/src/scripts/permissions-init.js";
import { seedUsers } from "../../examples/reference-app/src/scripts/seed-users.js";
import { seedInitialRoles } from "../../examples/reference-app/src/scripts/seed-roles.js";
import { createReferenceRepositories } from "../../examples/reference-app/src/users/reference-user.js";
import { ErrorCode } from "../../src/core/index.js";
import type { MailMessage, MailProvider } from "../../src/password-reset/index.js";
import { clearMemoryMongo, startMemoryMongo, stopMemoryMongo } from "../setup/mongo-memory.js";

function makeTestEnv(overrides: Record<string, string | undefined> = {}): AppEnv {
    return loadEnv({
        NODE_ENV: "test",
        PORT: "3000",
        MONGODB_URI: "mongodb://localhost:27017/auth_e2e_test",
        JWT_ACCESS_SECRET: "e2e-test-secret-key-at-least-32-chars!!",
        JWT_ACCESS_EXPIRES_IN: "15m",
        REFRESH_TOKEN_TTL_DAYS: "7",
        REFRESH_TOKEN_TRANSPORT: "body",
        REFRESH_TOKEN_COOKIE_NAME: "refresh_token",
        COOKIE_SECURE: "false",
        COOKIE_SAME_SITE: "lax",
        ENABLE_EMAIL_PASSWORD_RESET: "true",
        MAIL_FIXED_DOMAIN: "corp.internal",
        MAIL_PROVIDER: "console",
        MAIL_FROM: "no-reply@corp.internal",
        PASSWORD_RESET_URL_BASE: "https://portal.corp.internal/reset-password",
        PASSWORD_RESET_TOKEN_TTL_MIN: "30",
        ENABLE_SWAGGER: "true",
        ...overrides,
    });
}

function extractResetToken(html: string): string {
    const match = html.match(/token=([A-Za-z0-9_-]+)/);
    if (!match?.[1]) {
        throw new Error(`Expected reset token in email HTML, received: ${html}`);
    }
    return match[1];
}

describe("End-to-end Auth & RBAC workflow", () => {
    let env: AppEnv;
    let sentMessages: MailMessage[];
    let mailProvider: MailProvider;
    let app: ReturnType<typeof createApp>;

    beforeAll(async () => {
        await startMemoryMongo();
    });

    beforeEach(async () => {
        await clearMemoryMongo();
        env = makeTestEnv();
        sentMessages = [];
        mailProvider = {
            send: vi.fn(async (message: MailMessage) => {
                sentMessages.push(message);
            }),
        };
        app = createApp({
            env,
            refreshTokenStore: createReferenceRepositories().refreshTokenStore,
            mailProvider,
        });
    });

    afterAll(async () => {
        await stopMemoryMongo();
    });

    it("executes the complete bootstrap -> RBAC -> approval -> snapshot evolution -> password reset -> soft delete -> OpenAPI lifecycle", async () => {
        // 1. Bootstrap scripts: permissions:init -> seed:roles -> seed:users
        const initRes = await initPermissionSnapshot(PERMISSION_CATALOG);
        expect(initRes.created).toBe(true);
        expect(initRes.snapshot.version).toBe(1);

        const seedRolesRes = await seedInitialRoles();
        expect(seedRolesRes.snapshotVersion).toBe(1);
        expect(seedRolesRes.created.map((role) => role.code).sort()).toEqual(["SUPER_ADMIN", "USER"]);

        const seedUsersRes = await seedUsers([
            {
                userId: "root.admin",
                password: "RootAdminPassword1!",
                org: "HQ",
                partname: "Security",
                roleCodes: ["SUPER_ADMIN"],
            },
            {
                userId: "ops.admin",
                password: "OpsAdminPassword1!",
                org: "HQ",
                partname: "Operations",
                roleCodes: ["SUPER_ADMIN"],
            },
        ]);
        expect(seedUsersRes.created.map((u) => u.userId)).toEqual(["root.admin", "ops.admin"]);
        expect(seedUsersRes.created[0]?.status).toBe("ACTIVE");

        // 2. Admin login -> inspect v1 permissions -> create custom role USER_VIEWER
        const adminLoginRes = await request(app).post("/api/v1/auth/login").send({
            userId: "root.admin",
            password: "RootAdminPassword1!",
        });
        expect(adminLoginRes.status).toBe(200);
        expect(adminLoginRes.body.success).toBe(true);
        const adminAccessToken: string = adminLoginRes.body.data.accessToken;
        expect(adminLoginRes.body.data.user.roles).toContain("SUPER_ADMIN");

        const permsV1Res = await request(app)
            .get("/api/v1/permissions")
            .set("Authorization", `Bearer ${adminAccessToken}`);
        expect(permsV1Res.status).toBe(200);
        expect(permsV1Res.body.data.version).toBe(1);
        expect(permsV1Res.body.data.permissions).toHaveLength(PERMISSION_CATALOG.length);

        const createRoleRes = await request(app)
            .post("/api/v1/roles")
            .set("Authorization", `Bearer ${adminAccessToken}`)
            .send({
                code: "USER_VIEWER",
                name: "User Viewer",
                description: "Can read user directory",
                permissionKeys: ["users:read"],
            });
        expect(createRoleRes.status).toBe(201);
        const userViewerRoleId: string = createRoleRes.body.data.id;
        expect(createRoleRes.body.data).toMatchObject({
            code: "USER_VIEWER",
            permissionKeys: ["users:read"],
            isSystem: false,
        });

        // 3. Regular user signup -> blocked before admin approval (403)
        const signupRes = await request(app).post("/api/v1/auth/signup").send({
            userId: "alice.kim",
            password: "InitialUserPass1!",
            org: "Engineering",
            partname: "Platform",
        });
        expect(signupRes.status).toBe(201);
        const regularUserId: string = signupRes.body.data.id;
        expect(signupRes.body.data).toMatchObject({
            userId: "alice.kim",
            org: "Engineering",
            partname: "Platform",
            status: "PENDING",
        });

        const blockedLoginRes = await request(app).post("/api/v1/auth/login").send({
            userId: "alice.kim",
            password: "InitialUserPass1!",
        });
        expect(blockedLoginRes.status).toBe(403);
        expect(blockedLoginRes.body.error.code).toBe(ErrorCode.AUTH_ACCOUNT_NOT_ACTIVE);

        // 4. Admin approves user (assigning default USER role) + assigns USER_VIEWER role
        const approveRes = await request(app)
            .patch(`/api/v1/users/${regularUserId}/approval`)
            .set("Authorization", `Bearer ${adminAccessToken}`)
            .send({ decision: "APPROVE" });
        expect(approveRes.status).toBe(200);
        expect(approveRes.body.data.status).toBe("ACTIVE");
        expect((approveRes.body.data.roles as { code: string }[]).map((r) => r.code)).toContain("USER");

        const assignRoleRes = await request(app)
            .post(`/api/v1/users/${regularUserId}/roles`)
            .set("Authorization", `Bearer ${adminAccessToken}`)
            .send({ roleIds: [userViewerRoleId] });
        expect(assignRoleRes.status).toBe(200);
        expect((assignRoleRes.body.data.roles as { code: string }[]).map((r) => r.code).sort()).toEqual([
            "USER",
            "USER_VIEWER",
        ]);

        // 5. Regular user logs in -> /users/me (no email/passwordHash) -> GET /users (200) -> POST /roles (403)
        const userLoginRes = await request(app).post("/api/v1/auth/login").send({
            userId: "alice.kim",
            password: "InitialUserPass1!",
        });
        expect(userLoginRes.status).toBe(200);
        const oldUserAccessToken: string = userLoginRes.body.data.accessToken;
        const oldUserRefreshToken: string = userLoginRes.body.data.refreshToken;

        const meRes = await request(app).get("/api/v1/users/me").set("Authorization", `Bearer ${oldUserAccessToken}`);
        expect(meRes.status).toBe(200);
        expect(meRes.body.data).toMatchObject({
            id: regularUserId,
            userId: "alice.kim",
            org: "Engineering",
            partname: "Platform",
            status: "ACTIVE",
            permissions: ["users:read"],
        });
        expect(meRes.body.data).not.toHaveProperty("email");
        expect(meRes.body.data).not.toHaveProperty("passwordHash");

        const listUsersRes = await request(app)
            .get("/api/v1/users")
            .set("Authorization", `Bearer ${oldUserAccessToken}`);
        expect(listUsersRes.status).toBe(200);
        expect(listUsersRes.body.meta.total).toBe(3);

        const forbiddenCreateRoleRes = await request(app)
            .post("/api/v1/roles")
            .set("Authorization", `Bearer ${oldUserAccessToken}`)
            .send({ code: "UNAUTHORIZED_ROLE", name: "Nope", permissionKeys: [] });
        expect(forbiddenCreateRoleRes.status).toBe(403);
        expect(forbiddenCreateRoleRes.body.error.code).toBe(ErrorCode.AUTH_FORBIDDEN);

        // 6. Append snapshot v2 (adds audit:read) -> Admin updates USER_VIEWER -> v3 removes audit:read
        const v2Catalog = [
            ...PERMISSION_CATALOG,
            {
                key: "audit:read",
                resource: "audit",
                action: "read",
                category: "audit",
                description: "감사 로그 조회",
            },
        ];
        const appendV2Res = await appendPermissionSnapshot(v2Catalog, "Add audit:read permission");
        expect(appendV2Res.appended).toBe(true);
        expect(appendV2Res.snapshot.version).toBe(2);

        const permsV2Res = await request(app)
            .get("/api/v1/permissions")
            .set("Authorization", `Bearer ${adminAccessToken}`);
        expect(permsV2Res.status).toBe(200);
        expect(permsV2Res.body.data.version).toBe(2);
        expect((permsV2Res.body.data.permissions as { key: string }[]).some((p) => p.key === "audit:read")).toBe(true);

        const updateRoleV2Res = await request(app)
            .patch(`/api/v1/roles/${userViewerRoleId}`)
            .set("Authorization", `Bearer ${adminAccessToken}`)
            .send({ permissionKeys: ["users:read", "audit:read"] });
        expect(updateRoleV2Res.status).toBe(200);
        expect(updateRoleV2Res.body.data.permissionKeys).toEqual(["users:read", "audit:read"]);

        // Unexpired access token immediately reflects newly added permission
        const meV2Res = await request(app).get("/api/v1/users/me").set("Authorization", `Bearer ${oldUserAccessToken}`);
        expect(meV2Res.status).toBe(200);
        expect((meV2Res.body.data.permissions as string[]).sort()).toEqual(["audit:read", "users:read"]);

        // Append snapshot v3 removing audit:read -> effective permissions immediately drop audit:read
        const v3Catalog = [
            ...PERMISSION_CATALOG,
            {
                key: "reports:read",
                resource: "reports",
                action: "read",
                category: "reporting",
                description: "리포트 조회",
            },
        ];
        const appendV3Res = await appendPermissionSnapshot(v3Catalog, "Remove audit:read and add reports:read");
        expect(appendV3Res.appended).toBe(true);
        expect(appendV3Res.snapshot.version).toBe(3);

        const snapshotsHistoryRes = await request(app)
            .get("/api/v1/permissions/snapshots?page=1&limit=10")
            .set("Authorization", `Bearer ${adminAccessToken}`);
        expect(snapshotsHistoryRes.status).toBe(200);
        expect((snapshotsHistoryRes.body.data as { version: number }[]).map((s) => s.version)).toEqual([3, 2, 1]);

        const meV3Res = await request(app).get("/api/v1/users/me").set("Authorization", `Bearer ${oldUserAccessToken}`);
        expect(meV3Res.status).toBe(200);
        expect(meV3Res.body.data.permissions).toEqual(["users:read"]);

        // 7. Email password reset flow (request -> dynamic email -> confirm -> old tokens fail -> new login succeeds)
        const resetRequestRes = await request(app)
            .post("/api/v1/auth/password-reset/request")
            .send({ userId: "alice.kim" });
        expect(resetRequestRes.status).toBe(200);
        expect(sentMessages).toHaveLength(1);
        expect(sentMessages[0].to).toBe("alice.kim@corp.internal");

        const resetToken = extractResetToken(sentMessages[0].html);
        const resetConfirmRes = await request(app)
            .post("/api/v1/auth/password-reset/confirm")
            .send({ token: resetToken, newPassword: "ResetUserPass2!" });
        expect(resetConfirmRes.status).toBe(200);
        expect(resetConfirmRes.body.data.reset).toBe(true);

        // Old access and refresh tokens are immediately invalidated
        const oldAccessAfterReset = await request(app)
            .get("/api/v1/users/me")
            .set("Authorization", `Bearer ${oldUserAccessToken}`);
        expect(oldAccessAfterReset.status).toBe(401);

        const oldRefreshAfterReset = await request(app)
            .post("/api/v1/auth/refresh")
            .send({ refreshToken: oldUserRefreshToken });
        expect(oldRefreshAfterReset.status).toBe(401);

        // Login with new password succeeds
        const reloginRes = await request(app).post("/api/v1/auth/login").send({
            userId: "alice.kim",
            password: "ResetUserPass2!",
        });
        expect(reloginRes.status).toBe(200);
        const newUserAccessToken: string = reloginRes.body.data.accessToken;
        const newUserRefreshToken: string = reloginRes.body.data.refreshToken;

        // 8. Admin updates user org/partname -> Admin soft-deletes user -> unexpired access & refresh tokens fail (401)
        const updateUserRes = await request(app)
            .patch(`/api/v1/users/${regularUserId}`)
            .set("Authorization", `Bearer ${adminAccessToken}`)
            .send({ org: "Product", partname: "Core Platform" });
        expect(updateUserRes.status).toBe(200);
        expect(updateUserRes.body.data).toMatchObject({
            org: "Product",
            partname: "Core Platform",
        });

        const softDeleteRes = await request(app)
            .delete(`/api/v1/users/${regularUserId}`)
            .set("Authorization", `Bearer ${adminAccessToken}`);
        expect(softDeleteRes.status).toBe(200);
        expect(softDeleteRes.body.data.deleted).toBe(true);

        const accessAfterDelete = await request(app)
            .get("/api/v1/users/me")
            .set("Authorization", `Bearer ${newUserAccessToken}`);
        expect(accessAfterDelete.status).toBe(401);

        const refreshAfterDelete = await request(app)
            .post("/api/v1/auth/refresh")
            .send({ refreshToken: newUserRefreshToken });
        expect(refreshAfterDelete.status).toBe(401);

        // 9. OpenAPI spec check: /health + all 23 business endpoints from Spec §9 + BearerAuth security scheme
        const docsRes = await request(app).get("/api-docs.json");
        expect(docsRes.status).toBe(200);
        expect(docsRes.body.openapi).toMatch(/^3\.1\./);
        expect(docsRes.body.components?.securitySchemes?.BearerAuth).toMatchObject({
            type: "http",
            scheme: "bearer",
            bearerFormat: "JWT",
        });

        const paths = docsRes.body.paths as Record<string, Record<string, unknown>>;
        const expectedOperations: Array<[string, string]> = [
            // System (1)
            ["/health", "get"],
            // Auth (7)
            ["/api/v1/auth/signup", "post"],
            ["/api/v1/auth/login", "post"],
            ["/api/v1/auth/refresh", "post"],
            ["/api/v1/auth/logout", "post"],
            ["/api/v1/auth/logout-all", "post"],
            ["/api/v1/auth/password-reset/request", "post"],
            ["/api/v1/auth/password-reset/confirm", "post"],
            // Self-Service (2)
            ["/api/v1/users/me", "get"],
            ["/api/v1/users/me/password", "patch"],
            // Admin Users (7)
            ["/api/v1/users", "get"],
            ["/api/v1/users/{id}", "get"],
            ["/api/v1/users/{id}/approval", "patch"],
            ["/api/v1/users/{id}", "patch"],
            ["/api/v1/users/{id}", "delete"],
            ["/api/v1/users/{id}/roles", "post"],
            ["/api/v1/users/{id}/roles/{roleId}", "delete"],
            // Admin Roles (5)
            ["/api/v1/roles", "get"],
            ["/api/v1/roles/{id}", "get"],
            ["/api/v1/roles", "post"],
            ["/api/v1/roles/{id}", "patch"],
            ["/api/v1/roles/{id}", "delete"],
            // Admin Permissions (2)
            ["/api/v1/permissions", "get"],
            ["/api/v1/permissions/snapshots", "get"],
        ];

        expect(expectedOperations).toHaveLength(24);
        for (const [pathKey, method] of expectedOperations) {
            expect(
                paths[pathKey]?.[method],
                `Missing OpenAPI operation: ${method.toUpperCase()} ${pathKey}`,
            ).toBeDefined();
        }
    });
});
