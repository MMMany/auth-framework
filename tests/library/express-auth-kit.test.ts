import cookieParser from "cookie-parser";
import express, { type ErrorRequestHandler } from "express";
import jwt from "jsonwebtoken";
import request from "supertest";
import { describe, expect, it } from "vitest";
import { z } from "zod";
import {
    AppError,
    DEFAULT_AUTH_PERMISSIONS,
    ErrorCode,
    createAuthKit,
    createErrorHandler,
    getAuthContext,
    getRequestId,
    getValidated,
    noopLogger,
    notFoundHandler,
    redactSensitiveData,
    requestIdMiddleware,
    requireAuthContext,
    validateRequest,
    type CoreUser,
    type DefaultAuthPermissionKey,
    type PermissionItem,
    type ResponseSerializer,
} from "../../src/index.js";
import { BaseListUsersQuerySchema, hashPassword } from "../../src/core/index.js";
import { createInMemoryRepositories, createTestAccessToken } from "../../src/testing/index.js";

interface AppUser extends CoreUser {
    tenantId: string;
    displayName: string;
}

interface AppUserCreateExtra {
    tenantId: string;
    displayName: string;
}

interface AppUserUpdateExtra {
    displayName?: string;
}

interface AppUserListFilter {
    tenantId?: string;
}

type AppPermission = DefaultAuthPermissionKey | "orders:read" | "orders:write";

const APP_PERMISSIONS: readonly PermissionItem[] = [
    ...DEFAULT_AUTH_PERMISSIONS,
    {
        key: "orders:read",
        resource: "orders",
        action: "read",
        category: "orders",
        description: "Read orders",
    },
    {
        key: "orders:write",
        resource: "orders",
        action: "write",
        category: "orders",
        description: "Write orders",
    },
];

const TEST_JWT_CONFIG = {
    accessSecret: "super-secret-jwt-key-for-express-auth-kit-tests-32+",
    accessExpiresIn: "15m",
};

function getSetCookieHeaders(res: request.Response): string[] {
    const header = res.headers["set-cookie"];
    if (!header) {
        return [];
    }
    return Array.isArray(header) ? header : [header];
}

function extractCookiePair(setCookies: string[], cookieName: string): string {
    const matched = setCookies.find((entry) => entry.startsWith(`${cookieName}=`));
    if (!matched) {
        throw new Error(`Cookie "${cookieName}" not found in Set-Cookie: ${JSON.stringify(setCookies)}`);
    }
    return matched.split(";")[0];
}

async function seedStandardFixture() {
    const repos = createInMemoryRepositories<AppUser, AppUserCreateExtra, AppUserUpdateExtra, AppUserListFilter>({
        filterMatcher: (user, filter) => filter.tenantId === undefined || user.tenantId === filter.tenantId,
    });

    await repos.permissionSnapshots.create({
        version: 1,
        permissions: [...APP_PERMISSIONS],
        checksum: "v1-checksum",
        note: "initial",
    });

    const superAdminRole = await repos.roles.create({
        code: "SUPER_ADMIN",
        name: "Super Admin",
        description: "All permissions",
        permissionKeys: APP_PERMISSIONS.map((p) => p.key),
        isSystem: true,
    });

    const defaultUserRole = await repos.roles.create({
        code: "USER",
        name: "Standard User",
        description: "Default user",
        permissionKeys: ["orders:read"],
        isSystem: true,
    });

    const passwordHash = await hashPassword("AdminPass123!");
    const admin = await repos.users.create({
        userId: "admin",
        passwordHash,
        status: "ACTIVE",
        roleIds: [superAdminRole.id],
        tenantId: "acme",
        displayName: "Admin One",
    });

    const member = await repos.users.create({
        userId: "alice",
        passwordHash: await hashPassword("AlicePass123!"),
        status: "ACTIVE",
        roleIds: [defaultUserRole.id],
        tenantId: "acme",
        displayName: "Alice Member",
    });

    return { repos, superAdminRole, defaultUserRole, admin, member };
}

describe("Express 5 adapter & createAuthKit<TUser, TPermission>", () => {
    it("re-exports core symbols and helpers cleanly from root src/index.ts", () => {
        expect(typeof createAuthKit).toBe("function");
        expect(typeof createErrorHandler).toBe("function");
        expect(typeof redactSensitiveData).toBe("function");
        expect(ErrorCode.AUTH_UNAUTHORIZED).toBe("AUTH_UNAUTHORIZED");
        expect(() => noopLogger.child("test").info("noop")).not.toThrow();
    });

    it("supports custom AppUser + AppPermission end-to-end with signup extra, requirePermission, requireAnyPermission, roles & permissions routers", async () => {
        const { repos, admin, member } = await seedStandardFixture();

        const authKit = createAuthKit<
            AppUser,
            AppPermission,
            AppUserCreateExtra,
            AppUserUpdateExtra,
            AppUserListFilter
        >({
            jwt: TEST_JWT_CONFIG,
            refreshToken: { ttlDays: 7, transport: "body" },
            repositories: {
                users: repos.users,
                roles: repos.roles,
                permissionSnapshots: repos.permissionSnapshots,
                refreshTokens: repos.refreshTokenStore,
            },
        });

        const app = express();
        app.use(express.json());
        app.use(requestIdMiddleware);

        const customSignupSchema = z.object({
            userId: z.string().trim().toLowerCase().min(3),
            password: z.string().min(8),
            tenantId: z.string().trim().min(1),
            displayName: z.string().trim().min(1),
        });

        app.use(
            "/auth",
            authKit.routers.createAuthRouter({
                signupBodySchema: customSignupSchema,
                extractSignupExtra: (body) => ({
                    tenantId: body.tenantId,
                    displayName: body.displayName,
                }),
            }),
        );
        app.use("/roles", authKit.routers.createRolesRouter());
        app.use("/permissions", authKit.routers.createPermissionsRouter());

        app.get(
            "/orders",
            authKit.middleware.authenticate,
            authKit.middleware.requirePermission("orders:read"),
            (req, res) => {
                const ctx = authKit.context.requireAuthContext(req);
                res.status(200).json({
                    tenantId: ctx.user.tenantId,
                    displayName: ctx.user.displayName,
                    canWrite: ctx.permissions.has("orders:write"),
                });
            },
        );

        app.post(
            "/orders",
            authKit.middleware.authenticate,
            authKit.middleware.requirePermission("orders:write"),
            (_req, res) => {
                res.status(201).json({ created: true });
            },
        );

        app.get(
            "/orders/any",
            authKit.middleware.authenticate,
            authKit.middleware.requireAnyPermission(["orders:write", "orders:read"]),
            (_req, res) => {
                res.status(200).json({ ok: true });
            },
        );

        app.use(notFoundHandler);
        app.use(createErrorHandler());

        // 1. Signup with custom extra fields
        const signupRes = await request(app).post("/auth/signup").send({
            userId: "bob",
            password: "BobPassword1!",
            tenantId: "globex",
            displayName: "Bob Builder",
        });
        expect(signupRes.status).toBe(201);
        expect(signupRes.body.success).toBe(true);
        expect(signupRes.body.data).toMatchObject({
            userId: "bob",
            status: "PENDING",
            tenantId: "globex",
            displayName: "Bob Builder",
        });
        expect(signupRes.body.data.passwordHash).toBeUndefined();

        // 2. Login in body transport returns refreshToken & custom fields
        const loginRes = await request(app).post("/auth/login").send({
            userId: "alice",
            password: "AlicePass123!",
        });
        expect(loginRes.status).toBe(200);
        expect(loginRes.body.data.accessToken).toEqual(expect.any(String));
        expect(loginRes.body.data.refreshToken).toEqual(expect.any(String));
        expect(loginRes.body.data.user).toMatchObject({
            userId: "alice",
            tenantId: "acme",
            displayName: "Alice Member",
            roles: ["USER"],
            permissions: ["orders:read"],
        });
        expect(loginRes.body.data.user.passwordHash).toBeUndefined();

        const memberToken = loginRes.body.data.accessToken as string;
        const adminToken = createTestAccessToken(admin, TEST_JWT_CONFIG);

        // 3. Type-safe requirePermission & context.user.tenantId
        const readOrders = await request(app).get("/orders").set("Authorization", `Bearer ${memberToken}`);
        expect(readOrders.status).toBe(200);
        expect(readOrders.body).toEqual({
            tenantId: "acme",
            displayName: "Alice Member",
            canWrite: false,
        });

        const writeOrdersDenied = await request(app).post("/orders").set("Authorization", `Bearer ${memberToken}`);
        expect(writeOrdersDenied.status).toBe(403);
        expect(writeOrdersDenied.body.error).toMatchObject({
            code: ErrorCode.AUTH_FORBIDDEN,
            details: { required: "orders:write" },
        });

        const anyOrderAllowed = await request(app).get("/orders/any").set("Authorization", `Bearer ${memberToken}`);
        expect(anyOrderAllowed.status).toBe(200);

        // 4. Roles & Permissions routers
        const permRes = await request(app).get("/permissions").set("Authorization", `Bearer ${adminToken}`);
        expect(permRes.status).toBe(200);
        expect(permRes.body.data.version).toBe(1);

        const snapshotsRes = await request(app)
            .get("/permissions/snapshots?page=1&limit=10")
            .set("Authorization", `Bearer ${adminToken}`);
        expect(snapshotsRes.status).toBe(200);
        expect(snapshotsRes.body.data).toHaveLength(1);
        expect(snapshotsRes.body.meta).toMatchObject({
            page: 1,
            limit: 10,
            total: 1,
            totalPages: 1,
        });

        const createRoleRes = await request(app)
            .post("/roles")
            .set("Authorization", `Bearer ${adminToken}`)
            .send({
                code: "ORDER_MANAGER",
                name: "Order Manager",
                permissionKeys: ["orders:read", "orders:write"],
            });
        expect(createRoleRes.status).toBe(201);
        const createdRoleId = createRoleRes.body.data.id as string;

        const getRoleRes = await request(app)
            .get(`/roles/${createdRoleId}`)
            .set("Authorization", `Bearer ${adminToken}`);
        expect(getRoleRes.status).toBe(200);
        expect(getRoleRes.body.data.code).toBe("ORDER_MANAGER");

        const patchRoleRes = await request(app)
            .patch(`/roles/${createdRoleId}`)
            .set("Authorization", `Bearer ${adminToken}`)
            .send({ name: "Senior Order Manager" });
        expect(patchRoleRes.status).toBe(200);
        expect(patchRoleRes.body.data.name).toBe("Senior Order Manager");

        const delRoleRes = await request(app)
            .delete(`/roles/${createdRoleId}`)
            .set("Authorization", `Bearer ${adminToken}`);
        expect(delRoleRes.status).toBe(200);
        expect(delRoleRes.body.data.deleted).toBe(true);

        // 5. Authenticate error paths (revoked tokenVersion, invalid header, missing header)
        const noHeader = await request(app).get("/orders");
        expect(noHeader.status).toBe(401);
        expect(noHeader.body.error.code).toBe(ErrorCode.AUTH_UNAUTHORIZED);

        const badHeader = await request(app).get("/orders").set("Authorization", "Basic abc");
        expect(badHeader.status).toBe(401);
        expect(badHeader.body.error.code).toBe(ErrorCode.AUTH_TOKEN_INVALID);

        await repos.users.incrementTokenVersion(member.id);
        const revokedRes = await request(app).get("/orders").set("Authorization", `Bearer ${memberToken}`);
        expect(revokedRes.status).toBe(401);
        expect(revokedRes.body.error.code).toBe(ErrorCode.AUTH_TOKEN_REVOKED);
    });

    it("isolates cookie Path to custom mount path on login, refresh-failure, and logout (Review Focus #5)", async () => {
        const { repos } = await seedStandardFixture();

        const authKit = createAuthKit<AppUser, AppPermission>({
            jwt: TEST_JWT_CONFIG,
            refreshToken: {
                ttlDays: 14,
                transport: "cookie",
                cookie: {
                    name: "custom_rt",
                    path: "/custom/identity",
                    secure: false,
                    sameSite: "strict",
                },
            },
            repositories: repos,
        });

        const app = express();
        app.use(express.json());
        app.use(cookieParser());
        app.use("/custom/identity", authKit.routers.createAuthRouter());
        app.use(createErrorHandler());

        // 1. Login sets cookie with Path=/custom/identity and omits refreshToken from body
        const loginRes = await request(app).post("/custom/identity/login").send({
            userId: "alice",
            password: "AlicePass123!",
        });
        expect(loginRes.status).toBe(200);
        expect(loginRes.body.data.refreshToken).toBeUndefined();
        const loginCookies = getSetCookieHeaders(loginRes);
        expect(loginCookies).toHaveLength(1);
        expect(loginCookies[0]).toContain("custom_rt=");
        expect(loginCookies[0]).toContain("Path=/custom/identity");
        expect(loginCookies[0]).toContain("HttpOnly");
        expect(loginCookies[0]).toContain("SameSite=Strict");
        expect(loginCookies[0]).not.toContain("Path=/api/v1/auth");

        const firstCookie = extractCookiePair(loginCookies, "custom_rt");

        // 2. Refresh without cookie -> 401 AUTH_TOKEN_MISSING and MUST NOT clear cookie
        const missingRes = await request(app).post("/custom/identity/refresh").send({});
        expect(missingRes.status).toBe(401);
        expect(missingRes.body.error.code).toBe(ErrorCode.AUTH_TOKEN_MISSING);
        expect(getSetCookieHeaders(missingRes)).toHaveLength(0);

        // 3. Valid refresh rotates token and sets new cookie with Path=/custom/identity
        const refreshRes = await request(app).post("/custom/identity/refresh").set("Cookie", firstCookie).send({});
        expect(refreshRes.status).toBe(200);
        expect(refreshRes.body.data.refreshToken).toBeUndefined();
        const rotatedCookies = getSetCookieHeaders(refreshRes);
        expect(rotatedCookies[0]).toContain("Path=/custom/identity");
        const secondCookie = extractCookiePair(rotatedCookies, "custom_rt");
        expect(secondCookie).not.toBe(firstCookie);

        // 4. Replaying rotated cookie -> 401 AUTH_TOKEN_REUSE_DETECTED AND clears cookie with Path=/custom/identity
        const replayRes = await request(app).post("/custom/identity/refresh").set("Cookie", firstCookie).send({});
        expect(replayRes.status).toBe(401);
        expect(replayRes.body.error.code).toBe(ErrorCode.AUTH_TOKEN_REUSE_DETECTED);
        const replayClearCookies = getSetCookieHeaders(replayRes);
        expect(replayClearCookies).toHaveLength(1);
        expect(replayClearCookies[0]).toContain("custom_rt=;");
        expect(replayClearCookies[0]).toContain("Path=/custom/identity");

        // 5. Second cookie from same revoked family now also fails with 401 and clears cookie
        const familyRevokedRes = await request(app)
            .post("/custom/identity/refresh")
            .set("Cookie", secondCookie)
            .send({});
        expect(familyRevokedRes.status).toBe(401);
        expect(getSetCookieHeaders(familyRevokedRes)[0]).toContain("Path=/custom/identity");

        // 6. Fresh login + logout clears cookie with Path=/custom/identity
        const login2 = await request(app).post("/custom/identity/login").send({
            userId: "alice",
            password: "AlicePass123!",
        });
        const freshCookie = extractCookiePair(getSetCookieHeaders(login2), "custom_rt");
        const logoutRes = await request(app).post("/custom/identity/logout").set("Cookie", freshCookie).send({});
        expect(logoutRes.status).toBe(200);
        expect(logoutRes.body.data).toEqual({ loggedOut: true });
        const logoutCookies = getSetCookieHeaders(logoutRes);
        expect(logoutCookies).toHaveLength(1);
        expect(logoutCookies[0]).toContain("custom_rt=;");
        expect(logoutCookies[0]).toContain("Path=/custom/identity");

        // 7. Fresh login + logout-all clears cookie with Path=/custom/identity and revokes access token
        const login3 = await request(app).post("/custom/identity/login").send({
            userId: "alice",
            password: "AlicePass123!",
        });
        const token3 = login3.body.data.accessToken as string;
        const logoutAllRes = await request(app)
            .post("/custom/identity/logout-all")
            .set("Authorization", `Bearer ${token3}`)
            .send({});
        expect(logoutAllRes.status).toBe(200);
        expect(logoutAllRes.body.data).toEqual({ loggedOutAll: true });
        expect(getSetCookieHeaders(logoutAllRes)[0]).toContain("Path=/custom/identity");
    });

    it("coexists with host middleware setting req.auth without collision via WeakMap context (Review Focus #5)", async () => {
        const { repos, member } = await seedStandardFixture();
        const authKit = createAuthKit<AppUser, AppPermission>({
            jwt: TEST_JWT_CONFIG,
            refreshToken: { ttlDays: 7, transport: "body" },
            repositories: repos,
        });

        const app = express();
        app.use((req, _res, next) => {
            (req as unknown as Record<string, unknown>).auth = {
                hostCustom: 123,
                marker: "untouched",
            };
            next();
        });

        app.get("/protected", authKit.middleware.authenticate, (req, res) => {
            const libCtx = authKit.context.getAuthContext(req);
            const globalHelperCtx = getAuthContext<AppUser, AppPermission>(req);
            const hostAuth = (req as unknown as Record<string, unknown>).auth;
            res.status(200).json({
                libUserId: libCtx?.userId,
                libTenantId: libCtx?.user.tenantId,
                sameRef: libCtx === globalHelperCtx,
                hostAuth,
            });
        });

        app.get("/unauthenticated-require", (req, res, next) => {
            try {
                requireAuthContext(req);
                res.status(200).json({ ok: true });
            } catch (err) {
                next(err);
            }
        });

        app.use(createErrorHandler());

        const token = createTestAccessToken(member, TEST_JWT_CONFIG);
        const res = await request(app).get("/protected").set("Authorization", `Bearer ${token}`);

        expect(res.status).toBe(200);
        expect(res.body).toEqual({
            libUserId: "alice",
            libTenantId: "acme",
            sameRef: true,
            hostAuth: { hostCustom: 123, marker: "untouched" },
        });

        // Even though host set req.auth, requireAuthContext must NOT read req.auth!
        const unauthRes = await request(app).get("/unauthenticated-require");
        expect(unauthRes.status).toBe(401);
        expect(unauthRes.body.error.code).toBe(ErrorCode.AUTH_UNAUTHORIZED);
    });

    it("supports separated /users routers (self + admin-actions without profile-crud, then with profile-crud) and /me precedes /:id", async () => {
        const { repos, admin, member, superAdminRole } = await seedStandardFixture();
        const pendingUser = await repos.users.create({
            userId: "charlie",
            passwordHash: await hashPassword("CharliePass1!"),
            status: "PENDING",
            roleIds: [],
            tenantId: "globex",
            displayName: "Charlie Pending",
        });

        const authKit = createAuthKit<
            AppUser,
            AppPermission,
            AppUserCreateExtra,
            AppUserUpdateExtra,
            AppUserListFilter
        >({
            jwt: TEST_JWT_CONFIG,
            refreshToken: {
                ttlDays: 7,
                transport: "cookie",
                cookie: { name: "rt", path: "/api/auth", secure: false, sameSite: "lax" },
            },
            repositories: repos,
        });

        // Part A: Mount ONLY self + admin-actions (no profile CRUD)
        const appWithoutCrud = express();
        appWithoutCrud.use(express.json());
        appWithoutCrud.use(cookieParser());
        appWithoutCrud.use("/users", authKit.routers.createUserSelfRouter());
        appWithoutCrud.use("/users", authKit.routers.createUserAdminActionsRouter());
        appWithoutCrud.use(notFoundHandler);
        appWithoutCrud.use(createErrorHandler());

        const adminToken = createTestAccessToken(admin, TEST_JWT_CONFIG);
        const memberToken = createTestAccessToken(member, TEST_JWT_CONFIG);

        // GET /users/me works
        const meRes = await request(appWithoutCrud).get("/users/me").set("Authorization", `Bearer ${memberToken}`);
        expect(meRes.status).toBe(200);
        expect(meRes.body.data).toMatchObject({
            userId: "alice",
            tenantId: "acme",
            roles: ["USER"],
            permissions: ["orders:read"],
        });
        expect(meRes.body.data.passwordHash).toBeUndefined();

        // GET /users (profile CRUD not mounted) -> 404
        const listNotMounted = await request(appWithoutCrud).get("/users").set("Authorization", `Bearer ${adminToken}`);
        expect(listNotMounted.status).toBe(404);

        // PATCH /users/me/password updates password & clears refresh cookie
        const pwRes = await request(appWithoutCrud)
            .patch("/users/me/password")
            .set("Authorization", `Bearer ${memberToken}`)
            .send({ currentPassword: "AlicePass123!", newPassword: "NewAlicePass123!" });
        expect(pwRes.status).toBe(200);
        expect(pwRes.body.data).toEqual({ passwordChanged: true });
        expect(getSetCookieHeaders(pwRes)[0]).toContain("rt=;");
        expect(getSetCookieHeaders(pwRes)[0]).toContain("Path=/api/auth");

        // Old member token is immediately revoked after password change
        const afterPwMe = await request(appWithoutCrud).get("/users/me").set("Authorization", `Bearer ${memberToken}`);
        expect(afterPwMe.status).toBe(401);
        expect(afterPwMe.body.error.code).toBe(ErrorCode.AUTH_TOKEN_REVOKED);

        // Admin actions: approve, assign roles, revoke role, self-delete guard, soft delete
        const approveRes = await request(appWithoutCrud)
            .patch(`/users/${pendingUser.id}/approval`)
            .set("Authorization", `Bearer ${adminToken}`)
            .send({ decision: "APPROVE" });
        expect(approveRes.status).toBe(200);
        expect(approveRes.body.data.status).toBe("ACTIVE");

        const assignRes = await request(appWithoutCrud)
            .post(`/users/${pendingUser.id}/roles`)
            .set("Authorization", `Bearer ${adminToken}`)
            .send({ roleIds: [superAdminRole.id] });
        expect(assignRes.status).toBe(200);
        expect(assignRes.body.data.roleIds).toContain(superAdminRole.id);

        const revokeRes = await request(appWithoutCrud)
            .delete(`/users/${pendingUser.id}/roles/${superAdminRole.id}`)
            .set("Authorization", `Bearer ${adminToken}`);
        expect(revokeRes.status).toBe(200);
        expect(revokeRes.body.data.roleIds).not.toContain(superAdminRole.id);

        const selfDeleteRes = await request(appWithoutCrud)
            .delete(`/users/${admin.id}`)
            .set("Authorization", `Bearer ${adminToken}`);
        expect(selfDeleteRes.status).toBe(400);
        expect(selfDeleteRes.body.error.code).toBe(ErrorCode.USER_SELF_ACTION_FORBIDDEN);

        const deleteRes = await request(appWithoutCrud)
            .delete(`/users/${pendingUser.id}`)
            .set("Authorization", `Bearer ${adminToken}`);
        expect(deleteRes.status).toBe(200);
        expect(deleteRes.body.data.deleted).toBe(true);

        // Part B: Mount all three /users routers (self FIRST, then admin-actions, then profile-crud)
        const appWithCrud = express();
        appWithCrud.use(express.json());
        appWithCrud.use("/users", authKit.routers.createUserSelfRouter());
        appWithCrud.use("/users", authKit.routers.createUserAdminActionsRouter());
        appWithCrud.use(
            "/users",
            authKit.routers.createUserProfileCrudRouter({
                listQuerySchema: BaseListUsersQuerySchema.extend({
                    tenantId: z.string().trim().min(1).optional(),
                }),
                extractListFilter: (q) => ({ tenantId: q.tenantId }),
                updateBodySchema: z.object({
                    displayName: z.string().trim().min(1).max(100),
                }),
                extractUpdateExtra: (body) => ({ displayName: body.displayName }),
            }),
        );
        appWithCrud.use(createErrorHandler());

        // Static /users/me still beats parameterized /users/:id
        const adminMe = await request(appWithCrud).get("/users/me").set("Authorization", `Bearer ${adminToken}`);
        expect(adminMe.status).toBe(200);
        expect(adminMe.body.data.userId).toBe("admin");
        expect(adminMe.body.data.permissions).toContain("users:read");

        // GET /users with custom tenantId filter
        const listRes = await request(appWithCrud)
            .get("/users?tenantId=acme&page=1&limit=10")
            .set("Authorization", `Bearer ${adminToken}`);
        expect(listRes.status).toBe(200);
        expect(listRes.body.data).toHaveLength(2);
        expect(listRes.body.meta).toMatchObject({
            page: 1,
            limit: 10,
            total: 2,
            totalPages: 1,
            pagination: { page: 1, limit: 10, total: 2, totalPages: 1 },
        });

        // GET /users/:id
        const detailRes = await request(appWithCrud)
            .get(`/users/${member.id}`)
            .set("Authorization", `Bearer ${adminToken}`);
        expect(detailRes.status).toBe(200);
        expect(detailRes.body.data).toMatchObject({
            id: member.id,
            userId: "alice",
            displayName: "Alice Member",
        });

        // PATCH /users/:id with custom updateBodySchema
        const updateRes = await request(appWithCrud)
            .patch(`/users/${member.id}`)
            .set("Authorization", `Bearer ${adminToken}`)
            .send({ displayName: "Alice Updated" });
        expect(updateRes.status).toBe(200);
        expect(updateRes.body.data.displayName).toBe("Alice Updated");
    });

    it("supports custom ResponseSerializer, serializeUser, AppError next(err) propagation, Express 5 validateRequest, and duck-typed error handler", async () => {
        const { repos, admin } = await seedStandardFixture();

        const customSerializer: ResponseSerializer = {
            sendSuccess(res, data, options) {
                res.status(options?.statusCode ?? 200).json({
                    ok: true,
                    payload: data,
                    ...(options?.pagination ? { paging: options.pagination } : {}),
                });
            },
        };

        const authKit = createAuthKit<AppUser, AppPermission>({
            jwt: TEST_JWT_CONFIG,
            refreshToken: { ttlDays: 7, transport: "body" },
            repositories: repos,
            http: {
                serializer: customSerializer,
                serializeUser: (user) => ({
                    uid: user.id,
                    handle: user.userId,
                    tenant: user.tenantId,
                }),
            },
        });

        const hostErrors: unknown[] = [];
        const customErrorHandler: ErrorRequestHandler = (err, _req, res, _next) => {
            hostErrors.push(err);
            if (err instanceof AppError) {
                res.status(err.statusCode).json({
                    ok: false,
                    errCode: err.code,
                    errMsg: err.message,
                });
                return;
            }
            res.status(500).json({ ok: false, errCode: "UNEXPECTED" });
        };

        const hostApp = express();
        hostApp.use(express.json());
        hostApp.use("/users", authKit.routers.createUserSelfRouter());
        hostApp.use("/users", authKit.routers.createUserProfileCrudRouter());
        hostApp.use(customErrorHandler);

        const adminToken = createTestAccessToken(admin, TEST_JWT_CONFIG);

        // Custom serializer + serializeUser
        const meRes = await request(hostApp).get("/users/me").set("Authorization", `Bearer ${adminToken}`);
        expect(meRes.status).toBe(200);
        expect(meRes.body).toEqual({
            ok: true,
            payload: {
                uid: admin.id,
                handle: "admin",
                tenant: "acme",
                roles: ["SUPER_ADMIN"],
                permissions: expect.any(Array),
            },
        });

        const listRes = await request(hostApp)
            .get("/users?page=1&limit=5")
            .set("Authorization", `Bearer ${adminToken}`);
        expect(listRes.status).toBe(200);
        expect(listRes.body.ok).toBe(true);
        expect(listRes.body.paging).toEqual({
            page: 1,
            limit: 5,
            total: 2,
            totalPages: 1,
        });

        // AppError propagates to host error handler via next(err)
        const unauthRes = await request(hostApp).get("/users/me");
        expect(unauthRes.status).toBe(401);
        expect(unauthRes.body).toMatchObject({
            ok: false,
            errCode: ErrorCode.AUTH_UNAUTHORIZED,
        });
        expect(hostErrors[0]).toBeInstanceOf(AppError);

        // Express 5 validateRequest + createErrorHandler duck-typing (without mongoose import)
        const errApp = express();
        errApp.use(express.json());
        errApp.use(requestIdMiddleware);

        errApp.post(
            "/validate/:id",
            validateRequest({
                params: z.object({ id: z.string().min(1) }),
                query: z.object({ page: z.coerce.number().int().min(1) }),
                body: z.object({ name: z.string().trim().min(2) }),
            }),
            (req, res) => {
                const validated = getValidated<{ name: string }, { page: number }, { id: string }>(req);
                res.status(200).json({
                    requestId: getRequestId(req, res),
                    validated,
                    rawQueryType: typeof req.query.page,
                });
            },
        );

        errApp.get("/err/zod", () => {
            z.object({ a: z.string().min(3) }).parse({ a: "x" });
        });
        errApp.get("/err/cast", () => {
            const err = Object.assign(new Error("Cast failed"), { name: "CastError", path: "_id" });
            throw err;
        });
        errApp.get("/err/validation", () => {
            const err = Object.assign(new Error("Validation failed"), { name: "ValidationError" });
            throw err;
        });
        errApp.get("/err/dup", () => {
            const err = Object.assign(new Error("E11000"), {
                code: 11000,
                keyPattern: { userId: 1 },
            });
            throw err;
        });
        errApp.get("/err/jwt-expired", () => {
            throw new jwt.TokenExpiredError("expired", new Date());
        });
        errApp.get("/err/jwt-invalid", () => {
            throw new jwt.JsonWebTokenError("bad sig");
        });
        errApp.get("/err/unexpected", () => {
            throw new Error("sensitive internal detail");
        });

        errApp.use(notFoundHandler);
        errApp.use(createErrorHandler(noopLogger));

        // Express 5 validateRequest: does not mutate req.query (remains string), stores coerced number in WeakMap
        const validRes = await request(errApp)
            .post("/validate/42?page=3")
            .set("x-request-id", "req-123")
            .send({ name: "  Widget  " });
        expect(validRes.status).toBe(200);
        expect(validRes.headers["x-request-id"]).toBe("req-123");
        expect(validRes.body).toEqual({
            requestId: "req-123",
            validated: {
                params: { id: "42" },
                query: { page: 3 },
                body: { name: "Widget" },
            },
            rawQueryType: "string",
        });

        const zodRes = await request(errApp).get("/err/zod");
        expect(zodRes.status).toBe(400);
        expect(zodRes.body.error.code).toBe(ErrorCode.VALIDATION_ERROR);

        const castRes = await request(errApp).get("/err/cast");
        expect(castRes.status).toBe(400);
        expect(castRes.body.error).toMatchObject({
            code: ErrorCode.INVALID_ID,
            details: { field: "_id" },
        });

        const valRes = await request(errApp).get("/err/validation");
        expect(valRes.status).toBe(400);
        expect(valRes.body.error.code).toBe(ErrorCode.VALIDATION_ERROR);

        const dupRes = await request(errApp).get("/err/dup");
        expect(dupRes.status).toBe(409);
        expect(dupRes.body.error).toMatchObject({
            code: ErrorCode.CONFLICT,
            details: { fields: ["userId"] },
        });

        const expRes = await request(errApp).get("/err/jwt-expired");
        expect(expRes.status).toBe(401);
        expect(expRes.body.error.code).toBe(ErrorCode.AUTH_TOKEN_EXPIRED);

        const invRes = await request(errApp).get("/err/jwt-invalid");
        expect(invRes.status).toBe(401);
        expect(invRes.body.error.code).toBe(ErrorCode.AUTH_TOKEN_INVALID);

        const badJsonRes = await request(errApp)
            .post("/validate/1?page=1")
            .set("Content-Type", "application/json")
            .send('{"broken":');
        expect(badJsonRes.status).toBe(400);
        expect(badJsonRes.body.error.code).toBe(ErrorCode.VALIDATION_ERROR);

        const unexpectedRes = await request(errApp).get("/err/unexpected");
        expect(unexpectedRes.status).toBe(500);
        expect(unexpectedRes.body.error).toEqual({
            code: ErrorCode.INTERNAL_SERVER_ERROR,
            message: "Internal server error",
        });
    });

    it("supports configurable routePermissions, custom idParamSchema, fail-fast cookie validation, inactive user rejection, and requireAnyPermission 403", async () => {
        const { repos, member, admin } = await seedStandardFixture();

        // Fail-fast when transport is cookie without cookie config
        expect(() =>
            createAuthKit<AppUser, AppPermission>({
                jwt: TEST_JWT_CONFIG,
                refreshToken: { ttlDays: 7, transport: "cookie" },
                repositories: repos,
            }),
        ).toThrow(AppError);

        // Custom routePermissions & custom idParamSchema
        const authKit = createAuthKit<AppUser, AppPermission>({
            jwt: TEST_JWT_CONFIG,
            refreshToken: { ttlDays: 7, transport: "body" },
            repositories: repos,
            policy: {
                routePermissions: {
                    permissionsRead: "orders:read",
                },
            },
            http: {
                idParamSchema: z.object({
                    id: z.string().regex(/^usr_[a-z0-9]+$/, "Must match usr_* format"),
                }),
            },
        });

        const app = express();
        app.use(express.json());
        app.use("/permissions", authKit.routers.createPermissionsRouter());
        app.use("/users", authKit.routers.createUserProfileCrudRouter());
        app.get(
            "/write-only",
            authKit.middleware.authenticate,
            authKit.middleware.requireAnyPermission(["orders:write"]),
            (_req, res) => res.status(200).json({ ok: true }),
        );
        app.use(createErrorHandler());

        const memberToken = createTestAccessToken(member, TEST_JWT_CONFIG);
        const adminToken = createTestAccessToken(admin, TEST_JWT_CONFIG);

        // Member has 'orders:read', which now grants /permissions via routePermissions override
        const permAllowed = await request(app).get("/permissions").set("Authorization", `Bearer ${memberToken}`);
        expect(permAllowed.status).toBe(200);

        // requireAnyPermission returns 403 when user has none of the keys
        const anyDenied = await request(app).get("/write-only").set("Authorization", `Bearer ${memberToken}`);
        expect(anyDenied.status).toBe(403);
        expect(anyDenied.body.error).toMatchObject({
            code: ErrorCode.AUTH_FORBIDDEN,
            details: { requiredAny: ["orders:write"] },
        });

        // Custom idParamSchema rejects non-matching ID with 400 VALIDATION_ERROR
        const badIdRes = await request(app).get("/users/not-valid-prefix").set("Authorization", `Bearer ${adminToken}`);
        expect(badIdRes.status).toBe(400);
        expect(badIdRes.body.error.code).toBe(ErrorCode.VALIDATION_ERROR);

        // Soft-deleted user token is rejected immediately with 401 AUTH_USER_INACTIVE
        await repos.users.softDelete(member.id, {
            deletedBy: admin.id,
            deletedAt: new Date(),
        });
        const inactiveRes = await request(app).get("/permissions").set("Authorization", `Bearer ${memberToken}`);
        expect(inactiveRes.status).toBe(401);
        expect(inactiveRes.body.error.code).toBe(ErrorCode.AUTH_USER_INACTIVE);
    });
});
