import express from "express";
import mongoose from "mongoose";
import request from "supertest";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { createApp } from "../../examples/reference-app/src/app.js";
import { loadEnv, type AppEnv } from "../../examples/reference-app/src/config/env.js";
import { createLogger } from "../../examples/reference-app/src/logger/winston-logger.js";
import { PERMISSION_CATALOG } from "../../examples/reference-app/src/permissions/catalog.js";
import { SYSTEM_ROLE_CODES } from "../../examples/reference-app/src/roles/presets.js";
import { appendPermissionSnapshot } from "../../examples/reference-app/src/scripts/permissions-append.js";
import { initPermissionSnapshot } from "../../examples/reference-app/src/scripts/permissions-init.js";
import { seedInitialRoles } from "../../examples/reference-app/src/scripts/seed-roles.js";
import { createReferenceRepositories } from "../../examples/reference-app/src/users/reference-user.js";
import {
    AppError,
    DEFAULT_AUTH_ROUTE_PERMISSIONS,
    ErrorCode,
    PermissionsService,
    hashPassword,
} from "../../src/core/index.js";
import { createErrorHandler, createPermissionsRouter, setAuthContext } from "../../src/express/index.js";
import { clearMemoryMongo, startMemoryMongo, stopMemoryMongo } from "../setup/mongo-memory.js";

const {
    models: { PermissionSnapshotModel, RoleModel, UserModel },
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
        ENABLE_SWAGGER: "true",
        ...overrides,
    });
}

describe("Admin roles & permissions endpoints (/api/v1/permissions, /api/v1/roles)", () => {
    let env: AppEnv;
    let app: ReturnType<typeof createApp>;
    let superAdminRoleId: string;
    let defaultUserRoleId: string;
    let adminUserId: string;
    let adminAccessToken: string;

    async function createActiveUser(params: {
        userId: string;
        password?: string;
        org?: string;
        partname?: string;
        roleIds?: string[];
        deletedAt?: Date | null;
    }) {
        return UserModel.create({
            userId: params.userId,
            org: params.org ?? "ENG",
            partname: params.partname ?? "Platform",
            passwordHash: await hashPassword(params.password ?? "Password123"),
            status: "ACTIVE",
            roleIds: (params.roleIds ?? []).map((id) => new mongoose.Types.ObjectId(id)),
            tokenVersion: 0,
            deletedAt: params.deletedAt ?? null,
        });
    }

    async function loginAs(userId: string, password = "Password123") {
        const res = await request(app).post("/api/v1/auth/login").send({ userId, password });
        expect(res.status).toBe(200);
        return {
            accessToken: res.body.data.accessToken as string,
            refreshToken: res.body.data.refreshToken as string,
        };
    }

    beforeAll(async () => {
        await startMemoryMongo();
    });

    beforeEach(async () => {
        await clearMemoryMongo();
        await initPermissionSnapshot(PERMISSION_CATALOG);
        await seedInitialRoles();

        const superAdminRole = await RoleModel.findOne({ code: SYSTEM_ROLE_CODES.SUPER_ADMIN }).lean();
        const defaultUserRole = await RoleModel.findOne({ code: SYSTEM_ROLE_CODES.USER }).lean();
        if (!superAdminRole || !defaultUserRole) {
            throw new Error("Expected system roles to be seeded");
        }
        superAdminRoleId = superAdminRole._id.toString();
        defaultUserRoleId = defaultUserRole._id.toString();

        env = makeTestEnv();
        app = createApp({
            env,
            refreshTokenStore: createReferenceRepositories().refreshTokenStore,
        });

        const admin = await createActiveUser({
            userId: "super.admin",
            org: "HQ",
            partname: "Security",
            roleIds: [superAdminRoleId],
        });
        adminUserId = admin._id.toString();
        const adminSession = await loginAs("super.admin");
        adminAccessToken = adminSession.accessToken;
    });

    afterAll(async () => {
        await stopMemoryMongo();
    });

    describe("GET /api/v1/permissions & GET /api/v1/permissions/snapshots", () => {
        it("returns the latest DB snapshot and immediately reflects v2 after appendPermissionSnapshot (never static catalog)", async () => {
            const v1Res = await request(app)
                .get("/api/v1/permissions")
                .set("Authorization", `Bearer ${adminAccessToken}`);

            expect(v1Res.status).toBe(200);
            expect(v1Res.body.success).toBe(true);
            expect(v1Res.body.data.version).toBe(1);
            expect(typeof v1Res.body.data.checksum).toBe("string");
            expect(typeof v1Res.body.data.note).toBe("string");
            expect(typeof v1Res.body.data.createdAt).toBe("string");
            expect(v1Res.body.data.permissions).toHaveLength(PERMISSION_CATALOG.length);

            // Append v2 with a new permission not in static PERMISSION_CATALOG
            const v2Catalog = [
                ...PERMISSION_CATALOG,
                {
                    key: "reports:export",
                    resource: "reports",
                    action: "export",
                    category: "reporting",
                    description: "리포트 내보내기",
                },
            ];
            await appendPermissionSnapshot(v2Catalog, "Add reports:export");

            const v2Res = await request(app)
                .get("/api/v1/permissions")
                .set("Authorization", `Bearer ${adminAccessToken}`);

            expect(v2Res.status).toBe(200);
            expect(v2Res.body.data.version).toBe(2);
            expect(v2Res.body.data.note).toBe("Add reports:export");
            expect(v2Res.body.data.permissions).toHaveLength(PERMISSION_CATALOG.length + 1);
            expect((v2Res.body.data.permissions as { key: string }[]).some((p) => p.key === "reports:export")).toBe(
                true,
            );
        });

        it("returns 404 PERMISSION_SNAPSHOT_NOT_FOUND when no snapshot exists in DB", async () => {
            await PermissionSnapshotModel.deleteMany({});

            const logger = createLogger({ nodeEnv: "test" });
            const repos = createReferenceRepositories();
            const service = new PermissionsService({
                permissionSnapshots: repos.permissionSnapshots,
                logger,
            });

            await expect(service.getLatestSnapshot()).rejects.toMatchObject({
                statusCode: 404,
                code: ErrorCode.PERMISSION_SNAPSHOT_NOT_FOUND,
            } satisfies Partial<AppError>);

            // Also verify HTTP envelope via router + errorHandler
            const miniApp = express();
            const permissionsRouter = createPermissionsRouter({
                permissionsService: service,
                authenticate: (req, _res, next) => {
                    setAuthContext(req, {
                        id: adminUserId,
                        userId: "super.admin",
                        user: {
                            id: adminUserId,
                            userId: "super.admin",
                            passwordHash: "",
                            status: "ACTIVE",
                            rejectedReason: null,
                            approvedBy: null,
                            approvedAt: null,
                            roleIds: [],
                            tokenVersion: 0,
                            deletedAt: null,
                            deletedBy: null,
                            createdAt: new Date(),
                            updatedAt: new Date(),
                        },
                        roleCodes: ["SUPER_ADMIN"],
                        permissions: new Set(["permissions:read"]),
                    });
                    next();
                },
                routePermissions: DEFAULT_AUTH_ROUTE_PERMISSIONS,
            });
            miniApp.use("/permissions", permissionsRouter);
            miniApp.use(createErrorHandler(logger));

            const res = await request(miniApp).get("/permissions");
            expect(res.status).toBe(404);
            expect(res.body).toMatchObject({
                success: false,
                error: {
                    code: ErrorCode.PERMISSION_SNAPSHOT_NOT_FOUND,
                },
            });
        });

        it("returns paginated snapshot history sorted by version descending", async () => {
            await appendPermissionSnapshot(
                [
                    ...PERMISSION_CATALOG,
                    {
                        key: "audit:read",
                        resource: "audit",
                        action: "read",
                        category: "audit",
                        description: "감사 조회",
                    },
                ],
                "v2 note",
            );
            await appendPermissionSnapshot(
                [
                    ...PERMISSION_CATALOG,
                    {
                        key: "audit:read",
                        resource: "audit",
                        action: "read",
                        category: "audit",
                        description: "감사 조회",
                    },
                    {
                        key: "audit:export",
                        resource: "audit",
                        action: "export",
                        category: "audit",
                        description: "감사 내보내기",
                    },
                ],
                "v3 note",
            );

            const page1 = await request(app)
                .get("/api/v1/permissions/snapshots?page=1&limit=2")
                .set("Authorization", `Bearer ${adminAccessToken}`);

            expect(page1.status).toBe(200);
            expect(page1.body.success).toBe(true);
            expect(page1.body.data).toHaveLength(2);
            expect((page1.body.data as { version: number }[]).map((s) => s.version)).toEqual([3, 2]);
            expect(page1.body.data[0].note).toBe("v3 note");
            expect(page1.body.meta).toMatchObject({
                page: 1,
                limit: 2,
                total: 3,
                totalPages: 2,
            });

            const page2 = await request(app)
                .get("/api/v1/permissions/snapshots?page=2&limit=2")
                .set("Authorization", `Bearer ${adminAccessToken}`);

            expect(page2.status).toBe(200);
            expect(page2.body.data).toHaveLength(1);
            expect(page2.body.data[0].version).toBe(1);
            expect(page2.body.meta).toMatchObject({
                page: 2,
                limit: 2,
                total: 3,
                totalPages: 2,
            });
        });
    });

    describe("GET /api/v1/roles & GET /api/v1/roles/:id", () => {
        it("supports pagination, includeDeleted toggle, and role detail view (404 on missing)", async () => {
            const customRole = await RoleModel.create({
                code: "AUDITOR",
                name: "Auditor",
                description: "Audit viewer",
                permissionKeys: ["users:read"],
                isSystem: false,
            });
            await RoleModel.create({
                code: "DELETED_ROLE",
                name: "Deleted Role",
                description: "Old role",
                permissionKeys: ["users:read"],
                isSystem: false,
                deletedAt: new Date(),
            });

            // Default excludes deleted roles (SUPER_ADMIN, USER, AUDITOR = 3)
            const listDefault = await request(app)
                .get("/api/v1/roles?page=1&limit=2")
                .set("Authorization", `Bearer ${adminAccessToken}`);

            expect(listDefault.status).toBe(200);
            expect(listDefault.body.success).toBe(true);
            expect(listDefault.body.data).toHaveLength(2);
            expect(listDefault.body.meta).toMatchObject({
                page: 1,
                limit: 2,
                total: 3,
                totalPages: 2,
            });

            // includeDeleted=false explicitly excludes deleted
            const listFalse = await request(app)
                .get("/api/v1/roles?includeDeleted=false")
                .set("Authorization", `Bearer ${adminAccessToken}`);
            expect(listFalse.status).toBe(200);
            expect(listFalse.body.meta.total).toBe(3);
            expect((listFalse.body.data as { code: string }[]).some((r) => r.code === "DELETED_ROLE")).toBe(false);

            // includeDeleted=true includes deleted (total = 4)
            const listTrue = await request(app)
                .get("/api/v1/roles?includeDeleted=true")
                .set("Authorization", `Bearer ${adminAccessToken}`);
            expect(listTrue.status).toBe(200);
            expect(listTrue.body.meta.total).toBe(4);
            expect((listTrue.body.data as { code: string }[]).some((r) => r.code === "DELETED_ROLE")).toBe(true);

            // Detail view
            const detailRes = await request(app)
                .get(`/api/v1/roles/${customRole._id.toString()}`)
                .set("Authorization", `Bearer ${adminAccessToken}`);

            expect(detailRes.status).toBe(200);
            expect(detailRes.body.data).toMatchObject({
                id: customRole._id.toString(),
                code: "AUDITOR",
                name: "Auditor",
                description: "Audit viewer",
                permissionKeys: ["users:read"],
                isSystem: false,
                deletedAt: null,
                deletedBy: null,
            });

            // Missing role -> 404 ROLE_NOT_FOUND
            const missingId = new mongoose.Types.ObjectId().toString();
            const missingRes = await request(app)
                .get(`/api/v1/roles/${missingId}`)
                .set("Authorization", `Bearer ${adminAccessToken}`);

            expect(missingRes.status).toBe(404);
            expect(missingRes.body.error.code).toBe(ErrorCode.ROLE_NOT_FOUND);
        });
    });

    describe("POST /api/v1/roles", () => {
        it("creates role with uppercase-normalized code, deduplicated permissionKeys, isSystem=false, and validates against latest DB snapshot", async () => {
            const createRes = await request(app)
                .post("/api/v1/roles")
                .set("Authorization", `Bearer ${adminAccessToken}`)
                .send({
                    code: "help_desk",
                    name: "Help Desk",
                    description: "Read-only user support",
                    permissionKeys: ["users:read", "roles:read", "users:read"],
                });

            expect(createRes.status).toBe(201);
            expect(createRes.body.success).toBe(true);
            expect(createRes.body.data).toMatchObject({
                code: "HELP_DESK",
                name: "Help Desk",
                description: "Read-only user support",
                permissionKeys: ["users:read", "roles:read"],
                isSystem: false,
                deletedAt: null,
            });

            // Duplicate code (case-insensitive normalization) -> 409 CONFLICT
            const dupRes = await request(app)
                .post("/api/v1/roles")
                .set("Authorization", `Bearer ${adminAccessToken}`)
                .send({
                    code: "HELP_DESK",
                    name: "Duplicate",
                    permissionKeys: ["users:read"],
                });

            expect(dupRes.status).toBe(409);
            expect(dupRes.body.error.code).toBe(ErrorCode.CONFLICT);

            // Unknown permissionKeys -> 400 PERMISSION_INVALID_KEYS with details.invalidKeys
            const invalidKeysRes = await request(app)
                .post("/api/v1/roles")
                .set("Authorization", `Bearer ${adminAccessToken}`)
                .send({
                    code: "BAD_ROLE",
                    name: "Bad Role",
                    permissionKeys: ["users:read", "nonexistent:perm", "users:*"],
                });

            expect(invalidKeysRes.status).toBe(400);
            expect(invalidKeysRes.body.error.code).toBe(ErrorCode.PERMISSION_INVALID_KEYS);
            expect(invalidKeysRes.body.error.details.invalidKeys).toEqual(["nonexistent:perm", "users:*"]);

            // Validates strictly against LATEST DB snapshot (v2 removes users:approve, adds billing:read)
            const v2Catalog = [
                ...PERMISSION_CATALOG.filter((p) => p.key !== "users:approve"),
                {
                    key: "billing:read",
                    resource: "billing",
                    action: "read",
                    category: "billing",
                    description: "결제 조회",
                },
            ];
            await appendPermissionSnapshot(v2Catalog, "Replace users:approve with billing:read");

            // Key removed in v2 is rejected even though it exists in static catalog & v1
            const removedKeyRes = await request(app)
                .post("/api/v1/roles")
                .set("Authorization", `Bearer ${adminAccessToken}`)
                .send({
                    code: "OLD_APPROVER",
                    name: "Old Approver",
                    permissionKeys: ["users:approve"],
                });
            expect(removedKeyRes.status).toBe(400);
            expect(removedKeyRes.body.error.code).toBe(ErrorCode.PERMISSION_INVALID_KEYS);
            expect(removedKeyRes.body.error.details.invalidKeys).toEqual(["users:approve"]);

            // Key added only in v2 DB snapshot is accepted
            const v2KeyRes = await request(app)
                .post("/api/v1/roles")
                .set("Authorization", `Bearer ${adminAccessToken}`)
                .send({
                    code: "BILLING_VIEWER",
                    name: "Billing Viewer",
                    permissionKeys: ["billing:read"],
                });
            expect(v2KeyRes.status).toBe(201);
            expect(v2KeyRes.body.data.permissionKeys).toEqual(["billing:read"]);
        });
    });

    describe("PATCH /api/v1/roles/:id", () => {
        it("updates name, description, deduplicated permissionKeys, rejects unknown keys & soft-deleted roles, and takes immediate effect on unexpired Access Tokens", async () => {
            const role = await RoleModel.create({
                code: "OPERATOR",
                name: "Operator",
                description: "Initial",
                permissionKeys: ["users:read"],
                isSystem: false,
            });

            await createActiveUser({
                userId: "op.user",
                roleIds: [defaultUserRoleId, role._id.toString()],
            });
            const opSession = await loginAs("op.user");

            // Initially has users:read, lacks roles:read
            const beforeUsers = await request(app)
                .get("/api/v1/users")
                .set("Authorization", `Bearer ${opSession.accessToken}`);
            expect(beforeUsers.status).toBe(200);

            const beforeRoles = await request(app)
                .get("/api/v1/roles")
                .set("Authorization", `Bearer ${opSession.accessToken}`);
            expect(beforeRoles.status).toBe(403);

            // Update role: swap permissionKeys to roles:read (with duplicate) and update name/description
            const patchRes = await request(app)
                .patch(`/api/v1/roles/${role._id.toString()}`)
                .set("Authorization", `Bearer ${adminAccessToken}`)
                .send({
                    name: "Role Viewer",
                    description: "Updated description",
                    permissionKeys: ["roles:read", "roles:read"],
                });

            expect(patchRes.status).toBe(200);
            expect(patchRes.body.data).toMatchObject({
                id: role._id.toString(),
                code: "OPERATOR",
                name: "Role Viewer",
                description: "Updated description",
                permissionKeys: ["roles:read"],
            });

            // Same unexpired Access Token IMMEDIATELY reflects the updated permissions
            const afterRoles = await request(app)
                .get("/api/v1/roles")
                .set("Authorization", `Bearer ${opSession.accessToken}`);
            expect(afterRoles.status).toBe(200);

            const afterUsers = await request(app)
                .get("/api/v1/users")
                .set("Authorization", `Bearer ${opSession.accessToken}`);
            expect(afterUsers.status).toBe(403);
            expect(afterUsers.body.error.code).toBe(ErrorCode.AUTH_FORBIDDEN);

            // Rejects unknown permission keys
            const badKeysRes = await request(app)
                .patch(`/api/v1/roles/${role._id.toString()}`)
                .set("Authorization", `Bearer ${adminAccessToken}`)
                .send({
                    permissionKeys: ["roles:read", "unknown:key"],
                });
            expect(badKeysRes.status).toBe(400);
            expect(badKeysRes.body.error.code).toBe(ErrorCode.PERMISSION_INVALID_KEYS);
            expect(badKeysRes.body.error.details.invalidKeys).toEqual(["unknown:key"]);

            // Rejects updating soft-deleted role with 404 ROLE_NOT_FOUND
            const softDeletedRole = await RoleModel.create({
                code: "ARCHIVED_ROLE",
                name: "Archived",
                permissionKeys: [],
                isSystem: false,
                deletedAt: new Date(),
            });
            const patchDeletedRes = await request(app)
                .patch(`/api/v1/roles/${softDeletedRole._id.toString()}`)
                .set("Authorization", `Bearer ${adminAccessToken}`)
                .send({ name: "Should Fail" });
            expect(patchDeletedRes.status).toBe(404);
            expect(patchDeletedRes.body.error.code).toBe(ErrorCode.ROLE_NOT_FOUND);
        });
    });

    describe("DELETE /api/v1/roles/:id (Review Focus #5)", () => {
        it("blocks deleting isSystem roles with 403 ROLE_SYSTEM_PROTECTED even when ?force=true", async () => {
            for (const systemRoleId of [superAdminRoleId, defaultUserRoleId]) {
                const resDefault = await request(app)
                    .delete(`/api/v1/roles/${systemRoleId}`)
                    .set("Authorization", `Bearer ${adminAccessToken}`);
                expect(resDefault.status).toBe(403);
                expect(resDefault.body.error.code).toBe(ErrorCode.ROLE_SYSTEM_PROTECTED);

                const resForce = await request(app)
                    .delete(`/api/v1/roles/${systemRoleId}?force=true`)
                    .set("Authorization", `Bearer ${adminAccessToken}`);
                expect(resForce.status).toBe(403);
                expect(resForce.body.error.code).toBe(ErrorCode.ROLE_SYSTEM_PROTECTED);
            }
        });

        it("blocks deleting role assigned to active user with 409 ROLE_IN_USE, allows ?force=true soft delete, and immediately revokes permissions on unexpired Access Token", async () => {
            const customRole = await RoleModel.create({
                code: "USER_VIEWER",
                name: "User Viewer",
                permissionKeys: ["users:read"],
                isSystem: false,
            });

            await createActiveUser({
                userId: "viewer.user",
                roleIds: [defaultUserRoleId, customRole._id.toString()],
            });
            const viewerSession = await loginAs("viewer.user");

            // Verify viewer initially has users:read
            const beforeRes = await request(app)
                .get("/api/v1/users")
                .set("Authorization", `Bearer ${viewerSession.accessToken}`);
            expect(beforeRes.status).toBe(200);

            // Default delete -> 409 ROLE_IN_USE
            const conflictRes = await request(app)
                .delete(`/api/v1/roles/${customRole._id.toString()}`)
                .set("Authorization", `Bearer ${adminAccessToken}`);
            expect(conflictRes.status).toBe(409);
            expect(conflictRes.body.error.code).toBe(ErrorCode.ROLE_IN_USE);

            // Force delete -> 200 soft delete with deletedAt & deletedBy set
            const forceRes = await request(app)
                .delete(`/api/v1/roles/${customRole._id.toString()}?force=true`)
                .set("Authorization", `Bearer ${adminAccessToken}`);
            expect(forceRes.status).toBe(200);
            expect(forceRes.body.success).toBe(true);
            expect(forceRes.body.data).toMatchObject({
                id: customRole._id.toString(),
                code: "USER_VIEWER",
                deleted: true,
                deletedBy: adminUserId,
            });
            expect(typeof forceRes.body.data.deletedAt).toBe("string");

            const dbRole = await RoleModel.findById(customRole._id).lean();
            expect(dbRole?.deletedAt).toBeInstanceOf(Date);
            expect(dbRole?.deletedBy?.toString()).toBe(adminUserId);

            // Viewer's unexpired Access Token IMMEDIATELY loses users:read -> 403 AUTH_FORBIDDEN
            const afterRes = await request(app)
                .get("/api/v1/users")
                .set("Authorization", `Bearer ${viewerSession.accessToken}`);
            expect(afterRes.status).toBe(403);
            expect(afterRes.body.error.code).toBe(ErrorCode.AUTH_FORBIDDEN);

            // Deleting an already soft-deleted role -> 404 ROLE_NOT_FOUND
            const deleteAgainRes = await request(app)
                .delete(`/api/v1/roles/${customRole._id.toString()}?force=true`)
                .set("Authorization", `Bearer ${adminAccessToken}`);
            expect(deleteAgainRes.status).toBe(404);
            expect(deleteAgainRes.body.error.code).toBe(ErrorCode.ROLE_NOT_FOUND);
        });

        it("allows deleting a role assigned ONLY to soft-deleted users without ?force=true", async () => {
            const customRole = await RoleModel.create({
                code: "TEMP_ROLE",
                name: "Temp Role",
                permissionKeys: ["users:read"],
                isSystem: false,
            });

            await createActiveUser({
                userId: "departed.user",
                roleIds: [customRole._id.toString()],
                deletedAt: new Date(),
            });

            const deleteRes = await request(app)
                .delete(`/api/v1/roles/${customRole._id.toString()}`)
                .set("Authorization", `Bearer ${adminAccessToken}`);

            expect(deleteRes.status).toBe(200);
            expect(deleteRes.body.data.deleted).toBe(true);
        });
    });

    describe("Permission enforcement (403 AUTH_FORBIDDEN) & OpenAPI registration", () => {
        it("returns 403 AUTH_FORBIDDEN when caller lacks each required permission", async () => {
            const existingRole = await RoleModel.create({
                code: "SAMPLE_ROLE",
                name: "Sample Role",
                permissionKeys: ["users:read"],
                isSystem: false,
            });

            await createActiveUser({
                userId: "plain.user",
                roleIds: [defaultUserRoleId],
            });
            const plainSession = await loginAs("plain.user");

            const checks = [
                request(app).get("/api/v1/permissions").set("Authorization", `Bearer ${plainSession.accessToken}`),
                request(app)
                    .get("/api/v1/permissions/snapshots")
                    .set("Authorization", `Bearer ${plainSession.accessToken}`),
                request(app).get("/api/v1/roles").set("Authorization", `Bearer ${plainSession.accessToken}`),
                request(app)
                    .get(`/api/v1/roles/${existingRole._id.toString()}`)
                    .set("Authorization", `Bearer ${plainSession.accessToken}`),
                request(app)
                    .post("/api/v1/roles")
                    .set("Authorization", `Bearer ${plainSession.accessToken}`)
                    .send({ code: "NEW_ROLE", name: "New Role", permissionKeys: [] }),
                request(app)
                    .patch(`/api/v1/roles/${existingRole._id.toString()}`)
                    .set("Authorization", `Bearer ${plainSession.accessToken}`)
                    .send({ name: "Renamed" }),
                request(app)
                    .delete(`/api/v1/roles/${existingRole._id.toString()}`)
                    .set("Authorization", `Bearer ${plainSession.accessToken}`),
            ];

            const responses = await Promise.all(checks);
            for (const res of responses) {
                expect(res.status).toBe(403);
                expect(res.body.error.code).toBe(ErrorCode.AUTH_FORBIDDEN);
            }
        });

        it("registers all permissions and roles paths in OpenAPI /api-docs.json", async () => {
            const docsRes = await request(app).get("/api-docs.json");
            expect(docsRes.status).toBe(200);

            const paths = docsRes.body.paths as Record<string, Record<string, unknown>>;
            expect(paths["/api/v1/permissions"]?.get).toBeDefined();
            expect(paths["/api/v1/permissions/snapshots"]?.get).toBeDefined();
            expect(paths["/api/v1/roles"]?.get).toBeDefined();
            expect(paths["/api/v1/roles"]?.post).toBeDefined();
            expect(paths["/api/v1/roles/{id}"]?.get).toBeDefined();
            expect(paths["/api/v1/roles/{id}"]?.patch).toBeDefined();
            expect(paths["/api/v1/roles/{id}"]?.delete).toBeDefined();
        });
    });
});
