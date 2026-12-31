import mongoose from "mongoose";
import request from "supertest";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { createApp } from "../../examples/reference-app/src/app.js";
import { loadEnv, type AppEnv } from "../../examples/reference-app/src/config/env.js";
import { PERMISSION_CATALOG } from "../../examples/reference-app/src/permissions/catalog.js";
import { SYSTEM_ROLE_CODES } from "../../examples/reference-app/src/roles/presets.js";
import { initPermissionSnapshot } from "../../examples/reference-app/src/scripts/permissions-init.js";
import { seedInitialRoles } from "../../examples/reference-app/src/scripts/seed-roles.js";
import { createReferenceRepositories } from "../../examples/reference-app/src/users/reference-user.js";
import { ErrorCode, hashPassword, type UserStatus } from "../../src/core/index.js";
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
        ENABLE_SWAGGER: "true",
        ...overrides,
    });
}

describe("Admin user management endpoints (/api/v1/users)", () => {
    let env: AppEnv;
    let app: ReturnType<typeof createApp>;
    let superAdminRoleId: string;
    let defaultUserRoleId: string;
    let adminUserId: string;
    let adminAccessToken: string;

    async function createUserRecord(params: {
        userId: string;
        password?: string;
        org?: string;
        partname?: string;
        status?: UserStatus;
        roleIds?: string[];
        deletedAt?: Date | null;
        rejectedReason?: string | null;
    }) {
        const doc = await UserModel.create({
            userId: params.userId,
            org: params.org ?? "ENG",
            partname: params.partname ?? "Platform",
            passwordHash: await hashPassword(params.password ?? "Password123"),
            status: params.status ?? "ACTIVE",
            roleIds: (params.roleIds ?? []).map((id) => new mongoose.Types.ObjectId(id)),
            tokenVersion: 0,
            deletedAt: params.deletedAt ?? null,
            rejectedReason: params.rejectedReason ?? null,
        });
        return doc;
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

        const admin = await createUserRecord({
            userId: "super.admin",
            org: "HQ",
            partname: "Security",
            status: "ACTIVE",
            roleIds: [superAdminRoleId],
        });
        adminUserId = admin._id.toString();
        const adminSession = await loginAs("super.admin");
        adminAccessToken = adminSession.accessToken;
    });

    afterAll(async () => {
        await stopMemoryMongo();
    });

    describe("GET /api/v1/users (list with pagination & filters)", () => {
        it("supports pagination, status/org/partname/search filters with safe regex escaping, includeDeleted toggle, and never exposes passwordHash or email", async () => {
            await createUserRecord({
                userId: "alice.kim",
                org: "ENG",
                partname: "Backend",
                status: "ACTIVE",
                roleIds: [defaultUserRoleId],
            });
            await createUserRecord({
                userId: "bob.lee",
                org: "ENG",
                partname: "Frontend",
                status: "PENDING",
            });
            await createUserRecord({
                userId: "charlie.park",
                org: "HR",
                partname: "Recruiting (HQ)+Team",
                status: "REJECTED",
                rejectedReason: "Incomplete info",
            });
            await createUserRecord({
                userId: "deleted.user",
                org: "ENG",
                partname: "Backend",
                status: "ACTIVE",
                deletedAt: new Date(),
            });

            // Default excludes soft-deleted users (super.admin + alice + bob + charlie = 4)
            const page1 = await request(app)
                .get("/api/v1/users?page=1&limit=2")
                .set("Authorization", `Bearer ${adminAccessToken}`);

            expect(page1.status).toBe(200);
            expect(page1.body.success).toBe(true);
            expect(page1.body.data).toHaveLength(2);
            expect(page1.body.meta).toMatchObject({
                page: 1,
                limit: 2,
                total: 4,
                totalPages: 2,
            });
            for (const item of page1.body.data as Record<string, unknown>[]) {
                expect(item.passwordHash).toBeUndefined();
                expect(item.email).toBeUndefined();
            }

            // includeDeleted=false explicitly excludes soft-deleted
            const explicitFalse = await request(app)
                .get("/api/v1/users?includeDeleted=false")
                .set("Authorization", `Bearer ${adminAccessToken}`);
            expect(explicitFalse.status).toBe(200);
            expect(explicitFalse.body.meta.total).toBe(4);
            expect((explicitFalse.body.data as { userId: string }[]).some((u) => u.userId === "deleted.user")).toBe(
                false,
            );

            // includeDeleted=true includes soft-deleted users (total = 5)
            const includeDeleted = await request(app)
                .get("/api/v1/users?includeDeleted=true")
                .set("Authorization", `Bearer ${adminAccessToken}`);
            expect(includeDeleted.status).toBe(200);
            expect(includeDeleted.body.meta.total).toBe(5);
            expect((includeDeleted.body.data as { userId: string }[]).some((u) => u.userId === "deleted.user")).toBe(
                true,
            );

            // Filter by status, org, partname
            const filtered = await request(app)
                .get("/api/v1/users?status=PENDING&org=ENG&partname=Frontend")
                .set("Authorization", `Bearer ${adminAccessToken}`);
            expect(filtered.status).toBe(200);
            expect(filtered.body.meta.total).toBe(1);
            expect(filtered.body.data[0].userId).toBe("bob.lee");

            // Search matches userId/org/partname safely with escaped regex metacharacters
            const regexSearch = await request(app)
                .get("/api/v1/users")
                .query({ search: "(HQ)+" })
                .set("Authorization", `Bearer ${adminAccessToken}`);
            expect(regexSearch.status).toBe(200);
            expect(regexSearch.body.meta.total).toBe(1);
            expect(regexSearch.body.data[0].userId).toBe("charlie.park");

            // Regex injection attempt (e.g. `.*`) must be treated literally, not as wildcard matching all
            const literalWildcardSearch = await request(app)
                .get("/api/v1/users")
                .query({ search: ".*" })
                .set("Authorization", `Bearer ${adminAccessToken}`);
            expect(literalWildcardSearch.status).toBe(200);
            expect(literalWildcardSearch.body.meta.total).toBe(0);
        });
    });

    describe("GET /api/v1/users/:id (detail & route precedence with /me)", () => {
        it("returns detailed user with resolved active roles (excluding soft-deleted roles), rejects invalid id with 400 and missing with 404, and preserves /users/me routing", async () => {
            const deletedRole = await RoleModel.create({
                code: "LEGACY_ROLE",
                name: "Legacy Role",
                permissionKeys: ["users:read"],
                deletedAt: new Date(),
            });
            const activeRole = await RoleModel.create({
                code: "AUDITOR",
                name: "Auditor",
                permissionKeys: ["users:read"],
            });

            const target = await createUserRecord({
                userId: "detail.user",
                org: "Finance",
                partname: "Audit",
                status: "ACTIVE",
                roleIds: [defaultUserRoleId, activeRole._id.toString(), deletedRole._id.toString()],
            });

            const detailRes = await request(app)
                .get(`/api/v1/users/${target._id.toString()}`)
                .set("Authorization", `Bearer ${adminAccessToken}`);

            expect(detailRes.status).toBe(200);
            expect(detailRes.body.success).toBe(true);
            expect(detailRes.body.data).toMatchObject({
                id: target._id.toString(),
                userId: "detail.user",
                org: "Finance",
                partname: "Audit",
                status: "ACTIVE",
            });
            expect(detailRes.body.data.passwordHash).toBeUndefined();
            expect(detailRes.body.data.email).toBeUndefined();

            const resolvedCodes = (detailRes.body.data.roles as { code: string }[]).map((r) => r.code).sort();
            expect(resolvedCodes).toEqual(["AUDITOR", "USER"]);

            // Invalid ObjectId -> 400
            const invalidIdRes = await request(app)
                .get("/api/v1/users/not-a-valid-object-id")
                .set("Authorization", `Bearer ${adminAccessToken}`);
            expect(invalidIdRes.status).toBe(400);
            expect(invalidIdRes.body.error.code).toBe(ErrorCode.VALIDATION_ERROR);

            // Missing ObjectId -> 404 USER_NOT_FOUND
            const missingId = new mongoose.Types.ObjectId().toString();
            const missingRes = await request(app)
                .get(`/api/v1/users/${missingId}`)
                .set("Authorization", `Bearer ${adminAccessToken}`);
            expect(missingRes.status).toBe(404);
            expect(missingRes.body.error.code).toBe(ErrorCode.USER_NOT_FOUND);

            // Verify /api/v1/users/me still routes to self-service even for a normal USER without users:read!
            await createUserRecord({
                userId: "plain.member",
                org: "ENG",
                partname: "QA",
                status: "ACTIVE",
                roleIds: [defaultUserRoleId],
            });
            const memberSession = await loginAs("plain.member");
            const meRes = await request(app)
                .get("/api/v1/users/me")
                .set("Authorization", `Bearer ${memberSession.accessToken}`);
            expect(meRes.status).toBe(200);
            expect(meRes.body.data.userId).toBe("plain.member");
        });
    });

    describe("PATCH /api/v1/users/:id/approval", () => {
        it("approves PENDING user with default USER role when roleIds omitted, or with validated custom roleIds", async () => {
            const pendingDefault = await createUserRecord({
                userId: "pending.default",
                status: "PENDING",
            });

            const approveDefaultRes = await request(app)
                .patch(`/api/v1/users/${pendingDefault._id.toString()}/approval`)
                .set("Authorization", `Bearer ${adminAccessToken}`)
                .send({ decision: "APPROVE" });

            expect(approveDefaultRes.status).toBe(200);
            expect(approveDefaultRes.body.data).toMatchObject({
                id: pendingDefault._id.toString(),
                status: "ACTIVE",
                rejectedReason: null,
                approvedBy: adminUserId,
            });
            expect(approveDefaultRes.body.data.approvedAt).toBeTypeOf("string");
            expect((approveDefaultRes.body.data.roles as { code: string }[]).map((r) => r.code)).toEqual(["USER"]);

            // Approve with explicit roleIds
            const customRole = await RoleModel.create({
                code: "OPERATOR",
                name: "Operator",
                permissionKeys: ["users:read"],
            });
            const pendingCustom = await createUserRecord({
                userId: "pending.custom",
                status: "PENDING",
            });

            const approveCustomRes = await request(app)
                .patch(`/api/v1/users/${pendingCustom._id.toString()}/approval`)
                .set("Authorization", `Bearer ${adminAccessToken}`)
                .send({
                    decision: "APPROVE",
                    roleIds: [customRole._id.toString(), customRole._id.toString()],
                });

            expect(approveCustomRes.status).toBe(200);
            expect(approveCustomRes.body.data.status).toBe("ACTIVE");
            expect((approveCustomRes.body.data.roles as { code: string }[]).map((r) => r.code)).toEqual(["OPERATOR"]);

            // Rejects soft-deleted or nonexistent roleIds on APPROVE
            const deletedRole = await RoleModel.create({
                code: "DELETED_ROLE",
                name: "Deleted Role",
                permissionKeys: [],
                deletedAt: new Date(),
            });
            const pendingBadRole = await createUserRecord({
                userId: "pending.badrole",
                status: "PENDING",
            });

            const badRoleRes = await request(app)
                .patch(`/api/v1/users/${pendingBadRole._id.toString()}/approval`)
                .set("Authorization", `Bearer ${adminAccessToken}`)
                .send({
                    decision: "APPROVE",
                    roleIds: [deletedRole._id.toString()],
                });
            expect([400, 404]).toContain(badRoleRes.status);
            expect(badRoleRes.body.error.code).toBe(ErrorCode.ROLE_NOT_FOUND);
        });

        it("rejects PENDING user with reason, supports REJECTED -> ACTIVE re-approval clearing rejectedReason, and blocks invalid transitions or soft-deleted users", async () => {
            const pending = await createUserRecord({
                userId: "pending.reject",
                status: "PENDING",
            });

            // Validation: roleIds must not be allowed when decision is REJECT
            const invalidBodyRes = await request(app)
                .patch(`/api/v1/users/${pending._id.toString()}/approval`)
                .set("Authorization", `Bearer ${adminAccessToken}`)
                .send({
                    decision: "REJECT",
                    reason: "Invalid org",
                    roleIds: [defaultUserRoleId],
                });
            expect(invalidBodyRes.status).toBe(400);
            expect(invalidBodyRes.body.error.code).toBe(ErrorCode.VALIDATION_ERROR);

            // PENDING -> REJECTED
            const rejectRes = await request(app)
                .patch(`/api/v1/users/${pending._id.toString()}/approval`)
                .set("Authorization", `Bearer ${adminAccessToken}`)
                .send({
                    decision: "REJECT",
                    reason: "Unknown department",
                });
            expect(rejectRes.status).toBe(200);
            expect(rejectRes.body.data).toMatchObject({
                status: "REJECTED",
                rejectedReason: "Unknown department",
                approvedBy: adminUserId,
            });
            expect(rejectRes.body.data.approvedAt).toBeTypeOf("string");

            // REJECTED -> ACTIVE re-approval clears rejectedReason and assigns default USER role
            const reapproveRes = await request(app)
                .patch(`/api/v1/users/${pending._id.toString()}/approval`)
                .set("Authorization", `Bearer ${adminAccessToken}`)
                .send({ decision: "APPROVE" });
            expect(reapproveRes.status).toBe(200);
            expect(reapproveRes.body.data).toMatchObject({
                status: "ACTIVE",
                rejectedReason: null,
                approvedBy: adminUserId,
            });
            expect((reapproveRes.body.data.roles as { code: string }[]).map((r) => r.code)).toEqual(["USER"]);

            // Rejecting an already ACTIVE user -> invalid state transition (400 or 409)
            const rejectActiveRes = await request(app)
                .patch(`/api/v1/users/${pending._id.toString()}/approval`)
                .set("Authorization", `Bearer ${adminAccessToken}`)
                .send({ decision: "REJECT", reason: "Too late" });
            expect([400, 409]).toContain(rejectActiveRes.status);
            expect(rejectActiveRes.body.error.code).toBe(ErrorCode.USER_INVALID_STATUS_TRANSITION);

            // Approving an already ACTIVE user -> invalid state transition
            const approveActiveRes = await request(app)
                .patch(`/api/v1/users/${pending._id.toString()}/approval`)
                .set("Authorization", `Bearer ${adminAccessToken}`)
                .send({ decision: "APPROVE" });
            expect([400, 409]).toContain(approveActiveRes.status);
            expect(approveActiveRes.body.error.code).toBe(ErrorCode.USER_INVALID_STATUS_TRANSITION);

            // Soft-deleted user -> 404 USER_NOT_FOUND
            const softDeleted = await createUserRecord({
                userId: "deleted.pending",
                status: "PENDING",
                deletedAt: new Date(),
            });
            const deletedRes = await request(app)
                .patch(`/api/v1/users/${softDeleted._id.toString()}/approval`)
                .set("Authorization", `Bearer ${adminAccessToken}`)
                .send({ decision: "APPROVE" });
            expect(deletedRes.status).toBe(404);
            expect(deletedRes.body.error.code).toBe(ErrorCode.USER_NOT_FOUND);
        });
    });

    describe("PATCH /api/v1/users/:id (update org / partname)", () => {
        it("updates org and/or partname on non-deleted user and rejects empty body or missing/deleted user", async () => {
            const target = await createUserRecord({
                userId: "update.target",
                org: "OldOrg",
                partname: "OldPart",
                status: "ACTIVE",
            });

            const emptyRes = await request(app)
                .patch(`/api/v1/users/${target._id.toString()}`)
                .set("Authorization", `Bearer ${adminAccessToken}`)
                .send({});
            expect(emptyRes.status).toBe(400);
            expect(emptyRes.body.error.code).toBe(ErrorCode.VALIDATION_ERROR);

            const partialRes = await request(app)
                .patch(`/api/v1/users/${target._id.toString()}`)
                .set("Authorization", `Bearer ${adminAccessToken}`)
                .send({ org: "NewOrg" });
            expect(partialRes.status).toBe(200);
            expect(partialRes.body.data).toMatchObject({
                org: "NewOrg",
                partname: "OldPart",
            });

            const bothRes = await request(app)
                .patch(`/api/v1/users/${target._id.toString()}`)
                .set("Authorization", `Bearer ${adminAccessToken}`)
                .send({ org: "FinalOrg", partname: "FinalPart" });
            expect(bothRes.status).toBe(200);
            expect(bothRes.body.data).toMatchObject({
                org: "FinalOrg",
                partname: "FinalPart",
            });

            const softDeleted = await createUserRecord({
                userId: "deleted.update",
                status: "ACTIVE",
                deletedAt: new Date(),
            });
            const deletedRes = await request(app)
                .patch(`/api/v1/users/${softDeleted._id.toString()}`)
                .set("Authorization", `Bearer ${adminAccessToken}`)
                .send({ org: "X" });
            expect(deletedRes.status).toBe(404);
            expect(deletedRes.body.error.code).toBe(ErrorCode.USER_NOT_FOUND);
        });
    });

    describe("DELETE /api/v1/users/:id (soft delete, Review Focus #3 & #5)", () => {
        it("soft deletes target user, increments tokenVersion, revokes all refresh tokens so unexpired access & refresh tokens immediately return 401", async () => {
            const target = await createUserRecord({
                userId: "victim.user",
                status: "ACTIVE",
                roleIds: [defaultUserRoleId],
            });

            const session = await loginAs("victim.user");

            // Verify token works before deletion
            const beforeMe = await request(app)
                .get("/api/v1/users/me")
                .set("Authorization", `Bearer ${session.accessToken}`);
            expect(beforeMe.status).toBe(200);

            // Admin soft deletes target
            const deleteRes = await request(app)
                .delete(`/api/v1/users/${target._id.toString()}`)
                .set("Authorization", `Bearer ${adminAccessToken}`);
            expect(deleteRes.status).toBe(200);
            expect(deleteRes.body.success).toBe(true);

            const dbUser = await UserModel.findById(target._id).lean();
            expect(dbUser?.deletedAt).toBeInstanceOf(Date);
            expect(dbUser?.deletedBy?.toString()).toBe(adminUserId);
            expect(dbUser?.tokenVersion).toBe(1);

            // Review Focus #3: unexpired Access Token immediately returns 401
            const afterAtRes = await request(app)
                .get("/api/v1/users/me")
                .set("Authorization", `Bearer ${session.accessToken}`);
            expect(afterAtRes.status).toBe(401);

            // Review Focus #3: Refresh Token immediately returns 401
            const afterRtRes = await request(app)
                .post("/api/v1/auth/refresh")
                .send({ refreshToken: session.refreshToken });
            expect(afterRtRes.status).toBe(401);

            // Soft-deleting an already soft-deleted user -> 404 USER_NOT_FOUND
            const secondDeleteRes = await request(app)
                .delete(`/api/v1/users/${target._id.toString()}`)
                .set("Authorization", `Bearer ${adminAccessToken}`);
            expect(secondDeleteRes.status).toBe(404);
            expect(secondDeleteRes.body.error.code).toBe(ErrorCode.USER_NOT_FOUND);
        });

        it("blocks admin from soft-deleting themselves with 400 USER_SELF_ACTION_FORBIDDEN (Review Focus #5)", async () => {
            const selfDeleteRes = await request(app)
                .delete(`/api/v1/users/${adminUserId}`)
                .set("Authorization", `Bearer ${adminAccessToken}`);

            expect(selfDeleteRes.status).toBe(400);
            expect(selfDeleteRes.body).toMatchObject({
                success: false,
                error: { code: ErrorCode.USER_SELF_ACTION_FORBIDDEN },
            });

            const dbAdmin = await UserModel.findById(adminUserId).lean();
            expect(dbAdmin?.deletedAt).toBeNull();
        });
    });

    describe("POST /api/v1/users/:id/roles & DELETE /api/v1/users/:id/roles/:roleId (Review Focus #3 & #5)", () => {
        it("assigns and revokes roles with immediate permission effect on existing unexpired Access Token, rejects invalid/deleted roles, and blocks self SUPER_ADMIN lockout", async () => {
            const viewerRole = await RoleModel.create({
                code: "USER_VIEWER",
                name: "User Viewer",
                permissionKeys: ["users:read"],
            });
            const deletedRole = await RoleModel.create({
                code: "REMOVED_ROLE",
                name: "Removed Role",
                permissionKeys: ["users:read"],
                deletedAt: new Date(),
            });

            const target = await createUserRecord({
                userId: "role.target",
                status: "ACTIVE",
                roleIds: [defaultUserRoleId],
            });

            const targetSession = await loginAs("role.target");

            // Initially lacks users:read -> 403
            const initialListRes = await request(app)
                .get("/api/v1/users")
                .set("Authorization", `Bearer ${targetSession.accessToken}`);
            expect(initialListRes.status).toBe(403);
            expect(initialListRes.body.error.code).toBe(ErrorCode.AUTH_FORBIDDEN);

            // Assigning deleted or missing role -> 400/404 ROLE_NOT_FOUND
            const assignDeletedRes = await request(app)
                .post(`/api/v1/users/${target._id.toString()}/roles`)
                .set("Authorization", `Bearer ${adminAccessToken}`)
                .send({ roleIds: [deletedRole._id.toString()] });
            expect([400, 404]).toContain(assignDeletedRes.status);
            expect(assignDeletedRes.body.error.code).toBe(ErrorCode.ROLE_NOT_FOUND);

            const assignMissingRes = await request(app)
                .post(`/api/v1/users/${target._id.toString()}/roles`)
                .set("Authorization", `Bearer ${adminAccessToken}`)
                .send({ roleIds: [new mongoose.Types.ObjectId().toString()] });
            expect([400, 404]).toContain(assignMissingRes.status);
            expect(assignMissingRes.body.error.code).toBe(ErrorCode.ROLE_NOT_FOUND);

            // Assign viewerRole (with duplicate roleId to verify deduplication)
            const assignRes = await request(app)
                .post(`/api/v1/users/${target._id.toString()}/roles`)
                .set("Authorization", `Bearer ${adminAccessToken}`)
                .send({ roleIds: [viewerRole._id.toString(), viewerRole._id.toString()] });
            expect(assignRes.status).toBe(200);
            const assignedCodes = (assignRes.body.data.roles as { code: string }[]).map((r) => r.code).sort();
            expect(assignedCodes).toEqual(["USER", "USER_VIEWER"]);

            // Target user IMMEDIATELY gains users:read on existing unexpired Access Token!
            const grantedListRes = await request(app)
                .get("/api/v1/users")
                .set("Authorization", `Bearer ${targetSession.accessToken}`);
            expect(grantedListRes.status).toBe(200);

            // Revoke viewerRole from target
            const revokeRes = await request(app)
                .delete(`/api/v1/users/${target._id.toString()}/roles/${viewerRole._id.toString()}`)
                .set("Authorization", `Bearer ${adminAccessToken}`);
            expect(revokeRes.status).toBe(200);
            expect((revokeRes.body.data.roles as { code: string }[]).map((r) => r.code)).toEqual(["USER"]);

            // Review Focus #3: Target user's existing unexpired Access Token IMMEDIATELY gets 403 AUTH_FORBIDDEN!
            const revokedListRes = await request(app)
                .get("/api/v1/users")
                .set("Authorization", `Bearer ${targetSession.accessToken}`);
            expect(revokedListRes.status).toBe(403);
            expect(revokedListRes.body.error.code).toBe(ErrorCode.AUTH_FORBIDDEN);

            // Review Focus #5: Admin trying to revoke SUPER_ADMIN role from themselves -> 400 USER_SELF_ROLE_LOCKOUT
            const selfLockoutRes = await request(app)
                .delete(`/api/v1/users/${adminUserId}/roles/${superAdminRoleId}`)
                .set("Authorization", `Bearer ${adminAccessToken}`);
            expect(selfLockoutRes.status).toBe(400);
            expect(selfLockoutRes.body).toMatchObject({
                success: false,
                error: { code: ErrorCode.USER_SELF_ROLE_LOCKOUT },
            });
        });
    });

    describe("Authorization & OpenAPI registration", () => {
        it("returns 403 AUTH_FORBIDDEN across all 7 admin endpoints when caller lacks required permission", async () => {
            await createUserRecord({
                userId: "no.perms.user",
                status: "ACTIVE",
                roleIds: [defaultUserRoleId],
            });
            const target = await createUserRecord({
                userId: "target.for.403",
                status: "PENDING",
            });
            const noPermSession = await loginAs("no.perms.user");
            const authHeader = `Bearer ${noPermSession.accessToken}`;
            const tid = target._id.toString();

            const responses = await Promise.all([
                request(app).get("/api/v1/users").set("Authorization", authHeader),
                request(app).get(`/api/v1/users/${tid}`).set("Authorization", authHeader),
                request(app)
                    .patch(`/api/v1/users/${tid}/approval`)
                    .set("Authorization", authHeader)
                    .send({ decision: "APPROVE" }),
                request(app).patch(`/api/v1/users/${tid}`).set("Authorization", authHeader).send({ org: "NewOrg" }),
                request(app).delete(`/api/v1/users/${tid}`).set("Authorization", authHeader),
                request(app)
                    .post(`/api/v1/users/${tid}/roles`)
                    .set("Authorization", authHeader)
                    .send({ roleIds: [defaultUserRoleId] }),
                request(app).delete(`/api/v1/users/${tid}/roles/${defaultUserRoleId}`).set("Authorization", authHeader),
            ]);

            for (const res of responses) {
                expect(res.status).toBe(403);
                expect(res.body).toMatchObject({
                    success: false,
                    error: { code: ErrorCode.AUTH_FORBIDDEN },
                });
            }
        });

        it("registers all 7 admin user endpoints in /api-docs.json", async () => {
            const docsRes = await request(app).get("/api-docs.json");
            expect(docsRes.status).toBe(200);
            const paths = docsRes.body.paths as Record<string, Record<string, unknown>>;
            expect(paths["/api/v1/users"]?.get).toBeDefined();
            expect(paths["/api/v1/users/{id}"]?.get).toBeDefined();
            expect(paths["/api/v1/users/{id}"]?.patch).toBeDefined();
            expect(paths["/api/v1/users/{id}"]?.delete).toBeDefined();
            expect(paths["/api/v1/users/{id}/approval"]?.patch).toBeDefined();
            expect(paths["/api/v1/users/{id}/roles"]?.post).toBeDefined();
            expect(paths["/api/v1/users/{id}/roles/{roleId}"]?.delete).toBeDefined();
        });
    });
});
