import { describe, expect, it, vi } from "vitest";
import { z } from "zod";
import { canonicalizePermissionItems, computePermissionsChecksum } from "../../src/core/rbac/canonicalize.js";
import {
    DEFAULT_AUTH_PERMISSIONS,
    DEFAULT_AUTH_ROUTE_PERMISSIONS,
    type DefaultAuthPermissionKey,
} from "../../src/core/rbac/default-permissions.js";
import { RbacEngine, evaluateEffectivePermissions } from "../../src/core/rbac/rbac.engine.js";
import type { PermissionSnapshotRecord } from "../../src/core/ports/permission-snapshot.repository.js";
import type { RbacCacheAdapter } from "../../src/core/ports/rbac-cache.adapter.js";
import type { RoleRecord } from "../../src/core/ports/role.repository.js";
import type { CoreUser } from "../../src/core/ports/user.repository.js";
import {
    LogoutBodySchema,
    RefreshBodySchema,
    createLoginBodySchema,
    createSignupBodySchema,
} from "../../src/core/schemas/auth.schema.js";
import {
    PaginationQuerySchema,
    QueryBooleanSchema,
    StringIdParamSchema,
} from "../../src/core/schemas/common.schema.js";
import { ListPermissionSnapshotsQuerySchema } from "../../src/core/schemas/permissions.schema.js";
import {
    CreateRoleBodySchema,
    DeleteRoleQuerySchema,
    ListRolesQuerySchema,
    UpdateRoleBodySchema,
} from "../../src/core/schemas/roles.schema.js";
import {
    ApprovalBodySchema,
    AssignRolesBodySchema,
    BaseListUsersQuerySchema,
    ChangePasswordBodySchema,
    UserRoleParamSchema,
    createChangePasswordBodySchema,
} from "../../src/core/schemas/users.schema.js";

interface CustomAppUser extends CoreUser {
    tenantId: string;
}

describe("core RBAC engine", () => {
    const now = new Date();
    const baseUser: CustomAppUser = {
        id: "u1",
        userId: "alice",
        passwordHash: "hash",
        status: "ACTIVE",
        rejectedReason: null,
        approvedBy: "admin1",
        approvedAt: now,
        roleIds: ["r1"],
        tokenVersion: 0,
        deletedAt: null,
        deletedBy: null,
        createdAt: now,
        updatedAt: now,
        tenantId: "tenant-a",
    };

    const sampleSnapshot: PermissionSnapshotRecord = {
        id: "snap1",
        version: 1,
        checksum: "abc",
        note: "init",
        createdAt: now,
        permissions: [
            {
                key: "users:read",
                resource: "users",
                action: "read",
                category: "user-management",
                description: "read users",
            },
            {
                key: "orders:write",
                resource: "orders",
                action: "write",
                category: "orders",
                description: "write orders",
            },
        ],
    };

    const sampleRole: RoleRecord = {
        id: "r1",
        code: "OPERATOR",
        name: "Operator",
        description: "Ops",
        permissionKeys: ["users:read", "removed:legacy"],
        isSystem: false,
        deletedAt: null,
        deletedBy: null,
        createdAt: now,
        updatedAt: now,
    };

    function createRoleRepoMock(findActiveByIds = vi.fn().mockResolvedValue([])) {
        return {
            findById: vi.fn(),
            findActiveById: vi.fn(),
            findByCode: vi.fn(),
            findActiveByCode: vi.fn(),
            findActiveByIds,
            existsByCode: vi.fn(),
            list: vi.fn(),
            create: vi.fn(),
            update: vi.fn(),
            softDelete: vi.fn(),
        };
    }

    it("intersects active role keys with latest snapshot keys and deduplicates across roles", () => {
        const out = evaluateEffectivePermissions<"users:read" | "orders:write">(
            [
                ["users:read", "removed:key"],
                ["users:read", "orders:write"],
            ],
            new Set(["users:read", "orders:write"]),
        );
        expect(Array.from(out).sort()).toEqual(["orders:write", "users:read"]);

        expect(evaluateEffectivePermissions([], new Set(["users:read"])).size).toBe(0);
        expect(evaluateEffectivePermissions([["users:read"]], new Set()).size).toBe(0);
    });

    it("distinguishes cached null snapshot (hit) from undefined (miss) and skips cache & DB for empty roleIds", async () => {
        const findLatest = vi.fn().mockResolvedValue(null);
        const findActiveByIds = vi.fn().mockResolvedValue([]);
        const cache: RbacCacheAdapter = {
            getLatestSnapshot: vi.fn().mockResolvedValueOnce(null).mockResolvedValueOnce(undefined),
            setLatestSnapshot: vi.fn().mockResolvedValue(undefined),
        };

        const engine = new RbacEngine<CustomAppUser>({
            permissionSnapshots: { findLatest, list: vi.fn(), create: vi.fn() },
            roles: createRoleRepoMock(findActiveByIds),
            cache,
        });

        // Empty roleIds skips both cache and DB
        const noRoleCtx = await engine.resolveUserAuthContext({ ...baseUser, roleIds: [] });
        expect(noRoleCtx.permissions.size).toBe(0);
        expect(noRoleCtx.roleCodes).toEqual([]);
        expect(noRoleCtx.user.tenantId).toBe("tenant-a");
        expect(cache.getLatestSnapshot).not.toHaveBeenCalled();
        expect(findLatest).not.toHaveBeenCalled();
        expect(findActiveByIds).not.toHaveBeenCalled();

        // First call: cache returns null -> hit, findLatest NOT called
        const hitNullCtx = await engine.resolveUserAuthContext(baseUser);
        expect(hitNullCtx.permissions.size).toBe(0);
        expect(findLatest).not.toHaveBeenCalled();
        expect(cache.setLatestSnapshot).not.toHaveBeenCalled();

        // Second call: cache returns undefined -> miss, findLatest called once & cached
        await engine.resolveUserAuthContext(baseUser);
        expect(findLatest).toHaveBeenCalledTimes(1);
        expect(cache.setLatestSnapshot).toHaveBeenCalledWith(null);
    });

    it("distinguishes cached roles hit (including empty array) from undefined miss and deduplicates roleIds", async () => {
        const findLatest = vi.fn().mockResolvedValue(sampleSnapshot);
        const findActiveByIds = vi.fn().mockResolvedValue([sampleRole]);
        const getRolesByIds = vi
            .fn()
            .mockResolvedValueOnce([]) // cache hit with empty roles
            .mockResolvedValueOnce(undefined) // cache miss -> DB lookup
            .mockResolvedValueOnce([sampleRole]); // cache hit with populated roles
        const setRolesByIds = vi.fn().mockResolvedValue(undefined);
        const invalidateLatestSnapshot = vi.fn().mockResolvedValue(undefined);
        const invalidateRoles = vi.fn().mockResolvedValue(undefined);

        const cache: RbacCacheAdapter = {
            getLatestSnapshot: vi.fn().mockResolvedValue(sampleSnapshot),
            setLatestSnapshot: vi.fn().mockResolvedValue(undefined),
            getRolesByIds,
            setRolesByIds,
            invalidateLatestSnapshot,
            invalidateRoles,
        };

        const engine = new RbacEngine<CustomAppUser, "users:read" | "orders:write">({
            permissionSnapshots: { findLatest, list: vi.fn(), create: vi.fn() },
            roles: createRoleRepoMock(findActiveByIds),
            cache,
        });

        const userWithDupRoles: CustomAppUser = { ...baseUser, roleIds: ["r1", "r1"] };

        // 1. Cache hit returning [] does not call roles.findActiveByIds
        const emptyHit = await engine.resolveUserAuthContext(userWithDupRoles);
        expect(emptyHit.roleCodes).toEqual([]);
        expect(emptyHit.permissions.size).toBe(0);
        expect(findActiveByIds).not.toHaveBeenCalled();

        // 2. Cache miss (undefined) calls roles.findActiveByIds with deduplicated IDs & caches result
        const missCtx = await engine.resolveUserAuthContext(userWithDupRoles);
        expect(findActiveByIds).toHaveBeenCalledTimes(1);
        expect(findActiveByIds).toHaveBeenCalledWith(["r1"]);
        expect(setRolesByIds).toHaveBeenCalledWith(["r1"], [sampleRole]);
        expect(missCtx.roleCodes).toEqual(["OPERATOR"]);
        expect(Array.from(missCtx.permissions)).toEqual(["users:read"]);
        expect(missCtx.user.tenantId).toBe("tenant-a");

        // 3. Cache hit returning [sampleRole] skips DB
        const hitCtx = await engine.resolveUserAuthContext(userWithDupRoles);
        expect(findActiveByIds).toHaveBeenCalledTimes(1);
        expect(Array.from(hitCtx.permissions)).toEqual(["users:read"]);

        // Invalidation hooks
        await engine.invalidateSnapshot();
        await engine.invalidateRoles(["r1"]);
        expect(invalidateLatestSnapshot).toHaveBeenCalledTimes(1);
        expect(invalidateRoles).toHaveBeenCalledWith(["r1"]);
    });

    it("works without a cache adapter by querying repositories directly", async () => {
        const findLatest = vi.fn().mockResolvedValue(sampleSnapshot);
        const findActiveByIds = vi.fn().mockResolvedValue([sampleRole]);

        const engine = new RbacEngine<CustomAppUser>({
            permissionSnapshots: { findLatest, list: vi.fn(), create: vi.fn() },
            roles: createRoleRepoMock(findActiveByIds),
        });

        const ctx = await engine.resolveUserAuthContext(baseUser);
        expect(ctx.id).toBe("u1");
        expect(ctx.userId).toBe("alice");
        expect(ctx.roleCodes).toEqual(["OPERATOR"]);
        expect(Array.from(ctx.permissions)).toEqual(["users:read"]);
        await expect(engine.invalidateSnapshot()).resolves.toBeUndefined();
        await expect(engine.invalidateRoles()).resolves.toBeUndefined();
    });
});

describe("default permissions and canonicalization", () => {
    it("exports 10 default auth permissions aligned with route permission map", () => {
        expect(DEFAULT_AUTH_PERMISSIONS).toHaveLength(10);
        const keys = new Set<DefaultAuthPermissionKey>(DEFAULT_AUTH_PERMISSIONS.map((p) => p.key));
        for (const routePerm of Object.values(DEFAULT_AUTH_ROUTE_PERMISSIONS)) {
            expect(keys.has(routePerm)).toBe(true);
        }
    });

    it("canonicalizes permission items deterministically and computes stable checksum", () => {
        const a = [
            { key: " b:write ", resource: " b ", action: " write ", category: " c ", description: " d " },
            { key: "a:read", resource: "a", action: "read", category: "c", description: "d" },
        ];
        const b = [a[1], a[0]];

        const canonical = canonicalizePermissionItems(a);
        expect(canonical.map((i) => i.key)).toEqual(["a:read", "b:write"]);
        expect(canonical[1]).toEqual({
            key: "b:write",
            resource: "b",
            action: "write",
            category: "c",
            description: "d",
        });
        expect(computePermissionsChecksum(a)).toBe(computePermissionsChecksum(b));
        expect(computePermissionsChecksum(a)).toMatch(/^[0-9a-f]{64}$/);
    });

    it("rejects empty or duplicate permission keys during canonicalization", () => {
        expect(() =>
            canonicalizePermissionItems([{ key: "   ", resource: "r", action: "a", category: "c", description: "d" }]),
        ).toThrow(/must not be empty/i);

        expect(() =>
            canonicalizePermissionItems([
                { key: "dup:key", resource: "r", action: "a", category: "c", description: "d" },
                { key: " dup:key ", resource: "r", action: "a", category: "c", description: "d" },
            ]),
        ).toThrow(/duplicate permission key/i);
    });
});

describe("pure Zod schemas", () => {
    it("supports default and customized signup/login/refresh/logout schemas", () => {
        const defaultSignup = createSignupBodySchema().parse({
            userId: " Alice.01 ",
            password: "Password1",
        });
        expect(defaultSignup).toEqual({ userId: "alice.01", password: "Password1" });
        expect(createSignupBodySchema().safeParse({ userId: "a", password: "Password1" }).success).toBe(false);
        expect(createSignupBodySchema().safeParse({ userId: "alice", password: "short" }).success).toBe(false);

        const extendedSignup = createSignupBodySchema({
            userIdSchema: z.string().trim().min(2),
            passwordSchema: z.string().min(4),
            extraShape: {
                org: z.string().trim().min(1),
                partname: z.string().trim().min(1),
            },
        }).parse({
            userId: " AB ",
            password: "1234",
            org: "Platform",
            partname: "Auth",
        });
        expect(extendedSignup).toEqual({
            userId: "AB",
            password: "1234",
            org: "Platform",
            partname: "Auth",
        });

        const loginParsed = createLoginBodySchema().parse({ userId: " Alice ", password: "pw" });
        expect(loginParsed).toEqual({ userId: "alice", password: "pw" });

        const customLogin = createLoginBodySchema({
            userIdSchema: z.string().regex(/^emp-\d+$/),
            passwordSchema: z.string().min(6),
        });
        expect(customLogin.safeParse({ userId: "alice", password: "123" }).success).toBe(false);
        expect(customLogin.safeParse({ userId: "emp-42", password: "secret" }).success).toBe(true);

        expect(RefreshBodySchema.parse({})).toEqual({});
        expect(RefreshBodySchema.safeParse({ refreshToken: "" }).success).toBe(false);
        expect(LogoutBodySchema.parse({ refreshToken: "tok" })).toEqual({ refreshToken: "tok" });
    });

    it("validates user schemas including password change, approval refine, roles assign, and list query", () => {
        expect(ChangePasswordBodySchema.safeParse({ currentPassword: "old", newPassword: "weak" }).success).toBe(false);
        expect(ChangePasswordBodySchema.parse({ currentPassword: "old", newPassword: "Password1" })).toEqual({
            currentPassword: "old",
            newPassword: "Password1",
        });

        const customChangePw = createChangePasswordBodySchema({
            passwordSchema: z.string().min(4),
        });
        expect(customChangePw.parse({ currentPassword: "old", newPassword: "1234" })).toEqual({
            currentPassword: "old",
            newPassword: "1234",
        });

        expect(ApprovalBodySchema.parse({ decision: "APPROVE", roleIds: ["role-1"] })).toEqual({
            decision: "APPROVE",
            roleIds: ["role-1"],
        });
        expect(ApprovalBodySchema.safeParse({ decision: "REJECT", roleIds: ["role-1"] }).success).toBe(false);
        expect(ApprovalBodySchema.parse({ decision: "REJECT", reason: "not eligible" })).toEqual({
            decision: "REJECT",
            reason: "not eligible",
        });

        expect(AssignRolesBodySchema.safeParse({ roleIds: [] }).success).toBe(false);
        expect(AssignRolesBodySchema.parse({ roleIds: ["r1"] })).toEqual({ roleIds: ["r1"] });

        expect(BaseListUsersQuerySchema.parse({})).toEqual({
            page: 1,
            limit: 20,
            includeDeleted: false,
        });
        expect(
            BaseListUsersQuerySchema.parse({
                page: "2",
                limit: "50",
                status: "ACTIVE",
                search: " alice ",
                includeDeleted: "true",
            }),
        ).toEqual({
            page: 2,
            limit: 50,
            status: "ACTIVE",
            search: "alice",
            includeDeleted: true,
        });

        expect(UserRoleParamSchema.safeParse({ id: " ", roleId: "r1" }).success).toBe(false);
        expect(UserRoleParamSchema.parse({ id: "u1", roleId: "r1" })).toEqual({
            id: "u1",
            roleId: "r1",
        });
    });

    it("validates role, permission snapshot, and common schemas", () => {
        expect(QueryBooleanSchema.parse(undefined)).toBe(false);
        expect(QueryBooleanSchema.parse("true")).toBe(true);
        expect(PaginationQuerySchema.parse({})).toEqual({ page: 1, limit: 20 });
        expect(StringIdParamSchema.safeParse({ id: "   " }).success).toBe(false);

        const createdRole = CreateRoleBodySchema.parse({
            code: " qa_admin ",
            name: " QA Admin ",
        });
        expect(createdRole).toEqual({
            code: "QA_ADMIN",
            name: "QA Admin",
            description: "",
            permissionKeys: [],
        });
        expect(CreateRoleBodySchema.safeParse({ code: "a", name: "Too short" }).success).toBe(false);
        expect(CreateRoleBodySchema.safeParse({ code: "bad-code", name: "Hyphen" }).success).toBe(false);

        expect(UpdateRoleBodySchema.safeParse({}).success).toBe(false);
        expect(UpdateRoleBodySchema.parse({ name: "New Name" })).toEqual({ name: "New Name" });

        expect(ListRolesQuerySchema.parse({})).toEqual({
            page: 1,
            limit: 20,
            includeDeleted: false,
        });
        expect(DeleteRoleQuerySchema.parse({})).toEqual({ force: false });
        expect(DeleteRoleQuerySchema.parse({ force: "true" })).toEqual({ force: true });

        expect(ListPermissionSnapshotsQuerySchema.parse({ page: "3", limit: "10" })).toEqual({
            page: 3,
            limit: 10,
        });
        expect(ListPermissionSnapshotsQuerySchema.safeParse({ limit: "101" }).success).toBe(false);
    });
});
