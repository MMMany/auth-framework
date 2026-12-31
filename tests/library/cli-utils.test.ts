import { describe, expect, it, vi } from "vitest";
import { z } from "zod";
import {
    appendPermissionSnapshot,
    bootstrapAuth,
    initPermissionSnapshot,
    parseAuthCliCommand,
    runAuthCli,
    seedRoles,
    seedUsers,
    type AppendPermissionSnapshotResult,
    type BootstrapAuthResult,
    type InitPermissionSnapshotResult,
    type RolePreset,
    type SeedRolesResult,
    type SeedUserEntry,
    type SeedUsersResult,
} from "../../src/cli/index.js";
import type { AuthLogger } from "../../src/core/logger/logger.js";
import type { PermissionItem } from "../../src/core/ports/permission-snapshot.repository.js";
import type { RbacCacheAdapter } from "../../src/core/ports/rbac-cache.adapter.js";
import type { CoreUser } from "../../src/core/ports/user.repository.js";
import { verifyPassword } from "../../src/core/security/password.js";
import { createInMemoryRepositories } from "../../src/testing/index.js";

interface TenantUser extends CoreUser {
    org: string;
    partname: string;
}

interface TenantCreateExtra {
    org: string;
    partname: string;
}

const SAMPLE_PERMISSIONS: readonly PermissionItem[] = [
    {
        key: "users:write",
        resource: "users",
        action: "write",
        category: "users",
        description: "Manage users",
    },
    {
        key: "users:read",
        resource: "users",
        action: "read",
        category: "users",
        description: "Read users",
    },
    {
        key: "roles:read",
        resource: "roles",
        action: "read",
        category: "roles",
        description: "Read roles",
    },
];

const SAMPLE_ROLE_PRESETS: readonly RolePreset[] = [
    {
        code: "SUPER_ADMIN",
        name: "Super Admin",
        description: "Full access",
        permissionKeys: ["users:read", "users:write", "roles:read"],
        isSystem: true,
    },
    {
        code: "USER",
        name: "Standard User",
        description: "Basic access",
        permissionKeys: ["users:read"],
        isSystem: true,
    },
];

function createMockCache(): RbacCacheAdapter & {
    invalidateLatestSnapshot: ReturnType<typeof vi.fn>;
    invalidateRoles: ReturnType<typeof vi.fn>;
} {
    return {
        getLatestSnapshot: vi.fn().mockResolvedValue(undefined),
        setLatestSnapshot: vi.fn().mockResolvedValue(undefined),
        invalidateLatestSnapshot: vi.fn().mockResolvedValue(undefined),
        getRolesByIds: vi.fn().mockResolvedValue(undefined),
        setRolesByIds: vi.fn().mockResolvedValue(undefined),
        invalidateRoles: vi.fn().mockResolvedValue(undefined),
    };
}

function createSpyLogger(): { logger: AuthLogger; calls: Array<{ level: string; message: string; meta?: unknown }> } {
    const calls: Array<{ level: string; message: string; meta?: unknown }> = [];
    const logger: AuthLogger = {
        debug(message, meta) {
            calls.push({ level: "debug", message, meta });
        },
        info(message, meta) {
            calls.push({ level: "info", message, meta });
        },
        warn(message, meta) {
            calls.push({ level: "warn", message, meta });
        },
        error(message, meta) {
            calls.push({ level: "error", message, meta });
        },
        child() {
            return logger;
        },
    };
    return { logger, calls };
}

describe("cli programmatic utilities", () => {
    describe("initPermissionSnapshot", () => {
        it("creates canonicalized v1 snapshot on empty store and invalidates cache", async () => {
            const { permissionSnapshots } = createInMemoryRepositories();
            const cache = createMockCache();

            const result = await initPermissionSnapshot({ permissionSnapshots, cache }, SAMPLE_PERMISSIONS, {
                note: "Bootstrap v1",
            });

            expect(result.created).toBe(true);
            expect(result.snapshot.version).toBe(1);
            expect(result.snapshot.note).toBe("Bootstrap v1");
            expect(result.snapshot.permissions.map((p) => p.key)).toEqual(["roles:read", "users:read", "users:write"]);
            expect(result.snapshot.checksum).toMatch(/^[0-9a-f]{64}$/);
            expect(cache.invalidateLatestSnapshot).toHaveBeenCalledTimes(1);
        });

        it("is idempotent when a snapshot already exists and does not invalidate cache", async () => {
            const { permissionSnapshots } = createInMemoryRepositories();
            const cache = createMockCache();

            const first = await initPermissionSnapshot({ permissionSnapshots, cache }, SAMPLE_PERMISSIONS);
            cache.invalidateLatestSnapshot.mockClear();

            const second = await initPermissionSnapshot({ permissionSnapshots, cache }, [
                ...SAMPLE_PERMISSIONS,
                {
                    key: "orders:read",
                    resource: "orders",
                    action: "read",
                    category: "orders",
                    description: "Read orders",
                },
            ]);

            expect(second.created).toBe(false);
            expect(second.snapshot.id).toBe(first.snapshot.id);
            expect(second.snapshot.version).toBe(1);
            expect(cache.invalidateLatestSnapshot).not.toHaveBeenCalled();
        });
    });

    describe("appendPermissionSnapshot", () => {
        it("throws when no existing snapshot exists", async () => {
            const { permissionSnapshots } = createInMemoryRepositories();

            await expect(
                appendPermissionSnapshot({ permissionSnapshots }, SAMPLE_PERMISSIONS, {
                    note: "Add orders permission",
                }),
            ).rejects.toThrow(/snapshot/i);
        });

        it("throws when note is blank", async () => {
            const { permissionSnapshots } = createInMemoryRepositories();
            await initPermissionSnapshot({ permissionSnapshots }, SAMPLE_PERMISSIONS);

            await expect(
                appendPermissionSnapshot({ permissionSnapshots }, SAMPLE_PERMISSIONS, {
                    note: "   ",
                }),
            ).rejects.toThrow(/note/i);
        });

        it("skips unchanged catalog regardless of input order and does not invalidate cache", async () => {
            const { permissionSnapshots } = createInMemoryRepositories();
            const cache = createMockCache();

            await initPermissionSnapshot({ permissionSnapshots, cache }, SAMPLE_PERMISSIONS);
            cache.invalidateLatestSnapshot.mockClear();

            const reordered = [...SAMPLE_PERMISSIONS].reverse();
            const result = await appendPermissionSnapshot({ permissionSnapshots, cache }, reordered, {
                note: "No-op reorder",
            });

            expect(result.appended).toBe(false);
            expect(result.previousVersion).toBe(1);
            expect(result.snapshot.version).toBe(1);
            expect(result.addedKeys).toEqual([]);
            expect(result.removedKeys).toEqual([]);
            expect(cache.invalidateLatestSnapshot).not.toHaveBeenCalled();
        });

        it("appends v2 with addedKeys/removedKeys diff and invalidates cache", async () => {
            const { permissionSnapshots } = createInMemoryRepositories();
            const cache = createMockCache();

            await initPermissionSnapshot({ permissionSnapshots, cache }, SAMPLE_PERMISSIONS);
            cache.invalidateLatestSnapshot.mockClear();

            const nextCatalog: PermissionItem[] = [
                SAMPLE_PERMISSIONS[1], // users:read
                {
                    key: "orders:read",
                    resource: "orders",
                    action: "read",
                    category: "orders",
                    description: "Read orders",
                },
                {
                    key: "audit:read",
                    resource: "audit",
                    action: "read",
                    category: "audit",
                    description: "Read audit logs",
                },
            ];

            const result = await appendPermissionSnapshot({ permissionSnapshots, cache }, nextCatalog, {
                note: "  Add audit/orders and drop write/roles  ",
            });

            expect(result.appended).toBe(true);
            expect(result.previousVersion).toBe(1);
            expect(result.snapshot.version).toBe(2);
            expect(result.snapshot.note).toBe("Add audit/orders and drop write/roles");
            expect(result.addedKeys).toEqual(["audit:read", "orders:read"]);
            expect(result.removedKeys).toEqual(["roles:read", "users:write"]);
            expect(cache.invalidateLatestSnapshot).toHaveBeenCalledTimes(1);
        });

        it("appends new version when only metadata changes with empty key diff", async () => {
            const { permissionSnapshots } = createInMemoryRepositories();
            await initPermissionSnapshot({ permissionSnapshots }, SAMPLE_PERMISSIONS);

            const updatedDescription = SAMPLE_PERMISSIONS.map((item) =>
                item.key === "users:read" ? { ...item, description: "View user directory" } : item,
            );

            const result = await appendPermissionSnapshot({ permissionSnapshots }, updatedDescription, {
                note: "Update users:read description",
            });

            expect(result.appended).toBe(true);
            expect(result.previousVersion).toBe(1);
            expect(result.snapshot.version).toBe(2);
            expect(result.addedKeys).toEqual([]);
            expect(result.removedKeys).toEqual([]);
        });
    });

    describe("seedRoles", () => {
        const presets: readonly RolePreset[] = [
            {
                code: " super_admin ",
                name: "Super Admin",
                description: "Full access",
                permissionKeys: ["users:read", "users:write", "users:read", "roles:read"],
                isSystem: true,
            },
            {
                code: "user",
                name: "Standard User",
                description: "Read-only user",
                permissionKeys: ["users:read"],
                isSystem: false,
            },
        ];

        it("throws when no permission snapshot exists", async () => {
            const { roles, permissionSnapshots } = createInMemoryRepositories();

            await expect(seedRoles({ roles, permissionSnapshots }, presets)).rejects.toThrow(/snapshot/i);
        });

        it("validates all preset permission keys up front before writing any role", async () => {
            const { roles, permissionSnapshots } = createInMemoryRepositories();
            const cache = createMockCache();
            await initPermissionSnapshot({ permissionSnapshots }, SAMPLE_PERMISSIONS);

            const invalidPresets: readonly RolePreset[] = [
                presets[0],
                {
                    code: "BROKEN",
                    name: "Broken Role",
                    description: "Has unknown key",
                    permissionKeys: ["users:read", "nonexistent:key"],
                    isSystem: false,
                },
            ];

            await expect(seedRoles({ roles, permissionSnapshots, cache }, invalidPresets)).rejects.toThrow(
                /nonexistent:key/,
            );

            const listed = await roles.list({ includeDeleted: true, page: 1, limit: 20 });
            expect(listed.total).toBe(0);
            expect(cache.invalidateRoles).not.toHaveBeenCalled();
        });

        it("normalizes codes, creates missing roles, skips existing ones, and invalidates cache only when created", async () => {
            const { roles, permissionSnapshots } = createInMemoryRepositories();
            const cache = createMockCache();
            await initPermissionSnapshot({ permissionSnapshots }, SAMPLE_PERMISSIONS);

            const first = await seedRoles({ roles, permissionSnapshots, cache }, presets);

            expect(first.snapshotVersion).toBe(1);
            expect(first.created.map((r) => r.code)).toEqual(["SUPER_ADMIN", "USER"]);
            expect(first.created[0].permissionKeys).toEqual(["users:read", "users:write", "roles:read"]);
            expect(first.created[0].isSystem).toBe(true);
            expect(first.created[1].isSystem).toBe(false);
            expect(first.skipped).toEqual([]);
            expect(cache.invalidateRoles).toHaveBeenCalledTimes(1);

            cache.invalidateRoles.mockClear();

            const second = await seedRoles({ roles, permissionSnapshots, cache }, presets);
            expect(second.created).toEqual([]);
            expect(second.skipped.map((r) => r.code)).toEqual(["SUPER_ADMIN", "USER"]);
            expect(cache.invalidateRoles).not.toHaveBeenCalled();
        });
    });

    describe("seedUsers", () => {
        it("validates entries fail-fast (duplicates, invalid userId/password/roleCodes, missing/deleted roles) with zero writes", async () => {
            const { users, roles, permissionSnapshots } = createInMemoryRepositories<TenantUser, TenantCreateExtra>();
            await initPermissionSnapshot({ permissionSnapshots }, SAMPLE_PERMISSIONS);
            const seededRoles = await seedRoles({ roles, permissionSnapshots }, [
                {
                    code: "USER",
                    name: "User",
                    description: "Standard",
                    permissionKeys: ["users:read"],
                    isSystem: true,
                },
                {
                    code: "LEGACY",
                    name: "Legacy",
                    description: "Will be soft deleted",
                    permissionKeys: ["users:read"],
                    isSystem: false,
                },
            ]);
            const legacyRole = seededRoles.created.find((r) => r.code === "LEGACY")!;
            await roles.softDelete(legacyRole.id, { deletedBy: "admin", deletedAt: new Date() });

            // Duplicate userIds after normalization
            await expect(
                seedUsers({ users, roles }, [
                    {
                        userId: "Alice",
                        password: "Password123",
                        roleCodes: ["USER"],
                        extra: { org: "Eng", partname: "Platform" },
                    },
                    {
                        userId: " alice ",
                        password: "Password456",
                        roleCodes: ["USER"],
                        extra: { org: "Eng", partname: "Platform" },
                    },
                ]),
            ).rejects.toThrow(/duplicate/i);

            // Invalid password must fail without leaking raw password
            const weakRawPassword = "shortpw";
            await expect(
                seedUsers({ users, roles }, [
                    {
                        userId: "bob",
                        password: weakRawPassword,
                        roleCodes: ["USER"],
                        extra: { org: "Eng", partname: "Platform" },
                    },
                ]),
            ).rejects.toThrow(/password/i);

            try {
                await seedUsers({ users, roles }, [
                    {
                        userId: "bob",
                        password: weakRawPassword,
                        roleCodes: ["USER"],
                        extra: { org: "Eng", partname: "Platform" },
                    },
                ]);
            } catch (error) {
                expect(String(error)).not.toContain(weakRawPassword);
            }

            // Missing active role or soft-deleted role
            await expect(
                seedUsers({ users, roles }, [
                    {
                        userId: "charlie",
                        password: "Password123",
                        roleCodes: ["USER", "UNKNOWN_ROLE"],
                        extra: { org: "Eng", partname: "Platform" },
                    },
                ]),
            ).rejects.toThrow(/UNKNOWN_ROLE/);

            await expect(
                seedUsers({ users, roles }, [
                    {
                        userId: "charlie",
                        password: "Password123",
                        roleCodes: ["LEGACY"],
                        extra: { org: "Eng", partname: "Platform" },
                    },
                ]),
            ).rejects.toThrow(/LEGACY/);

            // Ensure zero users were written
            const listed = await users.list({ includeDeleted: true, page: 1, limit: 20 });
            expect(listed.total).toBe(0);
        });

        it("supports dryRun with zero writes while reporting roleCodes, ALREADY_EXISTS, and SOFT_DELETED statuses", async () => {
            const { users, roles, permissionSnapshots } = createInMemoryRepositories<TenantUser, TenantCreateExtra>();
            await initPermissionSnapshot({ permissionSnapshots }, SAMPLE_PERMISSIONS);
            const { created: createdRoles } = await seedRoles({ roles, permissionSnapshots }, [
                {
                    code: "USER",
                    name: "User",
                    description: "Standard",
                    permissionKeys: ["users:read"],
                    isSystem: true,
                },
            ]);

            await users.create({
                userId: "existing.pending",
                passwordHash: "existing-hash",
                status: "PENDING",
                roleIds: [createdRoles[0].id],
                org: "Eng",
                partname: "Core",
            });

            const softDeletedUser = await users.create({
                userId: "deleted.active",
                passwordHash: "deleted-hash",
                status: "ACTIVE",
                roleIds: [createdRoles[0].id],
                org: "Eng",
                partname: "Legacy",
            });
            await users.softDelete(softDeletedUser.id, { deletedBy: "admin", deletedAt: new Date() });

            const entries: SeedUserEntry<TenantCreateExtra>[] = [
                {
                    userId: "existing.pending",
                    password: "Password123",
                    roleCodes: ["USER"],
                    extra: { org: "Eng", partname: "Core" },
                },
                {
                    userId: "deleted.active",
                    password: "Password123",
                    roleCodes: ["USER"],
                    extra: { org: "Eng", partname: "Legacy" },
                },
                {
                    userId: "new.user",
                    password: "Password123",
                    roleCodes: ["user"],
                    extra: { org: "Eng", partname: "Platform" },
                },
            ];

            const result = await seedUsers({ users, roles }, entries, { dryRun: true });

            expect(result.dryRun).toBe(true);
            expect(result.created).toEqual([
                {
                    userId: "new.user",
                    status: "ACTIVE",
                    roleCodes: ["USER"],
                },
            ]);
            expect(result.skipped).toEqual([
                {
                    userId: "existing.pending",
                    reason: "ALREADY_EXISTS",
                    status: "PENDING",
                },
                {
                    userId: "deleted.active",
                    reason: "SOFT_DELETED",
                    status: "ACTIVE",
                },
            ]);

            // Confirm new.user was NOT persisted
            expect(await users.findByUserId("new.user")).toBeNull();
        });

        it("hashes passwords via scrypt, persists extra fields and roleIds, distinguishes ALREADY_EXISTS vs SOFT_DELETED in a single pass, and never leaks secrets", async () => {
            const { users, roles, permissionSnapshots } = createInMemoryRepositories<TenantUser, TenantCreateExtra>();
            const { logger, calls } = createSpyLogger();

            await initPermissionSnapshot({ permissionSnapshots }, SAMPLE_PERMISSIONS);
            const { created: createdRoles } = await seedRoles({ roles, permissionSnapshots }, SAMPLE_ROLE_PRESETS);
            const adminRole = createdRoles.find((r) => r.code === "SUPER_ADMIN")!;
            const userRole = createdRoles.find((r) => r.code === "USER")!;

            // Pre-create an existing REJECTED user and a soft-deleted ACTIVE user
            await users.create({
                userId: "rejected.user",
                passwordHash: "rejected-hash",
                status: "REJECTED",
                roleIds: [userRole.id],
                org: "OldOrg",
                partname: "OldPart",
            });

            const deletedUser = await users.create({
                userId: "deleted.user",
                passwordHash: "old-hash",
                status: "ACTIVE",
                roleIds: [userRole.id],
                org: "OldOrg",
                partname: "OldPart",
            });
            await users.softDelete(deletedUser.id, { deletedBy: "system", deletedAt: new Date() });

            const findByUserIdSpy = vi.spyOn(users, "findByUserId");

            const rawAdminPassword = "AdminSecret123!";
            const rawPendingPassword = "PendingSecret123!";

            const result = await seedUsers({ users, roles, logger }, [
                {
                    userId: " Admin.One ",
                    password: rawAdminPassword,
                    roleCodes: ["super_admin", "USER", "SUPER_ADMIN"],
                    extra: { org: "HQ", partname: "Security" },
                },
                {
                    userId: "pending.one",
                    password: rawPendingPassword,
                    roleCodes: ["USER"],
                    status: "PENDING",
                    extra: { org: "Sales", partname: "APAC" },
                },
                {
                    userId: "rejected.user",
                    password: "AnotherSecret123!",
                    roleCodes: ["USER"],
                    extra: { org: "NewOrg", partname: "NewPart" },
                },
                {
                    userId: "deleted.user",
                    password: "AnotherSecret123!",
                    roleCodes: ["USER"],
                    extra: { org: "NewOrg", partname: "NewPart" },
                },
            ]);

            // Single pass: exactly one findByUserId call per entry
            expect(findByUserIdSpy).toHaveBeenCalledTimes(4);

            expect(result.dryRun).toBe(false);
            expect(result.created).toHaveLength(2);
            expect(result.created[0]).toMatchObject({
                userId: "admin.one",
                status: "ACTIVE",
                roleCodes: ["SUPER_ADMIN", "USER"],
            });
            expect(result.created[1]).toMatchObject({
                userId: "pending.one",
                status: "PENDING",
                roleCodes: ["USER"],
            });
            expect(result.skipped).toEqual([
                { userId: "rejected.user", reason: "ALREADY_EXISTS", status: "REJECTED" },
                { userId: "deleted.user", reason: "SOFT_DELETED", status: "ACTIVE" },
            ]);

            // Verify persisted admin user
            const storedAdmin = await users.findByUserId("admin.one");
            expect(storedAdmin).not.toBeNull();
            expect(storedAdmin!.status).toBe("ACTIVE");
            expect(storedAdmin!.approvedAt).toBeInstanceOf(Date);
            expect(storedAdmin!.org).toBe("HQ");
            expect(storedAdmin!.partname).toBe("Security");
            expect(storedAdmin!.roleIds).toEqual([adminRole.id, userRole.id]);
            expect(storedAdmin!.passwordHash).toMatch(/^scrypt\$/);
            expect(await verifyPassword(rawAdminPassword, storedAdmin!.passwordHash)).toBe(true);

            // Verify persisted pending user
            const storedPending = await users.findByUserId("pending.one");
            expect(storedPending).not.toBeNull();
            expect(storedPending!.status).toBe("PENDING");
            expect(storedPending!.approvedAt).toBeNull();
            expect(storedPending!.roleIds).toEqual([userRole.id]);
            expect(await verifyPassword(rawPendingPassword, storedPending!.passwordHash)).toBe(true);

            // Ensure result and logger output never contain raw passwords or passwordHash
            const serializedResult = JSON.stringify(result);
            expect(serializedResult).not.toContain(rawAdminPassword);
            expect(serializedResult).not.toContain(rawPendingPassword);
            expect(serializedResult).not.toContain("passwordHash");
            expect(serializedResult).not.toContain("scrypt$");

            const serializedLogs = JSON.stringify(calls);
            expect(serializedLogs).not.toContain(rawAdminPassword);
            expect(serializedLogs).not.toContain(rawPendingPassword);
            expect(serializedLogs).not.toContain("scrypt$");
        });

        it("supports custom userIdSchema and passwordSchema options", async () => {
            const { users, roles, permissionSnapshots } = createInMemoryRepositories();
            await initPermissionSnapshot({ permissionSnapshots }, SAMPLE_PERMISSIONS);
            await seedRoles({ roles, permissionSnapshots }, [
                {
                    code: "USER",
                    name: "User",
                    description: "Basic",
                    permissionKeys: ["users:read"],
                    isSystem: true,
                },
            ]);

            const customUserIdSchema = z.string().trim().toLowerCase().startsWith("emp_");
            const customPasswordSchema = z.string().min(4);

            await expect(
                seedUsers({ users, roles }, [{ userId: "alice", password: "abcd", roleCodes: ["USER"] }], {
                    userIdSchema: customUserIdSchema,
                    passwordSchema: customPasswordSchema,
                }),
            ).rejects.toThrow();

            const ok = await seedUsers(
                { users, roles },
                [{ userId: "EMP_001", password: "abcd", roleCodes: ["USER"] }],
                {
                    userIdSchema: customUserIdSchema,
                    passwordSchema: customPasswordSchema,
                },
            );

            expect(ok.created).toHaveLength(1);
            expect(ok.created[0].userId).toBe("emp_001");
            expect(ok.created[0].roleCodes).toEqual(["USER"]);
        });
    });

    describe("bootstrapAuth", () => {
        it("bootstraps permissions, roles, and users on empty stores and is fully idempotent on second run", async () => {
            const { permissionSnapshots, roles, users } = createInMemoryRepositories<TenantUser, TenantCreateExtra>();
            const cache = createMockCache();
            const { logger } = createSpyLogger();

            const seedEntries: readonly SeedUserEntry<TenantCreateExtra>[] = [
                {
                    userId: "admin",
                    password: "AdminPassword123!",
                    roleCodes: ["SUPER_ADMIN"],
                    extra: { org: "HQ", partname: "Security" },
                },
                {
                    userId: "alice",
                    password: "AlicePassword123!",
                    roleCodes: ["USER"],
                    status: "PENDING",
                    extra: { org: "ENG", partname: "Platform" },
                },
            ];

            const first = await bootstrapAuth(
                { permissionSnapshots, roles, users, cache, logger },
                { permissions: SAMPLE_PERMISSIONS, roles: SAMPLE_ROLE_PRESETS, users: seedEntries },
                { initNote: "Initial bootstrap" },
            );

            expect(first.permissionsInit.created).toBe(true);
            expect(first.permissionsInit.snapshot.version).toBe(1);
            expect(first.permissionsInit.snapshot.note).toBe("Initial bootstrap");
            expect(first.permissionsAppend).toBeUndefined();
            expect(first.roles.created.map((r) => r.code)).toEqual(["SUPER_ADMIN", "USER"]);
            expect(first.roles.skipped).toEqual([]);
            expect(first.users?.dryRun).toBe(false);
            expect(first.users?.created.map((u) => u.userId)).toEqual(["admin", "alice"]);
            expect(first.users?.skipped).toEqual([]);

            cache.invalidateLatestSnapshot.mockClear();
            cache.invalidateRoles.mockClear();

            // Second run without appendNote must be completely idempotent
            const second = await bootstrapAuth(
                { permissionSnapshots, roles, users, cache, logger },
                { permissions: SAMPLE_PERMISSIONS, roles: SAMPLE_ROLE_PRESETS, users: seedEntries },
            );

            expect(second.permissionsInit.created).toBe(false);
            expect(second.permissionsInit.snapshot.version).toBe(1);
            expect(second.permissionsAppend).toBeUndefined();
            expect(second.roles.created).toEqual([]);
            expect(second.roles.skipped.map((r) => r.code)).toEqual(["SUPER_ADMIN", "USER"]);
            expect(second.users?.created).toEqual([]);
            expect(second.users?.skipped).toEqual([
                { userId: "admin", reason: "ALREADY_EXISTS", status: "ACTIVE" },
                { userId: "alice", reason: "ALREADY_EXISTS", status: "PENDING" },
            ]);
            expect(cache.invalidateLatestSnapshot).not.toHaveBeenCalled();
            expect(cache.invalidateRoles).not.toHaveBeenCalled();
        });

        it("runs appendPermissionSnapshot when snapshot already exists and appendNote is provided", async () => {
            const { permissionSnapshots, roles } = createInMemoryRepositories();
            const cache = createMockCache();

            // First run initializes v1 (even if appendNote is provided, it must not append immediately)
            const first = await bootstrapAuth(
                { permissionSnapshots, roles, cache },
                { permissions: SAMPLE_PERMISSIONS, roles: SAMPLE_ROLE_PRESETS },
                { initNote: "v1 init", appendNote: "ignored on initial run" },
            );

            expect(first.permissionsInit.created).toBe(true);
            expect(first.permissionsInit.snapshot.version).toBe(1);
            expect(first.permissionsAppend).toBeUndefined();

            // Second run with unchanged permissions + appendNote -> appended: false
            const unchanged = await bootstrapAuth(
                { permissionSnapshots, roles, cache },
                { permissions: SAMPLE_PERMISSIONS, roles: SAMPLE_ROLE_PRESETS },
                { appendNote: "no changes" },
            );

            expect(unchanged.permissionsInit.created).toBe(false);
            expect(unchanged.permissionsAppend?.appended).toBe(false);
            expect(unchanged.permissionsAppend?.snapshot.version).toBe(1);

            // Third run with expanded permissions + new role + appendNote -> appends v2 then seeds new role
            const expandedPermissions: readonly PermissionItem[] = [
                ...SAMPLE_PERMISSIONS,
                {
                    key: "audit:read",
                    resource: "audit",
                    action: "read",
                    category: "audit",
                    description: "Read audit logs",
                },
            ];
            const expandedRoles: readonly RolePreset[] = [
                ...SAMPLE_ROLE_PRESETS,
                {
                    code: "AUDITOR",
                    name: "Auditor",
                    description: "Audit log viewer",
                    permissionKeys: ["audit:read"],
                    isSystem: false,
                },
            ];

            const third = await bootstrapAuth(
                { permissionSnapshots, roles, cache },
                { permissions: expandedPermissions, roles: expandedRoles },
                { appendNote: "Add audit:read permission" },
            );

            expect(third.permissionsInit.created).toBe(false);
            expect(third.permissionsAppend?.appended).toBe(true);
            expect(third.permissionsAppend?.snapshot.version).toBe(2);
            expect(third.permissionsAppend?.addedKeys).toEqual(["audit:read"]);
            expect(third.roles.snapshotVersion).toBe(2);
            expect(third.roles.created.map((r) => r.code)).toEqual(["AUDITOR"]);
            expect(third.roles.skipped.map((r) => r.code)).toEqual(["SUPER_ADMIN", "USER"]);
        });

        it("throws a clear error when config.users is provided without deps.users", async () => {
            const { permissionSnapshots, roles } = createInMemoryRepositories();

            await expect(
                bootstrapAuth(
                    { permissionSnapshots, roles },
                    {
                        permissions: SAMPLE_PERMISSIONS,
                        roles: SAMPLE_ROLE_PRESETS,
                        users: [{ userId: "admin", password: "AdminPassword123!", roleCodes: ["SUPER_ADMIN"] }],
                    },
                ),
            ).rejects.toThrow(/deps\.users|BootstrapAuthDeps\.users/i);
        });

        it("supports dryRunUsers option without persisting users", async () => {
            const { permissionSnapshots, roles, users } = createInMemoryRepositories();

            const result = await bootstrapAuth(
                { permissionSnapshots, roles, users },
                {
                    permissions: SAMPLE_PERMISSIONS,
                    roles: SAMPLE_ROLE_PRESETS,
                    users: [{ userId: "admin", password: "AdminPassword123!", roleCodes: ["SUPER_ADMIN"] }],
                },
                { dryRunUsers: true },
            );

            expect(result.users?.dryRun).toBe(true);
            expect(result.users?.created).toEqual([{ userId: "admin", status: "ACTIVE", roleCodes: ["SUPER_ADMIN"] }]);
            expect(await users.findByUserId("admin")).toBeNull();
        });
    });

    describe("parseAuthCliCommand", () => {
        it("parses all 5 supported commands and flag forms", () => {
            expect(parseAuthCliCommand(["bootstrap"])).toEqual({ command: "bootstrap", dryRun: false });
            expect(parseAuthCliCommand(["bootstrap", "--dry-run", "--note", "Init v1"])).toEqual({
                command: "bootstrap",
                dryRun: true,
                note: "Init v1",
            });
            expect(parseAuthCliCommand(["bootstrap", "--note=Update v2"])).toEqual({
                command: "bootstrap",
                dryRun: false,
                note: "Update v2",
            });

            expect(parseAuthCliCommand(["permissions:init"])).toEqual({ command: "permissions:init" });
            expect(parseAuthCliCommand(["permissions:init", "--note", "Initial catalog"])).toEqual({
                command: "permissions:init",
                note: "Initial catalog",
            });
            expect(parseAuthCliCommand(["permissions:init", "--note=Initial catalog"])).toEqual({
                command: "permissions:init",
                note: "Initial catalog",
            });

            expect(parseAuthCliCommand(["permissions:append", "--note", "Add billing"])).toEqual({
                command: "permissions:append",
                note: "Add billing",
            });
            expect(parseAuthCliCommand(["permissions:append", "--note=Add billing"])).toEqual({
                command: "permissions:append",
                note: "Add billing",
            });

            expect(parseAuthCliCommand(["seed:roles"])).toEqual({ command: "seed:roles" });

            expect(parseAuthCliCommand(["seed:users"])).toEqual({ command: "seed:users", dryRun: false });
            expect(parseAuthCliCommand(["seed:users", "--file", "./seeds.json", "--dry-run"])).toEqual({
                command: "seed:users",
                filePath: "./seeds.json",
                dryRun: true,
            });
            expect(parseAuthCliCommand(["seed:users", "--file=./seeds.json"])).toEqual({
                command: "seed:users",
                filePath: "./seeds.json",
                dryRun: false,
            });
        });

        it("throws clear errors for missing/unknown commands and invalid flags", () => {
            expect(() => parseAuthCliCommand([])).toThrow(/missing cli command/i);
            expect(() => parseAuthCliCommand(["unknown:cmd"])).toThrow(/unknown cli command/i);
            expect(() => parseAuthCliCommand(["permissions:append"])).toThrow(/--note/i);
            expect(() => parseAuthCliCommand(["permissions:append", "--note"])).toThrow(/--note/i);
            expect(() => parseAuthCliCommand(["permissions:append", "--note="])).toThrow(/--note=/i);
            expect(() => parseAuthCliCommand(["permissions:append", "--note", "--other"])).toThrow(/--note/i);
            expect(() => parseAuthCliCommand(["permissions:init", "--unknown"])).toThrow(/unknown cli argument/i);
            expect(() => parseAuthCliCommand(["seed:roles", "--dry-run"])).toThrow(/unknown cli argument/i);
            expect(() => parseAuthCliCommand(["seed:users", "--file"])).toThrow(/--file/i);
            expect(() => parseAuthCliCommand(["seed:users", "--file="])).toThrow(/--file=/i);
            expect(() => parseAuthCliCommand(["seed:users", "--bad-flag"])).toThrow(/unknown cli argument/i);
            expect(() => parseAuthCliCommand(["bootstrap", "--file", "x.json"])).toThrow(/unknown cli argument/i);
        });
    });

    describe("runAuthCli", () => {
        it("dispatches permissions:init, permissions:append, seed:roles, seed:users, and bootstrap via DI hooks", async () => {
            const repos = createInMemoryRepositories<TenantUser, TenantCreateExtra>();
            const connect = vi.fn().mockResolvedValue(undefined);
            const disconnect = vi.fn().mockResolvedValue(undefined);
            const loadSeedUsers = vi.fn(
                async (_filePath?: string): Promise<readonly SeedUserEntry<TenantCreateExtra>[]> => [
                    {
                        userId: "admin",
                        password: "AdminPassword123!",
                        roleCodes: ["SUPER_ADMIN"],
                        extra: { org: "HQ", partname: "Security" },
                    },
                ],
            );

            // 1. permissions:init
            const initRun = await runAuthCli({
                argv: ["permissions:init", "--note", "v1 catalog"],
                connect,
                disconnect,
                createDeps: () => repos,
                permissions: SAMPLE_PERMISSIONS,
            });
            expect(initRun.exitCode).toBe(0);
            expect(initRun.command).toBe("permissions:init");
            expect((initRun.result as InitPermissionSnapshotResult).created).toBe(true);
            expect((initRun.result as InitPermissionSnapshotResult).snapshot.version).toBe(1);
            expect(connect).toHaveBeenCalledTimes(1);
            expect(disconnect).toHaveBeenCalledTimes(1);

            // 2. permissions:append
            const expandedPermissions: readonly PermissionItem[] = [
                ...SAMPLE_PERMISSIONS,
                {
                    key: "orders:read",
                    resource: "orders",
                    action: "read",
                    category: "orders",
                    description: "Read orders",
                },
            ];
            const appendRun = await runAuthCli({
                argv: ["permissions:append", "--note=Add orders:read"],
                connect,
                disconnect,
                createDeps: () => repos,
                permissions: expandedPermissions,
            });
            expect(appendRun.exitCode).toBe(0);
            expect(appendRun.command).toBe("permissions:append");
            expect((appendRun.result as AppendPermissionSnapshotResult).appended).toBe(true);
            expect((appendRun.result as AppendPermissionSnapshotResult).snapshot.version).toBe(2);

            // 3. seed:roles
            const rolesRun = await runAuthCli({
                argv: ["seed:roles"],
                connect,
                disconnect,
                createDeps: () => repos,
                roles: SAMPLE_ROLE_PRESETS,
            });
            expect(rolesRun.exitCode).toBe(0);
            expect(rolesRun.command).toBe("seed:roles");
            expect((rolesRun.result as SeedRolesResult).created.map((r) => r.code)).toEqual(["SUPER_ADMIN", "USER"]);

            // 4. seed:users --file --dry-run
            const dryUsersRun = await runAuthCli({
                argv: ["seed:users", "--file", "./custom-users.json", "--dry-run"],
                connect,
                disconnect,
                createDeps: () => repos,
                loadSeedUsers,
            });
            expect(dryUsersRun.exitCode).toBe(0);
            expect(dryUsersRun.command).toBe("seed:users");
            expect(loadSeedUsers).toHaveBeenCalledWith("./custom-users.json");
            expect((dryUsersRun.result as SeedUsersResult).dryRun).toBe(true);
            expect((dryUsersRun.result as SeedUsersResult).created).toEqual([
                { userId: "admin", status: "ACTIVE", roleCodes: ["SUPER_ADMIN"] },
            ]);
            expect(await repos.users.findByUserId("admin")).toBeNull();

            // 5. bootstrap (persists users, idempotent on permissions & roles)
            const bootstrapRun = await runAuthCli({
                argv: ["bootstrap"],
                connect,
                disconnect,
                createDeps: async () => repos,
                permissions: expandedPermissions,
                roles: SAMPLE_ROLE_PRESETS,
                loadSeedUsers,
            });
            expect(bootstrapRun.exitCode).toBe(0);
            expect(bootstrapRun.command).toBe("bootstrap");
            const bootstrapResult = bootstrapRun.result as BootstrapAuthResult;
            expect(bootstrapResult.permissionsInit.created).toBe(false);
            expect(bootstrapResult.roles.created).toEqual([]);
            expect(bootstrapResult.users?.created.map((u) => u.userId)).toEqual(["admin"]);
            expect(await repos.users.findByUserId("admin")).not.toBeNull();

            expect(connect).toHaveBeenCalledTimes(5);
            expect(disconnect).toHaveBeenCalledTimes(5);
        });

        it("returns exitCode 1 on invalid args without connecting or mutating process.exitCode", async () => {
            const previousExitCode = process.exitCode;
            const connect = vi.fn().mockResolvedValue(undefined);
            const disconnect = vi.fn().mockResolvedValue(undefined);
            const createDeps = vi.fn();

            const invalidCmd = await runAuthCli({
                argv: ["invalid:command"],
                connect,
                disconnect,
                createDeps,
            });
            expect(invalidCmd.exitCode).toBe(1);
            expect(invalidCmd.command).toBe("unknown");
            expect(invalidCmd.error).toBeInstanceOf(Error);

            const invalidFlag = await runAuthCli({
                argv: ["permissions:append"],
                connect,
                disconnect,
                createDeps,
            });
            expect(invalidFlag.exitCode).toBe(1);
            expect(invalidFlag.command).toBe("permissions:append");
            expect(invalidFlag.error).toBeInstanceOf(Error);

            expect(connect).not.toHaveBeenCalled();
            expect(disconnect).not.toHaveBeenCalled();
            expect(createDeps).not.toHaveBeenCalled();
            expect(process.exitCode).toBe(previousExitCode);
        });

        it("always calls disconnect in finally when connect throws or command execution throws", async () => {
            const repos = createInMemoryRepositories();
            const { logger, calls } = createSpyLogger();

            // Case 1: connect() fails
            const failingConnect = vi.fn().mockRejectedValue(new Error("DB connection refused"));
            const disconnectAfterConnectFail = vi.fn().mockResolvedValue(undefined);

            const connectFailRun = await runAuthCli({
                argv: ["seed:roles"],
                logger,
                connect: failingConnect,
                disconnect: disconnectAfterConnectFail,
                createDeps: () => repos,
                roles: SAMPLE_ROLE_PRESETS,
            });
            expect(connectFailRun.exitCode).toBe(1);
            expect(connectFailRun.command).toBe("seed:roles");
            expect((connectFailRun.error as Error).message).toMatch(/DB connection refused/);
            expect(disconnectAfterConnectFail).toHaveBeenCalledTimes(1);

            // Case 2: command execution throws (e.g., seed:roles before permissions:init)
            const okConnect = vi.fn().mockResolvedValue(undefined);
            const disconnectAfterExecFail = vi.fn().mockResolvedValue(undefined);

            const execFailRun = await runAuthCli({
                argv: ["seed:roles"],
                logger,
                connect: okConnect,
                disconnect: disconnectAfterExecFail,
                createDeps: () => repos,
                roles: SAMPLE_ROLE_PRESETS,
            });
            expect(execFailRun.exitCode).toBe(1);
            expect(execFailRun.command).toBe("seed:roles");
            expect((execFailRun.error as Error).message).toMatch(/snapshot/i);
            expect(disconnectAfterExecFail).toHaveBeenCalledTimes(1);

            // Case 3: disconnect() itself throws — logged safely without rejecting
            const throwingDisconnect = vi.fn().mockRejectedValue(new Error("Disconnect failure"));
            const disconnectFailRun = await runAuthCli({
                argv: ["permissions:init"],
                logger,
                connect: okConnect,
                disconnect: throwingDisconnect,
                createDeps: () => repos,
                permissions: SAMPLE_PERMISSIONS,
            });
            expect(disconnectFailRun.exitCode).toBe(0);
            expect(throwingDisconnect).toHaveBeenCalledTimes(1);
            expect(calls.some((entry) => entry.level === "error" && entry.message.includes("disconnect"))).toBe(true);
        });

        it("returns exitCode 1 when required command options are omitted", async () => {
            const repos = createInMemoryRepositories();
            const disconnect = vi.fn().mockResolvedValue(undefined);

            const missingPerms = await runAuthCli({
                argv: ["permissions:init"],
                disconnect,
                createDeps: () => repos,
            });
            expect(missingPerms.exitCode).toBe(1);
            expect((missingPerms.error as Error).message).toMatch(/permissions/i);

            const missingRoles = await runAuthCli({
                argv: ["seed:roles"],
                disconnect,
                createDeps: () => repos,
            });
            expect(missingRoles.exitCode).toBe(1);
            expect((missingRoles.error as Error).message).toMatch(/roles/i);

            const missingLoader = await runAuthCli({
                argv: ["seed:users"],
                disconnect,
                createDeps: () => repos,
            });
            expect(missingLoader.exitCode).toBe(1);
            expect((missingLoader.error as Error).message).toMatch(/loadSeedUsers/i);

            expect(disconnect).toHaveBeenCalledTimes(3);
        });
    });
});
