import { describe, expect, it, vi } from "vitest";
import { z } from "zod";
import {
    appendPermissionSnapshot,
    initPermissionSnapshot,
    seedRoles,
    seedUsers,
    type RolePreset,
    type SeedUserEntry,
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
        it("validates entries fail-fast (duplicates, invalid userId/password, missing/deleted roles) with zero writes", async () => {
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
                        roles: ["USER"],
                        extra: { org: "Eng", partname: "Platform" },
                    },
                    {
                        userId: " alice ",
                        password: "Password456",
                        roles: ["USER"],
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
                        roles: ["USER"],
                        extra: { org: "Eng", partname: "Platform" },
                    },
                ]),
            ).rejects.toThrow(/password/i);

            try {
                await seedUsers({ users, roles }, [
                    {
                        userId: "bob",
                        password: weakRawPassword,
                        roles: ["USER"],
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
                        roles: ["USER", "UNKNOWN_ROLE"],
                        extra: { org: "Eng", partname: "Platform" },
                    },
                ]),
            ).rejects.toThrow(/UNKNOWN_ROLE/);

            await expect(
                seedUsers({ users, roles }, [
                    {
                        userId: "charlie",
                        password: "Password123",
                        roles: ["LEGACY"],
                        extra: { org: "Eng", partname: "Platform" },
                    },
                ]),
            ).rejects.toThrow(/LEGACY/);

            // Ensure zero users were written
            const listed = await users.list({ includeDeleted: true, page: 1, limit: 20 });
            expect(listed.total).toBe(0);
        });

        it("supports dryRun with zero writes while reporting created and skipped", async () => {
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
                userId: "existing.user",
                passwordHash: "existing-hash",
                status: "ACTIVE",
                roleIds: [createdRoles[0].id],
                org: "Eng",
                partname: "Core",
            });

            const entries: SeedUserEntry<TenantCreateExtra>[] = [
                {
                    userId: "existing.user",
                    password: "Password123",
                    roles: ["USER"],
                    extra: { org: "Eng", partname: "Core" },
                },
                {
                    userId: "new.user",
                    password: "Password123",
                    roles: ["user"],
                    extra: { org: "Eng", partname: "Platform" },
                },
            ];

            const result = await seedUsers({ users, roles }, entries, { dryRun: true });

            expect(result.dryRun).toBe(true);
            expect(result.created).toEqual([
                {
                    userId: "new.user",
                    status: "ACTIVE",
                    roles: ["USER"],
                },
            ]);
            expect(result.skipped).toEqual([
                {
                    userId: "existing.user",
                    reason: "ALREADY_EXISTS",
                },
            ]);

            // Confirm new.user was NOT persisted
            expect(await users.existsByUserId("new.user")).toBe(false);
        });

        it("hashes passwords via scrypt, persists extra fields and roleIds, skips existing/soft-deleted users, and never leaks secrets", async () => {
            const { users, roles, permissionSnapshots } = createInMemoryRepositories<TenantUser, TenantCreateExtra>();
            const { logger, calls } = createSpyLogger();

            await initPermissionSnapshot({ permissionSnapshots }, SAMPLE_PERMISSIONS);
            const { created: createdRoles } = await seedRoles({ roles, permissionSnapshots }, [
                {
                    code: "SUPER_ADMIN",
                    name: "Super Admin",
                    description: "All",
                    permissionKeys: ["users:read", "users:write", "roles:read"],
                    isSystem: true,
                },
                {
                    code: "USER",
                    name: "User",
                    description: "Basic",
                    permissionKeys: ["users:read"],
                    isSystem: true,
                },
            ]);
            const adminRole = createdRoles.find((r) => r.code === "SUPER_ADMIN")!;
            const userRole = createdRoles.find((r) => r.code === "USER")!;

            // Pre-create and soft-delete a user to confirm permanent userId reservation
            const deletedUser = await users.create({
                userId: "deleted.user",
                passwordHash: "old-hash",
                status: "ACTIVE",
                roleIds: [userRole.id],
                org: "OldOrg",
                partname: "OldPart",
            });
            await users.softDelete(deletedUser.id, { deletedBy: "system", deletedAt: new Date() });

            const rawAdminPassword = "AdminSecret123!";
            const rawPendingPassword = "PendingSecret123!";

            const result = await seedUsers({ users, roles, logger }, [
                {
                    userId: " Admin.One ",
                    password: rawAdminPassword,
                    roles: ["super_admin", "USER", "SUPER_ADMIN"],
                    extra: { org: "HQ", partname: "Security" },
                },
                {
                    userId: "pending.one",
                    password: rawPendingPassword,
                    roles: ["USER"],
                    status: "PENDING",
                    extra: { org: "Sales", partname: "APAC" },
                },
                {
                    userId: "deleted.user",
                    password: "AnotherSecret123!",
                    roles: ["USER"],
                    extra: { org: "NewOrg", partname: "NewPart" },
                },
            ]);

            expect(result.dryRun).toBe(false);
            expect(result.created).toHaveLength(2);
            expect(result.skipped).toEqual([{ userId: "deleted.user", reason: "ALREADY_EXISTS" }]);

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
                seedUsers({ users, roles }, [{ userId: "alice", password: "abcd", roles: ["USER"] }], {
                    userIdSchema: customUserIdSchema,
                    passwordSchema: customPasswordSchema,
                }),
            ).rejects.toThrow();

            const ok = await seedUsers({ users, roles }, [{ userId: "EMP_001", password: "abcd", roles: ["USER"] }], {
                userIdSchema: customUserIdSchema,
                passwordSchema: customPasswordSchema,
            });

            expect(ok.created).toHaveLength(1);
            expect(ok.created[0].userId).toBe("emp_001");
        });
    });
});
