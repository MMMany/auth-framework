import os from "node:os";
import path from "node:path";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { clearMemoryMongo, startMemoryMongo, stopMemoryMongo } from "../setup/mongo-memory.js";
import { verifyPassword, type PermissionItem } from "../../src/core/index.js";
import {
    PERMISSION_CATALOG,
    computePermissionsChecksum,
} from "../../examples/reference-app/src/permissions/catalog.js";
import { INITIAL_ROLE_PRESETS, SYSTEM_ROLE_CODES } from "../../examples/reference-app/src/roles/presets.js";
import { initPermissionSnapshot } from "../../examples/reference-app/src/scripts/permissions-init.js";
import { appendPermissionSnapshot } from "../../examples/reference-app/src/scripts/permissions-append.js";
import { seedInitialRoles } from "../../examples/reference-app/src/scripts/seed-roles.js";
import {
    parseSeedUsersCliArgs,
    parseSeedUsersFile,
    seedUsers,
} from "../../examples/reference-app/src/scripts/seed-users.js";
import { createReferenceRepositories } from "../../examples/reference-app/src/users/reference-user.js";

const {
    models: { PermissionSnapshotModel, RoleModel, UserModel },
} = createReferenceRepositories();

const EXPECTED_INITIAL_KEYS = [
    "users:read",
    "users:approve",
    "users:update",
    "users:delete",
    "users:roles:assign",
    "roles:read",
    "roles:create",
    "roles:update",
    "roles:delete",
    "permissions:read",
] as const;

describe("Permission registry, role presets & operational CLI scripts", () => {
    beforeAll(async () => {
        await startMemoryMongo();
        await Promise.all([PermissionSnapshotModel.syncIndexes(), RoleModel.syncIndexes(), UserModel.syncIndexes()]);
    });

    beforeEach(async () => {
        await clearMemoryMongo();
    });

    afterAll(async () => {
        await stopMemoryMongo();
    });

    describe("PERMISSION_CATALOG & computePermissionsChecksum", () => {
        it("contains the exact 10 initial permissions and produces a deterministic order-independent checksum", () => {
            expect(PERMISSION_CATALOG).toHaveLength(10);
            expect(PERMISSION_CATALOG.map((item) => item.key).sort()).toEqual([...EXPECTED_INITIAL_KEYS].sort());

            const forwardChecksum = computePermissionsChecksum(PERMISSION_CATALOG);
            const reversedChecksum = computePermissionsChecksum([...PERMISSION_CATALOG].reverse());

            expect(forwardChecksum).toMatch(/^[0-9a-f]{64}$/);
            expect(reversedChecksum).toBe(forwardChecksum);
        });

        it("rejects duplicate permission keys when computing checksum", () => {
            const duplicated: PermissionItem[] = [
                PERMISSION_CATALOG[0],
                { ...PERMISSION_CATALOG[0], description: "duplicate key entry" },
            ];

            expect(() => computePermissionsChecksum(duplicated)).toThrow(/duplicate/i);
        });
    });

    describe("initPermissionSnapshot", () => {
        it("creates version 1 once when empty, verifies all 10 permissions and checksum, and skips idempotently on re-run", async () => {
            const first = await initPermissionSnapshot(PERMISSION_CATALOG, "bootstrap v1");
            expect(first.created).toBe(true);
            expect(first.snapshot.version).toBe(1);
            expect(first.snapshot.note).toBe("bootstrap v1");
            expect(first.snapshot.permissions).toHaveLength(10);
            expect(first.snapshot.permissions.map((p) => p.key).sort()).toEqual([...EXPECTED_INITIAL_KEYS].sort());
            expect(first.snapshot.checksum).toBe(computePermissionsChecksum(PERMISSION_CATALOG));

            const second = await initPermissionSnapshot(PERMISSION_CATALOG, "second run");
            expect(second.created).toBe(false);
            expect(second.snapshot.version).toBe(1);
            expect(second.snapshot.note).toBe("bootstrap v1");
            expect(await PermissionSnapshotModel.countDocuments()).toBe(1);
        });
    });

    describe("appendPermissionSnapshot", () => {
        it("fails cleanly when no snapshot exists yet", async () => {
            await expect(appendPermissionSnapshot(PERMISSION_CATALOG, "too early")).rejects.toThrow(/init/i);
            expect(await PermissionSnapshotModel.countDocuments()).toBe(0);
        });

        it("returns appended: false (no-op) when checksum matches latest snapshot regardless of item ordering", async () => {
            await initPermissionSnapshot(PERMISSION_CATALOG);

            const noOp = await appendPermissionSnapshot([...PERMISSION_CATALOG].reverse(), "no-op");
            expect(noOp.appended).toBe(false);
            expect(noOp.snapshot.version).toBe(1);
            expect(await PermissionSnapshotModel.countDocuments()).toBe(1);
        });

        it("appends incremented versions with note when adding, modifying, or removing permissions", async () => {
            await initPermissionSnapshot(PERMISSION_CATALOG, "v1 init");

            // 1. Add permission -> v2
            const addedCatalog: PermissionItem[] = [
                ...PERMISSION_CATALOG,
                {
                    key: "audit:read",
                    resource: "audit",
                    action: "read",
                    category: "audit-management",
                    description: "감사 로그 조회",
                },
            ];
            const v2 = await appendPermissionSnapshot(addedCatalog, "add audit:read");
            expect(v2.appended).toBe(true);
            expect(v2.snapshot.version).toBe(2);
            expect(v2.snapshot.note).toBe("add audit:read");
            expect(v2.snapshot.permissions).toHaveLength(11);
            expect(v2.snapshot.checksum).toBe(computePermissionsChecksum(addedCatalog));

            // 2. Modify permission -> v3
            const modifiedCatalog: PermissionItem[] = addedCatalog.map((item) =>
                item.key === "audit:read" ? { ...item, description: "감사 로그 상세 조회" } : item,
            );
            const v3 = await appendPermissionSnapshot(modifiedCatalog, "update audit:read description");
            expect(v3.appended).toBe(true);
            expect(v3.snapshot.version).toBe(3);
            expect(v3.snapshot.note).toBe("update audit:read description");
            expect(v3.snapshot.checksum).toBe(computePermissionsChecksum(modifiedCatalog));

            // 3. Remove permission -> v4
            const removedCatalog: PermissionItem[] = modifiedCatalog.filter((item) => item.key !== "roles:delete");
            const v4 = await appendPermissionSnapshot(removedCatalog, "remove roles:delete");
            expect(v4.appended).toBe(true);
            expect(v4.snapshot.version).toBe(4);
            expect(v4.snapshot.note).toBe("remove roles:delete");
            expect(v4.snapshot.permissions).toHaveLength(10);
            expect(v4.snapshot.permissions.some((p) => p.key === "roles:delete")).toBe(false);

            // Verify append-only history preserved
            expect(await PermissionSnapshotModel.countDocuments()).toBe(4);
            const v1Stored = await PermissionSnapshotModel.findOne({ version: 1 }).lean();
            expect(v1Stored?.permissions).toHaveLength(10);
            expect(v1Stored?.note).toBe("v1 init");
        });
    });

    describe("seedInitialRoles", () => {
        it("fails if no permission snapshot exists", async () => {
            await expect(seedInitialRoles()).rejects.toThrow(/snapshot/i);
            expect(await RoleModel.countDocuments()).toBe(0);
        });

        it("fails if any preset permission key is missing from latest DB snapshot", async () => {
            const partialCatalog = PERMISSION_CATALOG.filter((p) => p.key !== "permissions:read");
            await initPermissionSnapshot(partialCatalog);

            await expect(seedInitialRoles(INITIAL_ROLE_PRESETS)).rejects.toThrow(/permissions:read/);
            expect(await RoleModel.countDocuments()).toBe(0);
        });

        it("creates SUPER_ADMIN and USER system roles after init and preserves existing roles on re-run", async () => {
            await initPermissionSnapshot(PERMISSION_CATALOG);

            const firstRun = await seedInitialRoles();
            expect(firstRun.created.map((r) => r.code).sort()).toEqual([
                SYSTEM_ROLE_CODES.SUPER_ADMIN,
                SYSTEM_ROLE_CODES.USER,
            ]);
            expect(firstRun.skipped).toHaveLength(0);

            const superAdmin = await RoleModel.findOne({ code: SYSTEM_ROLE_CODES.SUPER_ADMIN });
            expect(superAdmin).not.toBeNull();
            expect(superAdmin?.isSystem).toBe(true);
            expect([...(superAdmin?.permissionKeys ?? [])].sort()).toEqual([...EXPECTED_INITIAL_KEYS].sort());

            const userRole = await RoleModel.findOne({ code: SYSTEM_ROLE_CODES.USER });
            expect(userRole).not.toBeNull();
            expect(userRole?.isSystem).toBe(true);
            expect(userRole?.permissionKeys).toEqual([]);

            // Modify existing role to verify idempotent preservation
            await RoleModel.updateOne(
                { code: SYSTEM_ROLE_CODES.SUPER_ADMIN },
                { $set: { name: "Customized Super Admin" } },
            );

            const secondRun = await seedInitialRoles();
            expect(secondRun.created).toHaveLength(0);
            expect(secondRun.skipped.map((r) => r.code).sort()).toEqual([
                SYSTEM_ROLE_CODES.SUPER_ADMIN,
                SYSTEM_ROLE_CODES.USER,
            ]);

            const preserved = await RoleModel.findOne({ code: SYSTEM_ROLE_CODES.SUPER_ADMIN });
            expect(preserved?.name).toBe("Customized Super Admin");
            expect(await RoleModel.countDocuments()).toBe(2);
        });
    });

    describe("seedUsers", () => {
        it("fails fast with zero DB writes when any referenced roleCode does not exist or is soft-deleted", async () => {
            await initPermissionSnapshot(PERMISSION_CATALOG);
            await seedInitialRoles();

            const deletedRole = await RoleModel.create({
                code: "LEGACY_ROLE",
                name: "Legacy Role",
                description: "Soft deleted role",
                permissionKeys: ["users:read"],
                isSystem: false,
                deletedAt: new Date(),
            });
            expect(deletedRole.deletedAt).not.toBeNull();

            await expect(
                seedUsers([
                    {
                        userId: "valid.admin",
                        password: "AdminPassword1!",
                        org: "HQ",
                        partname: "Security",
                        roleCodes: ["SUPER_ADMIN"],
                    },
                    {
                        userId: "bad.role.user",
                        password: "UserPassword1!",
                        org: "ENG",
                        partname: "Platform",
                        roleCodes: ["LEGACY_ROLE", "NON_EXISTENT_ROLE"],
                    },
                ]),
            ).rejects.toThrow(/LEGACY_ROLE.*NON_EXISTENT_ROLE|NON_EXISTENT_ROLE.*LEGACY_ROLE/);

            expect(await UserModel.countDocuments()).toBe(0);
        });

        it("fails fast with zero DB writes on duplicate userId in input or password/schema validation errors", async () => {
            await initPermissionSnapshot(PERMISSION_CATALOG);
            await seedInitialRoles();

            await expect(
                seedUsers([
                    {
                        userId: "Dup.User",
                        password: "ValidPassword1!",
                        org: "HQ",
                        partname: "Security",
                        roleCodes: ["SUPER_ADMIN"],
                    },
                    {
                        userId: "dup.user",
                        password: "ValidPassword2!",
                        org: "ENG",
                        partname: "Platform",
                        roleCodes: ["USER"],
                    },
                ]),
            ).rejects.toThrow(/duplicate.*dup\.user/i);

            await expect(
                seedUsers([
                    {
                        userId: "valid.user",
                        password: "ValidPassword1!",
                        org: "HQ",
                        partname: "Security",
                        roleCodes: ["SUPER_ADMIN"],
                    },
                    {
                        userId: "weak.pass",
                        password: "short",
                        org: "ENG",
                        partname: "Platform",
                        roleCodes: ["USER"],
                    },
                ]),
            ).rejects.toThrow(/password/i);

            expect(await UserModel.countDocuments()).toBe(0);
        });

        it("creates multiple users with distinct roles and statuses, hashes passwords with scrypt, and skips existing or soft-deleted userIds idempotently", async () => {
            await initPermissionSnapshot(PERMISSION_CATALOG);
            await seedInitialRoles();

            const customRole = await RoleModel.create({
                code: "AUDITOR",
                name: "Auditor",
                description: "Read-only auditor",
                permissionKeys: ["users:read", "roles:read"],
                isSystem: false,
            });

            const superAdminRole = await RoleModel.findOne({ code: SYSTEM_ROLE_CODES.SUPER_ADMIN });
            const userRole = await RoleModel.findOne({ code: SYSTEM_ROLE_CODES.USER });
            expect(superAdminRole).not.toBeNull();
            expect(userRole).not.toBeNull();

            // Pre-create a soft-deleted user to ensure permanent userId occupation is respected
            await UserModel.create({
                userId: "retired.admin",
                org: "HQ",
                partname: "Old",
                passwordHash: "scrypt$16384$8$1$00000000000000000000000000000000$00",
                status: "ACTIVE",
                deletedAt: new Date(),
            });

            const first = await seedUsers([
                {
                    userId: "  Admin.One  ",
                    password: "AdminPassword1!",
                    org: "HQ",
                    partname: "Security",
                    roleCodes: ["super_admin", "SUPER_ADMIN"],
                },
                {
                    userId: "auditor.one",
                    password: "AuditorPassword1!",
                    org: "Compliance",
                    partname: "Audit",
                    roleCodes: ["AUDITOR", "USER"],
                    status: "PENDING",
                },
                {
                    userId: "retired.admin",
                    password: "NewPassword1!",
                    org: "HQ",
                    partname: "Security",
                    roleCodes: ["SUPER_ADMIN"],
                },
            ]);

            expect(first.dryRun).toBe(false);
            expect(first.created.map((u) => u.userId)).toEqual(["admin.one", "auditor.one"]);
            expect(first.skipped).toEqual([{ userId: "retired.admin", reason: "SOFT_DELETED", status: "ACTIVE" }]);

            const adminDoc = await UserModel.findOne({ userId: "admin.one" });
            expect(adminDoc).not.toBeNull();
            expect(adminDoc?.status).toBe("ACTIVE");
            expect(adminDoc?.approvedAt).toBeInstanceOf(Date);
            expect(adminDoc?.passwordHash.startsWith("scrypt$")).toBe(true);
            expect(await verifyPassword("AdminPassword1!", adminDoc!.passwordHash)).toBe(true);
            expect(adminDoc?.roleIds.map((id) => id.toString())).toEqual([superAdminRole!._id.toString()]);

            const auditorDoc = await UserModel.findOne({ userId: "auditor.one" });
            expect(auditorDoc).not.toBeNull();
            expect(auditorDoc?.status).toBe("PENDING");
            expect(auditorDoc?.approvedAt).toBeNull();
            expect(auditorDoc?.roleIds.map((id) => id.toString()).sort()).toEqual(
                [customRole._id.toString(), userRole!._id.toString()].sort(),
            );

            // Re-run with modified fields for existing user + one new user
            const second = await seedUsers([
                {
                    userId: "admin.one",
                    password: "DifferentPassword2!",
                    org: "OtherOrg",
                    partname: "OtherPart",
                    roleCodes: ["USER"],
                },
                {
                    userId: "ops.admin",
                    password: "OpsPassword1!",
                    org: "HQ",
                    partname: "Operations",
                    roleCodes: ["SUPER_ADMIN"],
                },
            ]);

            expect(second.created.map((u) => u.userId)).toEqual(["ops.admin"]);
            expect(second.skipped).toEqual([{ userId: "admin.one", reason: "ALREADY_EXISTS", status: "ACTIVE" }]);

            // Verify existing user was NOT modified
            const preservedAdmin = await UserModel.findOne({ userId: "admin.one" });
            expect(preservedAdmin?.org).toBe("HQ");
            expect(await verifyPassword("AdminPassword1!", preservedAdmin!.passwordHash)).toBe(true);
            expect(await UserModel.countDocuments()).toBe(4);
        });

        it("supports dryRun mode without writing any users to MongoDB", async () => {
            await initPermissionSnapshot(PERMISSION_CATALOG);
            await seedInitialRoles();

            const preview = await seedUsers(
                [
                    {
                        userId: "dry.admin",
                        password: "DryPassword1!",
                        org: "HQ",
                        partname: "Security",
                        roleCodes: ["SUPER_ADMIN"],
                    },
                ],
                { dryRun: true },
            );

            expect(preview.dryRun).toBe(true);
            expect(preview.created).toHaveLength(1);
            expect(preview.created[0]?.userId).toBe("dry.admin");
            expect(preview.skipped).toHaveLength(0);
            expect(await UserModel.countDocuments()).toBe(0);
        });

        it("parses CLI args (--file, --file=, --dry-run, SEED_USERS_FILE fallback) and JSON seed files", async () => {
            expect(parseSeedUsersCliArgs(["--file", "./seeds/local.json", "--dry-run"], {})).toEqual({
                filePath: "./seeds/local.json",
                dryRun: true,
            });
            expect(parseSeedUsersCliArgs(["--file=./seeds/a.json"], {})).toEqual({
                filePath: "./seeds/a.json",
                dryRun: false,
            });
            expect(parseSeedUsersCliArgs([], { SEED_USERS_FILE: "./seeds/from-env.json" })).toEqual({
                filePath: "./seeds/from-env.json",
                dryRun: false,
            });
            expect(() => parseSeedUsersCliArgs([], {})).toThrow(/SEED_USERS_FILE|--file/);

            const exampleSeedUsers = await parseSeedUsersFile("examples/reference-app/seeds/users.example.json");
            expect(exampleSeedUsers.length).toBeGreaterThanOrEqual(1);

            const tempDir = await mkdtemp(path.join(os.tmpdir(), "seed-users-test-"));
            try {
                const jsonPath = path.join(tempDir, "users.json");
                await writeFile(
                    jsonPath,
                    JSON.stringify([
                        {
                            userId: "file.admin",
                            password: "FilePassword1!",
                            org: "HQ",
                            partname: "Security",
                            roleCodes: ["SUPER_ADMIN"],
                        },
                    ]),
                    "utf-8",
                );
                const parsed = await parseSeedUsersFile(jsonPath);
                expect(parsed).toHaveLength(1);
                expect(parsed[0]?.userId).toBe("file.admin");
            } finally {
                await rm(tempDir, { recursive: true, force: true });
            }
        });
    });
});
