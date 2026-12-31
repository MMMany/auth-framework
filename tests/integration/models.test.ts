import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { Types } from "mongoose";
import { createReferenceRepositories } from "../../examples/reference-app/src/users/reference-user.js";
import { createPasswordResetTokenModel } from "../../src/password-reset/mongoose.js";
import { clearMemoryMongo, startMemoryMongo, stopMemoryMongo } from "../setup/mongo-memory.js";

const {
    models: { UserModel, PermissionSnapshotModel, RoleModel, RefreshTokenModel },
} = createReferenceRepositories();
const PasswordResetTokenModel = createPasswordResetTokenModel();

describe("Domain models constraints & indexes", () => {
    beforeAll(async () => {
        await startMemoryMongo();
        await Promise.all([
            UserModel.syncIndexes(),
            PermissionSnapshotModel.syncIndexes(),
            RoleModel.syncIndexes(),
            PasswordResetTokenModel.syncIndexes(),
            RefreshTokenModel.syncIndexes(),
        ]);
    });

    beforeEach(async () => {
        await clearMemoryMongo();
    });

    afterAll(async () => {
        await stopMemoryMongo();
    });

    it("UserModel stores userId (lowercased & trimmed), org, partname without email field and enforces permanent unique userId even when soft-deleted", async () => {
        expect(UserModel.schema.path("email")).toBeUndefined();

        const deletedUser = await UserModel.create({
            userId: "  JDoe.Dev  ",
            org: "Engineering",
            partname: "Platform",
            passwordHash: "scrypt$16384$8$1$salt$hash",
            deletedAt: new Date(),
        });

        expect(deletedUser.userId).toBe("jdoe.dev");
        expect(deletedUser.org).toBe("Engineering");
        expect(deletedUser.partname).toBe("Platform");
        expect(deletedUser.status).toBe("PENDING");
        expect(deletedUser.tokenVersion).toBe(0);
        expect(deletedUser.roleIds).toEqual([]);
        expect(deletedUser.rejectedReason).toBeNull();
        expect(deletedUser.approvedBy).toBeNull();
        expect(deletedUser.approvedAt).toBeNull();
        expect(deletedUser.deletedBy).toBeNull();
        expect(deletedUser.deletedAt).toBeInstanceOf(Date);

        await expect(
            UserModel.create({
                userId: "jdoe.dev",
                org: "Engineering",
                partname: "Platform",
                passwordHash: "scrypt$16384$8$1$salt$hash",
            }),
        ).rejects.toThrow();
    });

    it("PermissionSnapshotModel enforces unique version and checksum and has descending version index", async () => {
        const snap = await PermissionSnapshotModel.create({
            version: 1,
            checksum: "checksum-v1",
            permissions: [
                {
                    key: "users:read",
                    resource: "users",
                    action: "read",
                    description: "Read users",
                    category: "user-management",
                },
            ],
            note: "initial snapshot",
        });

        expect(snap.version).toBe(1);
        expect(snap.checksum).toBe("checksum-v1");
        expect(snap.createdAt).toBeInstanceOf(Date);

        await expect(
            PermissionSnapshotModel.create({
                version: 1,
                checksum: "checksum-other",
                permissions: [],
            }),
        ).rejects.toThrow();

        await expect(
            PermissionSnapshotModel.create({
                version: 2,
                checksum: "checksum-v1",
                permissions: [],
            }),
        ).rejects.toThrow();

        const indexes = await PermissionSnapshotModel.collection.indexes();
        const versionIndex = indexes.find((idx) => idx.key?.version === -1);
        expect(versionIndex).toBeDefined();
        expect(versionIndex?.unique).toBe(true);
    });

    it("RoleModel uppercases unique code and supports isSystem, permissionKeys, deletedAt, deletedBy", async () => {
        const adminId = new Types.ObjectId();
        const role = await RoleModel.create({
            code: "  super_admin  ",
            name: "Super Administrator",
            description: "Full access",
            permissionKeys: ["users:read", "roles:read"],
            isSystem: true,
            deletedAt: null,
            deletedBy: null,
        });

        expect(role.code).toBe("SUPER_ADMIN");
        expect(role.isSystem).toBe(true);
        expect(role.permissionKeys).toEqual(["users:read", "roles:read"]);
        expect(role.deletedAt).toBeNull();

        await expect(
            RoleModel.create({
                code: "SUPER_ADMIN",
                name: "Duplicate",
                deletedAt: new Date(),
                deletedBy: adminId,
            }),
        ).rejects.toThrow();
    });

    it("PasswordResetTokenModel has unique tokenHash and TTL index on expiresAt with expireAfterSeconds: 0", async () => {
        const userId = new Types.ObjectId().toString();
        const expiresAt = new Date(Date.now() + 30 * 60_000);

        const token = await PasswordResetTokenModel.create({
            userId,
            tokenHash: "hash-reset-1",
            expiresAt,
        });
        expect(token.usedAt).toBeNull();
        expect(token.createdAt).toBeInstanceOf(Date);

        await expect(
            PasswordResetTokenModel.create({
                userId,
                tokenHash: "hash-reset-1",
                expiresAt,
            }),
        ).rejects.toThrow();

        const indexes = await PasswordResetTokenModel.collection.indexes();
        const ttlIndex = indexes.find((idx) => idx.key?.expiresAt === 1);
        expect(ttlIndex).toBeDefined();
        expect(ttlIndex?.expireAfterSeconds).toBe(0);
    });

    it("RefreshTokenModel has TTL index on expiresAt with expireAfterSeconds: 0 and unique tokenId/tokenHash", async () => {
        const expiresAt = new Date(Date.now() + 7 * 24 * 60 * 60_000);

        await RefreshTokenModel.create({
            tokenId: "rt-1",
            userId: "user-id-str-1",
            familyId: "fam-1",
            tokenHash: "rt-hash-1",
            userAgent: "vitest",
            ip: "127.0.0.1",
            expiresAt,
        });

        await expect(
            RefreshTokenModel.create({
                tokenId: "rt-1",
                userId: "user-id-str-1",
                familyId: "fam-1",
                tokenHash: "rt-hash-2",
                expiresAt,
            }),
        ).rejects.toThrow();

        await expect(
            RefreshTokenModel.create({
                tokenId: "rt-2",
                userId: "user-id-str-1",
                familyId: "fam-1",
                tokenHash: "rt-hash-1",
                expiresAt,
            }),
        ).rejects.toThrow();

        const indexes = await RefreshTokenModel.collection.indexes();
        const ttlIndex = indexes.find((idx) => idx.key?.expiresAt === 1);
        expect(ttlIndex).toBeDefined();
        expect(ttlIndex?.expireAfterSeconds).toBe(0);
    });
});
