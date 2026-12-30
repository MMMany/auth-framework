import { describe, expect, it } from "vitest";
import { AppError, ErrorCode } from "../../src/core/errors/app-error.js";
import type { CoreUser } from "../../src/core/ports/user.repository.js";
import { verifyAccessToken } from "../../src/core/security/jwt.js";
import {
    InMemoryPasswordResetTokenStore,
    InMemoryPermissionSnapshotRepository,
    InMemoryRefreshTokenStore,
    InMemoryRoleRepository,
    InMemoryUserRepository,
    MockMailProvider,
    createInMemoryRepositories,
    createTestAccessToken,
    noopLogger,
} from "../../src/testing/index.js";

interface TenantUser extends CoreUser {
    tenantId: string;
    displayName: string;
}

interface TenantCreateExtra {
    tenantId: string;
    displayName: string;
}

interface TenantUpdateExtra {
    displayName?: string;
}

interface TenantListFilter {
    tenantId?: string;
}

describe("testing harness in-memory stores and fixtures", () => {
    describe("InMemoryRefreshTokenStore", () => {
        it("enforces atomic rotation race and rejects losers with AUTH_TOKEN_REUSE_DETECTED", async () => {
            const store = new InMemoryRefreshTokenStore();
            const expiresAt = new Date(Date.now() + 60_000);
            await store.create({
                tokenId: "t1",
                userId: "u1",
                familyId: "f1",
                tokenHash: "h1",
                userAgent: "agent",
                ip: "127.0.0.1",
                expiresAt,
            });

            const results = await Promise.allSettled([
                store.rotate("t1", {
                    tokenId: "t2",
                    userId: "u1",
                    familyId: "f1",
                    tokenHash: "h2",
                    userAgent: null,
                    ip: null,
                    expiresAt,
                }),
                store.rotate("t1", {
                    tokenId: "t3",
                    userId: "u1",
                    familyId: "f1",
                    tokenHash: "h3",
                    userAgent: null,
                    ip: null,
                    expiresAt,
                }),
            ]);

            const fulfilled = results.filter((r) => r.status === "fulfilled");
            const rejected = results.filter((r): r is PromiseRejectedResult => r.status === "rejected");
            expect(fulfilled).toHaveLength(1);
            expect(rejected).toHaveLength(1);
            expect(rejected[0].reason).toBeInstanceOf(AppError);
            expect((rejected[0].reason as AppError).statusCode).toBe(401);
            expect((rejected[0].reason as AppError).code).toBe(ErrorCode.AUTH_TOKEN_REUSE_DETECTED);

            const oldRecord = await store.findByTokenHash("h1");
            expect(oldRecord?.revokedAt).toBeInstanceOf(Date);
            expect(oldRecord?.replacedByTokenId).toBe(fulfilled[0].value.tokenId);
        });

        it("rejects rotate when oldTokenId does not exist or is already revoked", async () => {
            const store = new InMemoryRefreshTokenStore();
            const expiresAt = new Date(Date.now() + 60_000);

            await expect(
                store.rotate("missing", {
                    tokenId: "t2",
                    userId: "u1",
                    familyId: "f1",
                    tokenHash: "h2",
                    userAgent: null,
                    ip: null,
                    expiresAt,
                }),
            ).rejects.toMatchObject({
                statusCode: 401,
                code: ErrorCode.AUTH_TOKEN_REUSE_DETECTED,
            });

            await store.create({
                tokenId: "t1",
                userId: "u1",
                familyId: "f1",
                tokenHash: "h1",
                userAgent: null,
                ip: null,
                expiresAt,
            });
            await store.revokeByTokenId("t1");

            await expect(
                store.rotate("t1", {
                    tokenId: "t2",
                    userId: "u1",
                    familyId: "f1",
                    tokenHash: "h2",
                    userAgent: null,
                    ip: null,
                    expiresAt,
                }),
            ).rejects.toMatchObject({
                statusCode: 401,
                code: ErrorCode.AUTH_TOKEN_REUSE_DETECTED,
            });
        });

        it("supports revokeFamily and revokeAllByUserId without affecting other tokens", async () => {
            const store = new InMemoryRefreshTokenStore();
            const expiresAt = new Date(Date.now() + 60_000);

            await store.create({
                tokenId: "t1",
                userId: "u1",
                familyId: "f1",
                tokenHash: "h1",
                userAgent: null,
                ip: null,
                expiresAt,
            });
            await store.create({
                tokenId: "t2",
                userId: "u1",
                familyId: "f2",
                tokenHash: "h2",
                userAgent: null,
                ip: null,
                expiresAt,
            });
            await store.create({
                tokenId: "t3",
                userId: "u2",
                familyId: "f3",
                tokenHash: "h3",
                userAgent: null,
                ip: null,
                expiresAt,
            });

            await store.revokeFamily("f1");
            expect((await store.findByTokenHash("h1"))?.revokedAt).not.toBeNull();
            expect((await store.findByTokenHash("h2"))?.revokedAt).toBeNull();

            await store.revokeAllByUserId("u1");
            expect((await store.findByTokenHash("h2"))?.revokedAt).not.toBeNull();
            expect((await store.findByTokenHash("h3"))?.revokedAt).toBeNull();
        });
    });

    describe("InMemoryUserRepository", () => {
        it("enforces permanent userId reservation after softDelete and bumps tokenVersion", async () => {
            const users = new InMemoryUserRepository();
            const created = await users.create({
                userId: "  Alice  ",
                passwordHash: "h1",
                status: "ACTIVE",
                roleIds: ["r1"],
            });
            expect(created.userId).toBe("alice");
            expect(created.tokenVersion).toBe(0);

            // Defensive copy check
            created.roleIds.push("tampered");
            const fetched = await users.findById(created.id);
            expect(fetched?.roleIds).toEqual(["r1"]);

            // Soft delete bumps tokenVersion and preserves permanent userId uniqueness
            const deleted = await users.softDelete(created.id, {
                deletedBy: "admin-1",
                deletedAt: new Date(),
            });
            expect(deleted?.tokenVersion).toBe(1);
            expect(deleted?.deletedBy).toBe("admin-1");
            expect(deleted?.deletedAt).toBeInstanceOf(Date);

            expect(await users.existsByUserId("ALICE")).toBe(true);
            expect(await users.findByUserId("alice")).not.toBeNull();
            expect(await users.findActiveById(created.id)).toBeNull();
            expect(await users.findActiveByUserId("alice")).toBeNull();
            expect(await users.hasActiveUserWithRole("r1")).toBe(false);

            await expect(
                users.create({
                    userId: "alice",
                    passwordHash: "h2",
                    status: "PENDING",
                    roleIds: [],
                }),
            ).rejects.toMatchObject({
                statusCode: 409,
                code: ErrorCode.USER_ALREADY_EXISTS,
            });
        });

        it("honors requireActive in updatePasswordAndIncrementTokenVersion and lifecycle transitions", async () => {
            const users = new InMemoryUserRepository();
            const pending = await users.create({
                userId: "bob",
                passwordHash: "old",
                status: "PENDING",
                roleIds: [],
            });

            // findActiveById returns non-deleted PENDING user, while findActiveByUserId requires ACTIVE
            expect(await users.findActiveById(pending.id)).not.toBeNull();
            expect(await users.findActiveByUserId("bob")).toBeNull();

            // requireActive blocks PENDING user
            expect(
                await users.updatePasswordAndIncrementTokenVersion(pending.id, "new", {
                    requireActive: true,
                }),
            ).toBeNull();

            // Approve -> ACTIVE
            const approved = await users.approve(pending.id, {
                approvedBy: "admin",
                approvedAt: new Date(),
                roleIds: ["r-user"],
            });
            expect(approved?.status).toBe("ACTIVE");
            expect(approved?.roleIds).toEqual(["r-user"]);
            expect(await users.hasActiveUserWithRole("r-user")).toBe(true);

            // Now updatePasswordAndIncrementTokenVersion succeeds
            const updatedPw = await users.updatePasswordAndIncrementTokenVersion(pending.id, "new-hash", {
                requireActive: true,
            });
            expect(updatedPw?.passwordHash).toBe("new-hash");
            expect(updatedPw?.tokenVersion).toBe(1);

            // addRoles & removeRole
            const added = await users.addRoles(pending.id, ["r-user", "r-admin"]);
            expect(added?.roleIds).toEqual(["r-user", "r-admin"]);
            const removed = await users.removeRole(pending.id, "r-user");
            expect(removed?.roleIds).toEqual(["r-admin"]);

            // incrementTokenVersion
            expect(await users.incrementTokenVersion(pending.id)).toBe(true);
            expect((await users.findById(pending.id))?.tokenVersion).toBe(2);

            // Reject workflow on another user
            const carol = await users.create({
                userId: "carol",
                passwordHash: "pw",
                status: "PENDING",
                roleIds: [],
            });
            const rejected = await users.reject(carol.id, {
                approvedBy: "admin",
                approvedAt: new Date(),
                reason: "not eligible",
            });
            expect(rejected?.status).toBe("REJECTED");
            expect(rejected?.rejectedReason).toBe("not eligible");
        });

        it("supports custom TUser generics with filterMatcher, applyUpdate, and idGenerator", async () => {
            let seq = 0;
            const users = new InMemoryUserRepository<
                TenantUser,
                TenantCreateExtra,
                TenantUpdateExtra,
                TenantListFilter
            >({
                idGenerator: () => `user-${++seq}`,
                filterMatcher: (user, filter) => filter.tenantId === undefined || user.tenantId === filter.tenantId,
                applyUpdate: (user, input) => ({
                    ...user,
                    displayName: input.displayName ?? user.displayName,
                }),
            });

            const u1 = await users.create({
                userId: "t1-alice",
                passwordHash: "h",
                status: "ACTIVE",
                roleIds: [],
                tenantId: "tenant-a",
                displayName: "Alice A",
            });
            await users.create({
                userId: "t2-bob",
                passwordHash: "h",
                status: "ACTIVE",
                roleIds: [],
                tenantId: "tenant-b",
                displayName: "Bob B",
            });

            expect(u1.id).toBe("user-1");

            const filtered = await users.list({
                page: 1,
                limit: 10,
                includeDeleted: false,
                tenantId: "tenant-a",
            });
            expect(filtered.total).toBe(1);
            expect(filtered.items[0].displayName).toBe("Alice A");

            const updated = await users.updateProfile(u1.id, { displayName: "Alice Updated" });
            expect(updated?.displayName).toBe("Alice Updated");
        });
    });

    describe("InMemoryRoleRepository", () => {
        it("enforces unique uppercase code, active-only queries, and descending pagination", async () => {
            const roles = new InMemoryRoleRepository();
            const r1 = await roles.create({
                code: " editor ",
                name: "Editor",
                description: "Can edit",
                permissionKeys: ["posts:write", "posts:write"],
            });
            expect(r1.code).toBe("EDITOR");
            expect(r1.permissionKeys).toEqual(["posts:write"]);

            await expect(
                roles.create({
                    code: "EDITOR",
                    name: "Dup",
                    description: "",
                    permissionKeys: [],
                }),
            ).rejects.toMatchObject({
                statusCode: 409,
                code: ErrorCode.ROLE_ALREADY_EXISTS,
            });

            const r2 = await roles.create({
                code: "VIEWER",
                name: "Viewer",
                description: "Read only",
                permissionKeys: ["posts:read"],
            });

            const page1 = await roles.list({ includeDeleted: false, page: 1, limit: 1 });
            expect(page1.total).toBe(2);
            expect(page1.items[0].id).toBe(r2.id);

            await roles.softDelete(r1.id, { deletedBy: "admin", deletedAt: new Date() });
            expect(await roles.existsByCode("editor")).toBe(true);
            expect(await roles.findByCode("editor")).not.toBeNull();
            expect(await roles.findActiveByCode("editor")).toBeNull();
            expect(await roles.findActiveByIds([r1.id, r2.id])).toHaveLength(1);

            const activeOnly = await roles.list({ includeDeleted: false, page: 1, limit: 10 });
            expect(activeOnly.total).toBe(1);
            const withDeleted = await roles.list({ includeDeleted: true, page: 1, limit: 10 });
            expect(withDeleted.total).toBe(2);
        });
    });

    describe("InMemoryPermissionSnapshotRepository", () => {
        it("enforces unique version/checksum and lists snapshots descending by version", async () => {
            const snapshots = new InMemoryPermissionSnapshotRepository();
            expect(await snapshots.findLatest()).toBeNull();

            await snapshots.create({
                version: 1,
                checksum: "cs-1",
                note: "init",
                permissions: [
                    { key: "users:read", resource: "users", action: "read", description: "Read", category: "users" },
                ],
            });
            await snapshots.create({
                version: 2,
                checksum: "cs-2",
                note: "v2",
                permissions: [
                    { key: "users:read", resource: "users", action: "read", description: "Read", category: "users" },
                    { key: "roles:read", resource: "roles", action: "read", description: "Read", category: "roles" },
                ],
            });

            await expect(
                snapshots.create({ version: 2, checksum: "cs-3", note: "dup-v", permissions: [] }),
            ).rejects.toMatchObject({ statusCode: 409, code: ErrorCode.CONFLICT });

            await expect(
                snapshots.create({ version: 3, checksum: "cs-1", note: "dup-cs", permissions: [] }),
            ).rejects.toMatchObject({ statusCode: 409, code: ErrorCode.CONFLICT });

            const latest = await snapshots.findLatest();
            expect(latest?.version).toBe(2);

            const listed = await snapshots.list({ page: 1, limit: 10 });
            expect(listed.total).toBe(2);
            expect(listed.items.map((s) => s.version)).toEqual([2, 1]);
        });
    });

    describe("InMemoryPasswordResetTokenStore", () => {
        it("consumes valid tokens atomically once, ignores expired, and invalidates prior unused tokens", async () => {
            const resetStore = new InMemoryPasswordResetTokenStore();
            const now = new Date();
            const future = new Date(now.getTime() + 60_000);
            const past = new Date(now.getTime() - 1_000);

            await resetStore.create({ userId: "u1", tokenHash: "expired-hash", expiresAt: past });
            expect(await resetStore.consumeValidByTokenHash("expired-hash", now)).toBeNull();

            await resetStore.create({ userId: "u1", tokenHash: "old-hash", expiresAt: future });
            await resetStore.invalidateUnusedByUserId("u1", now);
            expect(await resetStore.consumeValidByTokenHash("old-hash", now)).toBeNull();

            await resetStore.create({ userId: "u1", tokenHash: "valid-hash", expiresAt: future });
            const results = await Promise.all([
                resetStore.consumeValidByTokenHash("valid-hash", now),
                resetStore.consumeValidByTokenHash("valid-hash", now),
            ]);
            const winners = results.filter((r) => r !== null);
            expect(winners).toHaveLength(1);
            expect(winners[0]?.usedAt).toEqual(now);
        });
    });

    describe("fixtures", () => {
        it("provides MockMailProvider, createInMemoryRepositories, createTestAccessToken, and noopLogger", async () => {
            const mail = new MockMailProvider();
            await mail.send({ to: "alice@example.com", subject: "Hi", html: "<p>Hello</p>" });
            expect(mail.sentMessages).toHaveLength(1);
            mail.clear();
            expect(mail.sentMessages).toHaveLength(0);

            const repos = createInMemoryRepositories();
            expect(repos.users).toBeInstanceOf(InMemoryUserRepository);
            expect(repos.roles).toBeInstanceOf(InMemoryRoleRepository);
            expect(repos.permissionSnapshots).toBeInstanceOf(InMemoryPermissionSnapshotRepository);
            expect(repos.refreshTokenStore).toBeInstanceOf(InMemoryRefreshTokenStore);
            expect(repos.passwordResetTokenStore).toBeInstanceOf(InMemoryPasswordResetTokenStore);

            const jwtConfig = { accessSecret: "s".repeat(32), accessExpiresIn: "15m" };
            const token = createTestAccessToken({ id: "u1", userId: "alice", tokenVersion: 3 }, jwtConfig);
            expect(verifyAccessToken(token, jwtConfig)).toMatchObject({
                sub: "u1",
                userId: "alice",
                tv: 3,
            });

            expect(() => noopLogger.child("test").info("ok")).not.toThrow();
        });
    });
});
