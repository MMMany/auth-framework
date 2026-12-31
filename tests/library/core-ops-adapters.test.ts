import { describe, expect, it, vi } from "vitest";
import {
    InMemoryUserRepository,
    createInMemoryLoginAttemptLimiter,
    createInMemoryRbacCache,
    createInMemoryRepositories,
    emitAuditEvent,
    type AuthAuditEvent,
    type AuthLogger,
    type PermissionSnapshotRecord,
    type RoleRecord,
} from "../../src/core/index.js";

function createSpyLogger() {
    const debug = vi.fn();
    const info = vi.fn();
    const warn = vi.fn();
    const error = vi.fn();
    const logger: AuthLogger = {
        debug,
        info,
        warn,
        error,
        child: vi.fn(),
    };
    logger.child = vi.fn(() => logger);
    return { logger, debug, info, warn, error };
}

function makeSnapshot(version = 1): PermissionSnapshotRecord {
    return {
        id: `snap-${version}`,
        version,
        checksum: `checksum-${version}`,
        note: `v${version}`,
        createdAt: new Date("2026-12-31T00:00:00.000Z"),
        permissions: [
            {
                key: "users:read",
                resource: "users",
                action: "read",
                category: "user-management",
                description: "Read users",
            },
        ],
    };
}

function makeRole(id: string, code: string): RoleRecord {
    const now = new Date("2026-12-31T00:00:00.000Z");
    return {
        id,
        code,
        name: code,
        description: `${code} role`,
        permissionKeys: ["users:read"],
        isSystem: false,
        deletedAt: null,
        deletedBy: null,
        createdAt: now,
        updatedAt: now,
    };
}

describe("core ops adapters and shared in-memory stores", () => {
    describe("emitAuditEvent", () => {
        it("delivers event with timestamp when sink is provided and no-ops when undefined", async () => {
            const { logger, error } = createSpyLogger();
            const received: AuthAuditEvent[] = [];

            await emitAuditEvent(undefined, { type: "auth.logout", actorId: "u1" }, logger);
            expect(error).not.toHaveBeenCalled();

            await emitAuditEvent(
                (event) => {
                    received.push(event);
                },
                { type: "auth.login.succeeded", actorId: "u1", userId: "alice", metadata: { familyId: "f1" } },
                logger,
            );

            expect(received).toHaveLength(1);
            expect(received[0].type).toBe("auth.login.succeeded");
            expect(received[0].actorId).toBe("u1");
            expect(received[0].userId).toBe("alice");
            expect(received[0].metadata).toEqual({ familyId: "f1" });
            expect(received[0].timestamp).toBeInstanceOf(Date);
            expect(error).not.toHaveBeenCalled();
        });

        it("isolates both synchronous throws and async rejections and logs via logger.error", async () => {
            const { logger, error } = createSpyLogger();

            await expect(
                emitAuditEvent(
                    () => {
                        throw new Error("sync sink boom");
                    },
                    { type: "auth.signup", userId: "alice" },
                    logger,
                ),
            ).resolves.toBeUndefined();

            await expect(
                emitAuditEvent(
                    async () => {
                        throw new Error("async sink boom");
                    },
                    { type: "role.created", targetId: "r1" },
                    logger,
                ),
            ).resolves.toBeUndefined();

            expect(error).toHaveBeenCalledTimes(2);
            expect(error).toHaveBeenNthCalledWith(
                1,
                "Audit event sink failed",
                expect.objectContaining({ auditEventType: "auth.signup" }),
            );
            expect(error).toHaveBeenNthCalledWith(
                2,
                "Audit event sink failed",
                expect.objectContaining({ auditEventType: "role.created" }),
            );
        });
    });

    describe("createInMemoryRbacCache", () => {
        it("distinguishes undefined (cache miss) from null (cached null snapshot) and respects ttlMs", async () => {
            let nowMs = 10_000;
            const cache = createInMemoryRbacCache({ ttlMs: 5_000, now: () => nowMs });

            // Initial miss -> undefined
            expect(await cache.getLatestSnapshot()).toBeUndefined();

            // Cache explicit null snapshot -> returns null (hit)
            await cache.setLatestSnapshot(null);
            expect(await cache.getLatestSnapshot()).toBeNull();

            // Expire after ttlMs -> undefined
            nowMs += 5_000;
            expect(await cache.getLatestSnapshot()).toBeUndefined();

            // Cache real snapshot and verify defensive cloning + invalidation
            const snap = makeSnapshot(2);
            await cache.setLatestSnapshot(snap);
            const cached = await cache.getLatestSnapshot();
            expect(cached?.version).toBe(2);
            cached?.permissions.push({
                key: "tampered",
                resource: "x",
                action: "y",
                category: "z",
                description: "t",
            });
            expect((await cache.getLatestSnapshot())?.permissions).toHaveLength(1);

            await cache.invalidateLatestSnapshot();
            expect(await cache.getLatestSnapshot()).toBeUndefined();
        });

        it("caches roles by IDs with TTL, selective/global invalidation, and maxRoleEntries eviction", async () => {
            let nowMs = 1_000;
            const cache = createInMemoryRbacCache({ ttlMs: 10_000, maxRoleEntries: 2, now: () => nowMs });

            const r1 = makeRole("r1", "ADMIN");
            const r2 = makeRole("r2", "EDITOR");
            const r3 = makeRole("r3", "VIEWER");

            expect(await cache.getRolesByIds(["r1"])).toBeUndefined();

            await cache.setRolesByIds(["r1", "r2"], [r1, r2]);
            const hit = await cache.getRolesByIds(["r1", "r2"]);
            expect(hit?.map((r) => r.code)).toEqual(["ADMIN", "EDITOR"]);

            // Selective invalidation keeps r2 cached
            await cache.invalidateRoles(["r1"]);
            expect(await cache.getRolesByIds(["r1"])).toBeUndefined();
            expect((await cache.getRolesByIds(["r2"]))?.map((r) => r.code)).toEqual(["EDITOR"]);

            // Enforcing maxRoleEntries = 2 evicts oldest entry (r2) when r1 and r3 are stored
            await cache.setRolesByIds(["r1", "r3"], [r1, r3]);
            expect(await cache.getRolesByIds(["r2"])).toBeUndefined();
            expect((await cache.getRolesByIds(["r1", "r3"]))?.map((r) => r.code)).toEqual(["ADMIN", "VIEWER"]);

            // Global invalidation
            await cache.invalidateRoles();
            expect(await cache.getRolesByIds(["r1"])).toBeUndefined();

            // Expiration
            await cache.setRolesByIds(["r1"], [r1]);
            nowMs += 10_000;
            expect(await cache.getRolesByIds(["r1"])).toBeUndefined();

            // Clear resets everything
            await cache.setLatestSnapshot(makeSnapshot(1));
            await cache.setRolesByIds(["r1"], [r1]);
            cache.clear();
            expect(await cache.getLatestSnapshot()).toBeUndefined();
            expect(await cache.getRolesByIds(["r1"])).toBeUndefined();
        });
    });

    describe("createInMemoryLoginAttemptLimiter", () => {
        it("allows up to maxAttempts - 1 failures, locks on threshold, resets on success, and unlocks after lockDurationMs", async () => {
            let nowMs = 100_000;
            const limiter = createInMemoryLoginAttemptLimiter({
                maxAttempts: 3,
                windowMs: 60_000,
                lockDurationMs: 30_000,
                now: () => nowMs,
            });

            expect(await limiter.check("alice")).toEqual({ allowed: true });

            await limiter.recordFailure("alice");
            expect(await limiter.check("alice")).toEqual({ allowed: true });

            await limiter.recordFailure("alice");
            expect(await limiter.check("alice")).toEqual({ allowed: true });

            // 3rd failure triggers lock
            await limiter.recordFailure("alice");
            const blocked = await limiter.check("alice");
            expect(blocked.allowed).toBe(false);
            if (!blocked.allowed) {
                expect(blocked.retryAfterSeconds).toBe(30);
            }

            // Advance 10s -> retryAfterSeconds drops to 20
            nowMs += 10_000;
            const stillBlocked = await limiter.check("alice");
            expect(stillBlocked).toEqual({ allowed: false, retryAfterSeconds: 20 });

            // Advance remaining 20s -> unlocked
            nowMs += 20_000;
            expect(await limiter.check("alice")).toEqual({ allowed: true });

            // Reset clears failure counter
            await limiter.recordFailure("bob");
            await limiter.recordFailure("bob");
            await limiter.reset("bob");
            await limiter.recordFailure("bob");
            expect(await limiter.check("bob")).toEqual({ allowed: true });

            // Window expiry resets failure count before lock
            await limiter.recordFailure("carol");
            await limiter.recordFailure("carol");
            nowMs += 60_001;
            await limiter.recordFailure("carol");
            expect(await limiter.check("carol")).toEqual({ allowed: true });
        });
    });

    describe("InMemoryUserRepository atomic status guards (from core)", () => {
        it("enforces atomic approve (status !== ACTIVE) and reject (status === PENDING) guards", async () => {
            const repos = createInMemoryRepositories();
            expect(repos.users).toBeInstanceOf(InMemoryUserRepository);

            const pending = await repos.users.create({
                userId: "alice",
                passwordHash: "hash",
                status: "PENDING",
                roleIds: [],
            });

            // Approve succeeds once, second approve returns null atomically
            const approved = await repos.users.approve(pending.id, {
                approvedBy: "admin",
                approvedAt: new Date(),
                roleIds: ["role-1"],
            });
            expect(approved?.status).toBe("ACTIVE");

            const doubleApprove = await repos.users.approve(pending.id, {
                approvedBy: "admin",
                approvedAt: new Date(),
                roleIds: ["role-1"],
            });
            expect(doubleApprove).toBeNull();

            // Reject on ACTIVE returns null
            const rejectActive = await repos.users.reject(pending.id, {
                approvedBy: "admin",
                approvedAt: new Date(),
                reason: "too late",
            });
            expect(rejectActive).toBeNull();

            // Reject on PENDING succeeds once, second reject returns null; approve on REJECTED succeeds
            const pending2 = await repos.users.create({
                userId: "bob",
                passwordHash: "hash",
                status: "PENDING",
                roleIds: [],
            });
            const rejected = await repos.users.reject(pending2.id, {
                approvedBy: "admin",
                approvedAt: new Date(),
                reason: "missing info",
            });
            expect(rejected?.status).toBe("REJECTED");

            const doubleReject = await repos.users.reject(pending2.id, {
                approvedBy: "admin",
                approvedAt: new Date(),
                reason: "again",
            });
            expect(doubleReject).toBeNull();

            const approveAfterReject = await repos.users.approve(pending2.id, {
                approvedBy: "admin",
                approvedAt: new Date(),
                roleIds: ["role-1"],
            });
            expect(approveAfterReject?.status).toBe("ACTIVE");
        });
    });
});
