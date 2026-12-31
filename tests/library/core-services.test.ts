import { describe, expect, it, vi } from "vitest";
import {
    AppError,
    AuthService,
    DEFAULT_AUTH_PERMISSIONS,
    ErrorCode,
    PermissionsService,
    RbacEngine,
    RolesService,
    UsersService,
    computePermissionsChecksum,
    createInMemoryLoginAttemptLimiter,
    createInMemoryRbacCache,
    hashPassword,
    verifyAccessToken,
    verifyPassword,
    type AuthAuditEvent,
    type CoreUser,
    type JwtConfig,
    type PublicCoreUser,
    type RbacCacheAdapter,
    type UserRepository,
} from "../../src/core/index.js";
import {
    InMemoryPermissionSnapshotRepository,
    InMemoryRefreshTokenStore,
    InMemoryRoleRepository,
    InMemoryUserRepository,
    createInMemoryRepositories,
} from "../../src/testing/index.js";

interface TenantUser extends CoreUser {
    tenantId: string;
    department: string;
}

interface TenantCreateExtra {
    tenantId: string;
    department: string;
}

interface TenantUpdateExtra {
    department?: string;
}

interface TenantListFilter {
    tenantId?: string;
}

type AppPermission = (typeof DEFAULT_AUTH_PERMISSIONS)[number]["key"] | "orders:read";

const TEST_JWT: JwtConfig = {
    accessSecret: "core-services-test-secret-at-least-32-chars",
    accessExpiresIn: "15m",
};

const DEFAULT_META = {
    userAgent: "vitest-agent",
    ip: "127.0.0.1",
};

async function seedSnapshot(
    permissionSnapshots: InMemoryPermissionSnapshotRepository,
    extraPermissions: Array<{
        key: string;
        resource: string;
        action: string;
        category: string;
        description: string;
    }> = [],
) {
    const permissions = [...DEFAULT_AUTH_PERMISSIONS, ...extraPermissions];
    const latest = await permissionSnapshots.findLatest();
    const version = (latest?.version ?? 0) + 1;
    return permissionSnapshots.create({
        version,
        checksum: computePermissionsChecksum(permissions),
        permissions,
        note: `snapshot-v${version}`,
    });
}

function createTenantUsersRepo() {
    return new InMemoryUserRepository<TenantUser, TenantCreateExtra, TenantUpdateExtra, TenantListFilter>({
        filterMatcher: (user, filter) => filter.tenantId === undefined || user.tenantId === filter.tenantId,
    });
}

describe("Core Domain Services", () => {
    describe("AuthService", () => {
        it("signs up a PENDING user with custom extra fields and strips passwordHash", async () => {
            const users = createTenantUsersRepo();
            const roles = new InMemoryRoleRepository();
            const permissionSnapshots = new InMemoryPermissionSnapshotRepository();
            const refreshTokenStore = new InMemoryRefreshTokenStore();
            const rbac = new RbacEngine<TenantUser, AppPermission>({ permissionSnapshots, roles });

            const authService = new AuthService<TenantUser, TenantCreateExtra, AppPermission>({
                jwt: TEST_JWT,
                refreshToken: { ttlDays: 14 },
                users,
                refreshTokenStore,
                rbac,
            });

            const created: PublicCoreUser<TenantUser> = await authService.signup({
                userId: "alice",
                password: "Password123!",
                tenantId: "tenant-a",
                department: "engineering",
            });

            expect(created.userId).toBe("alice");
            expect(created.status).toBe("PENDING");
            expect(created.roleIds).toEqual([]);
            expect(created.tenantId).toBe("tenant-a");
            expect(created.department).toBe("engineering");
            expect("passwordHash" in created).toBe(false);

            const stored = await users.findById(created.id);
            expect(stored).not.toBeNull();
            expect(await verifyPassword("Password123!", stored!.passwordHash)).toBe(true);

            await expect(
                authService.signup({
                    userId: "alice",
                    password: "Password123!",
                    tenantId: "tenant-a",
                    department: "engineering",
                }),
            ).rejects.toMatchObject({
                statusCode: 409,
                code: ErrorCode.CONFLICT,
            });
        });

        it("rejects non-existent, deleted, wrong password, PENDING, and REJECTED logins appropriately", async () => {
            const repos = createInMemoryRepositories();
            const rbac = new RbacEngine({
                permissionSnapshots: repos.permissionSnapshots,
                roles: repos.roles,
            });
            const authService = new AuthService({
                jwt: TEST_JWT,
                refreshToken: { ttlDays: 14 },
                users: repos.users,
                refreshTokenStore: repos.refreshTokenStore,
                rbac,
            });

            // Non-existent user
            await expect(
                authService.login({ userId: "ghost", password: "Password123!" }, DEFAULT_META),
            ).rejects.toMatchObject({
                statusCode: 401,
                code: ErrorCode.AUTH_INVALID_CREDENTIALS,
            });

            const passwordHash = await hashPassword("Password123!");

            // PENDING user
            await repos.users.create({
                userId: "pending-user",
                passwordHash,
                status: "PENDING",
                roleIds: [],
            });
            await expect(
                authService.login({ userId: "pending-user", password: "Password123!" }, DEFAULT_META),
            ).rejects.toMatchObject({
                statusCode: 403,
                code: ErrorCode.AUTH_ACCOUNT_NOT_ACTIVE,
            });

            // REJECTED user
            await repos.users.create({
                userId: "rejected-user",
                passwordHash,
                status: "REJECTED",
                roleIds: [],
            });
            await expect(
                authService.login({ userId: "rejected-user", password: "Password123!" }, DEFAULT_META),
            ).rejects.toMatchObject({
                statusCode: 403,
                code: ErrorCode.AUTH_ACCOUNT_NOT_ACTIVE,
            });

            // Wrong password for ACTIVE user
            const activeUser = await repos.users.create({
                userId: "active-user",
                passwordHash,
                status: "ACTIVE",
                roleIds: [],
            });
            await expect(
                authService.login({ userId: "active-user", password: "WrongPassword1!" }, DEFAULT_META),
            ).rejects.toMatchObject({
                statusCode: 401,
                code: ErrorCode.AUTH_INVALID_CREDENTIALS,
            });

            // Soft-deleted user
            await repos.users.softDelete(activeUser.id, {
                deletedBy: "admin-1",
                deletedAt: new Date(),
            });
            await expect(
                authService.login({ userId: "active-user", password: "Password123!" }, DEFAULT_META),
            ).rejects.toMatchObject({
                statusCode: 401,
                code: ErrorCode.AUTH_INVALID_CREDENTIALS,
            });
        });

        it("logs in an active user, rotates refresh token, detects replay/race, and supports logout/logoutAll", async () => {
            const repos = createInMemoryRepositories();
            await seedSnapshot(repos.permissionSnapshots);
            const role = await repos.roles.create({
                code: "OPS",
                name: "Operator",
                description: "Ops role",
                permissionKeys: ["users:read", "removed:legacy"],
            });
            const user = await repos.users.create({
                userId: "bob",
                passwordHash: await hashPassword("Password123!"),
                status: "ACTIVE",
                roleIds: [role.id],
            });
            const rbac = new RbacEngine({
                permissionSnapshots: repos.permissionSnapshots,
                roles: repos.roles,
            });
            const authService = new AuthService({
                jwt: TEST_JWT,
                refreshToken: { ttlDays: 14 },
                users: repos.users,
                refreshTokenStore: repos.refreshTokenStore,
                rbac,
            });

            // Login
            const session1 = await authService.login({ userId: "bob", password: "Password123!" }, DEFAULT_META);
            expect("passwordHash" in session1.user).toBe(false);
            expect(session1.roles).toEqual(["OPS"]);
            expect(session1.permissions).toEqual(["users:read"]);
            const verified = verifyAccessToken(session1.accessToken, TEST_JWT);
            expect(verified).toMatchObject({ sub: user.id, userId: "bob", tv: 0 });

            // Refresh rotates token
            const session2 = await authService.refresh(session1.refreshToken, DEFAULT_META);
            expect(session2.refreshToken).not.toBe(session1.refreshToken);
            expect("passwordHash" in session2.user).toBe(false);

            // Replay of old refresh token revokes entire family
            await expect(authService.refresh(session1.refreshToken, DEFAULT_META)).rejects.toMatchObject({
                statusCode: 401,
                code: ErrorCode.AUTH_TOKEN_REUSE_DETECTED,
            });

            // The previously valid rotated token in the same family is now revoked too
            await expect(authService.refresh(session2.refreshToken, DEFAULT_META)).rejects.toMatchObject({
                statusCode: 401,
                code: ErrorCode.AUTH_TOKEN_REUSE_DETECTED,
            });

            // Unknown refresh token -> 401 AUTH_TOKEN_INVALID
            await expect(authService.refresh("not-a-real-token", DEFAULT_META)).rejects.toMatchObject({
                statusCode: 401,
                code: ErrorCode.AUTH_TOKEN_INVALID,
            });

            // Concurrent rotation race revokes entire family
            const raceSession = await authService.login({ userId: "bob", password: "Password123!" }, DEFAULT_META);
            const raceResults = await Promise.allSettled([
                authService.refresh(raceSession.refreshToken, DEFAULT_META),
                authService.refresh(raceSession.refreshToken, DEFAULT_META),
            ]);
            const fulfilled = raceResults.filter((r) => r.status === "fulfilled");
            const rejected = raceResults.filter((r): r is PromiseRejectedResult => r.status === "rejected");
            expect(fulfilled).toHaveLength(1);
            expect(rejected).toHaveLength(1);
            expect((rejected[0].reason as AppError).code).toBe(ErrorCode.AUTH_TOKEN_REUSE_DETECTED);

            // Winner's rotated token should also be invalidated because family was revoked on race detection
            const winnerToken = fulfilled[0].value.refreshToken;
            await expect(authService.refresh(winnerToken, DEFAULT_META)).rejects.toMatchObject({
                statusCode: 401,
                code: ErrorCode.AUTH_TOKEN_REUSE_DETECTED,
            });

            // Single-device logout
            const sA = await authService.login({ userId: "bob", password: "Password123!" }, DEFAULT_META);
            const sB = await authService.login({ userId: "bob", password: "Password123!" }, DEFAULT_META);
            await authService.logout(undefined);
            await authService.logout(sA.refreshToken);
            await expect(authService.refresh(sA.refreshToken, DEFAULT_META)).rejects.toMatchObject({
                statusCode: 401,
                code: ErrorCode.AUTH_TOKEN_REUSE_DETECTED,
            });

            // Session B still works until logoutAll
            const sB2 = await authService.refresh(sB.refreshToken, DEFAULT_META);
            await authService.logoutAll(user.id);

            const updatedUser = await repos.users.findById(user.id);
            expect(updatedUser?.tokenVersion).toBe(1);
            await expect(authService.refresh(sB2.refreshToken, DEFAULT_META)).rejects.toMatchObject({
                statusCode: 401,
                code: ErrorCode.AUTH_TOKEN_REUSE_DETECTED,
            });
        });

        it("rejects expired refresh token and inactive user during refresh", async () => {
            const repos = createInMemoryRepositories();
            const rbac = new RbacEngine({
                permissionSnapshots: repos.permissionSnapshots,
                roles: repos.roles,
            });
            const authService = new AuthService({
                jwt: TEST_JWT,
                refreshToken: { ttlDays: -1 }, // immediately expired
                users: repos.users,
                refreshTokenStore: repos.refreshTokenStore,
                rbac,
            });

            const user = await repos.users.create({
                userId: "carol",
                passwordHash: await hashPassword("Password123!"),
                status: "ACTIVE",
                roleIds: [],
            });

            const expiredSession = await authService.login({ userId: "carol", password: "Password123!" }, DEFAULT_META);
            await expect(authService.refresh(expiredSession.refreshToken, DEFAULT_META)).rejects.toMatchObject({
                statusCode: 401,
                code: ErrorCode.AUTH_TOKEN_EXPIRED,
            });

            // Inactive user on valid unexpired token
            const validAuthService = new AuthService({
                jwt: TEST_JWT,
                refreshToken: { ttlDays: 7 },
                users: repos.users,
                refreshTokenStore: repos.refreshTokenStore,
                rbac,
            });
            const activeSession = await validAuthService.login(
                { userId: "carol", password: "Password123!" },
                DEFAULT_META,
            );
            await repos.users.softDelete(user.id, { deletedBy: "admin", deletedAt: new Date() });

            await expect(validAuthService.refresh(activeSession.refreshToken, DEFAULT_META)).rejects.toMatchObject({
                statusCode: 401,
                code: ErrorCode.AUTH_USER_INACTIVE,
            });
        });

        it("supports signupPolicy AUTO_ACTIVE with default role assignment and rejects if default role is missing", async () => {
            const repos = createInMemoryRepositories();
            await seedSnapshot(repos.permissionSnapshots);
            const rbac = new RbacEngine({
                permissionSnapshots: repos.permissionSnapshots,
                roles: repos.roles,
            });
            const authService = new AuthService({
                jwt: TEST_JWT,
                refreshToken: { ttlDays: 7 },
                users: repos.users,
                roles: repos.roles,
                refreshTokenStore: repos.refreshTokenStore,
                rbac,
                signupPolicy: "AUTO_ACTIVE",
            });

            // Missing default USER role -> 404 ROLE_NOT_FOUND
            await expect(authService.signup({ userId: "no-role", password: "Password123!" })).rejects.toMatchObject({
                statusCode: 404,
                code: ErrorCode.ROLE_NOT_FOUND,
            });

            const defaultRole = await repos.roles.create({
                code: "USER",
                name: "User",
                description: "Default user role",
                permissionKeys: ["users:read"],
                isSystem: true,
            });

            const created = await authService.signup({ userId: "auto-alice", password: "Password123!" });
            expect(created.status).toBe("ACTIVE");
            expect(created.roleIds).toEqual([defaultRole.id]);
            expect(created.approvedAt).toBeInstanceOf(Date);

            // Can log in immediately without approval
            const session = await authService.login({ userId: "auto-alice", password: "Password123!" }, DEFAULT_META);
            expect(session.roles).toEqual(["USER"]);
            expect(session.permissions).toEqual(["users:read"]);
        });

        it("enforces loginAttemptLimiter (429 + retryAfterSeconds) and emits best-effort audit events", async () => {
            const repos = createInMemoryRepositories();
            await seedSnapshot(repos.permissionSnapshots);
            const rbac = new RbacEngine({
                permissionSnapshots: repos.permissionSnapshots,
                roles: repos.roles,
            });

            let nowMs = 10_000;
            const limiter = createInMemoryLoginAttemptLimiter({
                maxAttempts: 2,
                windowMs: 60_000,
                lockDurationMs: 45_000,
                now: () => nowMs,
            });

            const events: AuthAuditEvent[] = [];
            const authService = new AuthService({
                jwt: TEST_JWT,
                refreshToken: { ttlDays: 7 },
                users: repos.users,
                refreshTokenStore: repos.refreshTokenStore,
                rbac,
                loginAttemptLimiter: limiter,
                onAuditEvent: (event) => {
                    events.push(event);
                    if (event.type === "auth.signup") {
                        throw new Error("audit listener boom");
                    }
                },
            });

            // Signup still succeeds even when audit listener throws
            const signedUp = await authService.signup({ userId: "dave", password: "Password123!" });
            await repos.users.approve(signedUp.id, {
                approvedBy: "admin",
                approvedAt: new Date(),
                roleIds: [],
            });

            // 2 failed password attempts trigger lock
            await expect(
                authService.login({ userId: "dave", password: "WrongPassword1!" }, DEFAULT_META),
            ).rejects.toMatchObject({ statusCode: 401, code: ErrorCode.AUTH_INVALID_CREDENTIALS });

            await expect(
                authService.login({ userId: "DAVE", password: "WrongPassword2!" }, DEFAULT_META),
            ).rejects.toMatchObject({ statusCode: 401, code: ErrorCode.AUTH_INVALID_CREDENTIALS });

            // 3rd attempt blocked with 429 and retryAfterSeconds even with correct password
            await expect(
                authService.login({ userId: "dave", password: "Password123!" }, DEFAULT_META),
            ).rejects.toMatchObject({
                statusCode: 429,
                code: ErrorCode.AUTH_UNAUTHORIZED,
                details: { retryAfterSeconds: 45 },
            });

            // After lock expires, login succeeds and resets failure count
            nowMs += 45_000;
            const session = await authService.login({ userId: "dave", password: "Password123!" }, DEFAULT_META);
            const rotated = await authService.refresh(session.refreshToken, DEFAULT_META);
            await expect(authService.refresh(session.refreshToken, DEFAULT_META)).rejects.toMatchObject({
                statusCode: 401,
                code: ErrorCode.AUTH_TOKEN_REUSE_DETECTED,
            });

            const s2 = await authService.login({ userId: "dave", password: "Password123!" }, DEFAULT_META);
            await authService.logout(s2.refreshToken);
            await authService.logoutAll(signedUp.id);

            const types = events.map((e) => e.type);
            expect(types).toContain("auth.signup");
            expect(types).toContain("auth.login.failed");
            expect(types).toContain("auth.login.locked");
            expect(types).toContain("auth.login.succeeded");
            expect(types).toContain("auth.refresh.succeeded");
            expect(types).toContain("auth.refresh.reuse_detected");
            expect(types).toContain("auth.logout");
            expect(types).toContain("auth.logout_all");
            expect(rotated.refreshToken).not.toBe(session.refreshToken);
        });
    });

    describe("UsersService", () => {
        it("supports self-service profile, password change with session revocation, and custom systemRoleCodes", async () => {
            const users = createTenantUsersRepo();
            const roles = new InMemoryRoleRepository();
            const permissionSnapshots = new InMemoryPermissionSnapshotRepository();
            const refreshTokenStore = new InMemoryRefreshTokenStore();
            await seedSnapshot(permissionSnapshots);

            const memberRole = await roles.create({
                code: "MEMBER",
                name: "Member",
                description: "Default custom member role",
                permissionKeys: ["users:read"],
                isSystem: true,
            });
            const rootAdminRole = await roles.create({
                code: "ROOT_ADMIN",
                name: "Root Admin",
                description: "Custom super admin role",
                permissionKeys: ["users:read", "users:roles:assign"],
                isSystem: true,
            });

            const rbac = new RbacEngine<TenantUser, AppPermission>({ permissionSnapshots, roles });
            const authService = new AuthService<TenantUser, TenantCreateExtra, AppPermission>({
                jwt: TEST_JWT,
                refreshToken: { ttlDays: 14 },
                users,
                refreshTokenStore,
                rbac,
            });
            const usersService = new UsersService<TenantUser, TenantUpdateExtra, TenantListFilter, AppPermission>({
                users,
                roles,
                refreshTokenStore,
                rbac,
                systemRoleCodes: {
                    superAdmin: "ROOT_ADMIN",
                    defaultUser: "MEMBER",
                },
            });

            const admin = await users.create({
                userId: "root",
                passwordHash: await hashPassword("AdminPass123!"),
                status: "ACTIVE",
                roleIds: [rootAdminRole.id, memberRole.id],
                tenantId: "t1",
                department: "ops",
            });
            const pending = await users.create({
                userId: "newbie",
                passwordHash: await hashPassword("UserPass123!"),
                status: "PENDING",
                roleIds: [],
                tenantId: "t1",
                department: "sales",
            });

            // Approve with default role (custom MEMBER)
            const approved = await usersService.approveOrRejectUser(admin.id, pending.id, {
                decision: "APPROVE",
            });
            expect(approved.user.status).toBe("ACTIVE");
            expect("passwordHash" in approved.user).toBe(false);
            expect(approved.roles.map((r) => r.code)).toEqual(["MEMBER"]);

            // Re-approving active user -> 409 USER_INVALID_STATUS_TRANSITION
            await expect(
                usersService.approveOrRejectUser(admin.id, pending.id, { decision: "APPROVE" }),
            ).rejects.toMatchObject({
                statusCode: 409,
                code: ErrorCode.USER_INVALID_STATUS_TRANSITION,
            });

            // Login, check profile, change password -> bumps tokenVersion and revokes refresh tokens
            const loginSession = await authService.login({ userId: "newbie", password: "UserPass123!" }, DEFAULT_META);
            const profile = await usersService.getMyProfile(pending.id);
            expect(profile.user.userId).toBe("newbie");
            expect("passwordHash" in profile.user).toBe(false);
            expect(profile.roles).toEqual(["MEMBER"]);
            expect(profile.permissions).toEqual(["users:read"]);

            await expect(usersService.changeMyPassword(pending.id, "WrongOld1!", "NewPass123!")).rejects.toMatchObject({
                statusCode: 401,
                code: ErrorCode.AUTH_INVALID_CREDENTIALS,
            });

            await usersService.changeMyPassword(pending.id, "UserPass123!", "NewPass123!");
            const afterPwChange = await users.findById(pending.id);
            expect(afterPwChange?.tokenVersion).toBe(1);
            await expect(authService.refresh(loginSession.refreshToken, DEFAULT_META)).rejects.toMatchObject({
                statusCode: 401,
                code: ErrorCode.AUTH_TOKEN_REUSE_DETECTED,
            });

            // List & update profile
            const listed = await usersService.listUsers({
                page: 1,
                limit: 10,
                includeDeleted: false,
                tenantId: "t1",
            });
            expect(listed.total).toBe(2);
            expect(listed.items.every((item) => !("passwordHash" in item.user))).toBe(true);

            const updatedProfile = await usersService.updateUserProfile(pending.id, {
                department: "platform",
            });
            expect(updatedProfile.user.department).toBe("platform");
            expect("passwordHash" in updatedProfile.user).toBe(false);

            // Admin guardrails: self-delete blocked
            await expect(usersService.softDeleteUser(admin.id, admin.id)).rejects.toMatchObject({
                statusCode: 400,
                code: ErrorCode.USER_SELF_ACTION_FORBIDDEN,
            });

            // Admin guardrails: self-revoke custom superAdmin role blocked
            await expect(usersService.revokeRole(admin.id, admin.id, rootAdminRole.id)).rejects.toMatchObject({
                statusCode: 400,
                code: ErrorCode.USER_SELF_ROLE_LOCKOUT,
            });

            // Revoking non-superAdmin role from self is allowed
            const afterSelfNonSuperRevoke = await usersService.revokeRole(admin.id, admin.id, memberRole.id);
            expect(afterSelfNonSuperRevoke.roles.map((r) => r.code)).toEqual(["ROOT_ADMIN"]);

            // Assign roles validates role existence
            await expect(usersService.assignRoles(admin.id, pending.id, ["missing-role"])).rejects.toMatchObject({
                statusCode: 404,
                code: ErrorCode.ROLE_NOT_FOUND,
            });

            // Soft-delete other user bumps tokenVersion and revokes all sessions
            const sessionBeforeDelete = await authService.login(
                { userId: "newbie", password: "NewPass123!" },
                DEFAULT_META,
            );
            const deleted = await usersService.softDeleteUser(admin.id, pending.id);
            expect(deleted.deleted).toBe(true);
            expect(deleted.deletedBy).toBe(admin.id);

            const deletedUser = await users.findById(pending.id);
            expect(deletedUser?.tokenVersion).toBe(2);
            await expect(authService.refresh(sessionBeforeDelete.refreshToken, DEFAULT_META)).rejects.toMatchObject({
                statusCode: 401,
                code: ErrorCode.AUTH_TOKEN_REUSE_DETECTED,
            });
        });

        it("rejects PENDING user and throws 501 when optional repo list/updateProfile are not implemented", async () => {
            const repos = createInMemoryRepositories();
            const rbac = new RbacEngine({
                permissionSnapshots: repos.permissionSnapshots,
                roles: repos.roles,
            });

            // Create a minimal repository omitting optional list & updateProfile
            const minimalRepo: UserRepository = {
                existsByUserId: (u) => repos.users.existsByUserId(u),
                findById: (id) => repos.users.findById(id),
                findActiveById: (id) => repos.users.findActiveById(id),
                findByUserId: (u) => repos.users.findByUserId(u),
                findActiveByUserId: (u) => repos.users.findActiveByUserId(u),
                create: (input) => repos.users.create(input),
                incrementTokenVersion: (id) => repos.users.incrementTokenVersion(id),
                updatePasswordAndIncrementTokenVersion: (id, h, opt) =>
                    repos.users.updatePasswordAndIncrementTokenVersion(id, h, opt),
                approve: (id, input) => repos.users.approve(id, input),
                reject: (id, input) => repos.users.reject(id, input),
                addRoles: (id, roleIds) => repos.users.addRoles(id, roleIds),
                removeRole: (id, roleId) => repos.users.removeRole(id, roleId),
                softDelete: (id, input) => repos.users.softDelete(id, input),
                hasActiveUserWithRole: (roleId) => repos.users.hasActiveUserWithRole(roleId),
            };

            const usersService = new UsersService({
                users: minimalRepo,
                roles: repos.roles,
                refreshTokenStore: repos.refreshTokenStore,
                rbac,
            });

            await expect(usersService.listUsers({ page: 1, limit: 10, includeDeleted: false })).rejects.toMatchObject({
                statusCode: 501,
                code: ErrorCode.NOT_IMPLEMENTED,
            });

            await expect(usersService.updateUserProfile("u1", {})).rejects.toMatchObject({
                statusCode: 501,
                code: ErrorCode.NOT_IMPLEMENTED,
            });

            const pending = await repos.users.create({
                userId: "reject-me",
                passwordHash: await hashPassword("Pass1234!"),
                status: "PENDING",
                roleIds: [],
            });
            const rejected = await usersService.approveOrRejectUser("admin-1", pending.id, {
                decision: "REJECT",
                reason: "Not eligible",
            });
            expect(rejected.user.status).toBe("REJECTED");
            expect(rejected.user.rejectedReason).toBe("Not eligible");

            // Cannot reject non-PENDING
            await expect(
                usersService.approveOrRejectUser("admin-1", pending.id, { decision: "REJECT" }),
            ).rejects.toMatchObject({
                statusCode: 409,
                code: ErrorCode.USER_INVALID_STATUS_TRANSITION,
            });
        });

        it("handles concurrent approve/reject race atomically with 409 USER_INVALID_STATUS_TRANSITION and emits user audit events", async () => {
            const repos = createInMemoryRepositories();
            await seedSnapshot(repos.permissionSnapshots);
            const userRole = await repos.roles.create({
                code: "USER",
                name: "User",
                description: "Default",
                permissionKeys: ["users:read"],
                isSystem: true,
            });
            const extraRole = await repos.roles.create({
                code: "EDITOR",
                name: "Editor",
                description: "Editor",
                permissionKeys: ["users:read"],
            });
            const rbac = new RbacEngine({
                permissionSnapshots: repos.permissionSnapshots,
                roles: repos.roles,
            });

            const events: AuthAuditEvent[] = [];
            const usersService = new UsersService({
                users: repos.users,
                roles: repos.roles,
                refreshTokenStore: repos.refreshTokenStore,
                rbac,
                onAuditEvent: async (event) => {
                    events.push(event);
                    if (event.type === "user.approved") {
                        throw new Error("async audit failure");
                    }
                },
            });

            const racer = await repos.users.create({
                userId: "racer",
                passwordHash: await hashPassword("Pass1234!"),
                status: "PENDING",
                roleIds: [],
            });

            // Simultaneous APPROVE and REJECT on the same PENDING user
            const raceResults = await Promise.allSettled([
                usersService.approveOrRejectUser("admin-1", racer.id, { decision: "APPROVE" }),
                usersService.approveOrRejectUser("admin-2", racer.id, { decision: "REJECT", reason: "race" }),
            ]);
            const fulfilled = raceResults.filter((r) => r.status === "fulfilled");
            const rejected = raceResults.filter((r): r is PromiseRejectedResult => r.status === "rejected");
            expect(fulfilled).toHaveLength(1);
            expect(rejected).toHaveLength(1);
            expect(rejected[0].reason).toMatchObject({
                statusCode: 409,
                code: ErrorCode.USER_INVALID_STATUS_TRANSITION,
            });

            // Ensure other user audit events fire
            const target = await repos.users.create({
                userId: "audit-target",
                passwordHash: await hashPassword("Pass1234!"),
                status: "PENDING",
                roleIds: [],
            });
            await usersService.approveOrRejectUser("admin-1", target.id, { decision: "REJECT", reason: "nope" });
            await usersService.approveOrRejectUser("admin-1", target.id, {
                decision: "APPROVE",
                roleIds: [userRole.id],
            });
            await usersService.changeMyPassword(target.id, "Pass1234!", "NewPass1234!");
            await usersService.updateUserProfile(target.id, {});
            await usersService.assignRoles("admin-1", target.id, [extraRole.id]);
            await usersService.revokeRole("admin-1", target.id, extraRole.id);
            await usersService.softDeleteUser("admin-1", target.id);

            const types = events.map((e) => e.type);
            expect(types).toContain("user.rejected");
            expect(types).toContain("user.approved");
            expect(types).toContain("user.password.changed");
            expect(types).toContain("user.profile.updated");
            expect(types).toContain("user.roles.assigned");
            expect(types).toContain("user.role.revoked");
            expect(types).toContain("user.soft_deleted");
        });
    });

    describe("RolesService", () => {
        it("validates permission keys, enforces system/in-use deletion guardrails, and invalidates RBAC cache", async () => {
            const repos = createInMemoryRepositories();
            const invalidateRoles = vi.fn().mockResolvedValue(undefined);
            const cache: RbacCacheAdapter = {
                getLatestSnapshot: vi.fn().mockResolvedValue(undefined),
                setLatestSnapshot: vi.fn().mockResolvedValue(undefined),
                invalidateRoles,
            };
            const rbac = new RbacEngine({
                permissionSnapshots: repos.permissionSnapshots,
                roles: repos.roles,
                cache,
            });
            const rolesService = new RolesService({
                roles: repos.roles,
                users: repos.users,
                permissionSnapshots: repos.permissionSnapshots,
                rbac,
            });

            // No snapshot yet -> 404 PERMISSION_SNAPSHOT_NOT_FOUND
            await expect(
                rolesService.createRole({
                    code: "ANALYST",
                    name: "Analyst",
                    description: "",
                    permissionKeys: ["users:read"],
                }),
            ).rejects.toMatchObject({
                statusCode: 404,
                code: ErrorCode.PERMISSION_SNAPSHOT_NOT_FOUND,
            });

            await seedSnapshot(repos.permissionSnapshots);

            // Invalid permission keys -> 400 PERMISSION_INVALID_KEYS
            await expect(
                rolesService.createRole({
                    code: "ANALYST",
                    name: "Analyst",
                    description: "",
                    permissionKeys: ["users:read", "nonexistent:key"],
                }),
            ).rejects.toMatchObject({
                statusCode: 400,
                code: ErrorCode.PERMISSION_INVALID_KEYS,
            });

            // Valid creation deduplicates permissionKeys
            const analyst = await rolesService.createRole({
                code: "ANALYST",
                name: "Analyst",
                description: "Read-only analyst",
                permissionKeys: ["users:read", "users:read", "roles:read"],
            });
            expect(analyst.permissionKeys).toEqual(["users:read", "roles:read"]);
            expect(analyst.isSystem).toBe(false);

            // Duplicate code -> 409 CONFLICT
            await expect(
                rolesService.createRole({
                    code: "ANALYST",
                    name: "Duplicate",
                    description: "",
                    permissionKeys: [],
                }),
            ).rejects.toMatchObject({
                statusCode: 409,
                code: ErrorCode.CONFLICT,
            });

            // Update validates keys and invalidates RBAC cache
            const updated = await rolesService.updateRole(analyst.id, {
                name: "Senior Analyst",
                permissionKeys: ["users:read"],
            });
            expect(updated.name).toBe("Senior Analyst");
            expect(updated.permissionKeys).toEqual(["users:read"]);
            expect(invalidateRoles).toHaveBeenCalledWith([analyst.id]);

            // System role cannot be deleted even with force=true
            const systemRole = await repos.roles.create({
                code: "SUPER_ADMIN",
                name: "Super Admin",
                description: "System role",
                permissionKeys: ["users:read"],
                isSystem: true,
            });
            await expect(rolesService.softDeleteRole("admin-1", systemRole.id, true)).rejects.toMatchObject({
                statusCode: 403,
                code: ErrorCode.ROLE_SYSTEM_PROTECTED,
            });

            // In-use role blocked without force, allowed with force=true, invalidates cache
            await repos.users.create({
                userId: "assigned-user",
                passwordHash: await hashPassword("Pass1234!"),
                status: "ACTIVE",
                roleIds: [analyst.id],
            });

            await expect(rolesService.softDeleteRole("admin-1", analyst.id, false)).rejects.toMatchObject({
                statusCode: 409,
                code: ErrorCode.ROLE_IN_USE,
            });

            invalidateRoles.mockClear();
            const deleted = await rolesService.softDeleteRole("admin-1", analyst.id, true);
            expect(deleted).toMatchObject({
                id: analyst.id,
                code: "ANALYST",
                deleted: true,
                deletedBy: "admin-1",
            });
            expect(invalidateRoles).toHaveBeenCalledWith([analyst.id]);

            // listRoles excludes deleted unless includeDeleted=true
            const activeOnly = await rolesService.listRoles({
                page: 1,
                limit: 10,
                includeDeleted: false,
            });
            expect(activeOnly.items.map((r) => r.code)).toEqual(["SUPER_ADMIN"]);

            const withDeleted = await rolesService.listRoles({
                page: 1,
                limit: 10,
                includeDeleted: true,
            });
            expect(withDeleted.total).toBe(2);
        });

        it("emits best-effort audit events for role create, update, and softDelete", async () => {
            const repos = createInMemoryRepositories();
            await seedSnapshot(repos.permissionSnapshots);
            const events: AuthAuditEvent[] = [];
            const rolesService = new RolesService({
                roles: repos.roles,
                users: repos.users,
                permissionSnapshots: repos.permissionSnapshots,
                onAuditEvent: (event) => {
                    events.push(event);
                    throw new Error("role audit failure");
                },
            });

            const created = await rolesService.createRole({
                code: "AUDITED",
                name: "Audited",
                description: "",
                permissionKeys: ["users:read"],
            });
            await rolesService.updateRole(created.id, { name: "Audited v2" });
            await rolesService.softDeleteRole("admin-1", created.id, false);

            expect(events.map((e) => e.type)).toEqual(["role.created", "role.updated", "role.soft_deleted"]);
        });
    });

    describe("PermissionsService", () => {
        it("reads latest snapshot through RbacEngine cache when rbac dependency is provided", async () => {
            const repos = createInMemoryRepositories();
            await seedSnapshot(repos.permissionSnapshots);

            const cache = createInMemoryRbacCache({ ttlMs: 60_000 });
            const findLatestSpy = vi.spyOn(repos.permissionSnapshots, "findLatest");
            const rbac = new RbacEngine({
                permissionSnapshots: repos.permissionSnapshots,
                roles: repos.roles,
                cache,
            });
            const permissionsService = new PermissionsService({
                permissionSnapshots: repos.permissionSnapshots,
                rbac,
            });

            const first = await permissionsService.getLatestSnapshot();
            const second = await permissionsService.getLatestSnapshot();
            expect(first.version).toBe(1);
            expect(second.version).toBe(1);
            expect(findLatestSpy).toHaveBeenCalledTimes(1);
        });
        it("returns latest snapshot or 404 when empty, and lists snapshots in descending version order", async () => {
            const repos = createInMemoryRepositories();
            const permissionsService = new PermissionsService({
                permissionSnapshots: repos.permissionSnapshots,
            });

            await expect(permissionsService.getLatestSnapshot()).rejects.toMatchObject({
                statusCode: 404,
                code: ErrorCode.PERMISSION_SNAPSHOT_NOT_FOUND,
            });

            const v1 = await seedSnapshot(repos.permissionSnapshots);
            const v2 = await seedSnapshot(repos.permissionSnapshots, [
                {
                    key: "orders:read",
                    resource: "orders",
                    action: "read",
                    category: "orders",
                    description: "Read orders",
                },
            ]);

            const latest = await permissionsService.getLatestSnapshot();
            expect(latest.version).toBe(v2.version);
            expect(latest.permissions.some((p) => p.key === "orders:read")).toBe(true);

            const page1 = await permissionsService.listSnapshots({ page: 1, limit: 1 });
            expect(page1.total).toBe(2);
            expect(page1.items.map((s) => s.version)).toEqual([v2.version]);

            const page2 = await permissionsService.listSnapshots({ page: 2, limit: 1 });
            expect(page2.items.map((s) => s.version)).toEqual([v1.version]);
        });
    });
});
