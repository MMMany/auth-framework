import { randomUUID } from "node:crypto";
import { DEFAULT_SYSTEM_ROLE_CODES } from "../config/defaults.js";
import type { JwtConfig, RefreshTokenConfig, SignupPolicy, SystemRoleCodesConfig } from "../config/types.js";
import { AppError, ErrorCode } from "../errors/app-error.js";
import { noopLogger, type AuthLogger } from "../logger/logger.js";
import { emitAuditEvent, type AuthAuditSink } from "../ports/audit.port.js";
import type { LoginAttemptLimiter } from "../ports/login-attempt-limiter.port.js";
import type { RefreshTokenStore } from "../ports/refresh-token.store.js";
import type { RoleRepository } from "../ports/role.repository.js";
import type { CoreUser, CreateCoreUserInput, UserRepository } from "../ports/user.repository.js";
import type { RbacEngine } from "../rbac/rbac.engine.js";
import { generateRandomToken, sha256Hex } from "../security/hash.js";
import { signAccessToken } from "../security/jwt.js";
import { DUMMY_PASSWORD_HASH, hashPassword, verifyPassword } from "../security/password.js";
import { toPublicCoreUser, type PublicCoreUser } from "./users.service.js";

export type { PublicCoreUser };

const MS_PER_DAY = 24 * 60 * 60 * 1000;

export interface SessionMetadata {
    userAgent: string | null;
    ip: string | null;
}

export type SignupInput<TCreateExtra = Record<never, never>> = {
    userId: string;
    password: string;
} & TCreateExtra;

export interface LoginInput {
    userId: string;
    password: string;
}

export interface AuthSessionResult<TUser extends CoreUser = CoreUser, TPermission extends string = string> {
    accessToken: string;
    refreshToken: string;
    user: PublicCoreUser<TUser>;
    roles: string[];
    permissions: TPermission[];
}

export type AuthServiceUserRepository<TUser extends CoreUser = CoreUser, TCreateExtra = Record<never, never>> = Pick<
    UserRepository<TUser, TCreateExtra, never, never>,
    "existsByUserId" | "create" | "findByUserId" | "findById" | "incrementTokenVersion"
>;

export interface AuthServiceDependencies<
    TUser extends CoreUser = CoreUser,
    TCreateExtra = Record<never, never>,
    TPermission extends string = string,
> {
    jwt: JwtConfig;
    refreshToken: Pick<RefreshTokenConfig, "ttlDays">;
    users: AuthServiceUserRepository<TUser, TCreateExtra>;
    roles?: Pick<RoleRepository, "findActiveByCode">;
    refreshTokenStore: RefreshTokenStore;
    rbac: RbacEngine<TUser, TPermission>;
    signupPolicy?: SignupPolicy;
    systemRoleCodes?: Partial<SystemRoleCodesConfig>;
    loginAttemptLimiter?: LoginAttemptLimiter;
    onAuditEvent?: AuthAuditSink;
    logger?: AuthLogger;
}

export class AuthService<
    TUser extends CoreUser = CoreUser,
    TCreateExtra = Record<never, never>,
    TPermission extends string = string,
> {
    private readonly jwt: JwtConfig;
    private readonly refreshTokenTtlDays: number;
    private readonly users: AuthServiceUserRepository<TUser, TCreateExtra>;
    private readonly roles?: Pick<RoleRepository, "findActiveByCode">;
    private readonly refreshTokenStore: RefreshTokenStore;
    private readonly rbac: RbacEngine<TUser, TPermission>;
    private readonly signupPolicy: SignupPolicy;
    private readonly defaultUserRoleCode: string;
    private readonly loginAttemptLimiter?: LoginAttemptLimiter;
    private readonly onAuditEvent?: AuthAuditSink;
    private readonly logger: AuthLogger;

    constructor(deps: AuthServiceDependencies<TUser, TCreateExtra, TPermission>) {
        this.jwt = deps.jwt;
        this.refreshTokenTtlDays = deps.refreshToken.ttlDays;
        this.users = deps.users;
        this.roles = deps.roles;
        this.refreshTokenStore = deps.refreshTokenStore;
        this.rbac = deps.rbac;
        this.signupPolicy = deps.signupPolicy ?? "APPROVAL_REQUIRED";
        this.defaultUserRoleCode = deps.systemRoleCodes?.defaultUser ?? DEFAULT_SYSTEM_ROLE_CODES.defaultUser;
        this.loginAttemptLimiter = deps.loginAttemptLimiter;
        this.onAuditEvent = deps.onAuditEvent;
        this.logger = (deps.logger ?? noopLogger).child("auth");
    }

    private getRefreshTokenExpiresAt(): Date {
        return new Date(Date.now() + this.refreshTokenTtlDays * MS_PER_DAY);
    }

    private async resolveSignupDefaults(): Promise<Pick<CreateCoreUserInput, "status" | "roleIds" | "approvedAt">> {
        if (this.signupPolicy !== "AUTO_ACTIVE") {
            return { status: "PENDING", roleIds: [], approvedAt: null };
        }

        if (!this.roles) {
            throw new AppError(
                500,
                ErrorCode.INTERNAL_SERVER_ERROR,
                "RoleRepository is required when signupPolicy is AUTO_ACTIVE",
            );
        }

        const defaultRole = await this.roles.findActiveByCode(this.defaultUserRoleCode);
        if (!defaultRole) {
            throw new AppError(404, ErrorCode.ROLE_NOT_FOUND, `Default ${this.defaultUserRoleCode} role not found`);
        }

        return {
            status: "ACTIVE",
            roleIds: [defaultRole.id],
            approvedAt: new Date(),
        };
    }

    private async enforceLoginAttemptLimit(limiterKey: string, metadata: SessionMetadata): Promise<void> {
        if (!this.loginAttemptLimiter) {
            return;
        }

        const checkResult = await this.loginAttemptLimiter.check(limiterKey);
        if (checkResult.allowed) {
            return;
        }

        const details =
            checkResult.retryAfterSeconds !== undefined
                ? { retryAfterSeconds: checkResult.retryAfterSeconds }
                : undefined;

        await emitAuditEvent(
            this.onAuditEvent,
            {
                type: "auth.login.locked",
                userId: limiterKey,
                ip: metadata.ip,
                userAgent: metadata.userAgent,
                metadata: details,
            },
            this.logger,
        );

        throw new AppError(429, ErrorCode.AUTH_UNAUTHORIZED, "Too many failed login attempts", details);
    }

    private async recordInvalidLoginAttempt(
        limiterKey: string,
        metadata: SessionMetadata,
        targetId?: string,
    ): Promise<void> {
        await this.loginAttemptLimiter?.recordFailure(limiterKey);
        await emitAuditEvent(
            this.onAuditEvent,
            {
                type: "auth.login.failed",
                targetId,
                userId: limiterKey,
                ip: metadata.ip,
                userAgent: metadata.userAgent,
                metadata: { reason: "invalid_credentials" },
            },
            this.logger,
        );
    }

    async signup(input: SignupInput<TCreateExtra>): Promise<PublicCoreUser<TUser>> {
        const { userId, password, ...extra } = input;

        const existing = await this.users.existsByUserId(userId);
        if (existing) {
            throw new AppError(409, ErrorCode.CONFLICT, "User ID already exists");
        }

        const signupDefaults = await this.resolveSignupDefaults();
        const passwordHash = await hashPassword(password);
        const createInput = {
            ...extra,
            userId,
            passwordHash,
            status: signupDefaults.status,
            roleIds: signupDefaults.roleIds,
            approvedAt: signupDefaults.approvedAt,
        } as CreateCoreUserInput & TCreateExtra;

        const created = await this.users.create(createInput);

        this.logger.info("User signup requested", {
            id: created.id,
            userId: created.userId,
            status: created.status,
        });

        await emitAuditEvent(
            this.onAuditEvent,
            {
                type: "auth.signup",
                actorId: created.id,
                targetId: created.id,
                userId: created.userId,
                metadata: { status: created.status, signupPolicy: this.signupPolicy },
            },
            this.logger,
        );

        return toPublicCoreUser(created);
    }

    async login(input: LoginInput, metadata: SessionMetadata): Promise<AuthSessionResult<TUser, TPermission>> {
        const limiterKey = input.userId.trim().toLowerCase();
        await this.enforceLoginAttemptLimit(limiterKey, metadata);

        const user = await this.users.findByUserId(input.userId);
        if (!user || user.deletedAt !== null) {
            await verifyPassword(input.password, DUMMY_PASSWORD_HASH);
            await this.recordInvalidLoginAttempt(limiterKey, metadata);
            throw new AppError(401, ErrorCode.AUTH_INVALID_CREDENTIALS, "Invalid credentials");
        }

        const passwordMatches = await verifyPassword(input.password, user.passwordHash);
        if (!passwordMatches) {
            await this.recordInvalidLoginAttempt(limiterKey, metadata, user.id);
            throw new AppError(401, ErrorCode.AUTH_INVALID_CREDENTIALS, "Invalid credentials");
        }

        if (user.status !== "ACTIVE") {
            await emitAuditEvent(
                this.onAuditEvent,
                {
                    type: "auth.login.failed",
                    targetId: user.id,
                    userId: user.userId,
                    ip: metadata.ip,
                    userAgent: metadata.userAgent,
                    metadata: { reason: "account_not_active", status: user.status },
                },
                this.logger,
            );
            throw new AppError(
                403,
                ErrorCode.AUTH_ACCOUNT_NOT_ACTIVE,
                `Account is not active (status: ${user.status})`,
            );
        }

        await this.loginAttemptLimiter?.reset(limiterKey);

        const accessToken = signAccessToken(
            {
                sub: user.id,
                userId: user.userId,
                tv: user.tokenVersion,
            },
            this.jwt,
        );

        const refreshToken = generateRandomToken(48);
        const tokenId = randomUUID();
        const familyId = randomUUID();

        await this.refreshTokenStore.create({
            tokenId,
            userId: user.id,
            familyId,
            tokenHash: sha256Hex(refreshToken),
            userAgent: metadata.userAgent,
            ip: metadata.ip,
            expiresAt: this.getRefreshTokenExpiresAt(),
        });

        const authContext = await this.rbac.resolveUserAuthContext(user);

        this.logger.info("User logged in", {
            id: user.id,
            userId: user.userId,
            familyId,
        });

        await emitAuditEvent(
            this.onAuditEvent,
            {
                type: "auth.login.succeeded",
                actorId: user.id,
                targetId: user.id,
                userId: user.userId,
                ip: metadata.ip,
                userAgent: metadata.userAgent,
                metadata: { familyId },
            },
            this.logger,
        );

        return {
            accessToken,
            refreshToken,
            user: toPublicCoreUser(user),
            roles: [...authContext.roleCodes].sort(),
            permissions: Array.from(authContext.permissions).sort() as TPermission[],
        };
    }

    private async handleRefreshReuse(
        userId: string,
        familyId: string,
        tokenId: string,
        metadata: SessionMetadata,
        concurrent: boolean,
    ): Promise<void> {
        await this.refreshTokenStore.revokeFamily(familyId);
        this.logger.warn(
            concurrent
                ? "Concurrent refresh token reuse detected; revoked entire family"
                : "Refresh token reuse detected; revoked entire family",
            {
                id: userId,
                familyId,
                tokenId,
            },
        );
        await emitAuditEvent(
            this.onAuditEvent,
            {
                type: "auth.refresh.reuse_detected",
                targetId: userId,
                ip: metadata.ip,
                userAgent: metadata.userAgent,
                metadata: { familyId, tokenId, concurrent },
            },
            this.logger,
        );
    }

    async refresh(rawRefreshToken: string, metadata: SessionMetadata): Promise<AuthSessionResult<TUser, TPermission>> {
        if (!rawRefreshToken) {
            throw new AppError(401, ErrorCode.AUTH_TOKEN_INVALID, "Invalid refresh token");
        }

        const tokenHash = sha256Hex(rawRefreshToken);
        const record = await this.refreshTokenStore.findByTokenHash(tokenHash);

        if (!record) {
            throw new AppError(401, ErrorCode.AUTH_TOKEN_INVALID, "Invalid refresh token");
        }

        if (record.revokedAt !== null) {
            await this.handleRefreshReuse(record.userId, record.familyId, record.tokenId, metadata, false);
            throw new AppError(401, ErrorCode.AUTH_TOKEN_REUSE_DETECTED, "Refresh token reuse detected");
        }

        if (record.expiresAt.getTime() <= Date.now()) {
            throw new AppError(401, ErrorCode.AUTH_TOKEN_EXPIRED, "Refresh token has expired");
        }

        const user = await this.users.findById(record.userId);
        if (!user || user.deletedAt !== null || user.status !== "ACTIVE") {
            throw new AppError(401, ErrorCode.AUTH_USER_INACTIVE, "User account is inactive");
        }

        const nextRefreshToken = generateRandomToken(48);
        const nextTokenId = randomUUID();

        try {
            await this.refreshTokenStore.rotate(record.tokenId, {
                tokenId: nextTokenId,
                userId: record.userId,
                familyId: record.familyId,
                tokenHash: sha256Hex(nextRefreshToken),
                userAgent: metadata.userAgent ?? record.userAgent,
                ip: metadata.ip ?? record.ip,
                expiresAt: this.getRefreshTokenExpiresAt(),
            });
        } catch (error) {
            if (error instanceof AppError && error.code === ErrorCode.AUTH_TOKEN_REUSE_DETECTED) {
                await this.handleRefreshReuse(record.userId, record.familyId, record.tokenId, metadata, true);
            }
            throw error;
        }

        const accessToken = signAccessToken(
            {
                sub: user.id,
                userId: user.userId,
                tv: user.tokenVersion,
            },
            this.jwt,
        );

        const authContext = await this.rbac.resolveUserAuthContext(user);

        this.logger.debug("Refresh token rotated", {
            id: user.id,
            userId: user.userId,
            familyId: record.familyId,
            previousTokenId: record.tokenId,
            nextTokenId,
        });

        await emitAuditEvent(
            this.onAuditEvent,
            {
                type: "auth.refresh.succeeded",
                actorId: user.id,
                targetId: user.id,
                userId: user.userId,
                ip: metadata.ip ?? record.ip,
                userAgent: metadata.userAgent ?? record.userAgent,
                metadata: { familyId: record.familyId, tokenId: nextTokenId },
            },
            this.logger,
        );

        return {
            accessToken,
            refreshToken: nextRefreshToken,
            user: toPublicCoreUser(user),
            roles: [...authContext.roleCodes].sort(),
            permissions: Array.from(authContext.permissions).sort() as TPermission[],
        };
    }

    async logout(rawRefreshToken?: string): Promise<void> {
        if (!rawRefreshToken) {
            return;
        }

        const record = await this.refreshTokenStore.findByTokenHash(sha256Hex(rawRefreshToken));
        if (!record || record.revokedAt !== null) {
            return;
        }

        await this.refreshTokenStore.revokeByTokenId(record.tokenId);
        this.logger.info("User logged out device session", {
            id: record.userId,
            tokenId: record.tokenId,
            familyId: record.familyId,
        });

        await emitAuditEvent(
            this.onAuditEvent,
            {
                type: "auth.logout",
                actorId: record.userId,
                targetId: record.userId,
                metadata: { familyId: record.familyId, tokenId: record.tokenId },
            },
            this.logger,
        );
    }

    async logoutAll(userId: string): Promise<void> {
        await this.users.incrementTokenVersion(userId);
        await this.refreshTokenStore.revokeAllByUserId(userId);

        this.logger.info("User logged out all sessions", {
            id: userId,
        });

        await emitAuditEvent(
            this.onAuditEvent,
            {
                type: "auth.logout_all",
                actorId: userId,
                targetId: userId,
            },
            this.logger,
        );
    }
}
