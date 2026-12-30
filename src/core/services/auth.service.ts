import { randomUUID } from "node:crypto";
import type { JwtConfig, RefreshTokenConfig } from "../config/types.js";
import { AppError, ErrorCode } from "../errors/app-error.js";
import { noopLogger, type AuthLogger } from "../logger/logger.js";
import type { RefreshTokenStore } from "../ports/refresh-token.store.js";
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
    refreshTokenStore: RefreshTokenStore;
    rbac: RbacEngine<TUser, TPermission>;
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
    private readonly refreshTokenStore: RefreshTokenStore;
    private readonly rbac: RbacEngine<TUser, TPermission>;
    private readonly logger: AuthLogger;

    constructor(deps: AuthServiceDependencies<TUser, TCreateExtra, TPermission>) {
        this.jwt = deps.jwt;
        this.refreshTokenTtlDays = deps.refreshToken.ttlDays;
        this.users = deps.users;
        this.refreshTokenStore = deps.refreshTokenStore;
        this.rbac = deps.rbac;
        this.logger = (deps.logger ?? noopLogger).child("auth");
    }

    private getRefreshTokenExpiresAt(): Date {
        return new Date(Date.now() + this.refreshTokenTtlDays * MS_PER_DAY);
    }

    async signup(input: SignupInput<TCreateExtra>): Promise<PublicCoreUser<TUser>> {
        const { userId, password, ...extra } = input;

        const existing = await this.users.existsByUserId(userId);
        if (existing) {
            throw new AppError(409, ErrorCode.CONFLICT, "User ID already exists");
        }

        const passwordHash = await hashPassword(password);
        const createInput = {
            ...extra,
            userId,
            passwordHash,
            status: "PENDING",
            roleIds: [],
        } as CreateCoreUserInput & TCreateExtra;

        const created = await this.users.create(createInput);

        this.logger.info("User signup requested", {
            id: created.id,
            userId: created.userId,
        });

        return toPublicCoreUser(created);
    }

    async login(input: LoginInput, metadata: SessionMetadata): Promise<AuthSessionResult<TUser, TPermission>> {
        const user = await this.users.findByUserId(input.userId);
        if (!user || user.deletedAt !== null) {
            await verifyPassword(input.password, DUMMY_PASSWORD_HASH);
            throw new AppError(401, ErrorCode.AUTH_INVALID_CREDENTIALS, "Invalid credentials");
        }

        const passwordMatches = await verifyPassword(input.password, user.passwordHash);
        if (!passwordMatches) {
            throw new AppError(401, ErrorCode.AUTH_INVALID_CREDENTIALS, "Invalid credentials");
        }

        if (user.status !== "ACTIVE") {
            throw new AppError(
                403,
                ErrorCode.AUTH_ACCOUNT_NOT_ACTIVE,
                `Account is not active (status: ${user.status})`,
            );
        }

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

        return {
            accessToken,
            refreshToken,
            user: toPublicCoreUser(user),
            roles: [...authContext.roleCodes].sort(),
            permissions: Array.from(authContext.permissions).sort() as TPermission[],
        };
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
            await this.refreshTokenStore.revokeFamily(record.familyId);
            this.logger.warn("Refresh token reuse detected; revoked entire family", {
                id: record.userId,
                familyId: record.familyId,
                tokenId: record.tokenId,
            });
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
                await this.refreshTokenStore.revokeFamily(record.familyId);
                this.logger.warn("Concurrent refresh token reuse detected; revoked entire family", {
                    id: record.userId,
                    familyId: record.familyId,
                    tokenId: record.tokenId,
                });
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
    }

    async logoutAll(userId: string): Promise<void> {
        await this.users.incrementTokenVersion(userId);
        await this.refreshTokenStore.revokeAllByUserId(userId);

        this.logger.info("User logged out all sessions", {
            id: userId,
        });
    }
}
