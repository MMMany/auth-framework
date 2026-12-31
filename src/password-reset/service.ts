import { AppError, ErrorCode } from "../core/errors/app-error.js";
import { noopLogger, type AuthLogger } from "../core/logger/logger.js";
import { emitAuditEvent, type AuthAuditSink } from "../core/ports/audit.port.js";
import type { RefreshTokenStore } from "../core/ports/refresh-token.store.js";
import type { CoreUser, UserRepository } from "../core/ports/user.repository.js";
import { generateRandomToken, sha256Hex } from "../core/security/hash.js";
import { hashPassword } from "../core/security/password.js";
import { buildDefaultPasswordResetEmail } from "./mail/default-template.js";
import type { MailProvider, PasswordResetConfig, PasswordResetTokenStore } from "./port.js";

const MS_PER_MINUTE = 60 * 1000;

export const RESET_REQUEST_GENERIC_MESSAGE =
    "If an active account exists for the provided userId, password reset instructions have been sent.";

export interface PasswordResetRequestResult {
    message: string;
}

export interface PasswordResetConfirmResult {
    reset: true;
}

export type PasswordResetUserRepository<TUser extends CoreUser = CoreUser> = Pick<
    UserRepository<TUser, never, never, never>,
    "findActiveByUserId" | "updatePasswordAndIncrementTokenVersion"
>;

export interface PasswordResetServiceDependencies<TUser extends CoreUser = CoreUser> {
    config: PasswordResetConfig<TUser>;
    users: PasswordResetUserRepository<TUser>;
    tokenStore: PasswordResetTokenStore;
    refreshTokenStore: RefreshTokenStore;
    mailProvider: MailProvider;
    onAuditEvent?: AuthAuditSink;
    logger?: AuthLogger;
}

function validateEnabledConfig<TUser extends CoreUser>(config: PasswordResetConfig<TUser>): void {
    if (!config.enabled) {
        return;
    }

    const hasResolver = typeof config.resolveRecipient === "function";
    const hasFixedDomain = typeof config.mailFixedDomain === "string" && config.mailFixedDomain.trim().length > 0;

    if (!hasResolver && !hasFixedDomain) {
        throw new AppError(
            500,
            ErrorCode.INTERNAL_SERVER_ERROR,
            "PasswordResetService requires either resolveRecipient or a non-empty mailFixedDomain when enabled",
        );
    }

    const trimmedResetUrlBase = config.resetUrlBase?.trim() ?? "";
    if (!trimmedResetUrlBase) {
        throw new AppError(
            500,
            ErrorCode.INTERNAL_SERVER_ERROR,
            "PasswordResetService requires a valid resetUrlBase URL when enabled",
        );
    }

    try {
        new URL(trimmedResetUrlBase);
    } catch {
        throw new AppError(
            500,
            ErrorCode.INTERNAL_SERVER_ERROR,
            "PasswordResetService requires a valid resetUrlBase URL when enabled",
        );
    }

    if (!Number.isFinite(config.tokenTtlMinutes) || config.tokenTtlMinutes <= 0) {
        throw new AppError(
            500,
            ErrorCode.INTERNAL_SERVER_ERROR,
            "PasswordResetService requires a positive tokenTtlMinutes when enabled",
        );
    }
}

export class PasswordResetService<TUser extends CoreUser = CoreUser> {
    private readonly config: PasswordResetConfig<TUser>;
    private readonly users: PasswordResetUserRepository<TUser>;
    private readonly tokenStore: PasswordResetTokenStore;
    private readonly refreshTokenStore: RefreshTokenStore;
    private readonly mailProvider: MailProvider;
    private readonly onAuditEvent?: AuthAuditSink;
    private readonly logger: AuthLogger;

    constructor(deps: PasswordResetServiceDependencies<TUser>) {
        validateEnabledConfig(deps.config);

        this.config = deps.config;
        this.users = deps.users;
        this.tokenStore = deps.tokenStore;
        this.refreshTokenStore = deps.refreshTokenStore;
        this.mailProvider = deps.mailProvider;
        this.onAuditEvent = deps.onAuditEvent;
        this.logger = (deps.logger ?? noopLogger).child("password-reset");
    }

    isEnabled(): boolean {
        return this.config.enabled;
    }

    private assertFeatureEnabled(): void {
        if (!this.config.enabled) {
            throw new AppError(403, ErrorCode.FEATURE_DISABLED, "Email password reset feature is disabled");
        }
    }

    async requestReset(rawUserId: string): Promise<PasswordResetRequestResult> {
        this.assertFeatureEnabled();

        const normalizedUserId = rawUserId.trim().toLowerCase();
        const user = await this.users.findActiveByUserId(normalizedUserId);

        if (!user) {
            return { message: RESET_REQUEST_GENERIC_MESSAGE };
        }

        const now = new Date();
        await this.tokenStore.invalidateUnusedByUserId(user.id, now);

        const rawToken = generateRandomToken(32);
        const tokenHash = sha256Hex(rawToken);
        const expiresAt = new Date(now.getTime() + this.config.tokenTtlMinutes * MS_PER_MINUTE);

        await this.tokenStore.create({
            userId: user.id,
            tokenHash,
            expiresAt,
        });

        const resetUrlObj = new URL(this.config.resetUrlBase.trim());
        resetUrlObj.searchParams.set("token", rawToken);

        const buildEmail = this.config.buildEmail ?? buildDefaultPasswordResetEmail;
        const { subject, html } = await buildEmail({
            user,
            userId: user.userId,
            resetUrl: resetUrlObj.toString(),
            expiresInMinutes: this.config.tokenTtlMinutes,
        });

        const recipient = this.config.resolveRecipient
            ? await this.config.resolveRecipient(user)
            : `${user.userId}@${this.config.mailFixedDomain!.trim()}`;

        await this.mailProvider.send({
            to: recipient,
            subject,
            html,
        });

        this.logger.info("Password reset email requested", {
            id: user.id,
            userId: user.userId,
        });

        await emitAuditEvent(
            this.onAuditEvent,
            {
                type: "password_reset.requested",
                targetId: user.id,
                userId: user.userId,
            },
            this.logger,
        );

        return { message: RESET_REQUEST_GENERIC_MESSAGE };
    }

    async confirmReset(rawToken: string, newPassword: string): Promise<PasswordResetConfirmResult> {
        this.assertFeatureEnabled();

        const now = new Date();
        const tokenHash = sha256Hex(rawToken.trim());

        const record = await this.tokenStore.consumeValidByTokenHash(tokenHash, now);
        if (!record) {
            throw new AppError(
                400,
                ErrorCode.PASSWORD_RESET_TOKEN_INVALID,
                "Password reset token is invalid or expired",
            );
        }

        const passwordHash = await hashPassword(newPassword);
        const updatedUser = await this.users.updatePasswordAndIncrementTokenVersion(record.userId, passwordHash, {
            requireActive: true,
        });

        if (!updatedUser) {
            throw new AppError(
                400,
                ErrorCode.PASSWORD_RESET_TOKEN_INVALID,
                "Password reset token is invalid or expired",
            );
        }

        await this.refreshTokenStore.revokeAllByUserId(updatedUser.id);

        this.logger.info("Password reset confirmed and all sessions revoked", {
            id: updatedUser.id,
            userId: updatedUser.userId,
        });

        await emitAuditEvent(
            this.onAuditEvent,
            {
                type: "password_reset.confirmed",
                actorId: updatedUser.id,
                targetId: updatedUser.id,
                userId: updatedUser.userId,
            },
            this.logger,
        );

        return { reset: true };
    }
}
