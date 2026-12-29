import type { AppEnv } from '../../config/env.js';
import { AppError, ErrorCode } from '../../shared/errors/app-error.js';
import type { AppLogger } from '../../shared/logger/logger.js';
import type { MailProvider } from '../../shared/mail/mail-provider.js';
import { buildPasswordResetEmail } from '../../shared/mail/templates/password-reset.template.js';
import { generateRandomToken, sha256Hex } from '../../shared/security/hash.js';
import { hashPassword } from '../../shared/security/password.js';
import { UserModel } from '../users/user.model.js';
import { PasswordResetTokenModel } from './password-reset-token.model.js';
import type { RefreshTokenStore } from './refresh-token.store.js';

const MS_PER_MINUTE = 60 * 1000;
const RESET_REQUEST_GENERIC_MESSAGE =
  'If an active account exists for the provided userId, password reset instructions have been sent.';

export interface PasswordResetRequestResult {
  message: string;
}

export interface PasswordResetConfirmResult {
  reset: true;
}

export interface PasswordResetServiceDependencies {
  env: AppEnv;
  mailProvider: MailProvider;
  refreshTokenStore: RefreshTokenStore;
  logger: AppLogger;
}

export class PasswordResetService {
  private readonly env: AppEnv;
  private readonly mailProvider: MailProvider;
  private readonly refreshTokenStore: RefreshTokenStore;
  private readonly logger: AppLogger;

  constructor(deps: PasswordResetServiceDependencies) {
    this.env = deps.env;
    this.mailProvider = deps.mailProvider;
    this.refreshTokenStore = deps.refreshTokenStore;
    this.logger = deps.logger.child('auth');
  }

  private assertFeatureEnabled(): void {
    if (!this.env.ENABLE_EMAIL_PASSWORD_RESET) {
      throw new AppError(
        403,
        ErrorCode.FEATURE_DISABLED,
        'Email password reset feature is disabled',
      );
    }
  }

  async requestReset(rawUserId: string): Promise<PasswordResetRequestResult> {
    this.assertFeatureEnabled();

    const normalizedUserId = rawUserId.trim().toLowerCase();
    const user = await UserModel.findOne({
      userId: normalizedUserId,
      status: 'ACTIVE',
      deletedAt: null,
    })
      .lean()
      .exec();

    if (!user) {
      return { message: RESET_REQUEST_GENERIC_MESSAGE };
    }

    const now = new Date();
    await PasswordResetTokenModel.updateMany(
      { userId: user._id, usedAt: null },
      { $set: { usedAt: now } },
    ).exec();

    const rawToken = generateRandomToken(32);
    const tokenHash = sha256Hex(rawToken);
    const expiresAt = new Date(
      now.getTime() + this.env.PASSWORD_RESET_TOKEN_TTL_MIN * MS_PER_MINUTE,
    );

    await PasswordResetTokenModel.create({
      userId: user._id,
      tokenHash,
      usedAt: null,
      expiresAt,
    });

    const resetUrlObj = new URL(this.env.PASSWORD_RESET_URL_BASE);
    resetUrlObj.searchParams.set('token', rawToken);

    const { subject, html } = buildPasswordResetEmail({
      userId: user.userId,
      resetUrl: resetUrlObj.toString(),
      expiresInMinutes: this.env.PASSWORD_RESET_TOKEN_TTL_MIN,
    });

    const recipient = `${user.userId}@${this.env.MAIL_FIXED_DOMAIN}`;
    await this.mailProvider.send({
      to: recipient,
      subject,
      html,
    });

    this.logger.info('Password reset email requested', {
      id: user._id.toString(),
      userId: user.userId,
    });

    return { message: RESET_REQUEST_GENERIC_MESSAGE };
  }

  async confirmReset(rawToken: string, newPassword: string): Promise<PasswordResetConfirmResult> {
    this.assertFeatureEnabled();

    const now = new Date();
    const tokenHash = sha256Hex(rawToken.trim());

    const tokenDoc = await PasswordResetTokenModel.findOneAndUpdate(
      {
        tokenHash,
        usedAt: null,
        expiresAt: { $gt: now },
      },
      {
        $set: { usedAt: now },
      },
      { returnDocument: 'before' },
    )
      .lean()
      .exec();

    if (!tokenDoc) {
      throw new AppError(
        400,
        ErrorCode.PASSWORD_RESET_TOKEN_INVALID,
        'Password reset token is invalid or expired',
      );
    }

    const activeUser = await UserModel.findOne({
      _id: tokenDoc.userId,
      status: 'ACTIVE',
      deletedAt: null,
    })
      .select('_id userId')
      .lean()
      .exec();

    if (!activeUser) {
      throw new AppError(
        400,
        ErrorCode.PASSWORD_RESET_TOKEN_INVALID,
        'Password reset token is invalid or expired',
      );
    }

    const passwordHash = await hashPassword(newPassword);
    const updatedUser = await UserModel.findOneAndUpdate(
      {
        _id: tokenDoc.userId,
        status: 'ACTIVE',
        deletedAt: null,
      },
      {
        $set: { passwordHash },
        $inc: { tokenVersion: 1 },
      },
      { returnDocument: 'after' },
    )
      .lean()
      .exec();

    if (!updatedUser) {
      throw new AppError(
        400,
        ErrorCode.PASSWORD_RESET_TOKEN_INVALID,
        'Password reset token is invalid or expired',
      );
    }

    await this.refreshTokenStore.revokeAllByUserId(updatedUser._id.toString());

    this.logger.info('Password reset confirmed and all sessions revoked', {
      id: updatedUser._id.toString(),
      userId: updatedUser.userId,
    });

    return { reset: true };
  }
}
