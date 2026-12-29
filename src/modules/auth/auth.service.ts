import { randomUUID } from 'node:crypto';
import type { AppEnv } from '../../config/env.js';
import { AppError, ErrorCode } from '../../shared/errors/app-error.js';
import type { AppLogger } from '../../shared/logger/logger.js';
import { generateRandomToken, sha256Hex } from '../../shared/security/hash.js';
import { signAccessToken } from '../../shared/security/jwt.js';
import { hashPassword, verifyPassword } from '../../shared/security/password.js';
import { UserModel, type UserStatus } from '../users/user.model.js';
import type { LoginBody, SignupBody } from './auth.schema.js';
import { resolveUserAuthContext } from './rbac.engine.js';
import type { RefreshTokenStore } from './refresh-token.store.js';

const MS_PER_DAY = 24 * 60 * 60 * 1000;
const DUMMY_PASSWORD_HASH = `scrypt$16384$8$1$${'0'.repeat(32)}$${'0'.repeat(128)}`;

export interface SessionMetadata {
  userAgent: string | null;
  ip: string | null;
}

export interface SignupUserSummary {
  id: string;
  userId: string;
  org: string;
  partname: string;
  status: UserStatus;
  createdAt: string;
  updatedAt: string;
}

export interface AuthUserSummary {
  id: string;
  userId: string;
  org: string;
  partname: string;
  status: UserStatus;
  roles: string[];
  permissions: string[];
}

export interface AuthSessionResult {
  accessToken: string;
  refreshToken: string;
  user: AuthUserSummary;
}

export interface AuthServiceDependencies {
  env: AppEnv;
  refreshTokenStore: RefreshTokenStore;
  logger: AppLogger;
}

export class AuthService {
  private readonly env: AppEnv;
  private readonly refreshTokenStore: RefreshTokenStore;
  private readonly logger: AppLogger;

  constructor(deps: AuthServiceDependencies) {
    this.env = deps.env;
    this.refreshTokenStore = deps.refreshTokenStore;
    this.logger = deps.logger.child('auth');
  }

  private getRefreshTokenExpiresAt(): Date {
    return new Date(Date.now() + this.env.REFRESH_TOKEN_TTL_DAYS * MS_PER_DAY);
  }

  async signup(input: SignupBody): Promise<SignupUserSummary> {
    const existing = await UserModel.exists({ userId: input.userId }).exec();
    if (existing) {
      throw new AppError(409, ErrorCode.CONFLICT, 'User ID already exists');
    }

    const passwordHash = await hashPassword(input.password);
    const created = await UserModel.create({
      userId: input.userId,
      org: input.org,
      partname: input.partname,
      passwordHash,
      status: 'PENDING',
      roleIds: [],
      tokenVersion: 0,
      deletedAt: null,
    });

    this.logger.info('User signup requested', {
      id: created._id.toString(),
      userId: created.userId,
      org: created.org,
      partname: created.partname,
    });

    return {
      id: created._id.toString(),
      userId: created.userId,
      org: created.org,
      partname: created.partname,
      status: created.status,
      createdAt: created.createdAt.toISOString(),
      updatedAt: created.updatedAt.toISOString(),
    };
  }

  async login(input: LoginBody, metadata: SessionMetadata): Promise<AuthSessionResult> {
    const user = await UserModel.findOne({ userId: input.userId }).lean().exec();
    if (!user || user.deletedAt !== null) {
      await verifyPassword(input.password, DUMMY_PASSWORD_HASH);
      throw new AppError(401, ErrorCode.AUTH_INVALID_CREDENTIALS, 'Invalid credentials');
    }

    const passwordMatches = await verifyPassword(input.password, user.passwordHash);
    if (!passwordMatches) {
      throw new AppError(401, ErrorCode.AUTH_INVALID_CREDENTIALS, 'Invalid credentials');
    }

    if (user.status !== 'ACTIVE') {
      throw new AppError(
        403,
        ErrorCode.AUTH_ACCOUNT_NOT_ACTIVE,
        `Account is not active (status: ${user.status})`,
      );
    }

    const userObjectId = user._id.toString();
    const accessToken = signAccessToken(
      {
        sub: userObjectId,
        userId: user.userId,
        tv: user.tokenVersion,
      },
      this.env,
    );

    const refreshToken = generateRandomToken(48);
    const tokenId = randomUUID();
    const familyId = randomUUID();

    await this.refreshTokenStore.create({
      tokenId,
      userId: userObjectId,
      familyId,
      tokenHash: sha256Hex(refreshToken),
      userAgent: metadata.userAgent,
      ip: metadata.ip,
      expiresAt: this.getRefreshTokenExpiresAt(),
    });

    const authContext = await resolveUserAuthContext(user);

    this.logger.info('User logged in', {
      id: userObjectId,
      userId: user.userId,
      familyId,
    });

    return {
      accessToken,
      refreshToken,
      user: {
        id: userObjectId,
        userId: user.userId,
        org: user.org,
        partname: user.partname,
        status: user.status,
        roles: [...authContext.roleCodes].sort(),
        permissions: Array.from(authContext.permissions).sort(),
      },
    };
  }

  async refresh(rawRefreshToken: string, metadata: SessionMetadata): Promise<AuthSessionResult> {
    const tokenHash = sha256Hex(rawRefreshToken);
    const record = await this.refreshTokenStore.findByTokenHash(tokenHash);

    if (!record) {
      throw new AppError(401, ErrorCode.AUTH_TOKEN_INVALID, 'Invalid refresh token');
    }

    if (record.revokedAt !== null) {
      await this.refreshTokenStore.revokeFamily(record.familyId);
      this.logger.warn('Refresh token reuse detected; revoked entire family', {
        id: record.userId,
        familyId: record.familyId,
        tokenId: record.tokenId,
      });
      throw new AppError(
        401,
        ErrorCode.AUTH_TOKEN_REUSE_DETECTED,
        'Refresh token reuse detected',
      );
    }

    if (record.expiresAt.getTime() <= Date.now()) {
      throw new AppError(401, ErrorCode.AUTH_TOKEN_EXPIRED, 'Refresh token has expired');
    }

    const user = await UserModel.findById(record.userId).lean().exec();
    if (!user || user.deletedAt !== null || user.status !== 'ACTIVE') {
      throw new AppError(401, ErrorCode.AUTH_USER_INACTIVE, 'User account is inactive');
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
        this.logger.warn('Concurrent refresh token reuse detected; revoked entire family', {
          id: record.userId,
          familyId: record.familyId,
          tokenId: record.tokenId,
        });
      }
      throw error;
    }

    const userObjectId = user._id.toString();
    const accessToken = signAccessToken(
      {
        sub: userObjectId,
        userId: user.userId,
        tv: user.tokenVersion,
      },
      this.env,
    );

    const authContext = await resolveUserAuthContext(user);

    this.logger.debug('Refresh token rotated', {
      id: userObjectId,
      userId: user.userId,
      familyId: record.familyId,
      previousTokenId: record.tokenId,
      nextTokenId,
    });

    return {
      accessToken,
      refreshToken: nextRefreshToken,
      user: {
        id: userObjectId,
        userId: user.userId,
        org: user.org,
        partname: user.partname,
        status: user.status,
        roles: [...authContext.roleCodes].sort(),
        permissions: Array.from(authContext.permissions).sort(),
      },
    };
  }

  async logout(rawRefreshToken: string | undefined): Promise<void> {
    if (!rawRefreshToken) {
      return;
    }

    const record = await this.refreshTokenStore.findByTokenHash(sha256Hex(rawRefreshToken));
    if (!record || record.revokedAt !== null) {
      return;
    }

    await this.refreshTokenStore.revokeByTokenId(record.tokenId);
    this.logger.info('User logged out device session', {
      id: record.userId,
      tokenId: record.tokenId,
      familyId: record.familyId,
    });
  }

  async logoutAll(userObjectId: string): Promise<void> {
    await UserModel.updateOne(
      { _id: userObjectId, deletedAt: null },
      { $inc: { tokenVersion: 1 } },
    ).exec();
    await this.refreshTokenStore.revokeAllByUserId(userObjectId);

    this.logger.info('User logged out all sessions', {
      id: userObjectId,
    });
  }
}
