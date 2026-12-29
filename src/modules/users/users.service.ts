import { AppError, ErrorCode } from '../../shared/errors/app-error.js';
import type { AuthUserContext } from '../../shared/http/request-context.js';
import type { AppLogger } from '../../shared/logger/logger.js';
import { hashPassword, verifyPassword } from '../../shared/security/password.js';
import { resolveUserAuthContext } from '../auth/rbac.engine.js';
import type { RefreshTokenStore } from '../auth/refresh-token.store.js';
import { UserModel, type UserStatus } from './user.model.js';

export interface UserProfile {
  id: string;
  userId: string;
  org: string;
  partname: string;
  status: UserStatus;
  roles: string[];
  permissions: string[];
  createdAt: string;
  updatedAt: string;
}

export interface UsersServiceDependencies {
  refreshTokenStore: RefreshTokenStore;
  logger: AppLogger;
}

export class UsersService {
  private readonly refreshTokenStore: RefreshTokenStore;
  private readonly logger: AppLogger;

  constructor(deps: UsersServiceDependencies) {
    this.refreshTokenStore = deps.refreshTokenStore;
    this.logger = deps.logger.child('users');
  }

  async getMyProfile(userObjectId: string, authContext?: AuthUserContext): Promise<UserProfile> {
    const user = await UserModel.findOne({ _id: userObjectId, deletedAt: null }).lean().exec();
    if (!user) {
      throw new AppError(404, ErrorCode.USER_NOT_FOUND, 'User not found');
    }

    const resolvedAuth = authContext ?? (await resolveUserAuthContext(user));

    return {
      id: user._id.toString(),
      userId: user.userId,
      org: user.org,
      partname: user.partname,
      status: user.status,
      roles: [...resolvedAuth.roleCodes].sort(),
      permissions: Array.from(resolvedAuth.permissions).sort(),
      createdAt: user.createdAt.toISOString(),
      updatedAt: user.updatedAt.toISOString(),
    };
  }

  async changeMyPassword(
    userObjectId: string,
    currentPassword: string,
    newPassword: string,
  ): Promise<void> {
    const user = await UserModel.findOne({ _id: userObjectId, deletedAt: null }).lean().exec();
    if (!user) {
      throw new AppError(404, ErrorCode.USER_NOT_FOUND, 'User not found');
    }

    const passwordMatches = await verifyPassword(currentPassword, user.passwordHash);
    if (!passwordMatches) {
      throw new AppError(401, ErrorCode.AUTH_INVALID_CREDENTIALS, 'Current password is incorrect');
    }

    const nextPasswordHash = await hashPassword(newPassword);

    await UserModel.updateOne(
      { _id: user._id, deletedAt: null },
      {
        $set: { passwordHash: nextPasswordHash },
        $inc: { tokenVersion: 1 },
      },
    ).exec();

    await this.refreshTokenStore.revokeAllByUserId(user._id.toString());

    this.logger.info('User changed own password and revoked all sessions', {
      id: user._id.toString(),
      userId: user.userId,
    });
  }
}
