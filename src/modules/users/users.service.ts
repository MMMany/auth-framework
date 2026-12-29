import { Types } from 'mongoose';
import { AppError, ErrorCode } from '../../shared/errors/app-error.js';
import type { AuthUserContext } from '../../shared/http/request-context.js';
import type { AppLogger } from '../../shared/logger/logger.js';
import { hashPassword, verifyPassword } from '../../shared/security/password.js';
import { resolveUserAuthContext } from '../auth/rbac.engine.js';
import type { RefreshTokenStore } from '../auth/refresh-token.store.js';
import { RoleModel } from '../roles/role.model.js';
import { SYSTEM_ROLE_CODES } from '../roles/roles.presets.js';
import { UserModel, type User, type UserStatus } from './user.model.js';
import type { ApprovalBody, ListUsersQuery, UpdateUserBody } from './users.schema.js';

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

export interface AdminUserRoleSummary {
  id: string;
  code: string;
  name: string;
  isSystem: boolean;
}

export interface AdminUserDetail {
  id: string;
  userId: string;
  org: string;
  partname: string;
  status: UserStatus;
  rejectedReason: string | null;
  approvedBy: string | null;
  approvedAt: string | null;
  roleIds: string[];
  roles: AdminUserRoleSummary[];
  deletedAt: string | null;
  deletedBy: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface ListUsersResult {
  items: AdminUserDetail[];
  page: number;
  limit: number;
  total: number;
}

export interface SoftDeleteUserResult {
  id: string;
  userId: string;
  deleted: true;
  deletedAt: string;
  deletedBy: string;
}

export interface UsersServiceDependencies {
  refreshTokenStore: RefreshTokenStore;
  logger: AppLogger;
}

type LeanUser = User & { _id: Types.ObjectId };

function escapeRegex(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

async function loadActiveRolesMap(
  roleIds: readonly Types.ObjectId[],
): Promise<Map<string, AdminUserRoleSummary>> {
  const uniqueIds = Array.from(new Set(roleIds.map((id) => id.toString())));
  if (uniqueIds.length === 0) {
    return new Map();
  }

  const activeRoles = await RoleModel.find({
    _id: { $in: uniqueIds.map((id) => new Types.ObjectId(id)) },
    deletedAt: null,
  })
    .lean()
    .exec();

  const rolesMap = new Map<string, AdminUserRoleSummary>();
  for (const role of activeRoles) {
    const id = role._id.toString();
    rolesMap.set(id, {
      id,
      code: role.code,
      name: role.name,
      isSystem: role.isSystem,
    });
  }

  return rolesMap;
}

function toAdminUserDetail(
  user: LeanUser,
  rolesMap: ReadonlyMap<string, AdminUserRoleSummary>,
): AdminUserDetail {
  const resolvedRoleMap = new Map<string, AdminUserRoleSummary>();
  for (const roleId of user.roleIds) {
    const role = rolesMap.get(roleId.toString());
    if (role) {
      resolvedRoleMap.set(role.id, role);
    }
  }

  const roles = Array.from(resolvedRoleMap.values()).sort((a, b) => a.code.localeCompare(b.code));

  return {
    id: user._id.toString(),
    userId: user.userId,
    org: user.org,
    partname: user.partname,
    status: user.status,
    rejectedReason: user.rejectedReason,
    approvedBy: user.approvedBy ? user.approvedBy.toString() : null,
    approvedAt: user.approvedAt ? user.approvedAt.toISOString() : null,
    roleIds: roles.map((role) => role.id),
    roles,
    deletedAt: user.deletedAt ? user.deletedAt.toISOString() : null,
    deletedBy: user.deletedBy ? user.deletedBy.toString() : null,
    createdAt: user.createdAt.toISOString(),
    updatedAt: user.updatedAt.toISOString(),
  };
}

async function resolveValidatedActiveRoleIds(roleIds: readonly string[]): Promise<Types.ObjectId[]> {
  const uniqueIds = Array.from(new Set(roleIds));
  const objectIds = uniqueIds.map((id) => new Types.ObjectId(id));

  const foundRoles = await RoleModel.find({
    _id: { $in: objectIds },
    deletedAt: null,
  })
    .select('_id')
    .lean()
    .exec();

  if (foundRoles.length !== uniqueIds.length) {
    const foundSet = new Set(foundRoles.map((role) => role._id.toString()));
    const missingRoleIds = uniqueIds.filter((id) => !foundSet.has(id));
    throw new AppError(404, ErrorCode.ROLE_NOT_FOUND, 'One or more roles were not found', {
      missingRoleIds,
    });
  }

  return objectIds;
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

  async listUsers(query: ListUsersQuery): Promise<ListUsersResult> {
    const filter: Record<string, unknown> = {};

    if (!query.includeDeleted) {
      filter.deletedAt = null;
    }
    if (query.status !== undefined) {
      filter.status = query.status;
    }
    if (query.org !== undefined) {
      filter.org = query.org;
    }
    if (query.partname !== undefined) {
      filter.partname = query.partname;
    }
    if (query.search !== undefined) {
      const safeRegex = new RegExp(escapeRegex(query.search), 'i');
      filter.$or = [{ userId: safeRegex }, { org: safeRegex }, { partname: safeRegex }];
    }

    const skip = (query.page - 1) * query.limit;

    const [users, total] = await Promise.all([
      UserModel.find(filter)
        .sort({ createdAt: -1, _id: -1 })
        .skip(skip)
        .limit(query.limit)
        .lean()
        .exec(),
      UserModel.countDocuments(filter).exec(),
    ]);

    const allRoleIds = users.flatMap((user) => user.roleIds);
    const rolesMap = await loadActiveRolesMap(allRoleIds);

    return {
      items: users.map((user) => toAdminUserDetail(user, rolesMap)),
      page: query.page,
      limit: query.limit,
      total,
    };
  }

  async getUserById(targetId: string): Promise<AdminUserDetail> {
    const user = await UserModel.findById(targetId).lean().exec();
    if (!user) {
      throw new AppError(404, ErrorCode.USER_NOT_FOUND, 'User not found');
    }

    const rolesMap = await loadActiveRolesMap(user.roleIds);
    return toAdminUserDetail(user, rolesMap);
  }

  async approveOrRejectUser(
    actorId: string,
    targetId: string,
    input: ApprovalBody,
  ): Promise<AdminUserDetail> {
    const user = await UserModel.findOne({ _id: targetId, deletedAt: null }).lean().exec();
    if (!user) {
      throw new AppError(404, ErrorCode.USER_NOT_FOUND, 'User not found');
    }

    const now = new Date();
    const actorObjectId = new Types.ObjectId(actorId);

    if (input.decision === 'APPROVE') {
      if (user.status === 'ACTIVE') {
        throw new AppError(
          409,
          ErrorCode.USER_INVALID_STATUS_TRANSITION,
          'User is already active',
        );
      }

      let assignedRoleIds: Types.ObjectId[];
      if (input.roleIds && input.roleIds.length > 0) {
        assignedRoleIds = await resolveValidatedActiveRoleIds(input.roleIds);
      } else {
        const defaultRole = await RoleModel.findOne({
          code: SYSTEM_ROLE_CODES.USER,
          deletedAt: null,
        })
          .select('_id')
          .lean()
          .exec();

        if (!defaultRole) {
          throw new AppError(404, ErrorCode.ROLE_NOT_FOUND, 'Default USER role not found');
        }
        assignedRoleIds = [defaultRole._id];
      }

      const updated = await UserModel.findOneAndUpdate(
        { _id: targetId, deletedAt: null },
        {
          $set: {
            status: 'ACTIVE',
            rejectedReason: null,
            approvedBy: actorObjectId,
            approvedAt: now,
            roleIds: assignedRoleIds,
          },
        },
        { returnDocument: 'after' },
      )
        .lean()
        .exec();

      if (!updated) {
        throw new AppError(404, ErrorCode.USER_NOT_FOUND, 'User not found');
      }

      this.logger.info('Admin approved user registration', {
        actorId,
        targetId,
        targetUserId: updated.userId,
        previousStatus: user.status,
      });

      const rolesMap = await loadActiveRolesMap(updated.roleIds);
      return toAdminUserDetail(updated, rolesMap);
    }

    // decision === 'REJECT'
    if (user.status !== 'PENDING') {
      throw new AppError(
        409,
        ErrorCode.USER_INVALID_STATUS_TRANSITION,
        `Cannot reject user in ${user.status} status`,
      );
    }

    const updated = await UserModel.findOneAndUpdate(
      { _id: targetId, deletedAt: null },
      {
        $set: {
          status: 'REJECTED',
          rejectedReason: input.reason ?? null,
          approvedBy: actorObjectId,
          approvedAt: now,
        },
      },
      { returnDocument: 'after' },
    )
      .lean()
      .exec();

    if (!updated) {
      throw new AppError(404, ErrorCode.USER_NOT_FOUND, 'User not found');
    }

    this.logger.info('Admin rejected user registration', {
      actorId,
      targetId,
      targetUserId: updated.userId,
    });

    const rolesMap = await loadActiveRolesMap(updated.roleIds);
    return toAdminUserDetail(updated, rolesMap);
  }

  async updateUser(targetId: string, input: UpdateUserBody): Promise<AdminUserDetail> {
    const updateFields: Partial<Pick<User, 'org' | 'partname'>> = {};
    if (input.org !== undefined) {
      updateFields.org = input.org;
    }
    if (input.partname !== undefined) {
      updateFields.partname = input.partname;
    }

    const updated = await UserModel.findOneAndUpdate(
      { _id: targetId, deletedAt: null },
      { $set: updateFields },
      { returnDocument: 'after' },
    )
      .lean()
      .exec();

    if (!updated) {
      throw new AppError(404, ErrorCode.USER_NOT_FOUND, 'User not found');
    }

    this.logger.info('Admin updated user organization info', {
      targetId,
      targetUserId: updated.userId,
    });

    const rolesMap = await loadActiveRolesMap(updated.roleIds);
    return toAdminUserDetail(updated, rolesMap);
  }

  async softDeleteUser(actorId: string, targetId: string): Promise<SoftDeleteUserResult> {
    if (actorId === targetId) {
      throw new AppError(
        400,
        ErrorCode.USER_SELF_ACTION_FORBIDDEN,
        'Administrators cannot delete their own account',
      );
    }

    const deletedAt = new Date();
    const updated = await UserModel.findOneAndUpdate(
      { _id: targetId, deletedAt: null },
      {
        $set: {
          deletedAt,
          deletedBy: new Types.ObjectId(actorId),
        },
        $inc: { tokenVersion: 1 },
      },
      { returnDocument: 'after' },
    )
      .lean()
      .exec();

    if (!updated) {
      throw new AppError(404, ErrorCode.USER_NOT_FOUND, 'User not found');
    }

    await this.refreshTokenStore.revokeAllByUserId(targetId, deletedAt);

    this.logger.info('Admin soft-deleted user and revoked all sessions', {
      actorId,
      targetId,
      targetUserId: updated.userId,
    });

    return {
      id: updated._id.toString(),
      userId: updated.userId,
      deleted: true,
      deletedAt: deletedAt.toISOString(),
      deletedBy: actorId,
    };
  }

  async assignRoles(
    actorId: string,
    targetId: string,
    roleIds: readonly string[],
  ): Promise<AdminUserDetail> {
    const user = await UserModel.findOne({ _id: targetId, deletedAt: null }).lean().exec();
    if (!user) {
      throw new AppError(404, ErrorCode.USER_NOT_FOUND, 'User not found');
    }

    const validatedRoleIds = await resolveValidatedActiveRoleIds(roleIds);

    const updated = await UserModel.findOneAndUpdate(
      { _id: targetId, deletedAt: null },
      {
        $addToSet: {
          roleIds: { $each: validatedRoleIds },
        },
      },
      { returnDocument: 'after' },
    )
      .lean()
      .exec();

    if (!updated) {
      throw new AppError(404, ErrorCode.USER_NOT_FOUND, 'User not found');
    }

    this.logger.info('Admin assigned roles to user', {
      actorId,
      targetId,
      targetUserId: updated.userId,
      roleIds: validatedRoleIds.map((id) => id.toString()),
    });

    const rolesMap = await loadActiveRolesMap(updated.roleIds);
    return toAdminUserDetail(updated, rolesMap);
  }

  async revokeRole(actorId: string, targetId: string, roleId: string): Promise<AdminUserDetail> {
    const user = await UserModel.findOne({ _id: targetId, deletedAt: null }).lean().exec();
    if (!user) {
      throw new AppError(404, ErrorCode.USER_NOT_FOUND, 'User not found');
    }

    const role = await RoleModel.findById(roleId).lean().exec();
    if (!role) {
      throw new AppError(404, ErrorCode.ROLE_NOT_FOUND, 'Role not found');
    }

    if (actorId === targetId && role.code === SYSTEM_ROLE_CODES.SUPER_ADMIN) {
      throw new AppError(
        400,
        ErrorCode.USER_SELF_ROLE_LOCKOUT,
        'Administrators cannot revoke SUPER_ADMIN role from themselves',
      );
    }

    const updated = await UserModel.findOneAndUpdate(
      { _id: targetId, deletedAt: null },
      {
        $pull: {
          roleIds: new Types.ObjectId(roleId),
        },
      },
      { returnDocument: 'after' },
    )
      .lean()
      .exec();

    if (!updated) {
      throw new AppError(404, ErrorCode.USER_NOT_FOUND, 'User not found');
    }

    this.logger.info('Admin revoked role from user', {
      actorId,
      targetId,
      targetUserId: updated.userId,
      roleId,
      roleCode: role.code,
    });

    const rolesMap = await loadActiveRolesMap(updated.roleIds);
    return toAdminUserDetail(updated, rolesMap);
  }
}
