import { Types } from 'mongoose';
import { AppError, ErrorCode } from '../../shared/errors/app-error.js';
import type { AppLogger } from '../../shared/logger/logger.js';
import { PermissionSnapshotModel } from '../permissions/permission-snapshot.model.js';
import { UserModel } from '../users/user.model.js';
import { RoleModel, type Role } from './role.model.js';
import type { CreateRoleBody, ListRolesQuery, UpdateRoleBody } from './roles.schema.js';

export interface RoleDetail {
  id: string;
  code: string;
  name: string;
  description: string;
  permissionKeys: string[];
  isSystem: boolean;
  deletedAt: string | null;
  deletedBy: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface ListRolesResult {
  items: RoleDetail[];
  page: number;
  limit: number;
  total: number;
}

export interface SoftDeleteRoleResult {
  id: string;
  code: string;
  deleted: true;
  deletedAt: string;
  deletedBy: string;
}

export interface RolesServiceDependencies {
  logger: AppLogger;
}

type LeanRole = Role & { _id: Types.ObjectId };

function toRoleDetail(role: LeanRole): RoleDetail {
  return {
    id: role._id.toString(),
    code: role.code,
    name: role.name,
    description: role.description,
    permissionKeys: [...role.permissionKeys],
    isSystem: role.isSystem,
    deletedAt: role.deletedAt ? role.deletedAt.toISOString() : null,
    deletedBy: role.deletedBy ? role.deletedBy.toString() : null,
    createdAt: role.createdAt.toISOString(),
    updatedAt: role.updatedAt.toISOString(),
  };
}

async function validateAndDeduplicatePermissionKeys(
  permissionKeys: readonly string[],
): Promise<string[]> {
  const uniqueKeys = Array.from(new Set(permissionKeys));

  const latestSnapshot = await PermissionSnapshotModel.findOne()
    .sort({ version: -1 })
    .lean()
    .exec();

  if (!latestSnapshot) {
    throw new AppError(
      404,
      ErrorCode.PERMISSION_SNAPSHOT_NOT_FOUND,
      'No permission snapshot found in database',
    );
  }

  const validKeys = new Set(latestSnapshot.permissions.map((item) => item.key));
  const invalidKeys = uniqueKeys.filter((key) => !validKeys.has(key));

  if (invalidKeys.length > 0) {
    throw new AppError(
      400,
      ErrorCode.PERMISSION_INVALID_KEYS,
      'One or more permission keys are not present in the latest permission snapshot',
      { invalidKeys },
    );
  }

  return uniqueKeys;
}

export class RolesService {
  private readonly logger: AppLogger;

  constructor(deps: RolesServiceDependencies) {
    this.logger = deps.logger.child('roles');
  }

  async listRoles(query: ListRolesQuery): Promise<ListRolesResult> {
    const filter: Record<string, unknown> = {};
    if (!query.includeDeleted) {
      filter.deletedAt = null;
    }

    const skip = (query.page - 1) * query.limit;

    const [roles, total] = await Promise.all([
      RoleModel.find(filter)
        .sort({ createdAt: -1, _id: -1 })
        .skip(skip)
        .limit(query.limit)
        .lean()
        .exec(),
      RoleModel.countDocuments(filter).exec(),
    ]);

    return {
      items: roles.map(toRoleDetail),
      page: query.page,
      limit: query.limit,
      total,
    };
  }

  async getRoleById(roleId: string): Promise<RoleDetail> {
    const role = await RoleModel.findById(roleId).lean().exec();
    if (!role) {
      throw new AppError(404, ErrorCode.ROLE_NOT_FOUND, 'Role not found');
    }

    return toRoleDetail(role);
  }

  async createRole(input: CreateRoleBody): Promise<RoleDetail> {
    const deduplicatedKeys = await validateAndDeduplicatePermissionKeys(input.permissionKeys);

    const existing = await RoleModel.exists({ code: input.code }).exec();
    if (existing) {
      throw new AppError(409, ErrorCode.CONFLICT, 'Role code already exists', {
        fields: ['code'],
      });
    }

    const created = await RoleModel.create({
      code: input.code,
      name: input.name,
      description: input.description,
      permissionKeys: deduplicatedKeys,
      isSystem: false,
    });

    this.logger.info('Admin created role', {
      roleId: created._id.toString(),
      code: created.code,
      permissionCount: deduplicatedKeys.length,
    });

    return toRoleDetail(created.toObject());
  }

  async updateRole(roleId: string, input: UpdateRoleBody): Promise<RoleDetail> {
    const existing = await RoleModel.findOne({ _id: roleId, deletedAt: null }).lean().exec();
    if (!existing) {
      throw new AppError(404, ErrorCode.ROLE_NOT_FOUND, 'Role not found');
    }

    const updateFields: Partial<Pick<Role, 'name' | 'description' | 'permissionKeys'>> = {};

    if (input.name !== undefined) {
      updateFields.name = input.name;
    }
    if (input.description !== undefined) {
      updateFields.description = input.description;
    }
    if (input.permissionKeys !== undefined) {
      updateFields.permissionKeys = await validateAndDeduplicatePermissionKeys(input.permissionKeys);
    }

    const updated = await RoleModel.findOneAndUpdate(
      { _id: roleId, deletedAt: null },
      { $set: updateFields },
      { returnDocument: 'after' },
    )
      .lean()
      .exec();

    if (!updated) {
      throw new AppError(404, ErrorCode.ROLE_NOT_FOUND, 'Role not found');
    }

    this.logger.info('Admin updated role', {
      roleId,
      code: updated.code,
    });

    return toRoleDetail(updated);
  }

  async softDeleteRole(
    actorId: string,
    roleId: string,
    force: boolean,
  ): Promise<SoftDeleteRoleResult> {
    const role = await RoleModel.findOne({ _id: roleId, deletedAt: null }).lean().exec();
    if (!role) {
      throw new AppError(404, ErrorCode.ROLE_NOT_FOUND, 'Role not found');
    }

    if (role.isSystem) {
      throw new AppError(
        403,
        ErrorCode.ROLE_SYSTEM_PROTECTED,
        'System roles cannot be deleted',
      );
    }

    if (!force) {
      const assignedToActiveUser = await UserModel.exists({
        roleIds: role._id,
        deletedAt: null,
      }).exec();

      if (assignedToActiveUser) {
        throw new AppError(
          409,
          ErrorCode.ROLE_IN_USE,
          'Role is currently assigned to active users. Pass force=true to soft delete anyway.',
        );
      }
    }

    const deletedAt = new Date();
    const updated = await RoleModel.findOneAndUpdate(
      { _id: role._id, deletedAt: null },
      {
        $set: {
          deletedAt,
          deletedBy: new Types.ObjectId(actorId),
        },
      },
      { returnDocument: 'after' },
    )
      .lean()
      .exec();

    if (!updated) {
      throw new AppError(404, ErrorCode.ROLE_NOT_FOUND, 'Role not found');
    }

    this.logger.info('Admin soft-deleted role', {
      actorId,
      roleId,
      code: updated.code,
      force,
    });

    return {
      id: updated._id.toString(),
      code: updated.code,
      deleted: true,
      deletedAt: deletedAt.toISOString(),
      deletedBy: actorId,
    };
  }
}
