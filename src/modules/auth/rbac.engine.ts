import type { AuthUserContext } from '../../shared/http/request-context.js';
import { PermissionSnapshotModel } from '../permissions/permission-snapshot.model.js';
import { RoleModel } from '../roles/role.model.js';

export interface ResolvableAuthUser {
  _id: unknown;
  userId: string;
  org: string;
  partname: string;
  roleIds: readonly unknown[];
}

export function evaluateEffectivePermissions(
  rolePermissionLists: readonly (readonly string[])[],
  latestSnapshotKeys: ReadonlySet<string>,
): Set<string> {
  const effective = new Set<string>();

  if (rolePermissionLists.length === 0 || latestSnapshotKeys.size === 0) {
    return effective;
  }

  for (const permissionList of rolePermissionLists) {
    for (const permissionKey of permissionList) {
      if (latestSnapshotKeys.has(permissionKey)) {
        effective.add(permissionKey);
      }
    }
  }

  return effective;
}

export async function resolveUserAuthContext(
  user: ResolvableAuthUser,
): Promise<AuthUserContext> {
  if (user.roleIds.length === 0) {
    return {
      id: String(user._id),
      userId: user.userId,
      org: user.org,
      partname: user.partname,
      roleCodes: [],
      permissions: new Set<string>(),
    };
  }

  const [latestSnapshot, activeRoles] = await Promise.all([
    PermissionSnapshotModel.findOne().sort({ version: -1 }).lean(),
    RoleModel.find({
      _id: { $in: user.roleIds },
      deletedAt: null,
    }).lean(),
  ]);

  const latestSnapshotKeys = new Set<string>(
    (latestSnapshot?.permissions ?? []).map((item) => item.key),
  );
  const roleCodes = activeRoles.map((role) => role.code);
  const permissions = evaluateEffectivePermissions(
    activeRoles.map((role) => role.permissionKeys),
    latestSnapshotKeys,
  );

  return {
    id: String(user._id),
    userId: user.userId,
    org: user.org,
    partname: user.partname,
    roleCodes,
    permissions,
  };
}
