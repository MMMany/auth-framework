import type {
    PermissionSnapshotRecord,
    PermissionSnapshotRepository,
} from "../ports/permission-snapshot.repository.js";
import type { RbacCacheAdapter } from "../ports/rbac-cache.adapter.js";
import type { RoleRecord, RoleRepository } from "../ports/role.repository.js";
import type { CoreUser } from "../ports/user.repository.js";

export interface AuthUserContext<TUser extends CoreUser = CoreUser, TPermission extends string = string> {
    user: TUser;
    id: string;
    userId: string;
    roleCodes: string[];
    permissions: ReadonlySet<TPermission>;
}

export interface RbacEngineDependencies {
    permissionSnapshots: PermissionSnapshotRepository;
    roles: RoleRepository;
    cache?: RbacCacheAdapter;
}

export function evaluateEffectivePermissions<TPermission extends string = string>(
    rolePermissionLists: readonly (readonly string[])[],
    latestSnapshotKeys: ReadonlySet<string>,
): Set<TPermission> {
    const effective = new Set<TPermission>();

    if (rolePermissionLists.length === 0 || latestSnapshotKeys.size === 0) {
        return effective;
    }

    for (const permissionList of rolePermissionLists) {
        for (const permissionKey of permissionList) {
            if (latestSnapshotKeys.has(permissionKey)) {
                effective.add(permissionKey as TPermission);
            }
        }
    }

    return effective;
}

export class RbacEngine<TUser extends CoreUser = CoreUser, TPermission extends string = string> {
    private readonly permissionSnapshots: PermissionSnapshotRepository;
    private readonly roles: RoleRepository;
    private readonly cache?: RbacCacheAdapter;

    constructor(deps: RbacEngineDependencies) {
        this.permissionSnapshots = deps.permissionSnapshots;
        this.roles = deps.roles;
        this.cache = deps.cache;
    }

    async getLatestSnapshot(): Promise<PermissionSnapshotRecord | null> {
        if (this.cache) {
            const cached = await this.cache.getLatestSnapshot();
            if (cached !== undefined) {
                return cached;
            }
        }

        const snapshot = await this.permissionSnapshots.findLatest();
        if (this.cache) {
            await this.cache.setLatestSnapshot(snapshot);
        }
        return snapshot;
    }

    private async getActiveRolesByIds(roleIds: readonly string[]): Promise<RoleRecord[]> {
        const uniqueRoleIds = Array.from(new Set(roleIds));
        if (uniqueRoleIds.length === 0) {
            return [];
        }

        if (this.cache?.getRolesByIds) {
            const cached = await this.cache.getRolesByIds(uniqueRoleIds);
            if (cached !== undefined) {
                return cached;
            }
        }

        const activeRoles = await this.roles.findActiveByIds(uniqueRoleIds);
        if (this.cache?.setRolesByIds) {
            await this.cache.setRolesByIds(uniqueRoleIds, activeRoles);
        }
        return activeRoles;
    }

    async resolveUserAuthContext(user: TUser): Promise<AuthUserContext<TUser, TPermission>> {
        if (user.roleIds.length === 0) {
            return {
                user,
                id: user.id,
                userId: user.userId,
                roleCodes: [],
                permissions: new Set<TPermission>(),
            };
        }

        const [latestSnapshot, activeRoles] = await Promise.all([
            this.getLatestSnapshot(),
            this.getActiveRolesByIds(user.roleIds),
        ]);

        const latestSnapshotKeys = new Set<string>((latestSnapshot?.permissions ?? []).map((item) => item.key));
        const roleCodes = activeRoles.map((role) => role.code);
        const permissions = evaluateEffectivePermissions<TPermission>(
            activeRoles.map((role) => role.permissionKeys),
            latestSnapshotKeys,
        );

        return {
            user,
            id: user.id,
            userId: user.userId,
            roleCodes,
            permissions,
        };
    }

    async invalidateSnapshot(): Promise<void> {
        await this.cache?.invalidateLatestSnapshot?.();
    }

    async invalidateRoles(ids?: readonly string[]): Promise<void> {
        await this.cache?.invalidateRoles?.(ids);
    }
}
