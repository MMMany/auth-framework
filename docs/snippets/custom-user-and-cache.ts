import type {
    CoreUser,
    PermissionSnapshotRecord,
    RbacCacheAdapter,
    RefreshTokenRecord,
    RefreshTokenStore,
    RoleRecord,
} from "auth-framework/core";

// #region custom-user
export interface TenantUser extends CoreUser {
    tenantId: string;
    employeeNo: string;
}

export interface TenantUserCreateExtra {
    tenantId: string;
    employeeNo: string;
}
// #endregion custom-user

// #region rbac-cache
export function createSimpleTtlRbacCache(ttlMs = 30_000): RbacCacheAdapter {
    let cachedSnapshot: { value: PermissionSnapshotRecord | null; expiresAt: number } | undefined;
    const roleCache = new Map<string, { value: RoleRecord[]; expiresAt: number }>();

    return {
        async getLatestSnapshot() {
            if (!cachedSnapshot || cachedSnapshot.expiresAt <= Date.now()) {
                return undefined; // 캐시 미스 -> Repository 조회
            }
            return cachedSnapshot.value; // null이면 "스냅샷 없음" 캐시 히트
        },
        async setLatestSnapshot(snapshot) {
            cachedSnapshot = { value: snapshot, expiresAt: Date.now() + ttlMs };
        },
        async invalidateLatestSnapshot() {
            cachedSnapshot = undefined;
        },
        async getRolesByIds(ids) {
            const key = [...ids].sort().join(",");
            const entry = roleCache.get(key);
            if (!entry || entry.expiresAt <= Date.now()) {
                return undefined;
            }
            return entry.value;
        },
        async setRolesByIds(ids, roles) {
            const key = [...ids].sort().join(",");
            roleCache.set(key, { value: [...roles], expiresAt: Date.now() + ttlMs });
        },
        async invalidateRoles() {
            roleCache.clear();
        },
    };
}
// #endregion rbac-cache

// #region custom-refresh-store
export interface CustomRefreshTokenStoreContract extends RefreshTokenStore {
    findByTokenHash(tokenHash: string): Promise<RefreshTokenRecord | null>;
}
// #endregion custom-refresh-store
