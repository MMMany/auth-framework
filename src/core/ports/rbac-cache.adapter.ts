import type { PermissionSnapshotRecord } from "./permission-snapshot.repository.js";
import type { RoleRecord } from "./role.repository.js";

export interface RbacCacheAdapter {
    getLatestSnapshot(): Promise<PermissionSnapshotRecord | null | undefined>;
    setLatestSnapshot(snapshot: PermissionSnapshotRecord | null): Promise<void>;
    invalidateLatestSnapshot?(): Promise<void>;
    getRolesByIds?(ids: readonly string[]): Promise<RoleRecord[] | undefined>;
    setRolesByIds?(ids: readonly string[], roles: readonly RoleRecord[]): Promise<void>;
    invalidateRoles?(ids?: readonly string[]): Promise<void>;
}
