import { AppError, ErrorCode } from "../errors/app-error.js";
import type { PermissionSnapshotRecord } from "../ports/permission-snapshot.repository.js";
import type { RbacCacheAdapter } from "../ports/rbac-cache.adapter.js";
import type { RoleRecord } from "../ports/role.repository.js";

export interface InMemoryRbacCacheOptions {
    ttlMs?: number;
    maxRoleEntries?: number;
    now?: () => number;
}

interface SnapshotCacheEntry {
    value: PermissionSnapshotRecord | null;
    expiresAt: number;
}

interface RoleCacheEntry {
    role: RoleRecord | null;
    expiresAt: number;
}

const DEFAULT_TTL_MS = 30_000;
const DEFAULT_MAX_ROLE_ENTRIES = 1_000;

function assertPositiveNumber(value: number, name: string): number {
    if (!Number.isFinite(value) || value <= 0) {
        throw new AppError(500, ErrorCode.INTERNAL_SERVER_ERROR, `${name} must be a positive finite number`);
    }
    return value;
}

function cloneSnapshot(snapshot: PermissionSnapshotRecord): PermissionSnapshotRecord {
    return {
        id: snapshot.id,
        version: snapshot.version,
        checksum: snapshot.checksum,
        note: snapshot.note,
        createdAt: new Date(snapshot.createdAt.getTime()),
        permissions: snapshot.permissions.map((item) => ({ ...item })),
    };
}

function cloneRole(role: RoleRecord): RoleRecord {
    return {
        ...role,
        permissionKeys: [...role.permissionKeys],
        deletedAt: role.deletedAt ? new Date(role.deletedAt.getTime()) : null,
        createdAt: new Date(role.createdAt.getTime()),
        updatedAt: new Date(role.updatedAt.getTime()),
    };
}

export class InMemoryRbacCacheAdapter implements RbacCacheAdapter {
    private snapshotEntry: SnapshotCacheEntry | undefined;
    private readonly roleEntries = new Map<string, RoleCacheEntry>();
    private readonly ttlMs: number;
    private readonly maxRoleEntries: number;
    private readonly now: () => number;

    constructor(options?: InMemoryRbacCacheOptions) {
        this.ttlMs = assertPositiveNumber(options?.ttlMs ?? DEFAULT_TTL_MS, "ttlMs");
        this.maxRoleEntries = assertPositiveNumber(
            options?.maxRoleEntries ?? DEFAULT_MAX_ROLE_ENTRIES,
            "maxRoleEntries",
        );
        this.now = options?.now ?? (() => Date.now());
    }

    clear(): void {
        this.snapshotEntry = undefined;
        this.roleEntries.clear();
    }

    async getLatestSnapshot(): Promise<PermissionSnapshotRecord | null | undefined> {
        if (!this.snapshotEntry) {
            return undefined;
        }
        if (this.now() >= this.snapshotEntry.expiresAt) {
            this.snapshotEntry = undefined;
            return undefined;
        }
        return this.snapshotEntry.value ? cloneSnapshot(this.snapshotEntry.value) : null;
    }

    async setLatestSnapshot(snapshot: PermissionSnapshotRecord | null): Promise<void> {
        this.snapshotEntry = {
            value: snapshot ? cloneSnapshot(snapshot) : null,
            expiresAt: this.now() + this.ttlMs,
        };
    }

    async invalidateLatestSnapshot(): Promise<void> {
        this.snapshotEntry = undefined;
    }

    async getRolesByIds(ids: readonly string[]): Promise<RoleRecord[] | undefined> {
        if (ids.length === 0) {
            return [];
        }

        const currentTime = this.now();
        const results: RoleRecord[] = [];

        for (const id of ids) {
            const entry = this.roleEntries.get(id);
            if (!entry) {
                return undefined;
            }
            if (currentTime >= entry.expiresAt) {
                this.roleEntries.delete(id);
                return undefined;
            }
            if (entry.role !== null) {
                results.push(cloneRole(entry.role));
            }
        }

        return results;
    }

    async setRolesByIds(ids: readonly string[], roles: readonly RoleRecord[]): Promise<void> {
        const expiresAt = this.now() + this.ttlMs;
        const roleById = new Map<string, RoleRecord>();
        for (const role of roles) {
            roleById.set(role.id, role);
        }

        for (const id of ids) {
            const matched = roleById.get(id);
            // Delete before set to refresh insertion order for eviction
            this.roleEntries.delete(id);
            this.roleEntries.set(id, {
                role: matched ? cloneRole(matched) : null,
                expiresAt,
            });
        }

        while (this.roleEntries.size > this.maxRoleEntries) {
            const oldestKey = this.roleEntries.keys().next().value;
            if (oldestKey === undefined) {
                break;
            }
            this.roleEntries.delete(oldestKey);
        }
    }

    async invalidateRoles(ids?: readonly string[]): Promise<void> {
        if (ids === undefined) {
            this.roleEntries.clear();
            return;
        }
        for (const id of ids) {
            this.roleEntries.delete(id);
        }
    }
}

export function createInMemoryRbacCache(options?: InMemoryRbacCacheOptions): InMemoryRbacCacheAdapter {
    return new InMemoryRbacCacheAdapter(options);
}
