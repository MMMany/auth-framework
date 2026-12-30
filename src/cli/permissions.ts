import { noopLogger, type AuthLogger } from "../core/logger/logger.js";
import type {
    PermissionItem,
    PermissionSnapshotRecord,
    PermissionSnapshotRepository,
} from "../core/ports/permission-snapshot.repository.js";
import type { RbacCacheAdapter } from "../core/ports/rbac-cache.adapter.js";
import { canonicalizePermissionItems, computePermissionsChecksum } from "../core/rbac/canonicalize.js";

const DEFAULT_INIT_NOTE = "Initial permission catalog snapshot";

export interface PermissionSnapshotCliDeps {
    permissionSnapshots: PermissionSnapshotRepository;
    cache?: RbacCacheAdapter;
    logger?: AuthLogger;
}

export interface InitPermissionSnapshotOptions {
    note?: string;
}

export interface InitPermissionSnapshotResult {
    created: boolean;
    snapshot: PermissionSnapshotRecord;
}

export interface AppendPermissionSnapshotOptions {
    note: string;
}

export interface AppendPermissionSnapshotResult {
    appended: boolean;
    previousVersion: number;
    snapshot: PermissionSnapshotRecord;
    addedKeys: string[];
    removedKeys: string[];
}

export async function initPermissionSnapshot(
    deps: PermissionSnapshotCliDeps,
    items: readonly PermissionItem[],
    options?: InitPermissionSnapshotOptions,
): Promise<InitPermissionSnapshotResult> {
    const logger = (deps.logger ?? noopLogger).child("cli:permissions");

    const existing = await deps.permissionSnapshots.findLatest();
    if (existing) {
        logger.info("Permission snapshot already initialized; skipping", {
            latestVersion: existing.version,
            checksum: existing.checksum,
        });
        return {
            created: false,
            snapshot: existing,
        };
    }

    const canonicalPermissions = canonicalizePermissionItems(items);
    const checksum = computePermissionsChecksum(canonicalPermissions);
    const trimmedNote = options?.note?.trim();
    const note = trimmedNote && trimmedNote.length > 0 ? trimmedNote : DEFAULT_INIT_NOTE;

    const snapshot = await deps.permissionSnapshots.create({
        version: 1,
        checksum,
        permissions: canonicalPermissions,
        note,
    });

    await deps.cache?.invalidateLatestSnapshot?.();

    logger.info("Initialized permission snapshot", {
        version: snapshot.version,
        count: snapshot.permissions.length,
        checksum: snapshot.checksum,
    });

    return {
        created: true,
        snapshot,
    };
}

export async function appendPermissionSnapshot(
    deps: PermissionSnapshotCliDeps,
    items: readonly PermissionItem[],
    options: AppendPermissionSnapshotOptions,
): Promise<AppendPermissionSnapshotResult> {
    const logger = (deps.logger ?? noopLogger).child("cli:permissions");

    const note = options.note.trim();
    if (note.length === 0) {
        throw new Error("Append note must not be empty");
    }

    const latest = await deps.permissionSnapshots.findLatest();
    if (!latest) {
        throw new Error("No existing permission snapshot found. Run initPermissionSnapshot first.");
    }

    const canonicalPermissions = canonicalizePermissionItems(items);
    const checksum = computePermissionsChecksum(canonicalPermissions);

    if (latest.checksum === checksum) {
        logger.info("No permission catalog changes detected; skipping append", {
            latestVersion: latest.version,
            checksum: latest.checksum,
        });
        return {
            appended: false,
            previousVersion: latest.version,
            snapshot: latest,
            addedKeys: [],
            removedKeys: [],
        };
    }

    const previousKeySet = new Set(latest.permissions.map((permission) => permission.key));
    const nextKeySet = new Set(canonicalPermissions.map((permission) => permission.key));

    const addedKeys = canonicalPermissions
        .map((permission) => permission.key)
        .filter((key) => !previousKeySet.has(key));
    const removedKeys = latest.permissions
        .map((permission) => permission.key)
        .filter((key) => !nextKeySet.has(key))
        .sort((a, b) => {
            if (a < b) {
                return -1;
            }
            if (a > b) {
                return 1;
            }
            return 0;
        });

    const snapshot = await deps.permissionSnapshots.create({
        version: latest.version + 1,
        checksum,
        permissions: canonicalPermissions,
        note,
    });

    await deps.cache?.invalidateLatestSnapshot?.();

    logger.info("Appended new permission snapshot", {
        previousVersion: latest.version,
        version: snapshot.version,
        count: snapshot.permissions.length,
        addedKeys,
        removedKeys,
        checksum: snapshot.checksum,
    });

    return {
        appended: true,
        previousVersion: latest.version,
        snapshot,
        addedKeys,
        removedKeys,
    };
}
