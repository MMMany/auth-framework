import { AppError, ErrorCode } from "../errors/app-error.js";
import { noopLogger, type AuthLogger } from "../logger/logger.js";
import type {
    PermissionSnapshotRecord,
    PermissionSnapshotRepository,
} from "../ports/permission-snapshot.repository.js";
import type { RbacEngine } from "../rbac/rbac.engine.js";
import type { ListPermissionSnapshotsQuery } from "../schemas/permissions.schema.js";

export interface ListPermissionSnapshotsResult {
    items: PermissionSnapshotRecord[];
    page: number;
    limit: number;
    total: number;
}

export interface PermissionsServiceDependencies {
    permissionSnapshots: PermissionSnapshotRepository;
    rbac?: Pick<RbacEngine, "getLatestSnapshot">;
    logger?: AuthLogger;
}

export class PermissionsService {
    private readonly permissionSnapshots: PermissionSnapshotRepository;
    private readonly rbac?: Pick<RbacEngine, "getLatestSnapshot">;
    private readonly logger: AuthLogger;

    constructor(deps: PermissionsServiceDependencies) {
        this.permissionSnapshots = deps.permissionSnapshots;
        this.rbac = deps.rbac;
        this.logger = (deps.logger ?? noopLogger).child("permissions");
    }

    async getLatestSnapshot(): Promise<PermissionSnapshotRecord> {
        const snapshot = this.rbac ? await this.rbac.getLatestSnapshot() : await this.permissionSnapshots.findLatest();
        if (!snapshot) {
            this.logger.warn("Latest permission snapshot requested but none exists in database");
            throw new AppError(
                404,
                ErrorCode.PERMISSION_SNAPSHOT_NOT_FOUND,
                "No permission snapshot found in database",
            );
        }

        return snapshot;
    }

    async listSnapshots(query: ListPermissionSnapshotsQuery): Promise<ListPermissionSnapshotsResult> {
        const { items, total } = await this.permissionSnapshots.list({
            page: query.page,
            limit: query.limit,
        });

        return {
            items,
            page: query.page,
            limit: query.limit,
            total,
        };
    }
}
