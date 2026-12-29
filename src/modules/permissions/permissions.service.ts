import { AppError, ErrorCode } from '../../shared/errors/app-error.js';
import type { AppLogger } from '../../shared/logger/logger.js';
import {
  PermissionSnapshotModel,
  type PermissionItem,
  type PermissionSnapshot,
} from './permission-snapshot.model.js';
import type { ListPermissionSnapshotsQuery } from './permissions.schema.js';

export interface PermissionSnapshotDetail {
  version: number;
  checksum: string;
  note: string;
  createdAt: string;
  permissions: PermissionItem[];
}

export interface ListPermissionSnapshotsResult {
  items: PermissionSnapshotDetail[];
  page: number;
  limit: number;
  total: number;
}

export interface PermissionsServiceDependencies {
  logger: AppLogger;
}

function toPermissionSnapshotDetail(snapshot: PermissionSnapshot): PermissionSnapshotDetail {
  return {
    version: snapshot.version,
    checksum: snapshot.checksum,
    note: snapshot.note,
    createdAt: snapshot.createdAt.toISOString(),
    permissions: snapshot.permissions.map((item) => ({
      key: item.key,
      resource: item.resource,
      action: item.action,
      description: item.description,
      category: item.category,
    })),
  };
}

export class PermissionsService {
  private readonly logger: AppLogger;

  constructor(deps: PermissionsServiceDependencies) {
    this.logger = deps.logger.child('permissions');
  }

  async getLatestSnapshot(): Promise<PermissionSnapshotDetail> {
    const snapshot = await PermissionSnapshotModel.findOne().sort({ version: -1 }).lean().exec();
    if (!snapshot) {
      this.logger.warn('Latest permission snapshot requested but none exists in database');
      throw new AppError(
        404,
        ErrorCode.PERMISSION_SNAPSHOT_NOT_FOUND,
        'No permission snapshot found in database',
      );
    }

    return toPermissionSnapshotDetail(snapshot);
  }

  async listSnapshots(
    query: ListPermissionSnapshotsQuery,
  ): Promise<ListPermissionSnapshotsResult> {
    const skip = (query.page - 1) * query.limit;

    const [snapshots, total] = await Promise.all([
      PermissionSnapshotModel.find()
        .sort({ version: -1 })
        .skip(skip)
        .limit(query.limit)
        .lean()
        .exec(),
      PermissionSnapshotModel.countDocuments().exec(),
    ]);

    return {
      items: snapshots.map(toPermissionSnapshotDetail),
      page: query.page,
      limit: query.limit,
      total,
    };
  }
}
