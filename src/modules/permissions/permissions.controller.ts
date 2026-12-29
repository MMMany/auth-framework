import type { RequestHandler } from 'express';
import { buildPaginationMeta, sendSuccess } from '../../shared/http/response.js';
import type { ListPermissionSnapshotsQuery } from './permissions.schema.js';
import type { PermissionsService } from './permissions.service.js';

export interface PermissionsController {
  getLatestPermissions: RequestHandler;
  listSnapshots: RequestHandler;
}

export function createPermissionsController(
  permissionsService: PermissionsService,
): PermissionsController {
  return {
    getLatestPermissions: async (_req, res, next) => {
      try {
        const snapshot = await permissionsService.getLatestSnapshot();
        sendSuccess(res, snapshot, 200);
      } catch (error) {
        next(error);
      }
    },

    listSnapshots: async (req, res, next) => {
      try {
        const query = req.validated?.query as ListPermissionSnapshotsQuery;
        const result = await permissionsService.listSnapshots(query);
        sendSuccess(res, result.items, 200, {
          ...buildPaginationMeta(result.page, result.limit, result.total),
        });
      } catch (error) {
        next(error);
      }
    },
  };
}
