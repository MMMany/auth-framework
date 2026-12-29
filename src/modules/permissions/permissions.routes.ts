import { Router } from 'express';
import type { AppEnv } from '../../config/env.js';
import { validateRequest } from '../../shared/http/validate.js';
import type { AppLogger } from '../../shared/logger/logger.js';
import { createAuthenticateMiddleware, requirePermission } from '../auth/auth.middleware.js';
import { createPermissionsController } from './permissions.controller.js';
import { ListPermissionSnapshotsQuerySchema } from './permissions.schema.js';
import { PermissionsService } from './permissions.service.js';

export interface PermissionsRouterDependencies {
  env: AppEnv;
  logger: AppLogger;
}

export function createPermissionsRouter(deps: PermissionsRouterDependencies): Router {
  const router = Router();
  const permissionsService = new PermissionsService({ logger: deps.logger });
  const controller = createPermissionsController(permissionsService);
  const authenticate = createAuthenticateMiddleware(deps.env);

  router.get('/', authenticate, requirePermission('permissions:read'), controller.getLatestPermissions);
  router.get(
    '/snapshots',
    authenticate,
    requirePermission('permissions:read'),
    validateRequest({ query: ListPermissionSnapshotsQuerySchema }),
    controller.listSnapshots,
  );

  return router;
}
