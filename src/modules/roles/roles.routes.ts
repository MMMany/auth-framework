import { Router } from 'express';
import type { AppEnv } from '../../config/env.js';
import { validateRequest } from '../../shared/http/validate.js';
import type { AppLogger } from '../../shared/logger/logger.js';
import { createAuthenticateMiddleware, requirePermission } from '../auth/auth.middleware.js';
import { createRolesController } from './roles.controller.js';
import {
  CreateRoleBodySchema,
  DeleteRoleQuerySchema,
  ListRolesQuerySchema,
  RoleIdParamSchema,
  UpdateRoleBodySchema,
} from './roles.schema.js';
import { RolesService } from './roles.service.js';

export interface RolesRouterDependencies {
  env: AppEnv;
  logger: AppLogger;
}

export function createRolesRouter(deps: RolesRouterDependencies): Router {
  const router = Router();
  const rolesService = new RolesService({ logger: deps.logger });
  const controller = createRolesController(rolesService);
  const authenticate = createAuthenticateMiddleware(deps.env);

  router.get(
    '/',
    authenticate,
    requirePermission('roles:read'),
    validateRequest({ query: ListRolesQuerySchema }),
    controller.listRoles,
  );
  router.get(
    '/:id',
    authenticate,
    requirePermission('roles:read'),
    validateRequest({ params: RoleIdParamSchema }),
    controller.getRoleById,
  );
  router.post(
    '/',
    authenticate,
    requirePermission('roles:create'),
    validateRequest({ body: CreateRoleBodySchema }),
    controller.createRole,
  );
  router.patch(
    '/:id',
    authenticate,
    requirePermission('roles:update'),
    validateRequest({ params: RoleIdParamSchema, body: UpdateRoleBodySchema }),
    controller.updateRole,
  );
  router.delete(
    '/:id',
    authenticate,
    requirePermission('roles:delete'),
    validateRequest({ params: RoleIdParamSchema, query: DeleteRoleQuerySchema }),
    controller.softDeleteRole,
  );

  return router;
}
