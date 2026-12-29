import { Router } from 'express';
import type { AppEnv } from '../../config/env.js';
import { validateRequest } from '../../shared/http/validate.js';
import type { AppLogger } from '../../shared/logger/logger.js';
import { createAuthenticateMiddleware, requirePermission } from '../auth/auth.middleware.js';
import type { RefreshTokenStore } from '../auth/refresh-token.store.js';
import { createUsersController } from './users.controller.js';
import {
  ApprovalBodySchema,
  AssignRolesBodySchema,
  ChangeMyPasswordBodySchema,
  ListUsersQuerySchema,
  UpdateUserBodySchema,
  UserIdParamSchema,
  UserRoleParamSchema,
} from './users.schema.js';
import { UsersService } from './users.service.js';

export interface UsersRouterDependencies {
  env: AppEnv;
  refreshTokenStore: RefreshTokenStore;
  logger: AppLogger;
}

export function createUsersRouter(deps: UsersRouterDependencies): Router {
  const router = Router();
  const usersService = new UsersService({
    refreshTokenStore: deps.refreshTokenStore,
    logger: deps.logger,
  });
  const controller = createUsersController(usersService, deps.env);
  const authenticate = createAuthenticateMiddleware(deps.env);

  // Static self-service routes MUST be registered before parameterized /:id routes
  router.get('/me', authenticate, controller.getMyProfile);
  router.patch(
    '/me/password',
    authenticate,
    validateRequest({ body: ChangeMyPasswordBodySchema }),
    controller.changeMyPassword,
  );

  // Admin user management routes
  router.get(
    '/',
    authenticate,
    requirePermission('users:read'),
    validateRequest({ query: ListUsersQuerySchema }),
    controller.listUsers,
  );
  router.get(
    '/:id',
    authenticate,
    requirePermission('users:read'),
    validateRequest({ params: UserIdParamSchema }),
    controller.getUserById,
  );
  router.patch(
    '/:id/approval',
    authenticate,
    requirePermission('users:approve'),
    validateRequest({ params: UserIdParamSchema, body: ApprovalBodySchema }),
    controller.approveOrRejectUser,
  );
  router.patch(
    '/:id',
    authenticate,
    requirePermission('users:update'),
    validateRequest({ params: UserIdParamSchema, body: UpdateUserBodySchema }),
    controller.updateUser,
  );
  router.delete(
    '/:id',
    authenticate,
    requirePermission('users:delete'),
    validateRequest({ params: UserIdParamSchema }),
    controller.softDeleteUser,
  );
  router.post(
    '/:id/roles',
    authenticate,
    requirePermission('users:roles:assign'),
    validateRequest({ params: UserIdParamSchema, body: AssignRolesBodySchema }),
    controller.assignRoles,
  );
  router.delete(
    '/:id/roles/:roleId',
    authenticate,
    requirePermission('users:roles:assign'),
    validateRequest({ params: UserRoleParamSchema }),
    controller.revokeRole,
  );

  return router;
}
