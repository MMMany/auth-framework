import { Router } from 'express';
import type { AppEnv } from '../../config/env.js';
import { validateRequest } from '../../shared/http/validate.js';
import type { AppLogger } from '../../shared/logger/logger.js';
import { createAuthenticateMiddleware } from '../auth/auth.middleware.js';
import type { RefreshTokenStore } from '../auth/refresh-token.store.js';
import { createUsersController } from './users.controller.js';
import { ChangeMyPasswordBodySchema } from './users.schema.js';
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

  router.get('/me', authenticate, controller.getMyProfile);
  router.patch(
    '/me/password',
    authenticate,
    validateRequest({ body: ChangeMyPasswordBodySchema }),
    controller.changeMyPassword,
  );

  return router;
}
