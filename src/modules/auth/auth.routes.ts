import { Router } from 'express';
import type { AppEnv } from '../../config/env.js';
import { validateRequest } from '../../shared/http/validate.js';
import type { AppLogger } from '../../shared/logger/logger.js';
import { createAuthController } from './auth.controller.js';
import { createAuthenticateMiddleware } from './auth.middleware.js';
import {
  LoginBodySchema,
  LogoutBodySchema,
  RefreshBodySchema,
  SignupBodySchema,
} from './auth.schema.js';
import { AuthService } from './auth.service.js';
import type { RefreshTokenStore } from './refresh-token.store.js';

export interface AuthRouterDependencies {
  env: AppEnv;
  refreshTokenStore: RefreshTokenStore;
  logger: AppLogger;
}

export function createAuthRouter(deps: AuthRouterDependencies): Router {
  const router = Router();
  const authService = new AuthService({
    env: deps.env,
    refreshTokenStore: deps.refreshTokenStore,
    logger: deps.logger,
  });
  const controller = createAuthController(authService, deps.env);
  const authenticate = createAuthenticateMiddleware(deps.env);

  router.post('/signup', validateRequest({ body: SignupBodySchema }), controller.signup);
  router.post('/login', validateRequest({ body: LoginBodySchema }), controller.login);
  router.post(
    '/refresh',
    validateRequest({ body: RefreshBodySchema.optional() }),
    controller.refresh,
  );
  router.post(
    '/logout',
    validateRequest({ body: LogoutBodySchema.optional() }),
    controller.logout,
  );
  router.post('/logout-all', authenticate, controller.logoutAll);

  return router;
}
