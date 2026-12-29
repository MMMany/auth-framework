import { Router, type RequestHandler } from 'express';
import type { AppEnv } from '../../config/env.js';
import { AppError, ErrorCode } from '../../shared/errors/app-error.js';
import { validateRequest } from '../../shared/http/validate.js';
import type { AppLogger } from '../../shared/logger/logger.js';
import { createMailProvider, type MailProvider } from '../../shared/mail/mail-provider.js';
import { createAuthController } from './auth.controller.js';
import { createAuthenticateMiddleware } from './auth.middleware.js';
import {
  LoginBodySchema,
  LogoutBodySchema,
  PasswordResetConfirmBodySchema,
  PasswordResetRequestBodySchema,
  RefreshBodySchema,
  SignupBodySchema,
} from './auth.schema.js';
import { AuthService } from './auth.service.js';
import { PasswordResetService } from './password-reset.service.js';
import type { RefreshTokenStore } from './refresh-token.store.js';

export interface AuthRouterDependencies {
  env: AppEnv;
  refreshTokenStore: RefreshTokenStore;
  mailProvider?: MailProvider;
  logger: AppLogger;
}

export function createAuthRouter(deps: AuthRouterDependencies): Router {
  const router = Router();
  const mailProvider = deps.mailProvider ?? createMailProvider(deps.env, deps.logger);
  const authService = new AuthService({
    env: deps.env,
    refreshTokenStore: deps.refreshTokenStore,
    logger: deps.logger,
  });
  const passwordResetService = new PasswordResetService({
    env: deps.env,
    mailProvider,
    refreshTokenStore: deps.refreshTokenStore,
    logger: deps.logger,
  });
  const controller = createAuthController(authService, passwordResetService, deps.env);
  const authenticate = createAuthenticateMiddleware(deps.env);
  const requirePasswordResetEnabled: RequestHandler = (_req, _res, next) => {
    if (!deps.env.ENABLE_EMAIL_PASSWORD_RESET) {
      next(
        new AppError(
          403,
          ErrorCode.FEATURE_DISABLED,
          'Email password reset feature is disabled',
        ),
      );
      return;
    }
    next();
  };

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
  router.post(
    '/password-reset/request',
    requirePasswordResetEnabled,
    validateRequest({ body: PasswordResetRequestBodySchema }),
    controller.requestPasswordReset,
  );
  router.post(
    '/password-reset/confirm',
    requirePasswordResetEnabled,
    validateRequest({ body: PasswordResetConfirmBodySchema }),
    controller.confirmPasswordReset,
  );

  return router;
}
