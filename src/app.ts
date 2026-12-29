import cookieParser from 'cookie-parser';
import express, { type Express } from 'express';
import helmet from 'helmet';
import mongoose from 'mongoose';
import type { AppEnv } from './config/env.js';
import { createAuthRouter } from './modules/auth/auth.routes.js';
import { MongoRefreshTokenStore } from './modules/auth/mongo-refresh-token.store.js';
import type { RefreshTokenStore } from './modules/auth/refresh-token.store.js';
import { createPermissionsRouter } from './modules/permissions/permissions.routes.js';
import { createRolesRouter } from './modules/roles/roles.routes.js';
import { createUsersRouter } from './modules/users/users.routes.js';
import { createErrorHandler, notFoundHandler } from './shared/http/error-handler.js';
import { requestIdMiddleware } from './shared/http/request-id.js';
import { createRequestLoggerMiddleware } from './shared/http/request-logger.js';
import { sendSuccess } from './shared/http/response.js';
import { createLogger, type AppLogger } from './shared/logger/logger.js';
import { createMailProvider, type MailProvider } from './shared/mail/mail-provider.js';
import { mountSwagger } from './shared/openapi/registry.js';

export interface AppDependencies {
  env: AppEnv;
  logger?: AppLogger;
  refreshTokenStore?: RefreshTokenStore;
  mailProvider?: MailProvider;
}

type DatabaseStatus = 'disconnected' | 'connected' | 'connecting' | 'disconnecting';

function getDatabaseStatus(readyState: number): DatabaseStatus {
  switch (readyState) {
    case 1:
      return 'connected';
    case 2:
      return 'connecting';
    case 3:
      return 'disconnecting';
    default:
      return 'disconnected';
  }
}

export function createApp(deps: AppDependencies): Express {
  const { env } = deps;
  const logger =
    deps.logger ??
    createLogger({
      nodeEnv: env.NODE_ENV,
      logLevel: env.LOG_LEVEL,
    });
  const refreshTokenStore = deps.refreshTokenStore ?? new MongoRefreshTokenStore();
  const mailProvider = deps.mailProvider ?? createMailProvider(env, logger);

  const app = express();

  app.set('trust proxy', 1);
  app.use(helmet());
  app.use(requestIdMiddleware);
  app.use(createRequestLoggerMiddleware(logger));
  app.use(express.json({ limit: '1mb' }));
  app.use(cookieParser());

  app.get('/health', (_req, res) => {
    sendSuccess(res, {
      status: 'ok' as const,
      database: getDatabaseStatus(mongoose.connection.readyState),
      timestamp: new Date().toISOString(),
    });
  });

  app.use('/api/v1/auth', createAuthRouter({ env, refreshTokenStore, mailProvider, logger }));
  app.use('/api/v1/users', createUsersRouter({ env, refreshTokenStore, logger }));
  app.use('/api/v1/roles', createRolesRouter({ env, logger }));
  app.use('/api/v1/permissions', createPermissionsRouter({ env, logger }));

  mountSwagger(app, env);

  app.use(notFoundHandler);
  app.use(createErrorHandler(logger, env));

  return app;
}
