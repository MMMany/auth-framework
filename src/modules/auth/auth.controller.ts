import type { CookieOptions, Request, RequestHandler, Response } from 'express';
import type { AppEnv } from '../../config/env.js';
import { AppError, ErrorCode } from '../../shared/errors/app-error.js';
import { sendSuccess } from '../../shared/http/response.js';
import type {
  LoginBody,
  PasswordResetConfirmBody,
  PasswordResetRequestBody,
  RefreshBody,
  SignupBody,
} from './auth.schema.js';
import type { AuthService, AuthSessionResult, SessionMetadata } from './auth.service.js';
import type { PasswordResetService } from './password-reset.service.js';

const MS_PER_DAY = 24 * 60 * 60 * 1000;
export const REFRESH_TOKEN_COOKIE_PATH = '/api/v1/auth';

function getBaseCookieOptions(env: AppEnv): CookieOptions {
  return {
    httpOnly: true,
    secure: env.COOKIE_SECURE,
    sameSite: env.COOKIE_SAME_SITE,
    path: REFRESH_TOKEN_COOKIE_PATH,
  };
}

export function setRefreshTokenCookie(res: Response, token: string, env: AppEnv): void {
  res.cookie(env.REFRESH_TOKEN_COOKIE_NAME, token, {
    ...getBaseCookieOptions(env),
    maxAge: env.REFRESH_TOKEN_TTL_DAYS * MS_PER_DAY,
  });
}

export function clearRefreshTokenCookie(res: Response, env: AppEnv): void {
  res.clearCookie(env.REFRESH_TOKEN_COOKIE_NAME, getBaseCookieOptions(env));
}

export function readRefreshTokenFromRequest(req: Request, env: AppEnv): string | undefined {
  if (env.REFRESH_TOKEN_TRANSPORT === 'cookie') {
    const cookies = req.cookies as Record<string, unknown> | undefined;
    const raw = cookies?.[env.REFRESH_TOKEN_COOKIE_NAME];
    return typeof raw === 'string' && raw.length > 0 ? raw : undefined;
  }

  const body = req.body as RefreshBody | undefined;
  const raw = body?.refreshToken;
  return typeof raw === 'string' && raw.length > 0 ? raw : undefined;
}

function formatSessionResponse(
  result: AuthSessionResult,
  res: Response,
  env: AppEnv,
): { accessToken: string; refreshToken?: string; user: AuthSessionResult['user'] } {
  if (env.REFRESH_TOKEN_TRANSPORT === 'cookie') {
    setRefreshTokenCookie(res, result.refreshToken, env);
    return {
      accessToken: result.accessToken,
      user: result.user,
    };
  }

  return {
    accessToken: result.accessToken,
    refreshToken: result.refreshToken,
    user: result.user,
  };
}

function extractSessionMetadata(req: Request): SessionMetadata {
  const userAgent = req.get('user-agent');
  return {
    userAgent: userAgent && userAgent.length > 0 ? userAgent : null,
    ip: req.ip ?? null,
  };
}

export interface AuthController {
  signup: RequestHandler;
  login: RequestHandler;
  refresh: RequestHandler;
  logout: RequestHandler;
  logoutAll: RequestHandler;
  requestPasswordReset: RequestHandler;
  confirmPasswordReset: RequestHandler;
}

export function createAuthController(
  authService: AuthService,
  passwordResetService: PasswordResetService,
  env: AppEnv,
): AuthController {
  return {
    signup: async (req, res, next) => {
      try {
        const body = req.body as SignupBody;
        const user = await authService.signup(body);
        sendSuccess(res, user, 201);
      } catch (error) {
        next(error);
      }
    },

    login: async (req, res, next) => {
      try {
        const body = req.body as LoginBody;
        const result = await authService.login(body, extractSessionMetadata(req));
        sendSuccess(res, formatSessionResponse(result, res, env), 200);
      } catch (error) {
        next(error);
      }
    },

    refresh: async (req, res, next) => {
      try {
        const rawRefreshToken = readRefreshTokenFromRequest(req, env);
        if (!rawRefreshToken) {
          throw new AppError(401, ErrorCode.AUTH_TOKEN_MISSING, 'Refresh token is required');
        }
        const result = await authService.refresh(rawRefreshToken, extractSessionMetadata(req));
        sendSuccess(res, formatSessionResponse(result, res, env), 200);
      } catch (error) {
        if (
          env.REFRESH_TOKEN_TRANSPORT === 'cookie' &&
          error instanceof AppError &&
          error.statusCode === 401 &&
          error.code !== ErrorCode.AUTH_TOKEN_MISSING
        ) {
          clearRefreshTokenCookie(res, env);
        }
        next(error);
      }
    },

    logout: async (req, res, next) => {
      try {
        const rawRefreshToken = readRefreshTokenFromRequest(req, env);
        await authService.logout(rawRefreshToken);

        if (env.REFRESH_TOKEN_TRANSPORT === 'cookie') {
          clearRefreshTokenCookie(res, env);
        }

        sendSuccess(res, { loggedOut: true as const }, 200);
      } catch (error) {
        next(error);
      }
    },

    logoutAll: async (req, res, next) => {
      try {
        if (!req.auth) {
          throw new AppError(401, ErrorCode.AUTH_UNAUTHORIZED, 'Authentication required');
        }

        await authService.logoutAll(req.auth.id);

        if (env.REFRESH_TOKEN_TRANSPORT === 'cookie') {
          clearRefreshTokenCookie(res, env);
        }

        sendSuccess(res, { loggedOutAll: true as const }, 200);
      } catch (error) {
        next(error);
      }
    },

    requestPasswordReset: async (req, res, next) => {
      try {
        const body = req.body as PasswordResetRequestBody;
        const result = await passwordResetService.requestReset(body.userId);
        sendSuccess(res, result, 200);
      } catch (error) {
        next(error);
      }
    },

    confirmPasswordReset: async (req, res, next) => {
      try {
        const body = req.body as PasswordResetConfirmBody;
        const result = await passwordResetService.confirmReset(body.token, body.newPassword);

        if (env.REFRESH_TOKEN_TRANSPORT === 'cookie') {
          clearRefreshTokenCookie(res, env);
        }

        sendSuccess(res, result, 200);
      } catch (error) {
        next(error);
      }
    },
  };
}
