import type { RequestHandler } from 'express';
import mongoose from 'mongoose';
import type { AppEnv } from '../../config/env.js';
import { AppError, ErrorCode } from '../../shared/errors/app-error.js';
import '../../shared/http/request-context.js';
import { verifyAccessToken } from '../../shared/security/jwt.js';
import { UserModel } from '../users/user.model.js';
import { resolveUserAuthContext } from './rbac.engine.js';

function extractBearerToken(authorizationHeader: string | undefined): string {
  if (!authorizationHeader || authorizationHeader.trim() === '') {
    throw new AppError(401, ErrorCode.AUTH_UNAUTHORIZED, 'Authorization header is required');
  }

  const parts = authorizationHeader.trim().split(/\s+/);
  if (parts.length !== 2 || parts[0].toLowerCase() !== 'bearer' || parts[1].length === 0) {
    throw new AppError(401, ErrorCode.AUTH_TOKEN_INVALID, 'Invalid authorization header format');
  }

  return parts[1];
}

export function createAuthenticateMiddleware(env: AppEnv): RequestHandler {
  return async (req, _res, next) => {
    try {
      const token = extractBearerToken(req.headers.authorization);
      const payload = verifyAccessToken(token, env);

      if (!mongoose.isValidObjectId(payload.sub)) {
        throw new AppError(401, ErrorCode.AUTH_TOKEN_INVALID, 'Invalid access token subject');
      }

      const user = await UserModel.findById(payload.sub).lean();
      if (!user || user.deletedAt !== null || user.status !== 'ACTIVE') {
        throw new AppError(401, ErrorCode.AUTH_USER_INACTIVE, 'User account is inactive');
      }

      if (user.tokenVersion !== payload.tv) {
        throw new AppError(401, ErrorCode.AUTH_TOKEN_REVOKED, 'Access token has been revoked');
      }

      req.auth = await resolveUserAuthContext(user);
      next();
    } catch (error) {
      next(error);
    }
  };
}

export function requirePermission(permissionKey: string): RequestHandler {
  return (req, _res, next) => {
    if (!req.auth) {
      next(new AppError(401, ErrorCode.AUTH_UNAUTHORIZED, 'Authentication required'));
      return;
    }

    if (!req.auth.permissions.has(permissionKey)) {
      next(
        new AppError(403, ErrorCode.AUTH_FORBIDDEN, 'Insufficient permissions', {
          required: permissionKey,
        }),
      );
      return;
    }

    next();
  };
}
