import jwt, { type SignOptions } from 'jsonwebtoken';
import type { AppEnv } from '../../config/env.js';
import { AppError, ErrorCode } from '../errors/app-error.js';

export interface AccessTokenPayload {
  sub: string;
  userId: string;
  tv: number;
  type: 'access';
}

function isTokenExpiredError(error: unknown): boolean {
  return (
    error instanceof jwt.TokenExpiredError ||
    (error instanceof Error && error.name === 'TokenExpiredError')
  );
}

function isValidAccessTokenPayload(decoded: unknown): decoded is AccessTokenPayload {
  if (typeof decoded !== 'object' || decoded === null) {
    return false;
  }

  const candidate = decoded as Record<string, unknown>;
  return (
    candidate.type === 'access' &&
    typeof candidate.sub === 'string' &&
    candidate.sub.length > 0 &&
    typeof candidate.userId === 'string' &&
    candidate.userId.length > 0 &&
    typeof candidate.tv === 'number' &&
    Number.isInteger(candidate.tv) &&
    candidate.tv >= 0
  );
}

export function signAccessToken(
  payload: Omit<AccessTokenPayload, 'type'>,
  env: AppEnv,
): string {
  const tokenPayload: AccessTokenPayload = {
    sub: payload.sub,
    userId: payload.userId,
    tv: payload.tv,
    type: 'access',
  };

  return jwt.sign(tokenPayload, env.JWT_ACCESS_SECRET, {
    algorithm: 'HS256',
    expiresIn: env.JWT_ACCESS_EXPIRES_IN as SignOptions['expiresIn'],
  });
}

export function verifyAccessToken(token: string, env: AppEnv): AccessTokenPayload {
  let decoded: string | jwt.JwtPayload;
  try {
    decoded = jwt.verify(token, env.JWT_ACCESS_SECRET, {
      algorithms: ['HS256'],
    });
  } catch (error) {
    if (isTokenExpiredError(error)) {
      throw new AppError(401, ErrorCode.AUTH_TOKEN_EXPIRED, 'Access token has expired');
    }
    throw new AppError(401, ErrorCode.AUTH_TOKEN_INVALID, 'Invalid access token');
  }

  if (!isValidAccessTokenPayload(decoded)) {
    throw new AppError(401, ErrorCode.AUTH_TOKEN_INVALID, 'Invalid access token payload');
  }

  return {
    sub: decoded.sub,
    userId: decoded.userId,
    tv: decoded.tv,
    type: 'access',
  };
}
