import type { ErrorRequestHandler, RequestHandler } from 'express';
import jwt from 'jsonwebtoken';
import mongoose from 'mongoose';
import { ZodError } from 'zod';
import type { AppEnv } from '../../config/env.js';
import { AppError, ErrorCode } from '../errors/app-error.js';
import type { AppLogger } from '../logger/logger.js';
import { formatZodIssues } from './validate.js';
import './request-context.js';

interface MongoDuplicateKeyErrorLike {
  code: number;
  keyPattern?: Record<string, unknown>;
  keyValue?: Record<string, unknown>;
}

function isMongoDuplicateKeyError(err: unknown): err is MongoDuplicateKeyErrorLike {
  return (
    typeof err === 'object' &&
    err !== null &&
    'code' in err &&
    (err as { code?: unknown }).code === 11000
  );
}

function isMalformedJsonError(err: unknown): boolean {
  return (
    err instanceof SyntaxError &&
    'status' in err &&
    (err as { status?: unknown }).status === 400 &&
    'body' in err
  );
}

function isPayloadTooLargeError(err: unknown): boolean {
  if (typeof err !== 'object' || err === null) {
    return false;
  }
  const candidate = err as { type?: unknown; status?: unknown; statusCode?: unknown };
  return (
    candidate.type === 'entity.too.large' ||
    candidate.status === 413 ||
    candidate.statusCode === 413
  );
}

function isTokenExpiredError(err: unknown): boolean {
  return (
    err instanceof jwt.TokenExpiredError ||
    (err instanceof Error && err.name === 'TokenExpiredError')
  );
}

function isJsonWebTokenError(err: unknown): boolean {
  return (
    err instanceof jwt.JsonWebTokenError ||
    err instanceof jwt.NotBeforeError ||
    (err instanceof Error &&
      (err.name === 'JsonWebTokenError' || err.name === 'NotBeforeError'))
  );
}

function isMongooseCastError(err: unknown): err is mongoose.Error.CastError {
  return err instanceof mongoose.Error.CastError || (err instanceof Error && err.name === 'CastError');
}

function isMongooseValidationError(err: unknown): err is mongoose.Error.ValidationError {
  return (
    err instanceof mongoose.Error.ValidationError ||
    (err instanceof Error && err.name === 'ValidationError')
  );
}

export const notFoundHandler: RequestHandler = (req, _res, next) => {
  next(
    new AppError(
      404,
      ErrorCode.NOT_FOUND,
      `Route not found: ${req.method} ${req.originalUrl || req.url}`,
    ),
  );
};

export function createErrorHandler(logger: AppLogger, _env: AppEnv): ErrorRequestHandler {
  const errorLogger = logger.child('error');

  return (err, req, res, next) => {
    if (res.headersSent) {
      next(err);
      return;
    }

    let statusCode = 500;
    let code: ErrorCode = ErrorCode.INTERNAL_SERVER_ERROR;
    let message = 'Internal server error';
    let details: unknown;

    if (err instanceof AppError) {
      statusCode = err.statusCode;
      code = err.code;
      message = err.message;
      details = err.details;
    } else if (err instanceof ZodError) {
      statusCode = 400;
      code = ErrorCode.VALIDATION_ERROR;
      message = 'Request validation failed';
      details = formatZodIssues(err);
    } else if (isPayloadTooLargeError(err)) {
      statusCode = 413;
      code = ErrorCode.VALIDATION_ERROR;
      message = 'Request payload too large';
    } else if (isMalformedJsonError(err)) {
      statusCode = 400;
      code = ErrorCode.VALIDATION_ERROR;
      message = 'Malformed JSON request body';
    } else if (isTokenExpiredError(err)) {
      statusCode = 401;
      code = ErrorCode.AUTH_TOKEN_EXPIRED;
      message = 'Access token has expired';
    } else if (isJsonWebTokenError(err)) {
      statusCode = 401;
      code = ErrorCode.AUTH_TOKEN_INVALID;
      message = 'Invalid access token';
    } else if (isMongoDuplicateKeyError(err)) {
      statusCode = 409;
      code = ErrorCode.CONFLICT;
      message = 'Resource already exists';
      const duplicateFields = err.keyPattern
        ? Object.keys(err.keyPattern)
        : err.keyValue
          ? Object.keys(err.keyValue)
          : [];
      if (duplicateFields.length > 0) {
        details = { fields: duplicateFields };
      }
    } else if (isMongooseCastError(err)) {
      statusCode = 400;
      code = ErrorCode.INVALID_ID;
      message = 'Invalid identifier format';
      if (err.path) {
        details = { field: err.path };
      }
    } else if (isMongooseValidationError(err)) {
      statusCode = 400;
      code = ErrorCode.VALIDATION_ERROR;
      message = 'Data validation failed';
    }

    const requestId =
      req.requestId ??
      (typeof res.locals.requestId === 'string' ? res.locals.requestId : undefined);

    const logMeta: Record<string, unknown> = {
      requestId,
      method: req.method,
      path: req.originalUrl || req.url,
      statusCode,
      code,
    };
    if (req.auth?.userId) {
      logMeta.userId = req.auth.userId;
    }

    if (statusCode >= 500) {
      errorLogger.error('Unhandled error', logMeta, err);
    } else {
      errorLogger.warn(message, logMeta);
    }

    res.status(statusCode).json({
      success: false,
      error: {
        code,
        message,
        ...(details !== undefined ? { details } : {}),
      },
      meta: {
        ...(requestId !== undefined ? { requestId } : {}),
      },
    });
  };
}
