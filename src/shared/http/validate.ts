import type { RequestHandler } from 'express';
import type { ZodError, ZodType } from 'zod';
import { AppError, ErrorCode } from '../errors/app-error.js';
import type { ValidatedRequestData } from './request-context.js';

export interface RequestValidationSchemas {
  body?: ZodType;
  query?: ZodType;
  params?: ZodType;
}

export interface ValidationIssueDetail {
  source?: 'body' | 'query' | 'params';
  path: string;
  message: string;
  code: string;
}

export function formatZodIssues(
  error: ZodError,
  source?: 'body' | 'query' | 'params',
): ValidationIssueDetail[] {
  return error.issues.map((issue) => ({
    ...(source ? { source } : {}),
    path: issue.path.map(String).join('.'),
    message: issue.message,
    code: issue.code,
  }));
}

export function validateRequest(schemas: RequestValidationSchemas): RequestHandler {
  return (req, _res, next) => {
    const validated: ValidatedRequestData = { ...(req.validated ?? {}) };
    const issues: ValidationIssueDetail[] = [];

    if (schemas.params) {
      const parsed = schemas.params.safeParse(req.params);
      if (parsed.success) {
        validated.params = parsed.data;
      } else {
        issues.push(...formatZodIssues(parsed.error, 'params'));
      }
    }

    if (schemas.query) {
      const parsed = schemas.query.safeParse(req.query);
      if (parsed.success) {
        validated.query = parsed.data;
      } else {
        issues.push(...formatZodIssues(parsed.error, 'query'));
      }
    }

    if (schemas.body) {
      const parsed = schemas.body.safeParse(req.body);
      if (parsed.success) {
        validated.body = parsed.data;
        req.body = parsed.data;
      } else {
        issues.push(...formatZodIssues(parsed.error, 'body'));
      }
    }

    if (issues.length > 0) {
      next(new AppError(400, ErrorCode.VALIDATION_ERROR, 'Request validation failed', issues));
      return;
    }

    req.validated = validated;
    next();
  };
}
