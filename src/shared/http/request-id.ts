import crypto from 'node:crypto';
import type { RequestHandler } from 'express';
import './request-context.js';

const MAX_REQUEST_ID_LENGTH = 128;

function resolveRequestId(rawHeader: string | string[] | undefined): string {
  const candidate = Array.isArray(rawHeader) ? rawHeader[0] : rawHeader;
  if (typeof candidate === 'string') {
    const trimmed = candidate.trim();
    if (
      trimmed.length > 0 &&
      trimmed.length <= MAX_REQUEST_ID_LENGTH &&
      !/[\r\n\0]/.test(trimmed)
    ) {
      return trimmed;
    }
  }
  return crypto.randomUUID();
}

export const requestIdMiddleware: RequestHandler = (req, res, next) => {
  const id = resolveRequestId(req.headers['x-request-id']);
  req.requestId = id;
  res.locals.requestId = id;
  res.setHeader('x-request-id', id);
  next();
};
