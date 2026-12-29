import type { Response } from 'express';

export interface PaginationMeta {
  page: number;
  limit: number;
  total: number;
  totalPages: number;
}

export interface ResponseMeta {
  requestId?: string;
  page?: number;
  limit?: number;
  total?: number;
  totalPages?: number;
  [key: string]: unknown;
}

export interface SuccessEnvelope<T> {
  success: true;
  data: T;
  meta: ResponseMeta;
}

export function buildPaginationMeta(page: number, limit: number, total: number): PaginationMeta {
  const safeLimit = Math.max(1, limit);
  const totalPages = total === 0 ? 0 : Math.ceil(total / safeLimit);
  return {
    page,
    limit: safeLimit,
    total,
    totalPages,
  };
}

export function sendSuccess<T>(
  res: Response,
  data: T,
  statusCode = 200,
  meta?: ResponseMeta,
): Response {
  const requestId = typeof res.locals.requestId === 'string' ? res.locals.requestId : undefined;
  const resolvedMeta: ResponseMeta = {
    ...(requestId !== undefined ? { requestId } : {}),
    ...meta,
  };

  const payload: SuccessEnvelope<T> = {
    success: true,
    data,
    meta: resolvedMeta,
  };

  return res.status(statusCode).json(payload);
}
