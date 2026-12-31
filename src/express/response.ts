import type { Response } from "express";
import type { CoreUser } from "../core/ports/user.repository.js";
import type { PublicCoreUser } from "../core/services/users.service.js";
import { getRequestId } from "./context.js";

export interface PaginationMeta {
    page: number;
    limit: number;
    total: number;
    totalPages: number;
}

export interface ResponseMeta {
    requestId?: string;
    timestamp?: string;
    pagination?: PaginationMeta;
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

export interface SuccessResponseOptions {
    statusCode?: number;
    pagination?: PaginationMeta;
    meta?: Record<string, unknown>;
}

export interface ResponseSerializer {
    sendSuccess<T>(res: Response, data: T, options?: SuccessResponseOptions): void;
}

export type UserSerializer<TUser extends CoreUser = CoreUser> = (
    user: PublicCoreUser<TUser>,
) => Record<string, unknown>;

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

function resolveResponseRequestId(res: Response): string | undefined {
    if (res.req) {
        return getRequestId(res.req, res);
    }
    return typeof res.locals.requestId === "string" ? res.locals.requestId : undefined;
}

export const defaultResponseSerializer: ResponseSerializer = {
    sendSuccess<T>(res: Response, data: T, options?: SuccessResponseOptions): void {
        const statusCode = options?.statusCode ?? 200;
        const requestId = resolveResponseRequestId(res);

        const resolvedMeta: ResponseMeta = {
            ...(requestId !== undefined ? { requestId } : {}),
            timestamp: new Date().toISOString(),
            ...(options?.pagination
                ? {
                      ...options.pagination,
                      pagination: options.pagination,
                  }
                : {}),
            ...options?.meta,
        };

        const payload: SuccessEnvelope<T> = {
            success: true,
            data,
            meta: resolvedMeta,
        };

        res.status(statusCode).json(payload);
    },
};

export function sendSerializedSuccess<T>(
    res: Response,
    data: T,
    options?: SuccessResponseOptions,
    serializer: ResponseSerializer = defaultResponseSerializer,
): void {
    serializer.sendSuccess(res, data, options);
}

export function defaultSerializeUser<TUser extends CoreUser>(user: PublicCoreUser<TUser>): Record<string, unknown> {
    const { tokenVersion: _tokenVersion, ...rest } = user as PublicCoreUser<TUser> & {
        passwordHash?: unknown;
    };
    delete rest.passwordHash;
    return rest;
}
