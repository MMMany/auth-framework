import type { ErrorRequestHandler, RequestHandler } from "express";
import jwt from "jsonwebtoken";
import { ZodError } from "zod";
import { AppError, ErrorCode, type ErrorMapper, type NormalizedErrorResponse } from "../core/errors/app-error.js";
import { noopLogger, type AuthLogger } from "../core/logger/logger.js";
import { getAuthContext, getRequestId } from "./context.js";
import { formatZodIssues } from "./validate.js";

export interface ErrorHandlerOptions {
    logger?: AuthLogger;
    errorMappers?: readonly ErrorMapper[];
}

function isMalformedJsonError(err: unknown): boolean {
    return (
        err instanceof SyntaxError && "status" in err && (err as { status?: unknown }).status === 400 && "body" in err
    );
}

function isPayloadTooLargeError(err: unknown): boolean {
    if (typeof err !== "object" || err === null) {
        return false;
    }
    const candidate = err as { type?: unknown; status?: unknown; statusCode?: unknown };
    return candidate.type === "entity.too.large" || candidate.status === 413 || candidate.statusCode === 413;
}

function isTokenExpiredError(err: unknown): boolean {
    return err instanceof jwt.TokenExpiredError || (err instanceof Error && err.name === "TokenExpiredError");
}

function isJsonWebTokenError(err: unknown): boolean {
    return (
        err instanceof jwt.JsonWebTokenError ||
        err instanceof jwt.NotBeforeError ||
        (err instanceof Error && (err.name === "JsonWebTokenError" || err.name === "NotBeforeError"))
    );
}

export const notFoundHandler: RequestHandler = (req, _res, next) => {
    next(new AppError(404, ErrorCode.NOT_FOUND, `Route not found: ${req.method} ${req.originalUrl || req.url}`));
};

function mapKnownHttpOrJwtError(err: unknown): NormalizedErrorResponse | null {
    if (err instanceof AppError) {
        return { statusCode: err.statusCode, code: err.code, message: err.message, details: err.details };
    }
    if (err instanceof ZodError) {
        return {
            statusCode: 400,
            code: ErrorCode.VALIDATION_ERROR,
            message: "Request validation failed",
            details: formatZodIssues(err),
        };
    }
    if (isPayloadTooLargeError(err)) {
        return { statusCode: 413, code: ErrorCode.VALIDATION_ERROR, message: "Request payload too large" };
    }
    if (isMalformedJsonError(err)) {
        return { statusCode: 400, code: ErrorCode.VALIDATION_ERROR, message: "Malformed JSON request body" };
    }
    if (isTokenExpiredError(err)) {
        return { statusCode: 401, code: ErrorCode.AUTH_TOKEN_EXPIRED, message: "Access token has expired" };
    }
    if (isJsonWebTokenError(err)) {
        return { statusCode: 401, code: ErrorCode.AUTH_TOKEN_INVALID, message: "Invalid access token" };
    }
    return null;
}

function mapCustomError(err: unknown, errorMappers: readonly ErrorMapper[]): NormalizedErrorResponse | null {
    for (const mapper of errorMappers) {
        const mapped = mapper(err);
        if (mapped !== null) {
            return mapped;
        }
    }
    return null;
}

function normalizeErrorResponse(err: unknown, errorMappers: readonly ErrorMapper[]): NormalizedErrorResponse {
    return (
        mapKnownHttpOrJwtError(err) ??
        mapCustomError(err, errorMappers) ?? {
            statusCode: 500,
            code: ErrorCode.INTERNAL_SERVER_ERROR,
            message: "Internal server error",
        }
    );
}

function isAuthLogger(value: AuthLogger | ErrorHandlerOptions | undefined): value is AuthLogger {
    return typeof value === "object" && value !== null && "child" in value && typeof value.child === "function";
}

function resolveErrorHandlerOptions(options?: AuthLogger | ErrorHandlerOptions): {
    logger: AuthLogger;
    errorMappers: readonly ErrorMapper[];
} {
    if (isAuthLogger(options)) {
        return { logger: options, errorMappers: [] };
    }
    return {
        logger: options?.logger ?? noopLogger,
        errorMappers: options?.errorMappers ?? [],
    };
}

export function createErrorHandler(options?: AuthLogger | ErrorHandlerOptions): ErrorRequestHandler {
    const resolved = resolveErrorHandlerOptions(options);
    const errorLogger = resolved.logger.child("error");
    const errorMappers = resolved.errorMappers;

    return (err, req, res, next) => {
        if (res.headersSent) {
            next(err);
            return;
        }

        const { statusCode, code, message, details } = normalizeErrorResponse(err, errorMappers);

        const requestId = getRequestId(req, res);
        const auth = getAuthContext(req);

        const logMeta: Record<string, unknown> = {
            requestId,
            method: req.method,
            path: req.originalUrl || req.url,
            statusCode,
            code,
        };
        if (auth?.userId) {
            logMeta.userId = auth.userId;
        }

        if (statusCode >= 500) {
            errorLogger.error("Unhandled error", {
                ...logMeta,
                error: err instanceof Error ? { name: err.name, message: err.message, stack: err.stack } : err,
            });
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
                timestamp: new Date().toISOString(),
            },
        });
    };
}
