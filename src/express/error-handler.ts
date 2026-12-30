import type { ErrorRequestHandler, RequestHandler } from "express";
import jwt from "jsonwebtoken";
import { ZodError } from "zod";
import { AppError, ErrorCode } from "../core/errors/app-error.js";
import { noopLogger, type AuthLogger } from "../core/logger/logger.js";
import { getAuthContext, getRequestId } from "./context.js";
import { formatZodIssues } from "./validate.js";

interface MongoDuplicateKeyErrorLike {
    code: number;
    keyPattern?: Record<string, unknown>;
    keyValue?: Record<string, unknown>;
}

interface CastErrorLike extends Error {
    name: "CastError";
    path?: string;
}

function isMongoDuplicateKeyError(err: unknown): err is MongoDuplicateKeyErrorLike {
    return typeof err === "object" && err !== null && "code" in err && (err as { code?: unknown }).code === 11000;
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

function isCastErrorLike(err: unknown): err is CastErrorLike {
    return err instanceof Error && err.name === "CastError";
}

function isValidationErrorLike(err: unknown): boolean {
    return err instanceof Error && err.name === "ValidationError";
}

export const notFoundHandler: RequestHandler = (req, _res, next) => {
    next(new AppError(404, ErrorCode.NOT_FOUND, `Route not found: ${req.method} ${req.originalUrl || req.url}`));
};

interface NormalizedErrorResponse {
    statusCode: number;
    code: ErrorCode;
    message: string;
    details?: unknown;
}

function extractDuplicateKeyFields(err: {
    keyPattern?: Record<string, unknown>;
    keyValue?: Record<string, unknown>;
}): string[] {
    if (err.keyPattern) {
        return Object.keys(err.keyPattern);
    }
    if (err.keyValue) {
        return Object.keys(err.keyValue);
    }
    return [];
}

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

function mapDatabaseLikeError(err: unknown): NormalizedErrorResponse | null {
    if (isMongoDuplicateKeyError(err)) {
        const duplicateFields = extractDuplicateKeyFields(err);
        return {
            statusCode: 409,
            code: ErrorCode.CONFLICT,
            message: "Resource already exists",
            ...(duplicateFields.length > 0 ? { details: { fields: duplicateFields } } : {}),
        };
    }
    if (isCastErrorLike(err)) {
        const details = typeof err.path === "string" && err.path.length > 0 ? { field: err.path } : undefined;
        return { statusCode: 400, code: ErrorCode.INVALID_ID, message: "Invalid identifier format", details };
    }
    if (isValidationErrorLike(err)) {
        return { statusCode: 400, code: ErrorCode.VALIDATION_ERROR, message: "Data validation failed" };
    }
    return null;
}

function normalizeErrorResponse(err: unknown): NormalizedErrorResponse {
    return (
        mapKnownHttpOrJwtError(err) ??
        mapDatabaseLikeError(err) ?? {
            statusCode: 500,
            code: ErrorCode.INTERNAL_SERVER_ERROR,
            message: "Internal server error",
        }
    );
}

export function createErrorHandler(logger?: AuthLogger): ErrorRequestHandler {
    const errorLogger = (logger ?? noopLogger).child("error");

    return (err, req, res, next) => {
        if (res.headersSent) {
            next(err);
            return;
        }

        const { statusCode, code, message, details } = normalizeErrorResponse(err);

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
