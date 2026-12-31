import mongoose from "mongoose";
import { ErrorCode, type ErrorMapper, type NormalizedErrorResponse } from "../core/errors/app-error.js";

interface MongoDuplicateKeyErrorLike {
    code: number;
    keyPattern?: Record<string, unknown>;
    keyValue?: Record<string, unknown>;
}

interface CastErrorLike extends Error {
    name: "CastError";
    path?: string;
}

function isMongoDuplicateKeyErrorLike(err: unknown): err is MongoDuplicateKeyErrorLike {
    return typeof err === "object" && err !== null && "code" in err && (err as { code?: unknown }).code === 11000;
}

function extractDuplicateKeyFields(err: MongoDuplicateKeyErrorLike): string[] {
    if (err.keyPattern && typeof err.keyPattern === "object") {
        return Object.keys(err.keyPattern);
    }
    if (err.keyValue && typeof err.keyValue === "object") {
        return Object.keys(err.keyValue);
    }
    return [];
}

function isCastErrorLike(err: unknown): err is CastErrorLike {
    return err instanceof mongoose.Error.CastError || (err instanceof Error && err.name === "CastError");
}

function isValidationErrorLike(err: unknown): boolean {
    return err instanceof mongoose.Error.ValidationError || (err instanceof Error && err.name === "ValidationError");
}

function mapMongooseError(err: unknown): NormalizedErrorResponse | null {
    if (isMongoDuplicateKeyErrorLike(err)) {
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
        return {
            statusCode: 400,
            code: ErrorCode.INVALID_ID,
            message: "Invalid identifier format",
            ...(details !== undefined ? { details } : {}),
        };
    }

    if (isValidationErrorLike(err)) {
        return {
            statusCode: 400,
            code: ErrorCode.VALIDATION_ERROR,
            message: "Data validation failed",
        };
    }

    return null;
}

export function createMongooseErrorMapper(): ErrorMapper {
    return mapMongooseError;
}
