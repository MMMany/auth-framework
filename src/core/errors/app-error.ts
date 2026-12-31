export const ErrorCode = {
    // General & HTTP
    VALIDATION_ERROR: "VALIDATION_ERROR",
    INVALID_ID: "INVALID_ID",
    NOT_FOUND: "NOT_FOUND",
    CONFLICT: "CONFLICT",
    INTERNAL_SERVER_ERROR: "INTERNAL_SERVER_ERROR",
    FEATURE_DISABLED: "FEATURE_DISABLED",
    NOT_IMPLEMENTED: "NOT_IMPLEMENTED",

    // Auth & Session
    AUTH_UNAUTHORIZED: "AUTH_UNAUTHORIZED",
    AUTH_INVALID_CREDENTIALS: "AUTH_INVALID_CREDENTIALS",
    AUTH_ACCOUNT_NOT_ACTIVE: "AUTH_ACCOUNT_NOT_ACTIVE",
    AUTH_TOKEN_MISSING: "AUTH_TOKEN_MISSING",
    AUTH_TOKEN_INVALID: "AUTH_TOKEN_INVALID",
    AUTH_TOKEN_EXPIRED: "AUTH_TOKEN_EXPIRED",
    AUTH_TOKEN_REVOKED: "AUTH_TOKEN_REVOKED",
    AUTH_TOKEN_REUSE_DETECTED: "AUTH_TOKEN_REUSE_DETECTED",
    AUTH_USER_INACTIVE: "AUTH_USER_INACTIVE",
    AUTH_FORBIDDEN: "AUTH_FORBIDDEN",

    // Password management & mail
    PASSWORD_RESET_TOKEN_INVALID: "PASSWORD_RESET_TOKEN_INVALID",
    MAIL_DELIVERY_FAILED: "MAIL_DELIVERY_FAILED",

    // Users
    USER_NOT_FOUND: "USER_NOT_FOUND",
    USER_ALREADY_EXISTS: "USER_ALREADY_EXISTS",
    USER_INVALID_STATUS_TRANSITION: "USER_INVALID_STATUS_TRANSITION",
    USER_SELF_ACTION_FORBIDDEN: "USER_SELF_ACTION_FORBIDDEN",
    USER_SELF_ROLE_LOCKOUT: "USER_SELF_ROLE_LOCKOUT",

    // Roles
    ROLE_NOT_FOUND: "ROLE_NOT_FOUND",
    ROLE_SYSTEM_PROTECTED: "ROLE_SYSTEM_PROTECTED",
    ROLE_IN_USE: "ROLE_IN_USE",

    // Permissions
    PERMISSION_SNAPSHOT_NOT_FOUND: "PERMISSION_SNAPSHOT_NOT_FOUND",
    PERMISSION_INVALID_KEYS: "PERMISSION_INVALID_KEYS",
} as const;

export type ErrorCode = (typeof ErrorCode)[keyof typeof ErrorCode];

export interface NormalizedErrorResponse {
    statusCode: number;
    code: ErrorCode;
    message: string;
    details?: unknown;
}

export type ErrorMapper = (err: unknown) => NormalizedErrorResponse | null;

export class AppError extends Error {
    public readonly statusCode: number;
    public readonly code: ErrorCode;
    public readonly details?: unknown;
    public readonly isOperational = true;

    constructor(statusCode: number, code: ErrorCode, message: string, details?: unknown) {
        super(message);
        this.name = "AppError";
        this.statusCode = statusCode;
        this.code = code;
        this.details = details;
        Error.captureStackTrace(this, this.constructor);
    }
}
