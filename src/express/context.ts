import { randomUUID } from "node:crypto";
import type { Request, RequestHandler, Response } from "express";
import { AppError, ErrorCode } from "../core/errors/app-error.js";
import type { CoreUser } from "../core/ports/user.repository.js";
import type { AuthUserContext } from "../core/rbac/rbac.engine.js";

const MAX_REQUEST_ID_LENGTH = 128;

export interface ValidatedRequestData<TBody = unknown, TQuery = unknown, TParams = unknown> {
    body?: TBody;
    query?: TQuery;
    params?: TParams;
}

const authContextStore = new WeakMap<Request, AuthUserContext<CoreUser, string>>();
const validatedDataStore = new WeakMap<Request, ValidatedRequestData>();
const requestIdStore = new WeakMap<Request, string>();

export function setAuthContext<TUser extends CoreUser = CoreUser, TPermission extends string = string>(
    req: Request,
    context: AuthUserContext<TUser, TPermission>,
): void {
    authContextStore.set(req, context as AuthUserContext<CoreUser, string>);
}

export function getAuthContext<TUser extends CoreUser = CoreUser, TPermission extends string = string>(
    req: Request,
): AuthUserContext<TUser, TPermission> | undefined {
    return authContextStore.get(req) as AuthUserContext<TUser, TPermission> | undefined;
}

export function requireAuthContext<TUser extends CoreUser = CoreUser, TPermission extends string = string>(
    req: Request,
): AuthUserContext<TUser, TPermission> {
    const ctx = getAuthContext<TUser, TPermission>(req);
    if (!ctx) {
        throw new AppError(401, ErrorCode.AUTH_UNAUTHORIZED, "Authentication required");
    }
    return ctx;
}

export function setValidated(req: Request, data: ValidatedRequestData): void {
    validatedDataStore.set(req, data);
}

export function getValidated<TBody = unknown, TQuery = unknown, TParams = unknown>(
    req: Request,
): ValidatedRequestData<TBody, TQuery, TParams> | undefined {
    return validatedDataStore.get(req) as ValidatedRequestData<TBody, TQuery, TParams> | undefined;
}

export function setRequestId(req: Request, requestId: string, res?: Response): void {
    requestIdStore.set(req, requestId);
    if (res) {
        res.locals.requestId = requestId;
    }
}

export function getRequestId(req: Request, res?: Response): string | undefined {
    const stored = requestIdStore.get(req);
    if (stored !== undefined) {
        return stored;
    }
    if (res && typeof res.locals.requestId === "string") {
        return res.locals.requestId;
    }
    return undefined;
}

function resolveRequestId(rawHeader: string | string[] | undefined): string {
    const candidate = Array.isArray(rawHeader) ? rawHeader[0] : rawHeader;
    if (typeof candidate === "string") {
        const trimmed = candidate.trim();
        if (trimmed.length > 0 && trimmed.length <= MAX_REQUEST_ID_LENGTH && !/[\r\n\0]/.test(trimmed)) {
            return trimmed;
        }
    }
    return randomUUID();
}

export const requestIdMiddleware: RequestHandler = (req, res, next) => {
    const id = resolveRequestId(req.headers["x-request-id"]);
    setRequestId(req, id, res);
    res.setHeader("x-request-id", id);
    next();
};
