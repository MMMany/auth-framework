import type { RequestHandler } from "express";
import type { JwtConfig } from "../core/config/types.js";
import { AppError, ErrorCode } from "../core/errors/app-error.js";
import type { CoreUser } from "../core/ports/user.repository.js";
import type { RbacEngine } from "../core/rbac/rbac.engine.js";
import { verifyAccessToken } from "../core/security/jwt.js";
import { getAuthContext, setAuthContext } from "./context.js";

export interface AuthenticateMiddlewareDependencies<
    TUser extends CoreUser = CoreUser,
    TPermission extends string = string,
> {
    jwt: JwtConfig;
    users: { findById(id: string): Promise<TUser | null> };
    rbac: RbacEngine<TUser, TPermission>;
}

function extractBearerToken(authorizationHeader: string | undefined): string {
    if (!authorizationHeader || authorizationHeader.trim() === "") {
        throw new AppError(401, ErrorCode.AUTH_UNAUTHORIZED, "Authorization header is required");
    }

    const parts = authorizationHeader.trim().split(/\s+/);
    if (parts.length !== 2 || parts[0].toLowerCase() !== "bearer" || parts[1].length === 0) {
        throw new AppError(401, ErrorCode.AUTH_TOKEN_INVALID, "Invalid authorization header format");
    }

    return parts[1];
}

export function createAuthenticateMiddleware<TUser extends CoreUser = CoreUser, TPermission extends string = string>(
    deps: AuthenticateMiddlewareDependencies<TUser, TPermission>,
): RequestHandler {
    return async (req, _res, next) => {
        try {
            const token = extractBearerToken(req.headers.authorization);
            const payload = verifyAccessToken(token, deps.jwt);

            if (!payload.sub || payload.sub.trim().length === 0) {
                throw new AppError(401, ErrorCode.AUTH_TOKEN_INVALID, "Invalid access token subject");
            }

            const user = await deps.users.findById(payload.sub);
            if (!user || user.deletedAt !== null || user.status !== "ACTIVE") {
                throw new AppError(401, ErrorCode.AUTH_USER_INACTIVE, "User account is inactive");
            }

            if (user.tokenVersion !== payload.tv) {
                throw new AppError(401, ErrorCode.AUTH_TOKEN_REVOKED, "Access token has been revoked");
            }

            const authContext = await deps.rbac.resolveUserAuthContext(user);
            setAuthContext(req, authContext);
            next();
        } catch (error) {
            next(error);
        }
    };
}

export function createRequirePermission<TPermission extends string = string>(
    permissionKey: TPermission,
): RequestHandler {
    return (req, _res, next) => {
        const auth = getAuthContext<CoreUser, TPermission>(req);
        if (!auth) {
            next(new AppError(401, ErrorCode.AUTH_UNAUTHORIZED, "Authentication required"));
            return;
        }

        if (!auth.permissions.has(permissionKey)) {
            next(
                new AppError(403, ErrorCode.AUTH_FORBIDDEN, "Insufficient permissions", {
                    required: permissionKey,
                }),
            );
            return;
        }

        next();
    };
}

export function createRequireAnyPermission<TPermission extends string = string>(
    permissionKeys: readonly TPermission[],
): RequestHandler {
    return (req, _res, next) => {
        const auth = getAuthContext<CoreUser, TPermission>(req);
        if (!auth) {
            next(new AppError(401, ErrorCode.AUTH_UNAUTHORIZED, "Authentication required"));
            return;
        }

        const allowed = permissionKeys.length > 0 && permissionKeys.some((key) => auth.permissions.has(key));
        if (!allowed) {
            next(
                new AppError(403, ErrorCode.AUTH_FORBIDDEN, "Insufficient permissions", {
                    requiredAny: [...permissionKeys],
                }),
            );
            return;
        }

        next();
    };
}
