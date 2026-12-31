import { Router, type RequestHandler, type Response } from "express";
import type { z } from "zod";
import type { RefreshTokenConfig } from "../core/config/types.js";
import { AppError, ErrorCode } from "../core/errors/app-error.js";
import type { CoreUser } from "../core/ports/user.repository.js";
import { getValidated } from "../express/context.js";
import { clearRefreshTokenCookie } from "../express/cookies.js";
import { defaultResponseSerializer, sendSerializedSuccess, type ResponseSerializer } from "../express/response.js";
import { validateRequest } from "../express/validate.js";
import {
    createPasswordResetConfirmBodySchema,
    createPasswordResetRequestBodySchema,
    type PasswordResetConfirmBody,
    type PasswordResetRequestBody,
} from "./schema.js";
import type { PasswordResetService } from "./service.js";

export interface PasswordResetRateLimiters {
    request?: RequestHandler;
    confirm?: RequestHandler;
}

export interface PasswordResetRouterDependencies<TUser extends CoreUser = CoreUser> {
    service: PasswordResetService<TUser>;
    passwordSchema?: z.ZodType<string>;
    userIdSchema?: z.ZodType<string>;
    serializer?: ResponseSerializer;
    refreshToken?: RefreshTokenConfig;
    onConfirmSuccess?: (res: Response) => void;
    rateLimiters?: PasswordResetRateLimiters;
}

function buildRouteHandlers(
    requireEnabled: RequestHandler,
    rateLimiter: RequestHandler | undefined,
    ...handlers: RequestHandler[]
): RequestHandler[] {
    return rateLimiter ? [requireEnabled, rateLimiter, ...handlers] : [requireEnabled, ...handlers];
}

export function createPasswordResetRouter<TUser extends CoreUser = CoreUser>(
    deps: PasswordResetRouterDependencies<TUser>,
): Router {
    const router = Router();
    const serializer = deps.serializer ?? defaultResponseSerializer;
    const requestBodySchema = createPasswordResetRequestBodySchema({
        userIdSchema: deps.userIdSchema,
    });
    const confirmBodySchema = createPasswordResetConfirmBodySchema(deps.passwordSchema);

    const requireEnabled: RequestHandler = (_req, _res, next) => {
        if (!deps.service.isEnabled()) {
            next(new AppError(403, ErrorCode.FEATURE_DISABLED, "Email password reset feature is disabled"));
            return;
        }
        next();
    };

    router.post(
        "/request",
        ...buildRouteHandlers(
            requireEnabled,
            deps.rateLimiters?.request,
            validateRequest({ body: requestBodySchema }),
            async (req, res, next) => {
                try {
                    const body = (getValidated<PasswordResetRequestBody>(req)?.body ??
                        req.body) as PasswordResetRequestBody;
                    const result = await deps.service.requestReset(body.userId);
                    sendSerializedSuccess(res, result, { statusCode: 200 }, serializer);
                } catch (error) {
                    next(error);
                }
            },
        ),
    );

    router.post(
        "/confirm",
        ...buildRouteHandlers(
            requireEnabled,
            deps.rateLimiters?.confirm,
            validateRequest({ body: confirmBodySchema }),
            async (req, res, next) => {
                try {
                    const body = (getValidated<PasswordResetConfirmBody>(req)?.body ??
                        req.body) as PasswordResetConfirmBody;
                    const result = await deps.service.confirmReset(body.token, body.newPassword);

                    if (deps.refreshToken?.transport === "cookie") {
                        clearRefreshTokenCookie(res, deps.refreshToken);
                    }
                    deps.onConfirmSuccess?.(res);

                    sendSerializedSuccess(res, result, { statusCode: 200 }, serializer);
                } catch (error) {
                    next(error);
                }
            },
        ),
    );

    return router;
}
