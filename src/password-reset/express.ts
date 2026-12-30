import { Router, type RequestHandler, type Response } from "express";
import type { z } from "zod";
import { AppError, ErrorCode } from "../core/errors/app-error.js";
import type { CoreUser } from "../core/ports/user.repository.js";
import { createPasswordResetConfirmBodySchema, createPasswordResetRequestBodySchema } from "./schema.js";
import type { PasswordResetService } from "./service.js";

export type PasswordResetSuccessSerializer = (res: Response, data: unknown, statusCode?: number) => void;

export interface PasswordResetRouterDependencies<TUser extends CoreUser = CoreUser> {
    service: PasswordResetService<TUser>;
    passwordSchema?: z.ZodType<string>;
    userIdSchema?: z.ZodType<string>;
    serializeSuccess?: PasswordResetSuccessSerializer;
    onConfirmSuccess?: (res: Response) => void;
}

function defaultSerializeSuccess(res: Response, data: unknown, statusCode = 200): void {
    const requestId = typeof res.locals.requestId === "string" ? res.locals.requestId : undefined;
    res.status(statusCode).json({
        success: true,
        data,
        meta: {
            ...(requestId !== undefined ? { requestId } : {}),
            timestamp: new Date().toISOString(),
        },
    });
}

function formatBodyIssues(error: z.ZodError): Array<{
    source: "body";
    path: string;
    message: string;
    code: string;
}> {
    return error.issues.map((issue) => ({
        source: "body" as const,
        path: issue.path.map(String).join("."),
        message: issue.message,
        code: issue.code,
    }));
}

export function createPasswordResetRouter<TUser extends CoreUser = CoreUser>(
    deps: PasswordResetRouterDependencies<TUser>,
): Router {
    const router = Router();
    const serializeSuccess = deps.serializeSuccess ?? defaultSerializeSuccess;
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

    router.post("/request", requireEnabled, async (req, res, next) => {
        try {
            const parsed = requestBodySchema.safeParse(req.body);
            if (!parsed.success) {
                next(
                    new AppError(
                        400,
                        ErrorCode.VALIDATION_ERROR,
                        "Request validation failed",
                        formatBodyIssues(parsed.error),
                    ),
                );
                return;
            }

            const result = await deps.service.requestReset(parsed.data.userId);
            serializeSuccess(res, result, 200);
        } catch (error) {
            next(error);
        }
    });

    router.post("/confirm", requireEnabled, async (req, res, next) => {
        try {
            const parsed = confirmBodySchema.safeParse(req.body);
            if (!parsed.success) {
                next(
                    new AppError(
                        400,
                        ErrorCode.VALIDATION_ERROR,
                        "Request validation failed",
                        formatBodyIssues(parsed.error),
                    ),
                );
                return;
            }

            const result = await deps.service.confirmReset(parsed.data.token, parsed.data.newPassword);
            deps.onConfirmSuccess?.(res);
            serializeSuccess(res, result, 200);
        } catch (error) {
            next(error);
        }
    });

    return router;
}
