import { Router, type Request, type RequestHandler, type Response } from "express";
import type { z } from "zod";
import type { RefreshTokenConfig } from "../../core/config/types.js";
import { AppError, ErrorCode } from "../../core/errors/app-error.js";
import type { CoreUser } from "../../core/ports/user.repository.js";
import {
    LogoutBodySchema,
    RefreshBodySchema,
    createLoginBodySchema,
    createSignupBodySchema,
    type LoginBody,
} from "../../core/schemas/auth.schema.js";
import type { AuthService, AuthSessionResult, SessionMetadata, SignupInput } from "../../core/services/auth.service.js";
import { getValidated, requireAuthContext } from "../context.js";
import { clearRefreshTokenCookie, readRefreshTokenFromRequest, setRefreshTokenCookie } from "../cookies.js";
import {
    defaultResponseSerializer,
    defaultSerializeUser,
    sendSerializedSuccess,
    type ResponseSerializer,
    type UserSerializer,
} from "../response.js";
import { validateRequest } from "../validate.js";

export interface AuthRouterDependencies<
    TUser extends CoreUser = CoreUser,
    TCreateExtra = Record<never, never>,
    TPermission extends string = string,
> {
    authService: AuthService<TUser, TCreateExtra, TPermission>;
    refreshToken: RefreshTokenConfig;
    authenticate: RequestHandler;
    serializer?: ResponseSerializer;
    serializeUser?: UserSerializer<TUser>;
    userIdSchema?: z.ZodType<string>;
    passwordSchema?: z.ZodType<string>;
}

export interface AuthRateLimiters {
    signup?: RequestHandler;
    login?: RequestHandler;
    refresh?: RequestHandler;
}

export interface AuthRouterOptions<
    TCreateExtra = Record<never, never>,
    TSignupBody extends { userId: string; password: string } = {
        userId: string;
        password: string;
    } & TCreateExtra,
> {
    signupBodySchema?: z.ZodType<TSignupBody>;
    extractSignupExtra?: (body: TSignupBody) => TCreateExtra;
    loginBodySchema?: z.ZodType<LoginBody>;
    rateLimiters?: AuthRateLimiters;
}

function withOptionalMiddleware(
    middleware: RequestHandler | undefined,
    ...handlers: RequestHandler[]
): RequestHandler[] {
    return middleware ? [middleware, ...handlers] : handlers;
}

function extractSessionMetadata(req: Request): SessionMetadata {
    const userAgent = req.get("user-agent");
    return {
        userAgent: userAgent && userAgent.length > 0 ? userAgent : null,
        ip: req.ip ?? null,
    };
}

function formatSessionResponse<TUser extends CoreUser, TPermission extends string>(
    result: AuthSessionResult<TUser, TPermission>,
    res: Response,
    refreshTokenConfig: RefreshTokenConfig,
    serializeUser: UserSerializer<TUser>,
): {
    accessToken: string;
    refreshToken?: string;
    user: Record<string, unknown>;
} {
    const serializedUser: Record<string, unknown> = {
        ...serializeUser(result.user),
        roles: result.roles,
        permissions: result.permissions,
    };

    if (refreshTokenConfig.transport === "cookie") {
        setRefreshTokenCookie(res, result.refreshToken, refreshTokenConfig);
        return {
            accessToken: result.accessToken,
            user: serializedUser,
        };
    }

    return {
        accessToken: result.accessToken,
        refreshToken: result.refreshToken,
        user: serializedUser,
    };
}

export function createAuthRouter<
    TUser extends CoreUser = CoreUser,
    TCreateExtra = Record<never, never>,
    TPermission extends string = string,
    TSignupBody extends { userId: string; password: string } = {
        userId: string;
        password: string;
    } & TCreateExtra,
>(
    deps: AuthRouterDependencies<TUser, TCreateExtra, TPermission>,
    options?: AuthRouterOptions<TCreateExtra, TSignupBody>,
): Router {
    const router = Router();
    const serializer = deps.serializer ?? defaultResponseSerializer;
    const serializeUser = deps.serializeUser ?? defaultSerializeUser<TUser>;

    const signupBodySchema: z.ZodType =
        options?.signupBodySchema ??
        createSignupBodySchema({
            userIdSchema: deps.userIdSchema,
            passwordSchema: deps.passwordSchema,
        });
    const loginBodySchema: z.ZodType<LoginBody> = options?.loginBodySchema ?? createLoginBodySchema();

    router.post(
        "/signup",
        ...withOptionalMiddleware(
            options?.rateLimiters?.signup,
            validateRequest({ body: signupBodySchema }),
            async (req, res, next) => {
                try {
                    const body = (getValidated<TSignupBody>(req)?.body ?? req.body) as TSignupBody;
                    const signupInput: SignupInput<TCreateExtra> = options?.extractSignupExtra
                        ? ({
                              ...options.extractSignupExtra(body),
                              userId: body.userId,
                              password: body.password,
                          } as SignupInput<TCreateExtra>)
                        : (body as unknown as SignupInput<TCreateExtra>);

                    const created = await deps.authService.signup(signupInput);
                    sendSerializedSuccess(res, serializeUser(created), { statusCode: 201 }, serializer);
                } catch (error) {
                    next(error);
                }
            },
        ),
    );

    router.post(
        "/login",
        ...withOptionalMiddleware(
            options?.rateLimiters?.login,
            validateRequest({ body: loginBodySchema }),
            async (req, res, next) => {
                try {
                    const body = (getValidated<LoginBody>(req)?.body ?? req.body) as LoginBody;
                    const result = await deps.authService.login(body, extractSessionMetadata(req));
                    const payload = formatSessionResponse(result, res, deps.refreshToken, serializeUser);
                    sendSerializedSuccess(res, payload, { statusCode: 200 }, serializer);
                } catch (error) {
                    next(error);
                }
            },
        ),
    );

    router.post(
        "/refresh",
        ...withOptionalMiddleware(
            options?.rateLimiters?.refresh,
            validateRequest({ body: RefreshBodySchema.optional() }),
            async (req, res, next) => {
                try {
                    const rawRefreshToken = readRefreshTokenFromRequest(req, deps.refreshToken);
                    if (!rawRefreshToken) {
                        throw new AppError(401, ErrorCode.AUTH_TOKEN_MISSING, "Refresh token is required");
                    }
                    const result = await deps.authService.refresh(rawRefreshToken, extractSessionMetadata(req));
                    const payload = formatSessionResponse(result, res, deps.refreshToken, serializeUser);
                    sendSerializedSuccess(res, payload, { statusCode: 200 }, serializer);
                } catch (error) {
                    if (
                        deps.refreshToken.transport === "cookie" &&
                        error instanceof AppError &&
                        error.statusCode === 401 &&
                        error.code !== ErrorCode.AUTH_TOKEN_MISSING
                    ) {
                        clearRefreshTokenCookie(res, deps.refreshToken);
                    }
                    next(error);
                }
            },
        ),
    );

    router.post("/logout", validateRequest({ body: LogoutBodySchema.optional() }), async (req, res, next) => {
        try {
            const rawRefreshToken = readRefreshTokenFromRequest(req, deps.refreshToken);
            await deps.authService.logout(rawRefreshToken);

            if (deps.refreshToken.transport === "cookie") {
                clearRefreshTokenCookie(res, deps.refreshToken);
            }

            sendSerializedSuccess(res, { loggedOut: true as const }, { statusCode: 200 }, serializer);
        } catch (error) {
            next(error);
        }
    });

    router.post("/logout-all", deps.authenticate, async (req, res, next) => {
        try {
            const auth = requireAuthContext<TUser, TPermission>(req);
            await deps.authService.logoutAll(auth.id);

            if (deps.refreshToken.transport === "cookie") {
                clearRefreshTokenCookie(res, deps.refreshToken);
            }

            sendSerializedSuccess(res, { loggedOutAll: true as const }, { statusCode: 200 }, serializer);
        } catch (error) {
            next(error);
        }
    });

    return router;
}
