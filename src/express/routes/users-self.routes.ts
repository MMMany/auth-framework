import { Router, type RequestHandler } from "express";
import type { z } from "zod";
import type { RefreshTokenConfig } from "../../core/config/types.js";
import type { CoreUser } from "../../core/ports/user.repository.js";
import { createChangePasswordBodySchema, type ChangePasswordBody } from "../../core/schemas/users.schema.js";
import type { UsersService } from "../../core/services/users.service.js";
import { getValidated, requireAuthContext } from "../context.js";
import { clearRefreshTokenCookie } from "../cookies.js";
import {
    defaultResponseSerializer,
    defaultSerializeUser,
    sendSerializedSuccess,
    type ResponseSerializer,
    type UserSerializer,
} from "../response.js";
import { validateRequest } from "../validate.js";

export interface UserSelfRouterDependencies<TUser extends CoreUser = CoreUser, TPermission extends string = string> {
    usersService: Pick<UsersService<TUser, never, never, TPermission>, "getMyProfile" | "changeMyPassword">;
    refreshToken: RefreshTokenConfig;
    authenticate: RequestHandler;
    serializer?: ResponseSerializer;
    serializeUser?: UserSerializer<TUser>;
    passwordSchema?: z.ZodType<string>;
}

export function createUserSelfRouter<TUser extends CoreUser = CoreUser, TPermission extends string = string>(
    deps: UserSelfRouterDependencies<TUser, TPermission>,
): Router {
    const router = Router();
    const serializer = deps.serializer ?? defaultResponseSerializer;
    const serializeUser = deps.serializeUser ?? defaultSerializeUser<TUser>;
    const changePasswordBodySchema = createChangePasswordBodySchema({
        passwordSchema: deps.passwordSchema,
    });

    // Static self-service routes registered before parameterized /:id routes
    router.get("/me", deps.authenticate, async (req, res, next) => {
        try {
            const auth = requireAuthContext<TUser, TPermission>(req);
            const profile = await deps.usersService.getMyProfile(auth.id, auth);
            sendSerializedSuccess(
                res,
                {
                    ...serializeUser(profile.user),
                    roles: profile.roles,
                    permissions: profile.permissions,
                },
                { statusCode: 200 },
                serializer,
            );
        } catch (error) {
            next(error);
        }
    });

    router.patch(
        "/me/password",
        deps.authenticate,
        validateRequest({ body: changePasswordBodySchema }),
        async (req, res, next) => {
            try {
                const auth = requireAuthContext<TUser, TPermission>(req);
                const body = (getValidated<ChangePasswordBody>(req)?.body ?? req.body) as ChangePasswordBody;
                await deps.usersService.changeMyPassword(auth.id, body.currentPassword, body.newPassword);

                if (deps.refreshToken.transport === "cookie") {
                    clearRefreshTokenCookie(res, deps.refreshToken);
                }

                sendSerializedSuccess(res, { passwordChanged: true as const }, { statusCode: 200 }, serializer);
            } catch (error) {
                next(error);
            }
        },
    );

    return router;
}
