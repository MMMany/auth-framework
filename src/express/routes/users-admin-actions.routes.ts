import { Router, type RequestHandler } from "express";
import type { z } from "zod";
import type { AuthRoutePermissionMap } from "../../core/config/types.js";
import type { CoreUser } from "../../core/ports/user.repository.js";
import {
    ApprovalBodySchema,
    AssignRolesBodySchema,
    UserIdParamSchema,
    UserRoleParamSchema,
    type ApprovalBody,
    type AssignRolesBody,
    type UserIdParam,
    type UserRoleParam,
} from "../../core/schemas/users.schema.js";
import type { AdminUserDetail, UsersService } from "../../core/services/users.service.js";
import { getValidated, requireAuthContext } from "../context.js";
import { createRequirePermission } from "../middleware.js";
import {
    defaultResponseSerializer,
    defaultSerializeUser,
    sendSerializedSuccess,
    type ResponseSerializer,
    type UserSerializer,
} from "../response.js";
import { validateRequest } from "../validate.js";

export type UserAdminActionPermissions<TPermission extends string = string> = Pick<
    AuthRoutePermissionMap<TPermission>,
    "usersApprove" | "usersRolesAssign" | "usersDelete"
>;

export interface UserAdminActionsRouterDependencies<
    TUser extends CoreUser = CoreUser,
    TPermission extends string = string,
> {
    usersService: Pick<
        UsersService<TUser, never, never, TPermission>,
        "approveOrRejectUser" | "assignRoles" | "revokeRole" | "softDeleteUser"
    >;
    authenticate: RequestHandler;
    routePermissions: UserAdminActionPermissions<TPermission>;
    serializer?: ResponseSerializer;
    serializeUser?: UserSerializer<TUser>;
    idParamSchema?: z.ZodType<UserIdParam>;
    userRoleParamSchema?: z.ZodType<UserRoleParam>;
}

export interface UserAdminActionsRouterOptions {
    idParamSchema?: z.ZodType<UserIdParam>;
    userRoleParamSchema?: z.ZodType<UserRoleParam>;
}

function formatAdminUserDetail<TUser extends CoreUser>(
    detail: AdminUserDetail<TUser>,
    serializeUser: UserSerializer<TUser>,
): Record<string, unknown> {
    return {
        ...serializeUser(detail.user),
        roleIds: detail.roleIds,
        roles: detail.roles,
    };
}

export function createUserAdminActionsRouter<TUser extends CoreUser = CoreUser, TPermission extends string = string>(
    deps: UserAdminActionsRouterDependencies<TUser, TPermission>,
    options?: UserAdminActionsRouterOptions,
): Router {
    const router = Router();
    const serializer = deps.serializer ?? defaultResponseSerializer;
    const serializeUser = deps.serializeUser ?? defaultSerializeUser<TUser>;
    const idParamSchema = options?.idParamSchema ?? deps.idParamSchema ?? UserIdParamSchema;
    const userRoleParamSchema = options?.userRoleParamSchema ?? deps.userRoleParamSchema ?? UserRoleParamSchema;

    router.patch(
        "/:id/approval",
        deps.authenticate,
        createRequirePermission(deps.routePermissions.usersApprove),
        validateRequest({ params: idParamSchema, body: ApprovalBodySchema }),
        async (req, res, next) => {
            try {
                const auth = requireAuthContext<TUser, TPermission>(req);
                const validated = getValidated<ApprovalBody, unknown, UserIdParam>(req);
                const params = validated?.params as UserIdParam;
                const body = (validated?.body ?? req.body) as ApprovalBody;
                const detail = await deps.usersService.approveOrRejectUser(auth.id, params.id, body);
                sendSerializedSuccess(
                    res,
                    formatAdminUserDetail(detail, serializeUser),
                    { statusCode: 200 },
                    serializer,
                );
            } catch (error) {
                next(error);
            }
        },
    );

    router.post(
        "/:id/roles",
        deps.authenticate,
        createRequirePermission(deps.routePermissions.usersRolesAssign),
        validateRequest({ params: idParamSchema, body: AssignRolesBodySchema }),
        async (req, res, next) => {
            try {
                const auth = requireAuthContext<TUser, TPermission>(req);
                const validated = getValidated<AssignRolesBody, unknown, UserIdParam>(req);
                const params = validated?.params as UserIdParam;
                const body = (validated?.body ?? req.body) as AssignRolesBody;
                const detail = await deps.usersService.assignRoles(auth.id, params.id, body.roleIds);
                sendSerializedSuccess(
                    res,
                    formatAdminUserDetail(detail, serializeUser),
                    { statusCode: 200 },
                    serializer,
                );
            } catch (error) {
                next(error);
            }
        },
    );

    router.delete(
        "/:id/roles/:roleId",
        deps.authenticate,
        createRequirePermission(deps.routePermissions.usersRolesAssign),
        validateRequest({ params: userRoleParamSchema }),
        async (req, res, next) => {
            try {
                const auth = requireAuthContext<TUser, TPermission>(req);
                const params = getValidated<unknown, unknown, UserRoleParam>(req)?.params as UserRoleParam;
                const detail = await deps.usersService.revokeRole(auth.id, params.id, params.roleId);
                sendSerializedSuccess(
                    res,
                    formatAdminUserDetail(detail, serializeUser),
                    { statusCode: 200 },
                    serializer,
                );
            } catch (error) {
                next(error);
            }
        },
    );

    router.delete(
        "/:id",
        deps.authenticate,
        createRequirePermission(deps.routePermissions.usersDelete),
        validateRequest({ params: idParamSchema }),
        async (req, res, next) => {
            try {
                const auth = requireAuthContext<TUser, TPermission>(req);
                const params = getValidated<unknown, unknown, UserIdParam>(req)?.params as UserIdParam;
                const result = await deps.usersService.softDeleteUser(auth.id, params.id);
                sendSerializedSuccess(res, result, { statusCode: 200 }, serializer);
            } catch (error) {
                next(error);
            }
        },
    );

    return router;
}
