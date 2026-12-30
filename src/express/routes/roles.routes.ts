import { Router, type RequestHandler } from "express";
import type { z } from "zod";
import type { AuthRoutePermissionMap } from "../../core/config/types.js";
import {
    CreateRoleBodySchema,
    DeleteRoleQuerySchema,
    ListRolesQuerySchema,
    RoleIdParamSchema,
    UpdateRoleBodySchema,
    type CreateRoleBody,
    type DeleteRoleQuery,
    type ListRolesQuery,
    type RoleIdParam,
    type UpdateRoleBody,
} from "../../core/schemas/roles.schema.js";
import type { RolesService } from "../../core/services/roles.service.js";
import { getValidated, requireAuthContext } from "../context.js";
import { createRequirePermission } from "../middleware.js";
import {
    buildPaginationMeta,
    defaultResponseSerializer,
    sendSerializedSuccess,
    type ResponseSerializer,
} from "../response.js";
import { validateRequest } from "../validate.js";

export type RolesRoutePermissions<TPermission extends string = string> = Pick<
    AuthRoutePermissionMap<TPermission>,
    "rolesRead" | "rolesCreate" | "rolesUpdate" | "rolesDelete"
>;

export interface RolesRouterDependencies<TPermission extends string = string> {
    rolesService: RolesService;
    authenticate: RequestHandler;
    routePermissions: RolesRoutePermissions<TPermission>;
    serializer?: ResponseSerializer;
    idParamSchema?: z.ZodType<RoleIdParam>;
}

export interface RolesRouterOptions {
    idParamSchema?: z.ZodType<RoleIdParam>;
}

export function createRolesRouter<TPermission extends string = string>(
    deps: RolesRouterDependencies<TPermission>,
    options?: RolesRouterOptions,
): Router {
    const router = Router();
    const serializer = deps.serializer ?? defaultResponseSerializer;
    const idParamSchema = options?.idParamSchema ?? deps.idParamSchema ?? RoleIdParamSchema;

    router.get(
        "/",
        deps.authenticate,
        createRequirePermission(deps.routePermissions.rolesRead),
        validateRequest({ query: ListRolesQuerySchema }),
        async (req, res, next) => {
            try {
                const query = getValidated<unknown, ListRolesQuery>(req)?.query as ListRolesQuery;
                const result = await deps.rolesService.listRoles(query);
                sendSerializedSuccess(
                    res,
                    result.items,
                    {
                        statusCode: 200,
                        pagination: buildPaginationMeta(result.page, result.limit, result.total),
                    },
                    serializer,
                );
            } catch (error) {
                next(error);
            }
        },
    );

    router.post(
        "/",
        deps.authenticate,
        createRequirePermission(deps.routePermissions.rolesCreate),
        validateRequest({ body: CreateRoleBodySchema }),
        async (req, res, next) => {
            try {
                const body = (getValidated<CreateRoleBody>(req)?.body ?? req.body) as CreateRoleBody;
                const role = await deps.rolesService.createRole(body);
                sendSerializedSuccess(res, role, { statusCode: 201 }, serializer);
            } catch (error) {
                next(error);
            }
        },
    );

    router.get(
        "/:id",
        deps.authenticate,
        createRequirePermission(deps.routePermissions.rolesRead),
        validateRequest({ params: idParamSchema }),
        async (req, res, next) => {
            try {
                const params = getValidated<unknown, unknown, RoleIdParam>(req)?.params as RoleIdParam;
                const role = await deps.rolesService.getRoleById(params.id);
                sendSerializedSuccess(res, role, { statusCode: 200 }, serializer);
            } catch (error) {
                next(error);
            }
        },
    );

    router.patch(
        "/:id",
        deps.authenticate,
        createRequirePermission(deps.routePermissions.rolesUpdate),
        validateRequest({ params: idParamSchema, body: UpdateRoleBodySchema }),
        async (req, res, next) => {
            try {
                const validated = getValidated<UpdateRoleBody, unknown, RoleIdParam>(req);
                const params = validated?.params as RoleIdParam;
                const body = (validated?.body ?? req.body) as UpdateRoleBody;
                const role = await deps.rolesService.updateRole(params.id, body);
                sendSerializedSuccess(res, role, { statusCode: 200 }, serializer);
            } catch (error) {
                next(error);
            }
        },
    );

    router.delete(
        "/:id",
        deps.authenticate,
        createRequirePermission(deps.routePermissions.rolesDelete),
        validateRequest({ params: idParamSchema, query: DeleteRoleQuerySchema }),
        async (req, res, next) => {
            try {
                const auth = requireAuthContext(req);
                const validated = getValidated<unknown, DeleteRoleQuery, RoleIdParam>(req);
                const params = validated?.params as RoleIdParam;
                const query = validated?.query as DeleteRoleQuery;
                const result = await deps.rolesService.softDeleteRole(auth.id, params.id, query.force);
                sendSerializedSuccess(res, result, { statusCode: 200 }, serializer);
            } catch (error) {
                next(error);
            }
        },
    );

    return router;
}
