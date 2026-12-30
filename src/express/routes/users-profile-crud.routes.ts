import { Router, type RequestHandler } from "express";
import { z } from "zod";
import type { AuthRoutePermissionMap } from "../../core/config/types.js";
import type { BaseListUsersQuery, CoreUser } from "../../core/ports/user.repository.js";
import { BaseListUsersQuerySchema, UserIdParamSchema, type UserIdParam } from "../../core/schemas/users.schema.js";
import type { AdminUserDetail, UsersService } from "../../core/services/users.service.js";
import { getValidated } from "../context.js";
import { createRequirePermission } from "../middleware.js";
import {
    buildPaginationMeta,
    defaultResponseSerializer,
    defaultSerializeUser,
    sendSerializedSuccess,
    type ResponseSerializer,
    type UserSerializer,
} from "../response.js";
import { validateRequest } from "../validate.js";

export type UserProfileCrudPermissions<TPermission extends string = string> = Pick<
    AuthRoutePermissionMap<TPermission>,
    "usersRead" | "usersUpdate"
>;

export interface UserProfileCrudRouterDependencies<
    TUser extends CoreUser = CoreUser,
    TUpdateExtra = Record<never, never>,
    TListFilter = Record<never, never>,
    TPermission extends string = string,
> {
    usersService: UsersService<TUser, TUpdateExtra, TListFilter, TPermission>;
    authenticate: RequestHandler;
    routePermissions: UserProfileCrudPermissions<TPermission>;
    serializer?: ResponseSerializer;
    serializeUser?: UserSerializer<TUser>;
    idParamSchema?: z.ZodType<UserIdParam>;
}

export interface UserProfileCrudRouterOptions<
    TUser extends CoreUser = CoreUser,
    TUpdateExtra = Record<never, never>,
    TListFilter = Record<never, never>,
    TListQuery extends BaseListUsersQuery = BaseListUsersQuery & TListFilter,
    TUpdateBody = TUpdateExtra,
> {
    listQuerySchema?: z.ZodType<TListQuery>;
    extractListFilter?: (query: TListQuery) => TListFilter;
    updateBodySchema?: z.ZodType<TUpdateBody>;
    extractUpdateExtra?: (body: TUpdateBody) => TUpdateExtra;
    idParamSchema?: z.ZodType<UserIdParam>;
    serializeUser?: UserSerializer<TUser>;
}

const DefaultUpdateBodySchema = z.record(z.string(), z.unknown());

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

export function createUserProfileCrudRouter<
    TUser extends CoreUser = CoreUser,
    TUpdateExtra = Record<never, never>,
    TListFilter = Record<never, never>,
    TPermission extends string = string,
    TListQuery extends BaseListUsersQuery = BaseListUsersQuery & TListFilter,
    TUpdateBody = TUpdateExtra,
>(
    deps: UserProfileCrudRouterDependencies<TUser, TUpdateExtra, TListFilter, TPermission>,
    options?: UserProfileCrudRouterOptions<TUser, TUpdateExtra, TListFilter, TListQuery, TUpdateBody>,
): Router {
    const router = Router();
    const serializer = deps.serializer ?? defaultResponseSerializer;
    const serializeUser = options?.serializeUser ?? deps.serializeUser ?? defaultSerializeUser<TUser>;
    const idParamSchema = options?.idParamSchema ?? deps.idParamSchema ?? UserIdParamSchema;
    const listQuerySchema: z.ZodType = options?.listQuerySchema ?? BaseListUsersQuerySchema;
    const updateBodySchema: z.ZodType = options?.updateBodySchema ?? DefaultUpdateBodySchema;

    router.get(
        "/",
        deps.authenticate,
        createRequirePermission(deps.routePermissions.usersRead),
        validateRequest({ query: listQuerySchema }),
        async (req, res, next) => {
            try {
                const parsedQuery = getValidated<unknown, TListQuery>(req)?.query as TListQuery;
                const resolvedQuery: BaseListUsersQuery & TListFilter = options?.extractListFilter
                    ? {
                          page: parsedQuery.page,
                          limit: parsedQuery.limit,
                          status: parsedQuery.status,
                          search: parsedQuery.search,
                          includeDeleted: parsedQuery.includeDeleted,
                          ...options.extractListFilter(parsedQuery),
                      }
                    : (parsedQuery as unknown as BaseListUsersQuery & TListFilter);

                const result = await deps.usersService.listUsers(resolvedQuery);
                const serializedItems = result.items.map((item) => formatAdminUserDetail(item, serializeUser));
                sendSerializedSuccess(
                    res,
                    serializedItems,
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

    router.get(
        "/:id",
        deps.authenticate,
        createRequirePermission(deps.routePermissions.usersRead),
        validateRequest({ params: idParamSchema }),
        async (req, res, next) => {
            try {
                const params = getValidated<unknown, unknown, UserIdParam>(req)?.params as UserIdParam;
                const detail = await deps.usersService.getUserById(params.id);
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

    router.patch(
        "/:id",
        deps.authenticate,
        createRequirePermission(deps.routePermissions.usersUpdate),
        validateRequest({ params: idParamSchema, body: updateBodySchema }),
        async (req, res, next) => {
            try {
                const validated = getValidated<TUpdateBody, unknown, UserIdParam>(req);
                const params = validated?.params as UserIdParam;
                const body = (validated?.body ?? req.body) as TUpdateBody;
                const updateInput: TUpdateExtra = options?.extractUpdateExtra
                    ? options.extractUpdateExtra(body)
                    : (body as unknown as TUpdateExtra);

                const detail = await deps.usersService.updateUserProfile(params.id, updateInput);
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

    return router;
}
