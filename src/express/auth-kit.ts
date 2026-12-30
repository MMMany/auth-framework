import type { Request, RequestHandler, Router } from "express";
import type { z } from "zod";
import type { AuthPolicyConfig, AuthRoutePermissionMap, JwtConfig, RefreshTokenConfig } from "../core/config/types.js";
import { noopLogger, type AuthLogger } from "../core/logger/logger.js";
import type { PermissionSnapshotRepository } from "../core/ports/permission-snapshot.repository.js";
import type { RbacCacheAdapter } from "../core/ports/rbac-cache.adapter.js";
import type { RefreshTokenStore } from "../core/ports/refresh-token.store.js";
import type { RoleRepository } from "../core/ports/role.repository.js";
import type { BaseListUsersQuery, CoreUser, UserRepository } from "../core/ports/user.repository.js";
import { DEFAULT_AUTH_ROUTE_PERMISSIONS, type DefaultAuthPermissionKey } from "../core/rbac/default-permissions.js";
import { RbacEngine, type AuthUserContext } from "../core/rbac/rbac.engine.js";
import type { UserIdParam, UserRoleParam } from "../core/schemas/users.schema.js";
import { AuthService } from "../core/services/auth.service.js";
import { PermissionsService } from "../core/services/permissions.service.js";
import { RolesService } from "../core/services/roles.service.js";
import { UsersService } from "../core/services/users.service.js";
import { getAuthContext, requireAuthContext } from "./context.js";
import { resolveRefreshCookieConfig } from "./cookies.js";
import { createAuthenticateMiddleware, createRequireAnyPermission, createRequirePermission } from "./middleware.js";
import type { ResponseSerializer, UserSerializer } from "./response.js";
import { createAuthRouter, type AuthRouterOptions } from "./routes/auth.routes.js";
import { createPermissionsRouter } from "./routes/permissions.routes.js";
import { createRolesRouter, type RolesRouterOptions } from "./routes/roles.routes.js";
import {
    createUserAdminActionsRouter,
    type UserAdminActionsRouterOptions,
} from "./routes/users-admin-actions.routes.js";
import { createUserProfileCrudRouter, type UserProfileCrudRouterOptions } from "./routes/users-profile-crud.routes.js";
import { createUserSelfRouter } from "./routes/users-self.routes.js";

export type AuthKitRepositories<
    TUser extends CoreUser = CoreUser,
    TCreateExtra = Record<never, never>,
    TUpdateExtra = Record<never, never>,
    TListFilter = Record<never, never>,
> = {
    users: UserRepository<TUser, TCreateExtra, TUpdateExtra, TListFilter>;
    roles: RoleRepository;
    permissionSnapshots: PermissionSnapshotRepository;
} & (
    | { refreshTokens: RefreshTokenStore; refreshTokenStore?: RefreshTokenStore }
    | { refreshTokenStore: RefreshTokenStore; refreshTokens?: RefreshTokenStore }
);

export interface AuthKitHttpConfig<TUser extends CoreUser = CoreUser> {
    serializer?: ResponseSerializer;
    serializeUser?: UserSerializer<TUser>;
    idParamSchema?: z.ZodType<UserIdParam>;
    userRoleParamSchema?: z.ZodType<UserRoleParam>;
}

export interface AuthKitConfig<
    TUser extends CoreUser = CoreUser,
    TPermission extends string = DefaultAuthPermissionKey,
    TCreateExtra = Record<never, never>,
    TUpdateExtra = Record<never, never>,
    TListFilter = Record<never, never>,
> {
    jwt: JwtConfig;
    refreshToken: RefreshTokenConfig;
    repositories: AuthKitRepositories<TUser, TCreateExtra, TUpdateExtra, TListFilter>;
    logger?: AuthLogger;
    cache?: RbacCacheAdapter;
    policy?: AuthPolicyConfig<TPermission>;
    http?: AuthKitHttpConfig<TUser>;
}

export interface AuthKit<
    TUser extends CoreUser = CoreUser,
    TPermission extends string = DefaultAuthPermissionKey,
    TCreateExtra = Record<never, never>,
    TUpdateExtra = Record<never, never>,
    TListFilter = Record<never, never>,
> {
    services: {
        auth: AuthService<TUser, TCreateExtra, TPermission>;
        users: UsersService<TUser, TUpdateExtra, TListFilter, TPermission>;
        roles: RolesService;
        permissions: PermissionsService;
        rbac: RbacEngine<TUser, TPermission>;
    };
    middleware: {
        authenticate: RequestHandler;
        requirePermission: (key: TPermission) => RequestHandler;
        requireAnyPermission: (keys: readonly TPermission[]) => RequestHandler;
    };
    context: {
        getAuthContext: (req: Request) => AuthUserContext<TUser, TPermission> | undefined;
        requireAuthContext: (req: Request) => AuthUserContext<TUser, TPermission>;
    };
    routers: {
        createAuthRouter: <
            TSignupBody extends { userId: string; password: string } = {
                userId: string;
                password: string;
            } & TCreateExtra,
        >(
            options?: AuthRouterOptions<TCreateExtra, TSignupBody>,
        ) => Router;
        createUserSelfRouter: () => Router;
        createUserAdminActionsRouter: (options?: UserAdminActionsRouterOptions) => Router;
        createUserProfileCrudRouter: <
            TListQuery extends BaseListUsersQuery = BaseListUsersQuery & TListFilter,
            TUpdateBody = TUpdateExtra,
        >(
            options?: UserProfileCrudRouterOptions<TUser, TUpdateExtra, TListFilter, TListQuery, TUpdateBody>,
        ) => Router;
        createRolesRouter: (options?: RolesRouterOptions) => Router;
        createPermissionsRouter: () => Router;
    };
}

export function createAuthKit<
    TUser extends CoreUser = CoreUser,
    TPermission extends string = DefaultAuthPermissionKey,
    TCreateExtra = Record<never, never>,
    TUpdateExtra = Record<never, never>,
    TListFilter = Record<never, never>,
>(
    config: AuthKitConfig<TUser, TPermission, TCreateExtra, TUpdateExtra, TListFilter>,
): AuthKit<TUser, TPermission, TCreateExtra, TUpdateExtra, TListFilter> {
    if (config.refreshToken.transport === "cookie") {
        resolveRefreshCookieConfig(config.refreshToken);
    }

    const logger = config.logger ?? noopLogger;
    const refreshTokenStore = (config.repositories.refreshTokens ??
        config.repositories.refreshTokenStore) as RefreshTokenStore;

    const routePermissions: AuthRoutePermissionMap<TPermission> = {
        ...(DEFAULT_AUTH_ROUTE_PERMISSIONS as unknown as AuthRoutePermissionMap<TPermission>),
        ...config.policy?.routePermissions,
    };

    const rbac = new RbacEngine<TUser, TPermission>({
        permissionSnapshots: config.repositories.permissionSnapshots,
        roles: config.repositories.roles,
        cache: config.cache,
    });

    const authService = new AuthService<TUser, TCreateExtra, TPermission>({
        jwt: config.jwt,
        refreshToken: config.refreshToken,
        users: config.repositories.users,
        refreshTokenStore,
        rbac,
        logger,
    });

    const usersService = new UsersService<TUser, TUpdateExtra, TListFilter, TPermission>({
        users: config.repositories.users,
        roles: config.repositories.roles,
        refreshTokenStore,
        rbac,
        systemRoleCodes: config.policy?.systemRoleCodes,
        logger,
    });

    const rolesService = new RolesService({
        roles: config.repositories.roles,
        users: config.repositories.users,
        permissionSnapshots: config.repositories.permissionSnapshots,
        rbac,
        logger,
    });

    const permissionsService = new PermissionsService({
        permissionSnapshots: config.repositories.permissionSnapshots,
        logger,
    });

    const authenticate = createAuthenticateMiddleware<TUser, TPermission>({
        jwt: config.jwt,
        users: config.repositories.users,
        rbac,
    });

    const serializer = config.http?.serializer;
    const serializeUser = config.http?.serializeUser;
    const idParamSchema = config.http?.idParamSchema;
    const userRoleParamSchema = config.http?.userRoleParamSchema;

    return {
        services: {
            auth: authService,
            users: usersService,
            roles: rolesService,
            permissions: permissionsService,
            rbac,
        },
        middleware: {
            authenticate,
            requirePermission: (key: TPermission) => createRequirePermission<TPermission>(key),
            requireAnyPermission: (keys: readonly TPermission[]) => createRequireAnyPermission<TPermission>(keys),
        },
        context: {
            getAuthContext: (req: Request) => getAuthContext<TUser, TPermission>(req),
            requireAuthContext: (req: Request) => requireAuthContext<TUser, TPermission>(req),
        },
        routers: {
            createAuthRouter: <
                TSignupBody extends { userId: string; password: string } = {
                    userId: string;
                    password: string;
                } & TCreateExtra,
            >(
                options?: AuthRouterOptions<TCreateExtra, TSignupBody>,
            ) =>
                createAuthRouter<TUser, TCreateExtra, TPermission, TSignupBody>(
                    {
                        authService,
                        refreshToken: config.refreshToken,
                        authenticate,
                        serializer,
                        serializeUser,
                        userIdSchema: config.policy?.userIdSchema,
                        passwordSchema: config.policy?.passwordSchema,
                    },
                    options,
                ),
            createUserSelfRouter: () =>
                createUserSelfRouter<TUser, TPermission>({
                    usersService,
                    refreshToken: config.refreshToken,
                    authenticate,
                    serializer,
                    serializeUser,
                    passwordSchema: config.policy?.passwordSchema,
                }),
            createUserAdminActionsRouter: (options?: UserAdminActionsRouterOptions) =>
                createUserAdminActionsRouter<TUser, TPermission>(
                    {
                        usersService,
                        authenticate,
                        routePermissions,
                        serializer,
                        serializeUser,
                        idParamSchema,
                        userRoleParamSchema,
                    },
                    options,
                ),
            createUserProfileCrudRouter: <
                TListQuery extends BaseListUsersQuery = BaseListUsersQuery & TListFilter,
                TUpdateBody = TUpdateExtra,
            >(
                options?: UserProfileCrudRouterOptions<TUser, TUpdateExtra, TListFilter, TListQuery, TUpdateBody>,
            ) =>
                createUserProfileCrudRouter<TUser, TUpdateExtra, TListFilter, TPermission, TListQuery, TUpdateBody>(
                    {
                        usersService,
                        authenticate,
                        routePermissions,
                        serializer,
                        serializeUser,
                        idParamSchema,
                    },
                    options,
                ),
            createRolesRouter: (options?: RolesRouterOptions) =>
                createRolesRouter<TPermission>(
                    {
                        rolesService,
                        authenticate,
                        routePermissions,
                        serializer,
                        idParamSchema,
                    },
                    options,
                ),
            createPermissionsRouter: () =>
                createPermissionsRouter<TPermission>({
                    permissionsService,
                    authenticate,
                    routePermissions,
                    serializer,
                }),
        },
    };
}
