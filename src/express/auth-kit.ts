import { Router, type Request, type RequestHandler, type Response } from "express";
import type { z } from "zod";
import type { AuthPolicyConfig, AuthRoutePermissionMap, JwtConfig, RefreshTokenConfig } from "../core/config/types.js";
import { noopLogger, type AuthLogger } from "../core/logger/logger.js";
import type { AuthAuditSink } from "../core/ports/audit.port.js";
import type { LoginAttemptLimiter } from "../core/ports/login-attempt-limiter.port.js";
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
import { createPasswordResetRouter, type PasswordResetRateLimiters } from "../password-reset/express.js";
import type { MailProvider, PasswordResetConfig, PasswordResetTokenStore } from "../password-reset/port.js";
import { PasswordResetService } from "../password-reset/service.js";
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

export interface AuthKitRepositories<
    TUser extends CoreUser = CoreUser,
    TCreateExtra = Record<never, never>,
    TUpdateExtra = Record<never, never>,
    TListFilter = Record<never, never>,
> {
    users: UserRepository<TUser, TCreateExtra, TUpdateExtra, TListFilter>;
    roles: RoleRepository;
    permissionSnapshots: PermissionSnapshotRepository;
    refreshTokenStore: RefreshTokenStore;
}

export interface AuthKitHttpConfig<TUser extends CoreUser = CoreUser> {
    serializer?: ResponseSerializer;
    serializeUser?: UserSerializer<TUser>;
    idParamSchema?: z.ZodType<UserIdParam>;
    userRoleParamSchema?: z.ZodType<UserRoleParam>;
}

export interface AuthKitPasswordResetConfig<TUser extends CoreUser = CoreUser> {
    config: PasswordResetConfig<TUser>;
    tokenStore: PasswordResetTokenStore;
    mailProvider: MailProvider;
}

export interface AuthKitPasswordResetRouterOptions {
    passwordSchema?: z.ZodType<string>;
    userIdSchema?: z.ZodType<string>;
    onConfirmSuccess?: (res: Response) => void;
    rateLimiters?: PasswordResetRateLimiters;
}

export interface AuthKitRouterOptions<
    TUser extends CoreUser = CoreUser,
    TCreateExtra = Record<never, never>,
    TUpdateExtra = Record<never, never>,
    TListFilter = Record<never, never>,
    TSignupBody extends { userId: string; password: string } = {
        userId: string;
        password: string;
    } & TCreateExtra,
    TListQuery extends BaseListUsersQuery = BaseListUsersQuery & TListFilter,
    TUpdateBody = TUpdateExtra,
> {
    auth?: AuthRouterOptions<TCreateExtra, TSignupBody> | false;
    passwordReset?: AuthKitPasswordResetRouterOptions | false;
    userSelf?: boolean;
    userProfileCrud?: UserProfileCrudRouterOptions<TUser, TUpdateExtra, TListFilter, TListQuery, TUpdateBody> | false;
    userAdminActions?: UserAdminActionsRouterOptions | false;
    roles?: RolesRouterOptions | false;
    permissions?: boolean;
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
    onAuditEvent?: AuthAuditSink;
    loginAttemptLimiter?: LoginAttemptLimiter;
    passwordReset?: AuthKitPasswordResetConfig<TUser>;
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
        passwordReset?: PasswordResetService<TUser>;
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
    createRouter: <
        TSignupBody extends { userId: string; password: string } = {
            userId: string;
            password: string;
        } & TCreateExtra,
        TListQuery extends BaseListUsersQuery = BaseListUsersQuery & TListFilter,
        TUpdateBody = TUpdateExtra,
    >(
        options?: AuthKitRouterOptions<
            TUser,
            TCreateExtra,
            TUpdateExtra,
            TListFilter,
            TSignupBody,
            TListQuery,
            TUpdateBody
        >,
    ) => Router;
    routers: {
        createAuthRouter: <
            TSignupBody extends { userId: string; password: string } = {
                userId: string;
                password: string;
            } & TCreateExtra,
        >(
            options?: AuthRouterOptions<TCreateExtra, TSignupBody>,
        ) => Router;
        createPasswordResetRouter?: (options?: AuthKitPasswordResetRouterOptions) => Router;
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

function mountUsersSubRouter<
    TUser extends CoreUser,
    TPermission extends string,
    TCreateExtra,
    TUpdateExtra,
    TListFilter,
    TSignupBody extends { userId: string; password: string },
    TListQuery extends BaseListUsersQuery,
    TUpdateBody,
>(
    routers: AuthKit<TUser, TPermission, TCreateExtra, TUpdateExtra, TListFilter>["routers"],
    options?: AuthKitRouterOptions<
        TUser,
        TCreateExtra,
        TUpdateExtra,
        TListFilter,
        TSignupBody,
        TListQuery,
        TUpdateBody
    >,
): Router | null {
    const usersRouter = Router();
    let mounted = false;

    // Guaranteed safe order: static self routes (/me, /me/password) BEFORE parameterized /:id routes
    if (options?.userSelf !== false) {
        usersRouter.use(routers.createUserSelfRouter());
        mounted = true;
    }
    if (options?.userProfileCrud !== false) {
        usersRouter.use(routers.createUserProfileCrudRouter(options?.userProfileCrud));
        mounted = true;
    }
    if (options?.userAdminActions !== false) {
        usersRouter.use(routers.createUserAdminActionsRouter(options?.userAdminActions));
        mounted = true;
    }

    return mounted ? usersRouter : null;
}

function buildUnifiedAuthKitRouter<
    TUser extends CoreUser,
    TPermission extends string,
    TCreateExtra,
    TUpdateExtra,
    TListFilter,
    TSignupBody extends { userId: string; password: string },
    TListQuery extends BaseListUsersQuery,
    TUpdateBody,
>(
    routers: AuthKit<TUser, TPermission, TCreateExtra, TUpdateExtra, TListFilter>["routers"],
    options?: AuthKitRouterOptions<
        TUser,
        TCreateExtra,
        TUpdateExtra,
        TListFilter,
        TSignupBody,
        TListQuery,
        TUpdateBody
    >,
): Router {
    const rootRouter = Router();

    if (routers.createPasswordResetRouter && options?.passwordReset !== false) {
        rootRouter.use("/auth/password-reset", routers.createPasswordResetRouter(options?.passwordReset));
    }
    if (options?.auth !== false) {
        rootRouter.use("/auth", routers.createAuthRouter(options?.auth));
    }

    const usersRouter = mountUsersSubRouter(routers, options);
    if (usersRouter) {
        rootRouter.use("/users", usersRouter);
    }

    if (options?.roles !== false) {
        rootRouter.use("/roles", routers.createRolesRouter(options?.roles));
    }
    if (options?.permissions !== false) {
        rootRouter.use("/permissions", routers.createPermissionsRouter());
    }

    return rootRouter;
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
    const { refreshTokenStore } = config.repositories;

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
        roles: config.repositories.roles,
        refreshTokenStore,
        rbac,
        signupPolicy: config.policy?.signupPolicy,
        systemRoleCodes: config.policy?.systemRoleCodes,
        loginAttemptLimiter: config.loginAttemptLimiter,
        onAuditEvent: config.onAuditEvent,
        logger,
    });

    const usersService = new UsersService<TUser, TUpdateExtra, TListFilter, TPermission>({
        users: config.repositories.users,
        roles: config.repositories.roles,
        refreshTokenStore,
        rbac,
        systemRoleCodes: config.policy?.systemRoleCodes,
        onAuditEvent: config.onAuditEvent,
        logger,
    });

    const rolesService = new RolesService({
        roles: config.repositories.roles,
        users: config.repositories.users,
        permissionSnapshots: config.repositories.permissionSnapshots,
        rbac,
        onAuditEvent: config.onAuditEvent,
        logger,
    });

    const permissionsService = new PermissionsService({
        permissionSnapshots: config.repositories.permissionSnapshots,
        rbac,
        logger,
    });

    const passwordResetService = config.passwordReset
        ? new PasswordResetService<TUser>({
              config: config.passwordReset.config,
              users: config.repositories.users,
              tokenStore: config.passwordReset.tokenStore,
              refreshTokenStore,
              mailProvider: config.passwordReset.mailProvider,
              onAuditEvent: config.onAuditEvent,
              logger,
          })
        : undefined;

    const authenticate = createAuthenticateMiddleware<TUser, TPermission>({
        jwt: config.jwt,
        users: config.repositories.users,
        rbac,
    });

    const serializer = config.http?.serializer;
    const serializeUser = config.http?.serializeUser;
    const idParamSchema = config.http?.idParamSchema;
    const userRoleParamSchema = config.http?.userRoleParamSchema;

    const routers: AuthKit<TUser, TPermission, TCreateExtra, TUpdateExtra, TListFilter>["routers"] = {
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
        ...(passwordResetService
            ? {
                  createPasswordResetRouter: (options?: AuthKitPasswordResetRouterOptions) =>
                      createPasswordResetRouter<TUser>({
                          service: passwordResetService,
                          passwordSchema: options?.passwordSchema ?? config.policy?.passwordSchema,
                          userIdSchema: options?.userIdSchema ?? config.policy?.userIdSchema,
                          serializer,
                          refreshToken: config.refreshToken,
                          onConfirmSuccess: options?.onConfirmSuccess,
                          rateLimiters: options?.rateLimiters,
                      }),
              }
            : {}),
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
    };

    return {
        services: {
            auth: authService,
            users: usersService,
            roles: rolesService,
            permissions: permissionsService,
            rbac,
            ...(passwordResetService ? { passwordReset: passwordResetService } : {}),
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
        createRouter: <
            TSignupBody extends { userId: string; password: string } = {
                userId: string;
                password: string;
            } & TCreateExtra,
            TListQuery extends BaseListUsersQuery = BaseListUsersQuery & TListFilter,
            TUpdateBody = TUpdateExtra,
        >(
            options?: AuthKitRouterOptions<
                TUser,
                TCreateExtra,
                TUpdateExtra,
                TListFilter,
                TSignupBody,
                TListQuery,
                TUpdateBody
            >,
        ) => buildUnifiedAuthKitRouter(routers, options),
        routers,
    };
}
