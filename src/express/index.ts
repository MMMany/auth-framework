// WeakMap request context & request ID
export {
    getAuthContext,
    getRequestId,
    getValidated,
    requestIdMiddleware,
    requireAuthContext,
    setAuthContext,
    setRequestId,
    setValidated,
    type ValidatedRequestData,
} from "./context.js";

// Response serialization
export {
    buildPaginationMeta,
    defaultResponseSerializer,
    defaultSerializeUser,
    sendSerializedSuccess,
    type PaginationMeta,
    type ResponseMeta,
    type ResponseSerializer,
    type SuccessEnvelope,
    type SuccessResponseOptions,
    type UserSerializer,
} from "./response.js";

// Validation & Error handling
export {
    formatZodIssues,
    validateRequest,
    type RequestValidationSchemas,
    type ValidationIssueDetail,
    type ValidationSchemas,
} from "./validate.js";
export { createErrorHandler, notFoundHandler, type ErrorHandlerOptions } from "./error-handler.js";

// Refresh token cookies
export {
    clearRefreshTokenCookie,
    getBaseRefreshCookieOptions,
    readRefreshTokenFromRequest,
    resolveRefreshCookieConfig,
    setRefreshTokenCookie,
} from "./cookies.js";

// Auth & RBAC middleware
export {
    createAuthenticateMiddleware,
    createRequireAnyPermission,
    createRequirePermission,
    type AuthenticateMiddlewareDependencies,
} from "./middleware.js";

// Separated routers
export {
    createAuthRouter,
    type AuthRateLimiters,
    type AuthRouterDependencies,
    type AuthRouterOptions,
} from "./routes/auth.routes.js";
export { createUserSelfRouter, type UserSelfRouterDependencies } from "./routes/users-self.routes.js";
export {
    createUserAdminActionsRouter,
    type UserAdminActionPermissions,
    type UserAdminActionsRouterDependencies,
    type UserAdminActionsRouterOptions,
} from "./routes/users-admin-actions.routes.js";
export {
    createUserProfileCrudRouter,
    type UserProfileCrudPermissions,
    type UserProfileCrudRouterDependencies,
    type UserProfileCrudRouterOptions,
} from "./routes/users-profile-crud.routes.js";
export {
    createRolesRouter,
    type RolesRoutePermissions,
    type RolesRouterDependencies,
    type RolesRouterOptions,
} from "./routes/roles.routes.js";
export {
    createPermissionsRouter,
    type PermissionsRoutePermissions,
    type PermissionsRouterDependencies,
} from "./routes/permissions.routes.js";

// Assembly & Quickstart entrypoints
export {
    createAuthKit,
    type AuthKit,
    type AuthKitConfig,
    type AuthKitHttpConfig,
    type AuthKitPasswordResetConfig,
    type AuthKitPasswordResetRouterOptions,
    type AuthKitRepositories,
    type AuthKitRouterOptions,
} from "./auth-kit.js";
export {
    createQuickstartAuthKit,
    type QuickstartAuthKit,
    type QuickstartAuthKitOptions,
    type QuickstartPasswordResetConfig,
} from "./quickstart.js";
