// Errors
export { AppError, ErrorCode, type ErrorMapper, type NormalizedErrorResponse } from "./errors/app-error.js";

// Logger & Redaction
export { noopLogger, type AuthLogger } from "./logger/logger.js";
export { redactSensitiveData } from "./logger/redact.js";

// Config & Defaults
export type {
    AsymmetricJwtConfig,
    AuthPolicyConfig,
    AuthRoutePermissionMap,
    Hs256JwtConfig,
    JwtConfig,
    RefreshCookieConfig,
    RefreshCookieSameSite,
    RefreshTokenConfig,
    RefreshTokenTransport,
    SignupPolicy,
    SystemRoleCodesConfig,
} from "./config/types.js";
export {
    DEFAULT_PASSWORD_POLICY,
    DEFAULT_SYSTEM_ROLE_CODES,
    DEFAULT_USER_ID_REGEX,
    createDefaultPasswordSchema,
    createDefaultUserIdSchema,
} from "./config/defaults.js";

// Security
export { generateRandomToken, sha256Hex } from "./security/hash.js";
export { DUMMY_PASSWORD_HASH, hashPassword, verifyPassword } from "./security/password.js";
export {
    signAccessToken,
    verifyAccessToken,
    type AccessTokenPayload,
    type VerifiedAccessToken,
} from "./security/jwt.js";
export {
    InMemoryLoginAttemptLimiter,
    createInMemoryLoginAttemptLimiter,
    type InMemoryLoginAttemptLimiterOptions,
} from "./security/in-memory-login-attempt-limiter.js";

// Cache & Shared In-Memory Adapters
export {
    InMemoryRbacCacheAdapter,
    createInMemoryRbacCache,
    type InMemoryRbacCacheOptions,
} from "./cache/in-memory-rbac-cache.js";
export {
    InMemoryPasswordResetTokenStore,
    InMemoryPermissionSnapshotRepository,
    InMemoryRefreshTokenStore,
    InMemoryRoleRepository,
    InMemoryUserRepository,
    createInMemoryRepositories,
    type InMemoryPasswordResetTokenStoreOptions,
    type InMemoryPermissionSnapshotRepositoryOptions,
    type InMemoryRepositories,
    type InMemoryRoleRepositoryOptions,
    type InMemoryUserRepositoryOptions,
} from "./memory/index.js";

// Persistence & Cache Ports
export type {
    ApproveUserInput,
    BaseListUsersQuery,
    CoreUser,
    CreateCoreUserInput,
    RejectUserInput,
    SoftDeleteUserInput,
    UpdatePasswordOptions,
    UserRepository,
    UserStatus,
} from "./ports/user.repository.js";
export type {
    CreateRoleRecordInput,
    ListRolesRepositoryQuery,
    RoleRecord,
    RoleRepository,
    SoftDeleteRoleInput,
    UpdateRoleRecordInput,
} from "./ports/role.repository.js";
export type {
    CreatePermissionSnapshotInput,
    ListPermissionSnapshotsRepositoryQuery,
    PermissionItem,
    PermissionSnapshotRecord,
    PermissionSnapshotRepository,
} from "./ports/permission-snapshot.repository.js";
export type { CreateRefreshTokenInput, RefreshTokenRecord, RefreshTokenStore } from "./ports/refresh-token.store.js";
export type { RbacCacheAdapter } from "./ports/rbac-cache.adapter.js";
export {
    emitAuditEvent,
    type AuthAuditEvent,
    type AuthAuditEventType,
    type AuthAuditSink,
} from "./ports/audit.port.js";
export type { LoginAttemptCheckResult, LoginAttemptLimiter } from "./ports/login-attempt-limiter.port.js";

// RBAC
export { canonicalizePermissionItems, computePermissionsChecksum } from "./rbac/canonicalize.js";
export {
    DEFAULT_AUTH_PERMISSIONS,
    DEFAULT_AUTH_ROUTE_PERMISSIONS,
    type DefaultAuthPermissionKey,
} from "./rbac/default-permissions.js";
export {
    RbacEngine,
    evaluateEffectivePermissions,
    type AuthUserContext,
    type RbacEngineDependencies,
} from "./rbac/rbac.engine.js";

// Pure Zod Schemas
export {
    PaginationQuerySchema,
    QueryBooleanSchema,
    StringIdParamSchema,
    StringIdSchema,
    type PaginationQuery,
    type StringIdParam,
} from "./schemas/common.schema.js";
export {
    BaseSignupBodySchema,
    LoginBodySchema,
    LogoutBodySchema,
    RefreshBodySchema,
    createLoginBodySchema,
    createSignupBodySchema,
    type BaseSignupBody,
    type LoginBody,
    type LoginSchemaOptions,
    type LogoutBody,
    type RefreshBody,
    type SignupSchemaOptions,
} from "./schemas/auth.schema.js";
export {
    ApprovalBodySchema,
    AssignRolesBodySchema,
    BaseListUsersQuerySchema,
    ChangePasswordBodySchema,
    UserIdParamSchema,
    UserRoleParamSchema,
    UserStatusSchema,
    createChangePasswordBodySchema,
    type ApprovalBody,
    type AssignRolesBody,
    type ChangePasswordBody,
    type ChangePasswordSchemaOptions,
    type UserIdParam,
    type UserRoleParam,
} from "./schemas/users.schema.js";
export {
    CreateRoleBodySchema,
    DeleteRoleQuerySchema,
    ListRolesQuerySchema,
    ROLE_CODE_REGEX,
    RoleCodeSchema,
    RoleIdParamSchema,
    UpdateRoleBodySchema,
    type CreateRoleBody,
    type DeleteRoleQuery,
    type ListRolesQuery,
    type RoleIdParam,
    type UpdateRoleBody,
} from "./schemas/roles.schema.js";
export { ListPermissionSnapshotsQuerySchema, type ListPermissionSnapshotsQuery } from "./schemas/permissions.schema.js";

// Domain Services
export {
    AuthService,
    type AuthServiceDependencies,
    type AuthServiceUserRepository,
    type AuthSessionResult,
    type LoginInput,
    type SessionMetadata,
    type SignupInput,
} from "./services/auth.service.js";
export {
    UsersService,
    toPublicCoreUser,
    type AdminUserDetail,
    type AdminUserRoleSummary,
    type ListUsersResult,
    type PublicCoreUser,
    type SoftDeleteUserResult,
    type UserProfileResult,
    type UsersServiceDependencies,
    type UsersServiceUserRepository,
} from "./services/users.service.js";
export {
    RolesService,
    type ListRolesResult,
    type RolesServiceDependencies,
    type SoftDeleteRoleResult,
} from "./services/roles.service.js";
export {
    PermissionsService,
    type ListPermissionSnapshotsResult,
    type PermissionsServiceDependencies,
} from "./services/permissions.service.js";
