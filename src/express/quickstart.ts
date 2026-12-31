import { bootstrapAuth, type BootstrapAuthResult } from "../cli/bootstrap.js";
import type { RolePreset } from "../cli/roles.js";
import type { SeedUserEntry } from "../cli/users.js";
import { DEFAULT_SYSTEM_ROLE_CODES } from "../core/config/defaults.js";
import type { AuthPolicyConfig, JwtConfig, RefreshTokenConfig, SystemRoleCodesConfig } from "../core/config/types.js";
import type { AuthLogger } from "../core/logger/logger.js";
import {
    createInMemoryRepositories,
    type InMemoryRepositories,
    type InMemoryUserRepositoryOptions,
} from "../core/memory/index.js";
import type { AuthAuditSink } from "../core/ports/audit.port.js";
import type { LoginAttemptLimiter } from "../core/ports/login-attempt-limiter.port.js";
import type { PermissionItem } from "../core/ports/permission-snapshot.repository.js";
import type { RbacCacheAdapter } from "../core/ports/rbac-cache.adapter.js";
import type { CoreUser } from "../core/ports/user.repository.js";
import { DEFAULT_AUTH_PERMISSIONS, type DefaultAuthPermissionKey } from "../core/rbac/default-permissions.js";
import { generateRandomToken } from "../core/security/hash.js";
import type { MailProvider, PasswordResetConfig, PasswordResetTokenStore } from "../password-reset/port.js";
import { createAuthKit, type AuthKit, type AuthKitHttpConfig } from "./auth-kit.js";

export interface QuickstartPasswordResetConfig<TUser extends CoreUser = CoreUser> {
    config: PasswordResetConfig<TUser>;
    mailProvider: MailProvider;
    tokenStore?: PasswordResetTokenStore;
}

export interface QuickstartAuthKitOptions<
    TUser extends CoreUser = CoreUser,
    TPermission extends string = DefaultAuthPermissionKey,
    TCreateExtra = Record<never, never>,
    TUpdateExtra = Record<never, never>,
    TListFilter = Record<never, never>,
> {
    jwt?: JwtConfig;
    refreshToken?: RefreshTokenConfig;
    logger?: AuthLogger;
    cache?: RbacCacheAdapter;
    policy?: AuthPolicyConfig<TPermission>;
    http?: AuthKitHttpConfig<TUser>;
    onAuditEvent?: AuthAuditSink;
    loginAttemptLimiter?: LoginAttemptLimiter;
    passwordReset?: QuickstartPasswordResetConfig<TUser>;
    repositoryOptions?: InMemoryUserRepositoryOptions<TUser, TUpdateExtra, TListFilter>;
    permissions?: readonly PermissionItem[];
    extraPermissions?: readonly PermissionItem[];
    roles?: readonly RolePreset[];
    extraRoles?: readonly RolePreset[];
    seedUsers?: readonly SeedUserEntry<TCreateExtra>[];
    bootstrapNote?: string;
}

export interface QuickstartAuthKit<
    TUser extends CoreUser = CoreUser,
    TPermission extends string = DefaultAuthPermissionKey,
    TCreateExtra = Record<never, never>,
    TUpdateExtra = Record<never, never>,
    TListFilter = Record<never, never>,
> extends AuthKit<TUser, TPermission, TCreateExtra, TUpdateExtra, TListFilter> {
    repositories: InMemoryRepositories<TUser, TCreateExtra, TUpdateExtra, TListFilter>;
    bootstrap: BootstrapAuthResult;
}

function resolveQuickstartPermissions(
    permissions?: readonly PermissionItem[],
    extraPermissions?: readonly PermissionItem[],
): PermissionItem[] {
    const base = permissions ?? DEFAULT_AUTH_PERMISSIONS;
    return extraPermissions && extraPermissions.length > 0 ? [...base, ...extraPermissions] : [...base];
}

function buildDefaultQuickstartRoles(
    permissions: readonly PermissionItem[],
    systemRoleCodes?: Partial<SystemRoleCodesConfig>,
): RolePreset[] {
    const superAdminCode = systemRoleCodes?.superAdmin ?? DEFAULT_SYSTEM_ROLE_CODES.superAdmin;
    const defaultUserCode = systemRoleCodes?.defaultUser ?? DEFAULT_SYSTEM_ROLE_CODES.defaultUser;

    return [
        {
            code: superAdminCode,
            name: "Super Administrator",
            description: "System super administrator with all permissions",
            permissionKeys: permissions.map((item) => item.key),
            isSystem: true,
        },
        {
            code: defaultUserCode,
            name: "Standard User",
            description: "Default authenticated user role",
            permissionKeys: [],
            isSystem: true,
        },
    ];
}

function resolveQuickstartRoles(
    permissions: readonly PermissionItem[],
    systemRoleCodes: Partial<SystemRoleCodesConfig> | undefined,
    roles?: readonly RolePreset[],
    extraRoles?: readonly RolePreset[],
): RolePreset[] {
    const base = roles ?? buildDefaultQuickstartRoles(permissions, systemRoleCodes);
    return extraRoles && extraRoles.length > 0 ? [...base, ...extraRoles] : [...base];
}

export async function createQuickstartAuthKit<
    TUser extends CoreUser = CoreUser,
    TPermission extends string = DefaultAuthPermissionKey,
    TCreateExtra = Record<never, never>,
    TUpdateExtra = Record<never, never>,
    TListFilter = Record<never, never>,
>(
    options?: QuickstartAuthKitOptions<TUser, TPermission, TCreateExtra, TUpdateExtra, TListFilter>,
): Promise<QuickstartAuthKit<TUser, TPermission, TCreateExtra, TUpdateExtra, TListFilter>> {
    const repositories = createInMemoryRepositories<TUser, TCreateExtra, TUpdateExtra, TListFilter>(
        options?.repositoryOptions,
    );

    const jwt: JwtConfig = options?.jwt ?? {
        algorithm: "HS256",
        accessSecret: generateRandomToken(32),
        accessExpiresIn: "15m",
    };

    const refreshToken: RefreshTokenConfig = options?.refreshToken ?? {
        ttlDays: 7,
        transport: "body",
    };

    const policy: AuthPolicyConfig<TPermission> = {
        ...options?.policy,
        signupPolicy: options?.policy?.signupPolicy ?? "APPROVAL_REQUIRED",
    };

    const resolvedPermissions = resolveQuickstartPermissions(options?.permissions, options?.extraPermissions);
    const resolvedRoles = resolveQuickstartRoles(
        resolvedPermissions,
        policy.systemRoleCodes,
        options?.roles,
        options?.extraRoles,
    );

    const bootstrap = await bootstrapAuth(
        {
            permissionSnapshots: repositories.permissionSnapshots,
            roles: repositories.roles,
            users: repositories.users,
            cache: options?.cache,
            logger: options?.logger,
        },
        {
            permissions: resolvedPermissions,
            roles: resolvedRoles,
            users: options?.seedUsers,
        },
        {
            initNote: options?.bootstrapNote ?? "quickstart initial snapshot",
            userIdSchema: policy.userIdSchema,
            passwordSchema: policy.passwordSchema,
        },
    );

    const authKit = createAuthKit<TUser, TPermission, TCreateExtra, TUpdateExtra, TListFilter>({
        jwt,
        refreshToken,
        repositories: {
            users: repositories.users,
            roles: repositories.roles,
            permissionSnapshots: repositories.permissionSnapshots,
            refreshTokenStore: repositories.refreshTokenStore,
        },
        logger: options?.logger,
        cache: options?.cache,
        policy,
        http: options?.http,
        onAuditEvent: options?.onAuditEvent,
        loginAttemptLimiter: options?.loginAttemptLimiter,
        ...(options?.passwordReset
            ? {
                  passwordReset: {
                      config: options.passwordReset.config,
                      mailProvider: options.passwordReset.mailProvider,
                      tokenStore: options.passwordReset.tokenStore ?? repositories.passwordResetTokenStore,
                  },
              }
            : {}),
    });

    return {
        ...authKit,
        repositories,
        bootstrap,
    };
}
