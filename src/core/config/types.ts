import type { z } from "zod";

export interface JwtConfig {
    accessSecret: string;
    accessExpiresIn: string;
}

export type RefreshCookieSameSite = "strict" | "lax" | "none";

export interface RefreshCookieConfig {
    name: string;
    path: string;
    secure: boolean;
    sameSite: RefreshCookieSameSite;
    domain?: string;
}

export type RefreshTokenTransport = "cookie" | "body";

export interface RefreshTokenConfig {
    ttlDays: number;
    transport: RefreshTokenTransport;
    cookie?: RefreshCookieConfig;
}

export interface SystemRoleCodesConfig {
    superAdmin: string;
    defaultUser: string;
}

export interface AuthRoutePermissionMap<TPermission extends string = string> {
    usersRead: TPermission;
    usersApprove: TPermission;
    usersUpdate: TPermission;
    usersDelete: TPermission;
    usersRolesAssign: TPermission;
    rolesRead: TPermission;
    rolesCreate: TPermission;
    rolesUpdate: TPermission;
    rolesDelete: TPermission;
    permissionsRead: TPermission;
}

export interface AuthPolicyConfig<TPermission extends string = string> {
    systemRoleCodes?: Partial<SystemRoleCodesConfig>;
    routePermissions?: Partial<AuthRoutePermissionMap<TPermission>>;
    passwordSchema?: z.ZodType<string>;
    userIdSchema?: z.ZodType<string>;
}
