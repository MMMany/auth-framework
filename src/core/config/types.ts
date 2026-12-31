import type { z } from "zod";

export interface Hs256JwtConfig {
    algorithm?: "HS256";
    accessSecret: string;
    accessExpiresIn: string;
    kid?: string;
    verificationSecrets?: readonly string[] | Readonly<Record<string, string>>;
    issuer?: string;
    audience?: string | readonly string[];
}

export interface AsymmetricJwtConfig {
    algorithm: "RS256" | "ES256";
    privateKey: string;
    publicKey: string;
    accessExpiresIn: string;
    kid?: string;
    verificationKeys?: Readonly<Record<string, string>>;
    issuer?: string;
    audience?: string | readonly string[];
}

export type JwtConfig = Hs256JwtConfig | AsymmetricJwtConfig;

export type SignupPolicy = "APPROVAL_REQUIRED" | "AUTO_ACTIVE";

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
    signupPolicy?: SignupPolicy;
    systemRoleCodes?: Partial<SystemRoleCodesConfig>;
    routePermissions?: Partial<AuthRoutePermissionMap<TPermission>>;
    passwordSchema?: z.ZodType<string>;
    userIdSchema?: z.ZodType<string>;
}
