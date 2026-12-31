import type { Connection } from "mongoose";
import {
    createAuthKit,
    createInMemoryLoginAttemptLimiter,
    createInMemoryRbacCache,
    type AuthAuditEvent,
    type AuthLogger,
    type CoreUser,
    type DefaultAuthPermissionKey,
    type RefreshTokenRecord,
    type RefreshTokenStore,
} from "auth-framework";
import { createMongooseRepositories, type CoreUserDoc } from "auth-framework/mongoose";

// #region custom-user
export interface TenantUser extends CoreUser {
    tenantId: string;
    employeeNo: string;
}

export interface TenantUserDoc extends CoreUserDoc {
    tenantId: string;
    employeeNo: string;
}

export interface TenantUserCreateExtra {
    tenantId: string;
    employeeNo: string;
}

export interface TenantUserUpdateExtra {
    tenantId?: string;
    employeeNo?: string;
}

export interface TenantUserListFilter {
    tenantId?: string;
}

export function createTenantRepositories(connection: Connection) {
    return createMongooseRepositories<
        TenantUser,
        TenantUserCreateExtra,
        TenantUserUpdateExtra,
        TenantUserListFilter,
        TenantUserDoc
    >({
        connection,
        collectionPrefix: "svc_",
        userExtension: {
            extraFields: {
                tenantId: { type: String, required: true, trim: true, maxlength: 64 },
                employeeNo: { type: String, required: true, trim: true, maxlength: 32 },
            },
            configureSchema: (schema) => {
                schema.index({ tenantId: 1, employeeNo: 1 });
            },
            toDomainExtra: (doc) => ({
                tenantId: doc.tenantId,
                employeeNo: doc.employeeNo,
            }),
            toCreateDocExtra: (input) => ({
                tenantId: input.tenantId,
                employeeNo: input.employeeNo,
            }),
            toUpdateFields: (input) => ({
                ...(input.tenantId !== undefined ? { tenantId: input.tenantId } : {}),
                ...(input.employeeNo !== undefined ? { employeeNo: input.employeeNo } : {}),
            }),
            buildListFilter: (query, baseFilter) => ({
                ...baseFilter,
                ...(query.tenantId ? { tenantId: query.tenantId } : {}),
            }),
            searchFields: ["userId", "tenantId", "employeeNo"],
        },
    });
}
// #endregion custom-user

// #region rbac-cache
export function createProductionAuthKitWithOps(
    connection: Connection,
    jwtSecret: string,
    logger: AuthLogger,
    publishAudit: (event: AuthAuditEvent) => Promise<void>,
) {
    const repositories = createTenantRepositories(connection);
    const cache = createInMemoryRbacCache({ ttlMs: 30_000, maxRoleEntries: 500 });
    const loginAttemptLimiter = createInMemoryLoginAttemptLimiter({
        maxAttempts: 5,
        windowMs: 15 * 60_000,
        lockDurationMs: 15 * 60_000,
    });

    return createAuthKit<
        TenantUser,
        DefaultAuthPermissionKey,
        TenantUserCreateExtra,
        TenantUserUpdateExtra,
        TenantUserListFilter
    >({
        jwt: { algorithm: "HS256", accessSecret: jwtSecret, accessExpiresIn: "15m" },
        refreshToken: { ttlDays: 14, transport: "body" },
        repositories,
        cache,
        loginAttemptLimiter,
        policy: {
            // 기본값 "APPROVAL_REQUIRED" 대신 즉시 활성화가 필요한 경우 "AUTO_ACTIVE" 선택
            signupPolicy: "APPROVAL_REQUIRED",
        },
        onAuditEvent: async (event) => {
            // 예외가 발생해도 인증/관리 요청을 실패시키지 않음 (best-effort 격리)
            await publishAudit(event);
        },
        logger,
    });
}
// #endregion rbac-cache

// #region custom-refresh-store
export interface CustomRefreshTokenStoreContract extends RefreshTokenStore {
    findByTokenHash(tokenHash: string): Promise<RefreshTokenRecord | null>;
}
// #endregion custom-refresh-store
