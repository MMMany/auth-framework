import { DEFAULT_SYSTEM_ROLE_CODES } from "../config/defaults.js";
import type { SystemRoleCodesConfig } from "../config/types.js";
import { AppError, ErrorCode } from "../errors/app-error.js";
import { noopLogger, type AuthLogger } from "../logger/logger.js";
import { emitAuditEvent, type AuthAuditSink } from "../ports/audit.port.js";
import type { RefreshTokenStore } from "../ports/refresh-token.store.js";
import type { RoleRepository } from "../ports/role.repository.js";
import type { BaseListUsersQuery, CoreUser, UserRepository } from "../ports/user.repository.js";
import type { AuthUserContext, RbacEngine } from "../rbac/rbac.engine.js";
import type { ApprovalBody } from "../schemas/users.schema.js";
import { hashPassword, verifyPassword } from "../security/password.js";

export type PublicCoreUser<TUser extends CoreUser = CoreUser> = Omit<TUser, "passwordHash">;

export function toPublicCoreUser<TUser extends CoreUser>(user: TUser): PublicCoreUser<TUser> {
    const { passwordHash: _passwordHash, ...publicUser } = user;
    return publicUser;
}

export interface UserProfileResult<TUser extends CoreUser = CoreUser, TPermission extends string = string> {
    user: PublicCoreUser<TUser>;
    roles: string[];
    permissions: TPermission[];
}

export interface AdminUserRoleSummary {
    id: string;
    code: string;
    name: string;
    isSystem: boolean;
}

export interface AdminUserDetail<TUser extends CoreUser = CoreUser> {
    user: PublicCoreUser<TUser>;
    roleIds: string[];
    roles: AdminUserRoleSummary[];
}

export interface ListUsersResult<TUser extends CoreUser = CoreUser> {
    items: AdminUserDetail<TUser>[];
    page: number;
    limit: number;
    total: number;
}

export interface SoftDeleteUserResult {
    id: string;
    userId: string;
    deleted: true;
    deletedAt: Date;
    deletedBy: string;
}

export type UsersServiceUserRepository<
    TUser extends CoreUser = CoreUser,
    TUpdateExtra = Record<never, never>,
    TListFilter = Record<never, never>,
> = Omit<UserRepository<TUser, never, TUpdateExtra, TListFilter>, "create" | "existsByUserId">;

export interface UsersServiceDependencies<
    TUser extends CoreUser = CoreUser,
    TUpdateExtra = Record<never, never>,
    TListFilter = Record<never, never>,
    TPermission extends string = string,
> {
    users: UsersServiceUserRepository<TUser, TUpdateExtra, TListFilter>;
    roles: RoleRepository;
    refreshTokenStore: RefreshTokenStore;
    rbac: RbacEngine<TUser, TPermission>;
    systemRoleCodes?: Partial<SystemRoleCodesConfig>;
    onAuditEvent?: AuthAuditSink;
    logger?: AuthLogger;
}

export class UsersService<
    TUser extends CoreUser = CoreUser,
    TUpdateExtra = Record<never, never>,
    TListFilter = Record<never, never>,
    TPermission extends string = string,
> {
    private readonly users: UsersServiceUserRepository<TUser, TUpdateExtra, TListFilter>;
    private readonly roles: RoleRepository;
    private readonly refreshTokenStore: RefreshTokenStore;
    private readonly rbac: RbacEngine<TUser, TPermission>;
    private readonly systemRoleCodes: SystemRoleCodesConfig;
    private readonly onAuditEvent?: AuthAuditSink;
    private readonly logger: AuthLogger;

    constructor(deps: UsersServiceDependencies<TUser, TUpdateExtra, TListFilter, TPermission>) {
        this.users = deps.users;
        this.roles = deps.roles;
        this.refreshTokenStore = deps.refreshTokenStore;
        this.rbac = deps.rbac;
        this.systemRoleCodes = {
            superAdmin: deps.systemRoleCodes?.superAdmin ?? DEFAULT_SYSTEM_ROLE_CODES.superAdmin,
            defaultUser: deps.systemRoleCodes?.defaultUser ?? DEFAULT_SYSTEM_ROLE_CODES.defaultUser,
        };
        this.onAuditEvent = deps.onAuditEvent;
        this.logger = (deps.logger ?? noopLogger).child("users");
    }

    private async loadActiveRolesMap(roleIds: readonly string[]): Promise<Map<string, AdminUserRoleSummary>> {
        const uniqueIds = Array.from(new Set(roleIds));
        if (uniqueIds.length === 0) {
            return new Map();
        }

        const activeRoles = await this.roles.findActiveByIds(uniqueIds);
        const rolesMap = new Map<string, AdminUserRoleSummary>();
        for (const role of activeRoles) {
            rolesMap.set(role.id, {
                id: role.id,
                code: role.code,
                name: role.name,
                isSystem: role.isSystem,
            });
        }

        return rolesMap;
    }

    private toAdminUserDetail(
        user: TUser,
        rolesMap: ReadonlyMap<string, AdminUserRoleSummary>,
    ): AdminUserDetail<TUser> {
        const resolvedRoleMap = new Map<string, AdminUserRoleSummary>();
        for (const roleId of user.roleIds) {
            const role = rolesMap.get(roleId);
            if (role) {
                resolvedRoleMap.set(role.id, role);
            }
        }

        const roles = Array.from(resolvedRoleMap.values()).sort((a, b) => a.code.localeCompare(b.code));

        return {
            user: toPublicCoreUser(user),
            roleIds: roles.map((role) => role.id),
            roles,
        };
    }

    private async resolveValidatedActiveRoleIds(roleIds: readonly string[]): Promise<string[]> {
        const uniqueIds = Array.from(new Set(roleIds));
        if (uniqueIds.length === 0) {
            return [];
        }

        const foundRoles = await this.roles.findActiveByIds(uniqueIds);
        if (foundRoles.length !== uniqueIds.length) {
            const foundSet = new Set(foundRoles.map((role) => role.id));
            const missingRoleIds = uniqueIds.filter((id) => !foundSet.has(id));
            throw new AppError(404, ErrorCode.ROLE_NOT_FOUND, "One or more roles were not found", {
                missingRoleIds,
            });
        }

        return uniqueIds;
    }

    private async resolveApprovalRoleIds(roleIds?: readonly string[]): Promise<string[]> {
        if (roleIds && roleIds.length > 0) {
            return this.resolveValidatedActiveRoleIds(roleIds);
        }

        const defaultRole = await this.roles.findActiveByCode(this.systemRoleCodes.defaultUser);
        if (!defaultRole) {
            throw new AppError(
                404,
                ErrorCode.ROLE_NOT_FOUND,
                `Default ${this.systemRoleCodes.defaultUser} role not found`,
            );
        }
        return [defaultRole.id];
    }

    private async handleAtomicStatusTransitionNull(targetId: string, action: "approve" | "reject"): Promise<never> {
        const current = await this.users.findActiveById(targetId);
        if (current) {
            throw new AppError(
                409,
                ErrorCode.USER_INVALID_STATUS_TRANSITION,
                `Cannot ${action} user in ${current.status} status`,
            );
        }
        throw new AppError(404, ErrorCode.USER_NOT_FOUND, "User not found");
    }

    private async approveUser(
        actorId: string,
        user: TUser,
        input: ApprovalBody,
        now: Date,
    ): Promise<AdminUserDetail<TUser>> {
        if (user.status === "ACTIVE") {
            throw new AppError(409, ErrorCode.USER_INVALID_STATUS_TRANSITION, "User is already active");
        }

        const assignedRoleIds = await this.resolveApprovalRoleIds(input.roleIds);
        const updated = await this.users.approve(user.id, {
            approvedBy: actorId,
            approvedAt: now,
            roleIds: assignedRoleIds,
            expectedStatus: user.status,
        });
        if (!updated) {
            return this.handleAtomicStatusTransitionNull(user.id, "approve");
        }

        this.logger.info("Admin approved user registration", {
            actorId,
            targetId: user.id,
            targetUserId: updated.userId,
            previousStatus: user.status,
        });

        await emitAuditEvent(
            this.onAuditEvent,
            {
                type: "user.approved",
                actorId,
                targetId: updated.id,
                userId: updated.userId,
                metadata: { previousStatus: user.status, roleIds: assignedRoleIds },
            },
            this.logger,
        );

        const rolesMap = await this.loadActiveRolesMap(updated.roleIds);
        return this.toAdminUserDetail(updated, rolesMap);
    }

    private async rejectUser(
        actorId: string,
        user: TUser,
        input: ApprovalBody,
        now: Date,
    ): Promise<AdminUserDetail<TUser>> {
        if (user.status !== "PENDING") {
            throw new AppError(
                409,
                ErrorCode.USER_INVALID_STATUS_TRANSITION,
                `Cannot reject user in ${user.status} status`,
            );
        }

        const updated = await this.users.reject(user.id, {
            approvedBy: actorId,
            approvedAt: now,
            reason: input.reason ?? null,
        });
        if (!updated) {
            return this.handleAtomicStatusTransitionNull(user.id, "reject");
        }

        this.logger.info("Admin rejected user registration", {
            actorId,
            targetId: user.id,
            targetUserId: updated.userId,
        });

        await emitAuditEvent(
            this.onAuditEvent,
            {
                type: "user.rejected",
                actorId,
                targetId: updated.id,
                userId: updated.userId,
                metadata: { reason: input.reason ?? null },
            },
            this.logger,
        );

        const rolesMap = await this.loadActiveRolesMap(updated.roleIds);
        return this.toAdminUserDetail(updated, rolesMap);
    }

    async getMyProfile(
        userId: string,
        authContext?: AuthUserContext<TUser, TPermission>,
    ): Promise<UserProfileResult<TUser, TPermission>> {
        const user = await this.users.findActiveById(userId);
        if (!user) {
            throw new AppError(404, ErrorCode.USER_NOT_FOUND, "User not found");
        }

        const resolvedAuth = authContext ?? (await this.rbac.resolveUserAuthContext(user));

        return {
            user: toPublicCoreUser(user),
            roles: [...resolvedAuth.roleCodes].sort(),
            permissions: Array.from(resolvedAuth.permissions).sort() as TPermission[],
        };
    }

    async changeMyPassword(userId: string, currentPassword: string, newPassword: string): Promise<void> {
        const user = await this.users.findActiveById(userId);
        if (!user) {
            throw new AppError(404, ErrorCode.USER_NOT_FOUND, "User not found");
        }

        const passwordMatches = await verifyPassword(currentPassword, user.passwordHash);
        if (!passwordMatches) {
            throw new AppError(401, ErrorCode.AUTH_INVALID_CREDENTIALS, "Current password is incorrect");
        }

        const nextPasswordHash = await hashPassword(newPassword);
        const updated = await this.users.updatePasswordAndIncrementTokenVersion(user.id, nextPasswordHash);
        if (!updated) {
            throw new AppError(404, ErrorCode.USER_NOT_FOUND, "User not found");
        }

        await this.refreshTokenStore.revokeAllByUserId(user.id);

        this.logger.info("User changed own password and revoked all sessions", {
            id: user.id,
            userId: user.userId,
        });

        await emitAuditEvent(
            this.onAuditEvent,
            {
                type: "user.password.changed",
                actorId: user.id,
                targetId: user.id,
                userId: user.userId,
            },
            this.logger,
        );
    }

    async listUsers(query: BaseListUsersQuery & TListFilter): Promise<ListUsersResult<TUser>> {
        if (!this.users.list) {
            throw new AppError(
                501,
                ErrorCode.NOT_IMPLEMENTED,
                "UserRepository.list is not implemented by this repository",
            );
        }

        const { items: users, total } = await this.users.list(query);
        const allRoleIds = users.flatMap((user) => user.roleIds);
        const rolesMap = await this.loadActiveRolesMap(allRoleIds);

        return {
            items: users.map((user) => this.toAdminUserDetail(user, rolesMap)),
            page: query.page,
            limit: query.limit,
            total,
        };
    }

    async getUserById(targetId: string): Promise<AdminUserDetail<TUser>> {
        const user = await this.users.findById(targetId);
        if (!user) {
            throw new AppError(404, ErrorCode.USER_NOT_FOUND, "User not found");
        }

        const rolesMap = await this.loadActiveRolesMap(user.roleIds);
        return this.toAdminUserDetail(user, rolesMap);
    }

    async approveOrRejectUser(actorId: string, targetId: string, input: ApprovalBody): Promise<AdminUserDetail<TUser>> {
        const user = await this.users.findActiveById(targetId);
        if (!user) {
            throw new AppError(404, ErrorCode.USER_NOT_FOUND, "User not found");
        }

        const now = new Date();
        if (input.decision === "APPROVE") {
            return this.approveUser(actorId, user, input, now);
        }

        return this.rejectUser(actorId, user, input, now);
    }

    async updateUserProfile(targetId: string, input: TUpdateExtra, actorId?: string): Promise<AdminUserDetail<TUser>> {
        if (!this.users.updateProfile) {
            throw new AppError(
                501,
                ErrorCode.NOT_IMPLEMENTED,
                "UserRepository.updateProfile is not implemented by this repository",
            );
        }

        const updated = await this.users.updateProfile(targetId, input);
        if (!updated) {
            throw new AppError(404, ErrorCode.USER_NOT_FOUND, "User not found");
        }

        this.logger.info("Admin updated user profile", {
            targetId,
            targetUserId: updated.userId,
        });

        await emitAuditEvent(
            this.onAuditEvent,
            {
                type: "user.profile.updated",
                actorId,
                targetId: updated.id,
                userId: updated.userId,
            },
            this.logger,
        );

        const rolesMap = await this.loadActiveRolesMap(updated.roleIds);
        return this.toAdminUserDetail(updated, rolesMap);
    }

    async softDeleteUser(actorId: string, targetId: string): Promise<SoftDeleteUserResult> {
        if (actorId === targetId) {
            throw new AppError(
                400,
                ErrorCode.USER_SELF_ACTION_FORBIDDEN,
                "Administrators cannot delete their own account",
            );
        }

        const deletedAt = new Date();
        const updated = await this.users.softDelete(targetId, {
            deletedBy: actorId,
            deletedAt,
        });
        if (!updated) {
            throw new AppError(404, ErrorCode.USER_NOT_FOUND, "User not found");
        }

        await this.refreshTokenStore.revokeAllByUserId(targetId, deletedAt);

        this.logger.info("Admin soft-deleted user and revoked all sessions", {
            actorId,
            targetId,
            targetUserId: updated.userId,
        });

        await emitAuditEvent(
            this.onAuditEvent,
            {
                type: "user.soft_deleted",
                actorId,
                targetId: updated.id,
                userId: updated.userId,
            },
            this.logger,
        );

        return {
            id: updated.id,
            userId: updated.userId,
            deleted: true,
            deletedAt,
            deletedBy: actorId,
        };
    }

    async assignRoles(actorId: string, targetId: string, roleIds: readonly string[]): Promise<AdminUserDetail<TUser>> {
        const user = await this.users.findActiveById(targetId);
        if (!user) {
            throw new AppError(404, ErrorCode.USER_NOT_FOUND, "User not found");
        }

        const validatedRoleIds = await this.resolveValidatedActiveRoleIds(roleIds);
        const updated = await this.users.addRoles(targetId, validatedRoleIds);
        if (!updated) {
            throw new AppError(404, ErrorCode.USER_NOT_FOUND, "User not found");
        }

        this.logger.info("Admin assigned roles to user", {
            actorId,
            targetId,
            targetUserId: updated.userId,
            roleIds: validatedRoleIds,
        });

        await emitAuditEvent(
            this.onAuditEvent,
            {
                type: "user.roles.assigned",
                actorId,
                targetId: updated.id,
                userId: updated.userId,
                metadata: { roleIds: validatedRoleIds },
            },
            this.logger,
        );

        const rolesMap = await this.loadActiveRolesMap(updated.roleIds);
        return this.toAdminUserDetail(updated, rolesMap);
    }

    async revokeRole(actorId: string, targetId: string, roleId: string): Promise<AdminUserDetail<TUser>> {
        const user = await this.users.findActiveById(targetId);
        if (!user) {
            throw new AppError(404, ErrorCode.USER_NOT_FOUND, "User not found");
        }

        const role = await this.roles.findById(roleId);
        if (!role) {
            throw new AppError(404, ErrorCode.ROLE_NOT_FOUND, "Role not found");
        }

        if (actorId === targetId && role.code === this.systemRoleCodes.superAdmin) {
            throw new AppError(
                400,
                ErrorCode.USER_SELF_ROLE_LOCKOUT,
                `Administrators cannot revoke ${this.systemRoleCodes.superAdmin} role from themselves`,
            );
        }

        const updated = await this.users.removeRole(targetId, roleId);
        if (!updated) {
            throw new AppError(404, ErrorCode.USER_NOT_FOUND, "User not found");
        }

        this.logger.info("Admin revoked role from user", {
            actorId,
            targetId,
            targetUserId: updated.userId,
            roleId,
            roleCode: role.code,
        });

        await emitAuditEvent(
            this.onAuditEvent,
            {
                type: "user.role.revoked",
                actorId,
                targetId: updated.id,
                userId: updated.userId,
                metadata: { roleId, roleCode: role.code },
            },
            this.logger,
        );

        const rolesMap = await this.loadActiveRolesMap(updated.roleIds);
        return this.toAdminUserDetail(updated, rolesMap);
    }
}
