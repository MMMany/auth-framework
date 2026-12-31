import { AppError, ErrorCode } from "../errors/app-error.js";
import { noopLogger, type AuthLogger } from "../logger/logger.js";
import { emitAuditEvent, type AuthAuditSink } from "../ports/audit.port.js";
import type { PermissionSnapshotRepository } from "../ports/permission-snapshot.repository.js";
import type { RoleRecord, RoleRepository, UpdateRoleRecordInput } from "../ports/role.repository.js";
import type { CreateRoleBody, ListRolesQuery, UpdateRoleBody } from "../schemas/roles.schema.js";

export interface ListRolesResult {
    items: RoleRecord[];
    page: number;
    limit: number;
    total: number;
}

export interface SoftDeleteRoleResult {
    id: string;
    code: string;
    deleted: true;
    deletedAt: Date;
    deletedBy: string;
}

export interface RolesServiceDependencies {
    roles: RoleRepository;
    users: { hasActiveUserWithRole(roleId: string): Promise<boolean> };
    permissionSnapshots: PermissionSnapshotRepository;
    rbac?: { invalidateRoles(ids?: readonly string[]): Promise<void> };
    onAuditEvent?: AuthAuditSink;
    logger?: AuthLogger;
}

export class RolesService {
    private readonly roles: RoleRepository;
    private readonly users: { hasActiveUserWithRole(roleId: string): Promise<boolean> };
    private readonly permissionSnapshots: PermissionSnapshotRepository;
    private readonly rbac?: { invalidateRoles(ids?: readonly string[]): Promise<void> };
    private readonly onAuditEvent?: AuthAuditSink;
    private readonly logger: AuthLogger;

    constructor(deps: RolesServiceDependencies) {
        this.roles = deps.roles;
        this.users = deps.users;
        this.permissionSnapshots = deps.permissionSnapshots;
        this.rbac = deps.rbac;
        this.onAuditEvent = deps.onAuditEvent;
        this.logger = (deps.logger ?? noopLogger).child("roles");
    }

    private async validateAndDeduplicatePermissionKeys(permissionKeys: readonly string[]): Promise<string[]> {
        const uniqueKeys = Array.from(new Set(permissionKeys));
        const latestSnapshot = await this.permissionSnapshots.findLatest();

        if (!latestSnapshot) {
            throw new AppError(
                404,
                ErrorCode.PERMISSION_SNAPSHOT_NOT_FOUND,
                "No permission snapshot found in database",
            );
        }

        const validKeys = new Set(latestSnapshot.permissions.map((item) => item.key));
        const invalidKeys = uniqueKeys.filter((key) => !validKeys.has(key));

        if (invalidKeys.length > 0) {
            throw new AppError(
                400,
                ErrorCode.PERMISSION_INVALID_KEYS,
                "One or more permission keys are not present in the latest permission snapshot",
                { invalidKeys },
            );
        }

        return uniqueKeys;
    }

    async listRoles(query: ListRolesQuery): Promise<ListRolesResult> {
        const { items, total } = await this.roles.list({
            includeDeleted: query.includeDeleted,
            page: query.page,
            limit: query.limit,
        });

        return {
            items,
            page: query.page,
            limit: query.limit,
            total,
        };
    }

    async getRoleById(roleId: string): Promise<RoleRecord> {
        const role = await this.roles.findById(roleId);
        if (!role) {
            throw new AppError(404, ErrorCode.ROLE_NOT_FOUND, "Role not found");
        }

        return role;
    }

    async createRole(input: CreateRoleBody, actorId?: string): Promise<RoleRecord> {
        const deduplicatedKeys = await this.validateAndDeduplicatePermissionKeys(input.permissionKeys);

        const existing = await this.roles.existsByCode(input.code);
        if (existing) {
            throw new AppError(409, ErrorCode.CONFLICT, "Role code already exists", {
                fields: ["code"],
            });
        }

        const created = await this.roles.create({
            code: input.code,
            name: input.name,
            description: input.description,
            permissionKeys: deduplicatedKeys,
            isSystem: false,
        });

        this.logger.info("Admin created role", {
            roleId: created.id,
            code: created.code,
            permissionCount: deduplicatedKeys.length,
        });

        await emitAuditEvent(
            this.onAuditEvent,
            {
                type: "role.created",
                actorId,
                targetId: created.id,
                metadata: { code: created.code, permissionCount: deduplicatedKeys.length },
            },
            this.logger,
        );

        return created;
    }

    async updateRole(roleId: string, input: UpdateRoleBody, actorId?: string): Promise<RoleRecord> {
        const existing = await this.roles.findActiveById(roleId);
        if (!existing) {
            throw new AppError(404, ErrorCode.ROLE_NOT_FOUND, "Role not found");
        }

        const updateFields: UpdateRoleRecordInput = {};
        if (input.name !== undefined) {
            updateFields.name = input.name;
        }
        if (input.description !== undefined) {
            updateFields.description = input.description;
        }
        if (input.permissionKeys !== undefined) {
            updateFields.permissionKeys = await this.validateAndDeduplicatePermissionKeys(input.permissionKeys);
        }

        const updated = await this.roles.update(roleId, updateFields);
        if (!updated) {
            throw new AppError(404, ErrorCode.ROLE_NOT_FOUND, "Role not found");
        }

        await this.rbac?.invalidateRoles([roleId]);

        this.logger.info("Admin updated role", {
            roleId,
            code: updated.code,
        });

        await emitAuditEvent(
            this.onAuditEvent,
            {
                type: "role.updated",
                actorId,
                targetId: updated.id,
                metadata: { code: updated.code },
            },
            this.logger,
        );

        return updated;
    }

    async softDeleteRole(actorId: string, roleId: string, force: boolean): Promise<SoftDeleteRoleResult> {
        const role = await this.roles.findActiveById(roleId);
        if (!role) {
            throw new AppError(404, ErrorCode.ROLE_NOT_FOUND, "Role not found");
        }

        if (role.isSystem) {
            throw new AppError(403, ErrorCode.ROLE_SYSTEM_PROTECTED, "System roles cannot be deleted");
        }

        if (!force) {
            const assignedToActiveUser = await this.users.hasActiveUserWithRole(role.id);
            if (assignedToActiveUser) {
                throw new AppError(
                    409,
                    ErrorCode.ROLE_IN_USE,
                    "Role is currently assigned to active users. Pass force=true to soft delete anyway.",
                );
            }
        }

        const deletedAt = new Date();
        const updated = await this.roles.softDelete(role.id, {
            deletedBy: actorId,
            deletedAt,
        });
        if (!updated) {
            throw new AppError(404, ErrorCode.ROLE_NOT_FOUND, "Role not found");
        }

        await this.rbac?.invalidateRoles([roleId]);

        this.logger.info("Admin soft-deleted role", {
            actorId,
            roleId,
            code: updated.code,
            force,
        });

        await emitAuditEvent(
            this.onAuditEvent,
            {
                type: "role.soft_deleted",
                actorId,
                targetId: updated.id,
                metadata: { code: updated.code, force },
            },
            this.logger,
        );

        return {
            id: updated.id,
            code: updated.code,
            deleted: true,
            deletedAt,
            deletedBy: actorId,
        };
    }
}
