import type { z } from "zod";
import { noopLogger, type AuthLogger } from "../core/logger/logger.js";
import type { PermissionItem, PermissionSnapshotRepository } from "../core/ports/permission-snapshot.repository.js";
import type { RbacCacheAdapter } from "../core/ports/rbac-cache.adapter.js";
import type { RoleRepository } from "../core/ports/role.repository.js";
import type { CoreUser, UserRepository } from "../core/ports/user.repository.js";
import {
    appendPermissionSnapshot,
    initPermissionSnapshot,
    type AppendPermissionSnapshotResult,
    type InitPermissionSnapshotResult,
} from "./permissions.js";
import { seedRoles, type RolePreset, type SeedRolesResult } from "./roles.js";
import { seedUsers, type SeedUserEntry, type SeedUsersResult } from "./users.js";

export interface BootstrapAuthDeps<TUser extends CoreUser = CoreUser, TCreateExtra = Record<never, never>> {
    permissionSnapshots: PermissionSnapshotRepository;
    roles: RoleRepository;
    users?: Pick<UserRepository<TUser, TCreateExtra, never, never>, "findByUserId" | "create">;
    cache?: RbacCacheAdapter;
    logger?: AuthLogger;
}

export interface BootstrapAuthConfig<TCreateExtra = Record<never, never>> {
    permissions: readonly PermissionItem[];
    roles: readonly RolePreset[];
    users?: readonly SeedUserEntry<TCreateExtra>[];
}

export interface BootstrapAuthOptions {
    initNote?: string;
    appendNote?: string;
    dryRunUsers?: boolean;
    userIdSchema?: z.ZodType<string>;
    passwordSchema?: z.ZodType<string>;
}

export interface BootstrapAuthResult {
    permissionsInit: InitPermissionSnapshotResult;
    permissionsAppend?: AppendPermissionSnapshotResult;
    roles: SeedRolesResult;
    users?: SeedUsersResult;
}

export async function bootstrapAuth<TUser extends CoreUser = CoreUser, TCreateExtra = Record<never, never>>(
    deps: BootstrapAuthDeps<TUser, TCreateExtra>,
    config: BootstrapAuthConfig<TCreateExtra>,
    options: BootstrapAuthOptions = {},
): Promise<BootstrapAuthResult> {
    const logger = (deps.logger ?? noopLogger).child("cli:bootstrap");

    const permissionsDeps = {
        permissionSnapshots: deps.permissionSnapshots,
        cache: deps.cache,
        logger: deps.logger,
    };

    const permissionsInit = await initPermissionSnapshot(permissionsDeps, config.permissions, {
        note: options.initNote,
    });

    let permissionsAppend: AppendPermissionSnapshotResult | undefined;
    const trimmedAppendNote = options.appendNote?.trim();
    if (!permissionsInit.created && trimmedAppendNote && trimmedAppendNote.length > 0) {
        permissionsAppend = await appendPermissionSnapshot(permissionsDeps, config.permissions, {
            note: trimmedAppendNote,
        });
    }

    const rolesResult = await seedRoles(
        {
            roles: deps.roles,
            permissionSnapshots: deps.permissionSnapshots,
            cache: deps.cache,
            logger: deps.logger,
        },
        config.roles,
    );

    let usersResult: SeedUsersResult | undefined;
    if (config.users && config.users.length > 0) {
        if (!deps.users) {
            throw new Error("BootstrapAuthDeps.users is required when config.users is provided");
        }
        usersResult = await seedUsers(
            {
                users: deps.users,
                roles: deps.roles,
                logger: deps.logger,
            },
            config.users,
            {
                dryRun: options.dryRunUsers,
                userIdSchema: options.userIdSchema,
                passwordSchema: options.passwordSchema,
            },
        );
    }

    logger.info("Auth bootstrap completed", {
        permissionsCreated: permissionsInit.created,
        permissionsAppended: permissionsAppend?.appended ?? false,
        snapshotVersion: permissionsAppend?.snapshot.version ?? permissionsInit.snapshot.version,
        rolesCreatedCount: rolesResult.created.length,
        rolesSkippedCount: rolesResult.skipped.length,
        usersCreatedCount: usersResult?.created.length ?? 0,
        usersSkippedCount: usersResult?.skipped.length ?? 0,
    });

    return {
        permissionsInit,
        ...(permissionsAppend ? { permissionsAppend } : {}),
        roles: rolesResult,
        ...(usersResult ? { users: usersResult } : {}),
    };
}
