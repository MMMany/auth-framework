import { noopLogger, type AuthLogger } from "../core/logger/logger.js";
import type { PermissionSnapshotRepository } from "../core/ports/permission-snapshot.repository.js";
import type { RbacCacheAdapter } from "../core/ports/rbac-cache.adapter.js";
import type { RoleRecord, RoleRepository } from "../core/ports/role.repository.js";

export interface RolePreset {
    code: string;
    name: string;
    description: string;
    permissionKeys: readonly string[];
    isSystem: boolean;
}

export interface SeedRolesDeps {
    roles: RoleRepository;
    permissionSnapshots: PermissionSnapshotRepository;
    cache?: RbacCacheAdapter;
    logger?: AuthLogger;
}

export interface SeedRolesResult {
    snapshotVersion: number;
    created: RoleRecord[];
    skipped: RoleRecord[];
}

export async function seedRoles(deps: SeedRolesDeps, presets: readonly RolePreset[]): Promise<SeedRolesResult> {
    const logger = (deps.logger ?? noopLogger).child("cli:roles");

    const latestSnapshot = await deps.permissionSnapshots.findLatest();
    if (!latestSnapshot) {
        throw new Error("No permission snapshot found. Run initPermissionSnapshot before seeding roles.");
    }

    const snapshotKeys = new Set(latestSnapshot.permissions.map((permission) => permission.key));

    // Fail-fast: validate all preset codes and permission keys before writing any role
    const normalizedPresets = presets.map((preset) => {
        const normalizedCode = preset.code.trim().toUpperCase();
        if (normalizedCode.length === 0) {
            throw new Error("Role preset code must not be empty");
        }

        const missingKeys = preset.permissionKeys.filter((key) => !snapshotKeys.has(key));
        if (missingKeys.length > 0) {
            throw new Error(
                `Role preset "${normalizedCode}" references permission key(s) missing from latest snapshot v${latestSnapshot.version}: ${missingKeys.join(", ")}`,
            );
        }

        return {
            code: normalizedCode,
            name: preset.name.trim(),
            description: preset.description.trim(),
            permissionKeys: Array.from(new Set(preset.permissionKeys)),
            isSystem: preset.isSystem,
        };
    });

    const created: RoleRecord[] = [];
    const skipped: RoleRecord[] = [];

    for (const preset of normalizedPresets) {
        const existing = await deps.roles.findByCode(preset.code);
        if (existing) {
            skipped.push(existing);
            continue;
        }

        const role = await deps.roles.create({
            code: preset.code,
            name: preset.name,
            description: preset.description,
            permissionKeys: preset.permissionKeys,
            isSystem: preset.isSystem,
        });
        created.push(role);
    }

    if (created.length > 0) {
        await deps.cache?.invalidateRoles?.();
    }

    logger.info("Role seeding completed", {
        snapshotVersion: latestSnapshot.version,
        created: created.map((role) => role.code),
        skipped: skipped.map((role) => role.code),
    });

    return {
        snapshotVersion: latestSnapshot.version,
        created,
        skipped,
    };
}
