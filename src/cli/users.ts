import { z } from "zod";
import { createDefaultPasswordSchema, createDefaultUserIdSchema } from "../core/config/defaults.js";
import { noopLogger, type AuthLogger } from "../core/logger/logger.js";
import type { RoleRepository } from "../core/ports/role.repository.js";
import type { CoreUser, CreateCoreUserInput, UserRepository, UserStatus } from "../core/ports/user.repository.js";
import { hashPassword } from "../core/security/password.js";

const UserStatusSchema = z.enum(["ACTIVE", "PENDING", "REJECTED"]);
const RoleCodeSchema = z
    .string()
    .trim()
    .min(1, "Role code must not be empty")
    .transform((code) => code.toUpperCase());

export interface SeedUserEntry<TCreateExtra = Record<never, never>> {
    userId: string;
    password: string;
    roles: readonly string[];
    status?: UserStatus;
    extra?: TCreateExtra;
}

export interface SeedUsersDeps<TUser extends CoreUser = CoreUser, TCreateExtra = Record<never, never>> {
    users: Pick<UserRepository<TUser, TCreateExtra, never, never>, "existsByUserId" | "create">;
    roles: RoleRepository;
    logger?: AuthLogger;
}

export interface SeedUsersOptions {
    dryRun?: boolean;
    userIdSchema?: z.ZodType<string>;
    passwordSchema?: z.ZodType<string>;
}

export interface SeededUserSummary {
    id?: string;
    userId: string;
    status: UserStatus;
    roles: string[];
}

export interface SkippedSeedUser {
    userId: string;
    reason: "ALREADY_EXISTS";
}

export interface SeedUsersResult {
    dryRun: boolean;
    created: SeededUserSummary[];
    skipped: SkippedSeedUser[];
}

interface NormalizedSeedUserEntry<TCreateExtra> {
    userId: string;
    password: string;
    roles: string[];
    status: UserStatus;
    extra?: TCreateExtra;
}

function validateAndNormalizeEntries<TCreateExtra>(
    entries: readonly SeedUserEntry<TCreateExtra>[],
    userIdSchema: z.ZodType<string>,
    passwordSchema: z.ZodType<string>,
): NormalizedSeedUserEntry<TCreateExtra>[] {
    const normalized: NormalizedSeedUserEntry<TCreateExtra>[] = [];
    const seenUserIds = new Set<string>();
    const duplicateUserIds = new Set<string>();

    for (let index = 0; index < entries.length; index += 1) {
        const entry = entries[index];

        const parsedUserId = userIdSchema.safeParse(entry.userId);
        if (!parsedUserId.success) {
            const details = parsedUserId.error.issues.map((issue) => issue.message).join("; ");
            throw new Error(`Invalid seed userId at index ${index}: ${details}`);
        }
        const userId = parsedUserId.data;

        const parsedPassword = passwordSchema.safeParse(entry.password);
        if (!parsedPassword.success) {
            const details = parsedPassword.error.issues.map((issue) => issue.message).join("; ");
            throw new Error(`Invalid seed password for user "${userId}" at index ${index}: ${details}`);
        }
        const password = parsedPassword.data;

        const parsedStatus = UserStatusSchema.safeParse(entry.status ?? "ACTIVE");
        if (!parsedStatus.success) {
            const details = parsedStatus.error.issues.map((issue) => issue.message).join("; ");
            throw new Error(`Invalid seed status for user "${userId}" at index ${index}: ${details}`);
        }

        const parsedRoles = z.array(RoleCodeSchema).safeParse(entry.roles);
        if (!parsedRoles.success) {
            const details = parsedRoles.error.issues.map((issue) => issue.message).join("; ");
            throw new Error(`Invalid seed roles for user "${userId}" at index ${index}: ${details}`);
        }

        if (seenUserIds.has(userId)) {
            duplicateUserIds.add(userId);
        } else {
            seenUserIds.add(userId);
        }

        normalized.push({
            userId,
            password,
            roles: Array.from(new Set(parsedRoles.data)),
            status: parsedStatus.data,
            extra: entry.extra,
        });
    }

    if (duplicateUserIds.size > 0) {
        throw new Error(
            `Duplicate userId(s) found in seed users input: ${Array.from(duplicateUserIds).sort().join(", ")}`,
        );
    }

    return normalized;
}

export async function seedUsers<TUser extends CoreUser = CoreUser, TCreateExtra = Record<never, never>>(
    deps: SeedUsersDeps<TUser, TCreateExtra>,
    entries: readonly SeedUserEntry<TCreateExtra>[],
    options: SeedUsersOptions = {},
): Promise<SeedUsersResult> {
    const logger = (deps.logger ?? noopLogger).child("cli:users");
    const dryRun = options.dryRun === true;
    const userIdSchema = options.userIdSchema ?? createDefaultUserIdSchema();
    const passwordSchema = options.passwordSchema ?? createDefaultPasswordSchema();

    // 1. Fail-fast: validate all entries and detect duplicate userIds before touching repositories
    const normalizedEntries = validateAndNormalizeEntries(entries, userIdSchema, passwordSchema);

    // 2. Fail-fast: verify all referenced role codes exist as active roles before writing any users
    const requiredRoleCodes = Array.from(new Set(normalizedEntries.flatMap((entry) => entry.roles))).sort((a, b) => {
        if (a < b) {
            return -1;
        }
        if (a > b) {
            return 1;
        }
        return 0;
    });

    const roleLookups = await Promise.all(
        requiredRoleCodes.map(async (code) => ({
            code,
            role: await deps.roles.findActiveByCode(code),
        })),
    );

    const roleIdByCode = new Map<string, string>();
    const missingRoleCodes: string[] = [];
    for (const { code, role } of roleLookups) {
        if (role) {
            roleIdByCode.set(code, role.id);
        } else {
            missingRoleCodes.push(code);
        }
    }

    if (missingRoleCodes.length > 0) {
        throw new Error(
            `Active role(s) not found: ${missingRoleCodes.join(", ")}. Seed or create missing roles first.`,
        );
    }

    // 3. Create users or preview in dry-run mode
    const created: SeededUserSummary[] = [];
    const skipped: SkippedSeedUser[] = [];

    for (const entry of normalizedEntries) {
        const exists = await deps.users.existsByUserId(entry.userId);
        if (exists) {
            skipped.push({
                userId: entry.userId,
                reason: "ALREADY_EXISTS",
            });
            continue;
        }

        if (dryRun) {
            created.push({
                userId: entry.userId,
                status: entry.status,
                roles: entry.roles,
            });
            continue;
        }

        const passwordHash = await hashPassword(entry.password);
        const roleIds = entry.roles.map((code) => roleIdByCode.get(code)!);
        const createInput = {
            ...(entry.extra ?? ({} as TCreateExtra)),
            userId: entry.userId,
            passwordHash,
            status: entry.status,
            roleIds,
            approvedAt: entry.status === "ACTIVE" ? new Date() : null,
        } as CreateCoreUserInput & TCreateExtra;

        const createdUser = await deps.users.create(createInput);
        created.push({
            id: createdUser.id,
            userId: entry.userId,
            status: entry.status,
            roles: entry.roles,
        });
    }

    logger.info(dryRun ? "Dry-run completed for seedUsers (no writes performed)" : "Completed seedUsers", {
        dryRun,
        total: normalizedEntries.length,
        createdCount: created.length,
        skippedCount: skipped.length,
        createdUserIds: created.map((user) => user.userId),
        skippedUserIds: skipped.map((user) => user.userId),
    });

    return {
        dryRun,
        created,
        skipped,
    };
}
