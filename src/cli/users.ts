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
const RoleCodesSchema = z.array(RoleCodeSchema);

export interface SeedUserEntry<TCreateExtra = Record<never, never>> {
    userId: string;
    password: string;
    roleCodes: readonly string[];
    status?: UserStatus;
    extra?: TCreateExtra;
}

export interface SeedUsersDeps<TUser extends CoreUser = CoreUser, TCreateExtra = Record<never, never>> {
    users: Pick<UserRepository<TUser, TCreateExtra, never, never>, "findByUserId" | "create">;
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
    roleCodes: string[];
}

export interface SkippedSeedUser {
    userId: string;
    reason: "ALREADY_EXISTS" | "SOFT_DELETED";
    status: UserStatus;
}

export interface SeedUsersResult {
    dryRun: boolean;
    created: SeededUserSummary[];
    skipped: SkippedSeedUser[];
}

interface NormalizedSeedUserEntry<TCreateExtra> {
    userId: string;
    password: string;
    roleCodes: string[];
    status: UserStatus;
    extra?: TCreateExtra;
}

function formatZodIssues(issues: readonly z.core.$ZodIssue[]): string {
    return issues.map((issue) => issue.message).join("; ");
}

function normalizeSeedUserEntry<TCreateExtra>(
    entry: SeedUserEntry<TCreateExtra>,
    index: number,
    userIdSchema: z.ZodType<string>,
    passwordSchema: z.ZodType<string>,
): NormalizedSeedUserEntry<TCreateExtra> {
    const parsedUserId = userIdSchema.safeParse(entry.userId);
    if (!parsedUserId.success) {
        throw new Error(`Invalid seed userId at index ${index}: ${formatZodIssues(parsedUserId.error.issues)}`);
    }
    const userId = parsedUserId.data;

    const parsedPassword = passwordSchema.safeParse(entry.password);
    if (!parsedPassword.success) {
        throw new Error(
            `Invalid seed password for user "${userId}" at index ${index}: ${formatZodIssues(parsedPassword.error.issues)}`,
        );
    }

    const parsedStatus = UserStatusSchema.safeParse(entry.status ?? "ACTIVE");
    if (!parsedStatus.success) {
        throw new Error(
            `Invalid seed status for user "${userId}" at index ${index}: ${formatZodIssues(parsedStatus.error.issues)}`,
        );
    }

    const parsedRoleCodes = RoleCodesSchema.safeParse(entry.roleCodes);
    if (!parsedRoleCodes.success) {
        throw new Error(
            `Invalid seed roleCodes for user "${userId}" at index ${index}: ${formatZodIssues(parsedRoleCodes.error.issues)}`,
        );
    }

    return {
        userId,
        password: parsedPassword.data,
        roleCodes: Array.from(new Set(parsedRoleCodes.data)),
        status: parsedStatus.data,
        extra: entry.extra,
    };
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
        const entry = normalizeSeedUserEntry(entries[index], index, userIdSchema, passwordSchema);
        if (seenUserIds.has(entry.userId)) {
            duplicateUserIds.add(entry.userId);
        } else {
            seenUserIds.add(entry.userId);
        }
        normalized.push(entry);
    }

    if (duplicateUserIds.size > 0) {
        const sortedDuplicates = Array.from(duplicateUserIds).sort((a, b) => a.localeCompare(b));
        throw new Error(`Duplicate userId(s) found in seed users input: ${sortedDuplicates.join(", ")}`);
    }

    return normalized;
}

async function resolveRoleIdsByCode<TCreateExtra>(
    rolesRepo: RoleRepository,
    normalizedEntries: readonly NormalizedSeedUserEntry<TCreateExtra>[],
): Promise<Map<string, string>> {
    const requiredRoleCodes = Array.from(new Set(normalizedEntries.flatMap((entry) => entry.roleCodes))).sort((a, b) =>
        a.localeCompare(b),
    );

    const roleLookups = await Promise.all(
        requiredRoleCodes.map(async (code) => ({
            code,
            role: await rolesRepo.findActiveByCode(code),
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

    return roleIdByCode;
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
    const roleIdByCode = await resolveRoleIdsByCode(deps.roles, normalizedEntries);

    // 3. Create users or preview in dry-run mode
    const created: SeededUserSummary[] = [];
    const skipped: SkippedSeedUser[] = [];

    for (const entry of normalizedEntries) {
        const existing = await deps.users.findByUserId(entry.userId);
        if (existing) {
            skipped.push({
                userId: entry.userId,
                reason: existing.deletedAt !== null ? "SOFT_DELETED" : "ALREADY_EXISTS",
                status: existing.status,
            });
            continue;
        }

        if (dryRun) {
            created.push({
                userId: entry.userId,
                status: entry.status,
                roleCodes: entry.roleCodes,
            });
            continue;
        }

        const passwordHash = await hashPassword(entry.password);
        const roleIds = entry.roleCodes.map((code) => roleIdByCode.get(code)!);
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
            roleCodes: entry.roleCodes,
        });
    }

    logger.info(dryRun ? "Dry-run completed for seedUsers (no writes performed)" : "Completed seedUsers", {
        dryRun,
        total: normalizedEntries.length,
        createdCount: created.length,
        skippedCount: skipped.length,
        createdUserIds: created.map((user) => user.userId),
        skipped,
    });

    return {
        dryRun,
        created,
        skipped,
    };
}
