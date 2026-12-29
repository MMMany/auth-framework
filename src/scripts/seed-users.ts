import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import dotenv from 'dotenv';
import { z } from 'zod';
import { connectDatabase, disconnectDatabase } from '../config/database.js';
import { loadEnv, type AppEnv } from '../config/env.js';
import { PasswordSchema, UserIdSchema } from '../modules/auth/auth.schema.js';
import { RoleModel } from '../modules/roles/role.model.js';
import { UserModel, type UserStatus } from '../modules/users/user.model.js';
import { createLogger, type AppLogger } from '../shared/logger/logger.js';
import { hashPassword } from '../shared/security/password.js';

const ROLE_CODE_REGEX = /^[A-Z0-9_]{2,64}$/;

export const SeedUserEntrySchema = z.object({
  userId: UserIdSchema,
  password: PasswordSchema,
  org: z.string().trim().min(1, 'org is required').max(100),
  partname: z.string().trim().min(1, 'partname is required').max(100),
  roleCodes: z
    .array(
      z
        .string()
        .trim()
        .toUpperCase()
        .regex(
          ROLE_CODE_REGEX,
          'roleCode must be 2-64 characters containing only uppercase letters, numbers, or underscores',
        ),
    )
    .min(1, 'At least one roleCode is required')
    .transform((codes) => Array.from(new Set(codes))),
  status: z.enum(['ACTIVE', 'PENDING', 'REJECTED']).default('ACTIVE'),
});

export const SeedUsersListSchema = z
  .array(SeedUserEntrySchema)
  .min(1, 'Seed users JSON must be a non-empty array');

export type SeedUserInput = z.input<typeof SeedUserEntrySchema>;
export type NormalizedSeedUser = z.output<typeof SeedUserEntrySchema>;

export interface SeedUserSummary {
  userId: string;
  org: string;
  partname: string;
  status: UserStatus;
  roleCodes: string[];
}

export interface SkippedSeedUser {
  userId: string;
  reason: 'ALREADY_EXISTS' | 'SOFT_DELETED';
  status: UserStatus;
}

export interface SeedUsersOptions {
  dryRun?: boolean;
}

export interface SeedUsersResult {
  dryRun: boolean;
  created: SeedUserSummary[];
  skipped: SkippedSeedUser[];
}

export interface SeedUsersCliArgs {
  filePath: string;
  dryRun: boolean;
}

function validateAndNormalizeSeedUsers(rawUsers: unknown): NormalizedSeedUser[] {
  const parsed = SeedUsersListSchema.safeParse(rawUsers);
  if (!parsed.success) {
    const details = parsed.error.issues
      .map((issue) => `${issue.path.join('.') || 'root'}: ${issue.message}`)
      .join('; ');
    throw new Error(`Invalid seed users payload: ${details}`);
  }

  const seenUserIds = new Set<string>();
  const duplicateUserIds = new Set<string>();
  for (const item of parsed.data) {
    if (seenUserIds.has(item.userId)) {
      duplicateUserIds.add(item.userId);
    } else {
      seenUserIds.add(item.userId);
    }
  }

  if (duplicateUserIds.size > 0) {
    throw new Error(
      `Duplicate userId(s) found in seed users input: ${Array.from(duplicateUserIds).sort().join(', ')}`,
    );
  }

  return parsed.data;
}

export async function parseSeedUsersFile(filePath: string): Promise<NormalizedSeedUser[]> {
  const resolvedPath = path.resolve(filePath);
  const rawContent = await readFile(resolvedPath, 'utf-8');

  let parsedJson: unknown;
  try {
    parsedJson = JSON.parse(rawContent);
  } catch (error) {
    const reason = error instanceof Error ? error.message : String(error);
    throw new Error(`Failed to parse JSON seed file (${resolvedPath}): ${reason}`);
  }

  return validateAndNormalizeSeedUsers(parsedJson);
}

export function parseSeedUsersCliArgs(
  argv: readonly string[],
  rawEnv: NodeJS.ProcessEnv = process.env,
): SeedUsersCliArgs {
  let filePath = '';
  let dryRun = false;

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--dry-run') {
      dryRun = true;
      continue;
    }
    if (arg === '--file') {
      const next = argv[i + 1];
      if (!next || next.startsWith('--')) {
        throw new Error('Missing value for --file option.');
      }
      filePath = next.trim();
      i += 1;
      continue;
    }
    if (arg.startsWith('--file=')) {
      filePath = arg.slice('--file='.length).trim();
      if (!filePath) {
        throw new Error('Missing value for --file= option.');
      }
      continue;
    }
    throw new Error(`Unknown CLI argument for seed:users: ${arg}`);
  }

  if (!filePath) {
    filePath = rawEnv.SEED_USERS_FILE?.trim() ?? '';
  }

  if (!filePath) {
    throw new Error(
      'Seed file path is required. Pass --file <path> (or --file=<path>) or set SEED_USERS_FILE in environment.',
    );
  }

  return { filePath, dryRun };
}

export async function seedUsers(
  rawUsers: unknown,
  options: SeedUsersOptions = {},
): Promise<SeedUsersResult> {
  const dryRun = options.dryRun === true;

  // 1. Fail-fast: validate entire payload and check duplicate userIds before touching DB
  const normalizedUsers = validateAndNormalizeSeedUsers(rawUsers);

  // 2. Fail-fast: verify all referenced roleCodes exist as active (non-deleted) roles in DB
  const requiredRoleCodes = Array.from(
    new Set(normalizedUsers.flatMap((user) => user.roleCodes)),
  ).sort();

  const activeRoles = await RoleModel.find({
    code: { $in: requiredRoleCodes },
    deletedAt: null,
  })
    .select('_id code')
    .lean();

  const roleIdByCode = new Map(activeRoles.map((role) => [role.code, role._id]));
  const missingRoleCodes = requiredRoleCodes.filter((code) => !roleIdByCode.has(code));
  if (missingRoleCodes.length > 0) {
    throw new Error(
      `Active role(s) not found in DB: ${missingRoleCodes.join(', ')}. Run seed:roles or create missing roles first.`,
    );
  }

  // 3. Look up existing users (including soft-deleted users since userId is permanently occupied)
  const targetUserIds = normalizedUsers.map((user) => user.userId);
  const existingUsers = await UserModel.find({ userId: { $in: targetUserIds } })
    .select('userId status deletedAt')
    .lean();
  const existingByUserId = new Map(existingUsers.map((user) => [user.userId, user]));

  const created: SeedUserSummary[] = [];
  const skipped: SkippedSeedUser[] = [];

  // 4. Create new users or preview in dry-run mode
  for (const entry of normalizedUsers) {
    const existing = existingByUserId.get(entry.userId);
    if (existing) {
      skipped.push({
        userId: entry.userId,
        reason: existing.deletedAt !== null ? 'SOFT_DELETED' : 'ALREADY_EXISTS',
        status: existing.status,
      });
      continue;
    }

    const summary: SeedUserSummary = {
      userId: entry.userId,
      org: entry.org,
      partname: entry.partname,
      status: entry.status,
      roleCodes: entry.roleCodes,
    };

    if (!dryRun) {
      const passwordHash = await hashPassword(entry.password);
      const roleIds = entry.roleCodes.map((code) => roleIdByCode.get(code)!);
      await UserModel.create({
        userId: entry.userId,
        org: entry.org,
        partname: entry.partname,
        passwordHash,
        status: entry.status,
        approvedAt: entry.status === 'ACTIVE' ? new Date() : null,
        roleIds,
      });
    }

    created.push(summary);
  }

  return {
    dryRun,
    created,
    skipped,
  };
}

function resolveFallbackNodeEnv(raw: string | undefined): AppEnv['NODE_ENV'] {
  if (raw === 'development' || raw === 'test' || raw === 'stage' || raw === 'production') {
    return raw;
  }
  return 'development';
}

function isDirectExecution(metaUrl: string): boolean {
  const entry = process.argv[1];
  if (!entry) {
    return false;
  }
  return path.resolve(entry) === path.resolve(fileURLToPath(metaUrl));
}

async function runCli(): Promise<void> {
  dotenv.config({ quiet: true });
  let logger: AppLogger = createLogger({
    nodeEnv: resolveFallbackNodeEnv(process.env.NODE_ENV),
  }).child('script');

  try {
    const env = loadEnv();
    logger = createLogger({
      nodeEnv: env.NODE_ENV,
      logLevel: env.LOG_LEVEL,
    }).child('script');

    const cliArgs = parseSeedUsersCliArgs(process.argv.slice(2));
    const parsedUsers = await parseSeedUsersFile(cliArgs.filePath);

    await connectDatabase(env.MONGODB_URI);

    const result = await seedUsers(parsedUsers, { dryRun: cliArgs.dryRun });
    logger.info(
      result.dryRun
        ? 'Dry-run completed for seed:users (no database writes performed)'
        : 'Completed seed:users',
      {
        dryRun: result.dryRun,
        filePath: path.resolve(cliArgs.filePath),
        total: parsedUsers.length,
        createdCount: result.created.length,
        skippedCount: result.skipped.length,
        createdUserIds: result.created.map((user) => user.userId),
        skipped: result.skipped,
      },
    );
  } catch (error) {
    logger.error('Failed to seed users', error);
    process.exitCode = 1;
  } finally {
    await disconnectDatabase();
  }
}

if (isDirectExecution(import.meta.url)) {
  void runCli();
}
