import path from 'node:path';
import { fileURLToPath } from 'node:url';
import dotenv from 'dotenv';
import { connectDatabase, disconnectDatabase } from '../config/database.js';
import { loadEnv, type AppEnv } from '../config/env.js';
import { PermissionSnapshotModel } from '../modules/permissions/permission-snapshot.model.js';
import { RoleModel, type RoleDocument } from '../modules/roles/role.model.js';
import { INITIAL_ROLE_PRESETS, type RolePreset } from '../modules/roles/roles.presets.js';
import { createLogger, type AppLogger } from '../shared/logger/logger.js';

export interface SeedInitialRolesResult {
  snapshotVersion: number;
  created: RoleDocument[];
  skipped: RoleDocument[];
}

export async function seedInitialRoles(
  presets: readonly RolePreset[] = INITIAL_ROLE_PRESETS,
): Promise<SeedInitialRolesResult> {
  const latestSnapshot = await PermissionSnapshotModel.findOne().sort({ version: -1 }).lean();
  if (!latestSnapshot) {
    throw new Error('No permission snapshot found. Run permissions:init before seeding roles.');
  }

  const snapshotKeys = new Set(latestSnapshot.permissions.map((permission) => permission.key));

  // Validate all presets up front before writing any role documents
  for (const preset of presets) {
    const missingKeys = preset.permissionKeys.filter((key) => !snapshotKeys.has(key));
    if (missingKeys.length > 0) {
      throw new Error(
        `Role preset "${preset.code}" references permission key(s) missing from latest snapshot v${latestSnapshot.version}: ${missingKeys.join(', ')}`,
      );
    }
  }

  const created: RoleDocument[] = [];
  const skipped: RoleDocument[] = [];

  for (const preset of presets) {
    const normalizedCode = preset.code.trim().toUpperCase();
    const existing = await RoleModel.findOne({ code: normalizedCode });
    if (existing) {
      skipped.push(existing);
      continue;
    }

    const uniqueKeys = Array.from(new Set(preset.permissionKeys));
    const role = await RoleModel.create({
      code: normalizedCode,
      name: preset.name,
      description: preset.description,
      permissionKeys: uniqueKeys,
      isSystem: preset.isSystem,
    });
    created.push(role);
  }

  return {
    snapshotVersion: latestSnapshot.version,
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

    await connectDatabase(env.MONGODB_URI);
    const result = await seedInitialRoles(INITIAL_ROLE_PRESETS);

    logger.info('Role seeding completed', {
      snapshotVersion: result.snapshotVersion,
      created: result.created.map((role) => role.code),
      skipped: result.skipped.map((role) => role.code),
    });
  } catch (error) {
    logger.error('Failed to seed initial roles', error);
    process.exitCode = 1;
  } finally {
    await disconnectDatabase();
  }
}

if (isDirectExecution(import.meta.url)) {
  void runCli();
}
