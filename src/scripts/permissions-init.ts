import path from 'node:path';
import { fileURLToPath } from 'node:url';
import dotenv from 'dotenv';
import { connectDatabase, disconnectDatabase } from '../config/database.js';
import { loadEnv, type AppEnv } from '../config/env.js';
import {
  PermissionSnapshotModel,
  type PermissionItem,
  type PermissionSnapshotDocument,
} from '../modules/permissions/permission-snapshot.model.js';
import {
  PERMISSION_CATALOG,
  canonicalizePermissionItems,
  computePermissionsChecksum,
} from '../modules/permissions/permissions.registry.js';
import { createLogger, type AppLogger } from '../shared/logger/logger.js';

export interface InitPermissionSnapshotResult {
  created: boolean;
  snapshot: PermissionSnapshotDocument;
}

export async function initPermissionSnapshot(
  items: readonly PermissionItem[] = PERMISSION_CATALOG,
  note = 'Initial permission catalog snapshot',
): Promise<InitPermissionSnapshotResult> {
  const existing = await PermissionSnapshotModel.findOne().sort({ version: -1 });
  if (existing) {
    return {
      created: false,
      snapshot: existing,
    };
  }

  const canonicalPermissions = canonicalizePermissionItems(items);
  const checksum = computePermissionsChecksum(canonicalPermissions);

  const snapshot = await PermissionSnapshotModel.create({
    version: 1,
    checksum,
    permissions: canonicalPermissions,
    note,
  });

  return {
    created: true,
    snapshot,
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
    const result = await initPermissionSnapshot(PERMISSION_CATALOG);

    if (result.created) {
      logger.info('Initialized permission snapshot', {
        version: result.snapshot.version,
        count: result.snapshot.permissions.length,
        checksum: result.snapshot.checksum,
      });
    } else {
      logger.info('Permission snapshot already initialized; skipping', {
        latestVersion: result.snapshot.version,
        checksum: result.snapshot.checksum,
      });
    }
  } catch (error) {
    logger.error('Failed to initialize permission snapshot', error);
    process.exitCode = 1;
  } finally {
    await disconnectDatabase();
  }
}

if (isDirectExecution(import.meta.url)) {
  void runCli();
}
