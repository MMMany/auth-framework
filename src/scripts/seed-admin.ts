import path from 'node:path';
import { fileURLToPath } from 'node:url';
import dotenv from 'dotenv';
import { connectDatabase, disconnectDatabase } from '../config/database.js';
import { loadEnv, type AppEnv } from '../config/env.js';
import { RoleModel } from '../modules/roles/role.model.js';
import { SYSTEM_ROLE_CODES } from '../modules/roles/roles.presets.js';
import { UserModel, type UserDocument } from '../modules/users/user.model.js';
import { createLogger, type AppLogger } from '../shared/logger/logger.js';
import { hashPassword } from '../shared/security/password.js';

export interface SeedAdminConfig {
  userId: string;
  password: string;
  org: string;
  partname: string;
}

export interface SeedInitialAdminResult {
  created: boolean;
  user: UserDocument;
}

export async function seedInitialAdmin(config: SeedAdminConfig): Promise<SeedInitialAdminResult> {
  const userId = config.userId.trim().toLowerCase();
  const org = config.org.trim();
  const partname = config.partname.trim();
  const password = config.password;

  if (!userId || !password || !org || !partname) {
    throw new Error(
      'Missing required admin seed fields: userId, password, org, and partname are required.',
    );
  }

  const superAdminRole = await RoleModel.findOne({
    code: SYSTEM_ROLE_CODES.SUPER_ADMIN,
    deletedAt: null,
  });
  if (!superAdminRole) {
    throw new Error(
      `Active ${SYSTEM_ROLE_CODES.SUPER_ADMIN} role not found. Run seed:roles before seeding admin.`,
    );
  }

  const existingUser = await UserModel.findOne({ userId });
  if (existingUser) {
    return {
      created: false,
      user: existingUser,
    };
  }

  const passwordHash = await hashPassword(password);
  const user = await UserModel.create({
    userId,
    org,
    partname,
    passwordHash,
    status: 'ACTIVE',
    approvedAt: new Date(),
    roleIds: [superAdminRole._id],
  });

  return {
    created: true,
    user,
  };
}

function readSeedAdminConfigFromEnv(raw: NodeJS.ProcessEnv = process.env): SeedAdminConfig {
  const userId = raw.SEED_ADMIN_USER_ID?.trim() ?? '';
  const password = raw.SEED_ADMIN_PASSWORD ?? '';
  const org = raw.SEED_ADMIN_ORG?.trim() ?? '';
  const partname = raw.SEED_ADMIN_PARTNAME?.trim() ?? '';

  const missing: string[] = [];
  if (!userId) missing.push('SEED_ADMIN_USER_ID');
  if (!password) missing.push('SEED_ADMIN_PASSWORD');
  if (!org) missing.push('SEED_ADMIN_ORG');
  if (!partname) missing.push('SEED_ADMIN_PARTNAME');

  if (missing.length > 0) {
    throw new Error(`Missing required environment variable(s) for seed:admin: ${missing.join(', ')}`);
  }

  return { userId, password, org, partname };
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

    const adminConfig = readSeedAdminConfigFromEnv();
    await connectDatabase(env.MONGODB_URI);

    const result = await seedInitialAdmin(adminConfig);
    if (result.created) {
      logger.info('Created initial SUPER_ADMIN user', {
        userId: result.user.userId,
        org: result.user.org,
        partname: result.user.partname,
        status: result.user.status,
      });
    } else {
      logger.info('Admin user already exists; skipping', {
        userId: result.user.userId,
        status: result.user.status,
      });
    }
  } catch (error) {
    logger.error('Failed to seed initial admin', error);
    process.exitCode = 1;
  } finally {
    await disconnectDatabase();
  }
}

if (isDirectExecution(import.meta.url)) {
  void runCli();
}
