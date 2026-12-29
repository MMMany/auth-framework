import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { clearMemoryMongo, startMemoryMongo, stopMemoryMongo } from '../setup/mongo-memory.js';
import {
  PermissionSnapshotModel,
  type PermissionItem,
} from '../../src/modules/permissions/permission-snapshot.model.js';
import { RoleModel } from '../../src/modules/roles/role.model.js';
import { UserModel } from '../../src/modules/users/user.model.js';
import { verifyPassword } from '../../src/shared/security/password.js';
import {
  PERMISSION_CATALOG,
  computePermissionsChecksum,
} from '../../src/modules/permissions/permissions.registry.js';
import {
  INITIAL_ROLE_PRESETS,
  SYSTEM_ROLE_CODES,
} from '../../src/modules/roles/roles.presets.js';
import { initPermissionSnapshot } from '../../src/scripts/permissions-init.js';
import { appendPermissionSnapshot } from '../../src/scripts/permissions-append.js';
import { seedInitialRoles } from '../../src/scripts/seed-roles.js';
import { seedInitialAdmin } from '../../src/scripts/seed-admin.js';

const EXPECTED_INITIAL_KEYS = [
  'users:read',
  'users:approve',
  'users:update',
  'users:delete',
  'users:roles:assign',
  'roles:read',
  'roles:create',
  'roles:update',
  'roles:delete',
  'permissions:read',
] as const;

describe('Permission registry, role presets & operational CLI scripts', () => {
  beforeAll(async () => {
    await startMemoryMongo();
    await Promise.all([
      PermissionSnapshotModel.syncIndexes(),
      RoleModel.syncIndexes(),
      UserModel.syncIndexes(),
    ]);
  });

  beforeEach(async () => {
    await clearMemoryMongo();
  });

  afterAll(async () => {
    await stopMemoryMongo();
  });

  describe('PERMISSION_CATALOG & computePermissionsChecksum', () => {
    it('contains the exact 10 initial permissions and produces a deterministic order-independent checksum', () => {
      expect(PERMISSION_CATALOG).toHaveLength(10);
      expect(PERMISSION_CATALOG.map((item) => item.key).sort()).toEqual(
        [...EXPECTED_INITIAL_KEYS].sort(),
      );

      const forwardChecksum = computePermissionsChecksum(PERMISSION_CATALOG);
      const reversedChecksum = computePermissionsChecksum([...PERMISSION_CATALOG].reverse());

      expect(forwardChecksum).toMatch(/^[0-9a-f]{64}$/);
      expect(reversedChecksum).toBe(forwardChecksum);
    });

    it('rejects duplicate permission keys when computing checksum', () => {
      const duplicated: PermissionItem[] = [
        PERMISSION_CATALOG[0],
        { ...PERMISSION_CATALOG[0], description: 'duplicate key entry' },
      ];

      expect(() => computePermissionsChecksum(duplicated)).toThrow(/duplicate/i);
    });
  });

  describe('initPermissionSnapshot', () => {
    it('creates version 1 once when empty, verifies all 10 permissions and checksum, and skips idempotently on re-run', async () => {
      const first = await initPermissionSnapshot(PERMISSION_CATALOG, 'bootstrap v1');
      expect(first.created).toBe(true);
      expect(first.snapshot.version).toBe(1);
      expect(first.snapshot.note).toBe('bootstrap v1');
      expect(first.snapshot.permissions).toHaveLength(10);
      expect(first.snapshot.permissions.map((p) => p.key).sort()).toEqual(
        [...EXPECTED_INITIAL_KEYS].sort(),
      );
      expect(first.snapshot.checksum).toBe(computePermissionsChecksum(PERMISSION_CATALOG));

      const second = await initPermissionSnapshot(PERMISSION_CATALOG, 'second run');
      expect(second.created).toBe(false);
      expect(second.snapshot.version).toBe(1);
      expect(second.snapshot.note).toBe('bootstrap v1');
      expect(await PermissionSnapshotModel.countDocuments()).toBe(1);
    });
  });

  describe('appendPermissionSnapshot', () => {
    it('fails cleanly when no snapshot exists yet', async () => {
      await expect(appendPermissionSnapshot(PERMISSION_CATALOG, 'too early')).rejects.toThrow(
        /init/i,
      );
      expect(await PermissionSnapshotModel.countDocuments()).toBe(0);
    });

    it('returns appended: false (no-op) when checksum matches latest snapshot regardless of item ordering', async () => {
      await initPermissionSnapshot(PERMISSION_CATALOG);

      const noOp = await appendPermissionSnapshot([...PERMISSION_CATALOG].reverse(), 'no-op');
      expect(noOp.appended).toBe(false);
      expect(noOp.snapshot.version).toBe(1);
      expect(await PermissionSnapshotModel.countDocuments()).toBe(1);
    });

    it('appends incremented versions with note when adding, modifying, or removing permissions', async () => {
      await initPermissionSnapshot(PERMISSION_CATALOG, 'v1 init');

      // 1. Add permission -> v2
      const addedCatalog: PermissionItem[] = [
        ...PERMISSION_CATALOG,
        {
          key: 'audit:read',
          resource: 'audit',
          action: 'read',
          category: 'audit-management',
          description: '감사 로그 조회',
        },
      ];
      const v2 = await appendPermissionSnapshot(addedCatalog, 'add audit:read');
      expect(v2.appended).toBe(true);
      expect(v2.snapshot.version).toBe(2);
      expect(v2.snapshot.note).toBe('add audit:read');
      expect(v2.snapshot.permissions).toHaveLength(11);
      expect(v2.snapshot.checksum).toBe(computePermissionsChecksum(addedCatalog));

      // 2. Modify permission -> v3
      const modifiedCatalog: PermissionItem[] = addedCatalog.map((item) =>
        item.key === 'audit:read' ? { ...item, description: '감사 로그 상세 조회' } : item,
      );
      const v3 = await appendPermissionSnapshot(modifiedCatalog, 'update audit:read description');
      expect(v3.appended).toBe(true);
      expect(v3.snapshot.version).toBe(3);
      expect(v3.snapshot.note).toBe('update audit:read description');
      expect(v3.snapshot.checksum).toBe(computePermissionsChecksum(modifiedCatalog));

      // 3. Remove permission -> v4
      const removedCatalog: PermissionItem[] = modifiedCatalog.filter(
        (item) => item.key !== 'roles:delete',
      );
      const v4 = await appendPermissionSnapshot(removedCatalog, 'remove roles:delete');
      expect(v4.appended).toBe(true);
      expect(v4.snapshot.version).toBe(4);
      expect(v4.snapshot.note).toBe('remove roles:delete');
      expect(v4.snapshot.permissions).toHaveLength(10);
      expect(v4.snapshot.permissions.some((p) => p.key === 'roles:delete')).toBe(false);

      // Verify append-only history preserved
      expect(await PermissionSnapshotModel.countDocuments()).toBe(4);
      const v1Stored = await PermissionSnapshotModel.findOne({ version: 1 }).lean();
      expect(v1Stored?.permissions).toHaveLength(10);
      expect(v1Stored?.note).toBe('v1 init');
    });
  });

  describe('seedInitialRoles', () => {
    it('fails if no permission snapshot exists', async () => {
      await expect(seedInitialRoles()).rejects.toThrow(/snapshot/i);
      expect(await RoleModel.countDocuments()).toBe(0);
    });

    it('fails if any preset permission key is missing from latest DB snapshot', async () => {
      const partialCatalog = PERMISSION_CATALOG.filter((p) => p.key !== 'permissions:read');
      await initPermissionSnapshot(partialCatalog);

      await expect(seedInitialRoles(INITIAL_ROLE_PRESETS)).rejects.toThrow(/permissions:read/);
      expect(await RoleModel.countDocuments()).toBe(0);
    });

    it('creates SUPER_ADMIN and USER system roles after init and preserves existing roles on re-run', async () => {
      await initPermissionSnapshot(PERMISSION_CATALOG);

      const firstRun = await seedInitialRoles();
      expect(firstRun.created.map((r) => r.code).sort()).toEqual([
        SYSTEM_ROLE_CODES.SUPER_ADMIN,
        SYSTEM_ROLE_CODES.USER,
      ]);
      expect(firstRun.skipped).toHaveLength(0);

      const superAdmin = await RoleModel.findOne({ code: SYSTEM_ROLE_CODES.SUPER_ADMIN });
      expect(superAdmin).not.toBeNull();
      expect(superAdmin?.isSystem).toBe(true);
      expect([...(superAdmin?.permissionKeys ?? [])].sort()).toEqual(
        [...EXPECTED_INITIAL_KEYS].sort(),
      );

      const userRole = await RoleModel.findOne({ code: SYSTEM_ROLE_CODES.USER });
      expect(userRole).not.toBeNull();
      expect(userRole?.isSystem).toBe(true);
      expect(userRole?.permissionKeys).toEqual([]);

      // Modify existing role to verify idempotent preservation
      await RoleModel.updateOne(
        { code: SYSTEM_ROLE_CODES.SUPER_ADMIN },
        { $set: { name: 'Customized Super Admin' } },
      );

      const secondRun = await seedInitialRoles();
      expect(secondRun.created).toHaveLength(0);
      expect(secondRun.skipped.map((r) => r.code).sort()).toEqual([
        SYSTEM_ROLE_CODES.SUPER_ADMIN,
        SYSTEM_ROLE_CODES.USER,
      ]);

      const preserved = await RoleModel.findOne({ code: SYSTEM_ROLE_CODES.SUPER_ADMIN });
      expect(preserved?.name).toBe('Customized Super Admin');
      expect(await RoleModel.countDocuments()).toBe(2);
    });
  });

  describe('seedInitialAdmin', () => {
    it('fails if SUPER_ADMIN role does not exist', async () => {
      await expect(
        seedInitialAdmin({
          userId: 'admin',
          password: 'AdminPassword1!',
          org: 'HQ',
          partname: 'Security',
        }),
      ).rejects.toThrow(/SUPER_ADMIN/);
      expect(await UserModel.countDocuments()).toBe(0);
    });

    it('creates ACTIVE admin user with scrypt password hash and SUPER_ADMIN role, and skips idempotently if userId exists', async () => {
      await initPermissionSnapshot(PERMISSION_CATALOG);
      await seedInitialRoles();

      const superAdminRole = await RoleModel.findOne({ code: SYSTEM_ROLE_CODES.SUPER_ADMIN });
      expect(superAdminRole).not.toBeNull();

      const first = await seedInitialAdmin({
        userId: '  Admin.Root  ',
        password: 'AdminPassword1!',
        org: 'HQ',
        partname: 'Security',
      });

      expect(first.created).toBe(true);
      expect(first.user.userId).toBe('admin.root');
      expect(first.user.org).toBe('HQ');
      expect(first.user.partname).toBe('Security');
      expect(first.user.status).toBe('ACTIVE');
      expect(first.user.passwordHash.startsWith('scrypt$')).toBe(true);
      expect(await verifyPassword('AdminPassword1!', first.user.passwordHash)).toBe(true);
      expect(first.user.roleIds.map((id) => id.toString())).toEqual([
        superAdminRole!._id.toString(),
      ]);

      const second = await seedInitialAdmin({
        userId: 'admin.root',
        password: 'DifferentPassword2!',
        org: 'OtherOrg',
        partname: 'OtherPart',
      });

      expect(second.created).toBe(false);
      expect(second.user.org).toBe('HQ');
      expect(await verifyPassword('AdminPassword1!', second.user.passwordHash)).toBe(true);
      expect(await UserModel.countDocuments()).toBe(1);
    });
  });
});
