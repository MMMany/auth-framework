import type { PermissionItem } from './permission-snapshot.model.js';
import { sha256Hex } from '../../shared/security/hash.js';

export const PERMISSION_CATALOG: readonly PermissionItem[] = Object.freeze([
  {
    key: 'users:read',
    resource: 'users',
    action: 'read',
    category: 'user-management',
    description: '사용자 목록 및 상세 조회',
  },
  {
    key: 'users:approve',
    resource: 'users',
    action: 'approve',
    category: 'user-management',
    description: '회원가입 요청 승인 및 거절',
  },
  {
    key: 'users:update',
    resource: 'users',
    action: 'update',
    category: 'user-management',
    description: '사용자 사내 정보(org, partname) 수정',
  },
  {
    key: 'users:delete',
    resource: 'users',
    action: 'delete',
    category: 'user-management',
    description: '사용자 Soft 삭제',
  },
  {
    key: 'users:roles:assign',
    resource: 'users',
    action: 'roles:assign',
    category: 'user-management',
    description: '사용자 역할 부여 및 회수',
  },
  {
    key: 'roles:read',
    resource: 'roles',
    action: 'read',
    category: 'role-management',
    description: '역할 목록 및 상세 조회',
  },
  {
    key: 'roles:create',
    resource: 'roles',
    action: 'create',
    category: 'role-management',
    description: '역할 생성',
  },
  {
    key: 'roles:update',
    resource: 'roles',
    action: 'update',
    category: 'role-management',
    description: '역할 정보 및 단위 권한 수정',
  },
  {
    key: 'roles:delete',
    resource: 'roles',
    action: 'delete',
    category: 'role-management',
    description: '역할 Soft 삭제',
  },
  {
    key: 'permissions:read',
    resource: 'permissions',
    action: 'read',
    category: 'permission-management',
    description: '최신 단위 권한 및 스냅샷 이력 조회',
  },
]);

export function canonicalizePermissionItems(
  items: readonly PermissionItem[],
): PermissionItem[] {
  const seenKeys = new Set<string>();
  const normalized: PermissionItem[] = [];

  for (const item of items) {
    const key = item.key.trim();
    if (key.length === 0) {
      throw new Error('Permission item key must not be empty');
    }
    if (seenKeys.has(key)) {
      throw new Error(`Duplicate permission key detected: "${key}"`);
    }
    seenKeys.add(key);

    normalized.push({
      key,
      resource: item.resource.trim(),
      action: item.action.trim(),
      category: item.category.trim(),
      description: item.description.trim(),
    });
  }

  normalized.sort((a, b) => (a.key < b.key ? -1 : a.key > b.key ? 1 : 0));
  return normalized;
}

export function computePermissionsChecksum(items: readonly PermissionItem[]): string {
  const canonical = canonicalizePermissionItems(items);
  return sha256Hex(JSON.stringify(canonical));
}
