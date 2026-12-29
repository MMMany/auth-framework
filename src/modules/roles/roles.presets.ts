import { PERMISSION_CATALOG } from '../permissions/permissions.registry.js';

export const SYSTEM_ROLE_CODES = {
  SUPER_ADMIN: 'SUPER_ADMIN',
  USER: 'USER',
} as const;

export type SystemRoleCode = (typeof SYSTEM_ROLE_CODES)[keyof typeof SYSTEM_ROLE_CODES];

export interface RolePreset {
  code: string;
  name: string;
  description: string;
  permissionKeys: readonly string[];
  isSystem: boolean;
}

export const INITIAL_ROLE_PRESETS: readonly RolePreset[] = Object.freeze([
  {
    code: SYSTEM_ROLE_CODES.SUPER_ADMIN,
    name: 'Super Administrator',
    description: '전체 초기 관리 단위 권한을 보유한 최고 관리자 시스템 역할',
    permissionKeys: Object.freeze(PERMISSION_CATALOG.map((item) => item.key)),
    isSystem: true,
  },
  {
    code: SYSTEM_ROLE_CODES.USER,
    name: 'User',
    description: '기본 인증 사용자 시스템 역할 (Self-Service 전용)',
    permissionKeys: Object.freeze([]),
    isSystem: true,
  },
]);
