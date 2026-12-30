import type { AuthRoutePermissionMap } from "../config/types.js";
import type { PermissionItem } from "../ports/permission-snapshot.repository.js";

export type { AuthRoutePermissionMap };

export const DEFAULT_AUTH_PERMISSIONS = Object.freeze([
    {
        key: "users:read",
        resource: "users",
        action: "read",
        category: "user-management",
        description: "사용자 목록 및 상세 조회",
    },
    {
        key: "users:approve",
        resource: "users",
        action: "approve",
        category: "user-management",
        description: "회원가입 요청 승인 및 거절",
    },
    {
        key: "users:update",
        resource: "users",
        action: "update",
        category: "user-management",
        description: "사용자 사내 정보(org, partname) 수정",
    },
    {
        key: "users:delete",
        resource: "users",
        action: "delete",
        category: "user-management",
        description: "사용자 Soft 삭제",
    },
    {
        key: "users:roles:assign",
        resource: "users",
        action: "roles:assign",
        category: "user-management",
        description: "사용자 역할 부여 및 회수",
    },
    {
        key: "roles:read",
        resource: "roles",
        action: "read",
        category: "role-management",
        description: "역할 목록 및 상세 조회",
    },
    {
        key: "roles:create",
        resource: "roles",
        action: "create",
        category: "role-management",
        description: "역할 생성",
    },
    {
        key: "roles:update",
        resource: "roles",
        action: "update",
        category: "role-management",
        description: "역할 정보 및 단위 권한 수정",
    },
    {
        key: "roles:delete",
        resource: "roles",
        action: "delete",
        category: "role-management",
        description: "역할 Soft 삭제",
    },
    {
        key: "permissions:read",
        resource: "permissions",
        action: "read",
        category: "permission-management",
        description: "최신 단위 권한 및 스냅샷 이력 조회",
    },
] as const satisfies readonly PermissionItem[]);

export type DefaultAuthPermissionKey = (typeof DEFAULT_AUTH_PERMISSIONS)[number]["key"];

export const DEFAULT_AUTH_ROUTE_PERMISSIONS: Readonly<AuthRoutePermissionMap<DefaultAuthPermissionKey>> = Object.freeze(
    {
        usersRead: "users:read",
        usersApprove: "users:approve",
        usersUpdate: "users:update",
        usersDelete: "users:delete",
        usersRolesAssign: "users:roles:assign",
        rolesRead: "roles:read",
        rolesCreate: "roles:create",
        rolesUpdate: "roles:update",
        rolesDelete: "roles:delete",
        permissionsRead: "permissions:read",
    },
);
