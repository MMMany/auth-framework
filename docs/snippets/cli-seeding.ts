// #region cli-bootstrap
import mongoose from "mongoose";
import { appendPermissionSnapshot, initPermissionSnapshot, seedRoles, seedUsers } from "auth-framework/cli";
import { DEFAULT_AUTH_PERMISSIONS, type PermissionItem } from "auth-framework/core";
import { createMongooseRepositories } from "auth-framework/mongoose";

const APP_PERMISSIONS: readonly PermissionItem[] = [
    ...DEFAULT_AUTH_PERMISSIONS,
    {
        key: "orders:read",
        resource: "orders",
        action: "read",
        category: "orders",
        description: "주문 목록 및 상세 조회",
    },
    {
        key: "orders:write",
        resource: "orders",
        action: "write",
        category: "orders",
        description: "주문 생성 및 상태 변경",
    },
];

export async function bootstrapServiceAuth(mongoUri: string): Promise<void> {
    const connection = await mongoose.createConnection(mongoUri).asPromise();
    try {
        const repos = createMongooseRepositories({ connection });

        // 1) 최초 실행 시 v1 스냅샷 생성 (이미 존재하면 멱등 스킵)
        await initPermissionSnapshot({ permissionSnapshots: repos.permissionSnapshots }, APP_PERMISSIONS);

        // 2) 이후 권한 변경 시 불변 v+1 스냅샷 추가 (체크섬 동일 시 no-op)
        await appendPermissionSnapshot({ permissionSnapshots: repos.permissionSnapshots }, APP_PERMISSIONS, {
            note: "주문 도메인 권한(orders:read, orders:write) 반영",
        });

        // 3) 호스트 소유 역할 프리셋 시딩
        await seedRoles({ roles: repos.roles, permissionSnapshots: repos.permissionSnapshots }, [
            {
                code: "SUPER_ADMIN",
                name: "Super Administrator",
                description: "전체 관리 권한",
                permissionKeys: APP_PERMISSIONS.map((item) => item.key),
                isSystem: true,
            },
            {
                code: "USER",
                name: "Standard User",
                description: "기본 사용자",
                permissionKeys: ["orders:read"],
                isSystem: true,
            },
        ]);

        // 4) 초기 계정 시딩 (dryRun: true로 사전 검증 가능)
        await seedUsers(
            { users: repos.users, roles: repos.roles },
            [
                {
                    userId: "root.admin",
                    password: "ChangeMe1234!",
                    roles: ["SUPER_ADMIN"],
                    extra: { org: "Platform", partname: "Security" },
                },
            ],
            { dryRun: false },
        );
    } finally {
        await connection.close();
    }
}
// #endregion cli-bootstrap
