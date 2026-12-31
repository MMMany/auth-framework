import mongoose from "mongoose";
import { bootstrapAuth, runAuthCli, seedUsers, type RolePreset, type SeedUserEntry } from "auth-framework/cli";
import { DEFAULT_AUTH_PERMISSIONS, type PermissionItem } from "auth-framework/core";
import { createMongooseRepositories } from "auth-framework/mongoose";

// #region cli-bootstrap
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

const APP_ROLES: readonly RolePreset[] = [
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
];

const INITIAL_USERS: readonly SeedUserEntry[] = [
    {
        userId: "root.admin",
        password: "ChangeMe1234!",
        roleCodes: ["SUPER_ADMIN"],
        status: "ACTIVE",
    },
];

export async function bootstrapServiceAuth(mongoUri: string) {
    const connection = await mongoose.createConnection(mongoUri).asPromise();
    try {
        const repos = createMongooseRepositories({ connection });

        // 1) 스냅샷 초기화/추가 -> 역할 시딩 -> 초기 계정 시딩을 보장된 순서로 멱등 실행
        const bootstrapResult = await bootstrapAuth(
            {
                permissionSnapshots: repos.permissionSnapshots,
                roles: repos.roles,
                users: repos.users,
            },
            {
                permissions: APP_PERMISSIONS,
                roles: APP_ROLES,
                users: INITIAL_USERS,
            },
            {
                initNote: "초기 권한 스냅샷",
                appendNote: "주문 도메인 권한(orders:read, orders:write) 반영",
                dryRunUsers: false,
            },
        );

        // 2) 단일 패스로 ALREADY_EXISTS vs SOFT_DELETED 사유를 구분
        const seedResult = await seedUsers({ users: repos.users, roles: repos.roles }, INITIAL_USERS, {
            dryRun: true,
        });
        const softDeletedIds = seedResult.skipped
            .filter((entry) => entry.reason === "SOFT_DELETED")
            .map((entry) => entry.userId);

        return { bootstrapResult, softDeletedIds };
    } finally {
        await connection.close();
    }
}
// #endregion cli-bootstrap

// #region cli-runner
export async function executeHostAuthCli(argv: readonly string[], mongoUri: string): Promise<0 | 1> {
    let connection: mongoose.Connection | undefined;

    // 지원 명령: bootstrap, permissions:init, permissions:append --note, seed:roles, seed:users --file --dry-run
    const runResult = await runAuthCli({
        argv,
        connect: async () => {
            connection = await mongoose.createConnection(mongoUri).asPromise();
        },
        disconnect: async () => {
            await connection?.close();
        },
        createDeps: () => {
            const repos = createMongooseRepositories({ connection });
            return {
                permissionSnapshots: repos.permissionSnapshots,
                roles: repos.roles,
                users: repos.users,
            };
        },
        permissions: APP_PERMISSIONS,
        roles: APP_ROLES,
        loadSeedUsers: () => INITIAL_USERS,
    });

    return runResult.exitCode;
}
// #endregion cli-runner
