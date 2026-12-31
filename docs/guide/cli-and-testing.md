# 운영 CLI & 테스트 하네스

## 1. 프로그래매틱 운영 유틸리티 (`auth-framework/cli`)

전체 도메인 권한 셋과 역할 프리셋, User 모델은 호스트 앱이 소유합니다. `auth-framework/cli`는 `process.env`, `dotenv`, `mongoose` 의존성 없이 호스트의 부트스트랩·마이그레이션 스크립트에서 직접 호출할 수 있는 4가지 멱등 함수를 제공합니다.

| 함수                                              | 역할                                                                                      | 캐시 연동                                     |
| ------------------------------------------------- | ----------------------------------------------------------------------------------------- | --------------------------------------------- |
| `initPermissionSnapshot(deps, items, options?)`   | 스냅샷이 없을 때만 `v1` 초기 스냅샷 생성(이미 존재 시 스킵)                               | 생성 시 `cache?.invalidateLatestSnapshot?.()` |
| `appendPermissionSnapshot(deps, items, { note })` | canonical SHA-256 `checksum` 변경 시에만 `version + 1` 불변 스냅샷 추가                   | 추가 시 `cache?.invalidateLatestSnapshot?.()` |
| `seedRoles(deps, presets)`                        | 최신 DB 스냅샷 대비 모든 프리셋 키 사전 검증 후 미존재 역할 생성                          | 생성 시 `cache?.invalidateRoles?.()`          |
| `seedUsers(deps, entries, options?)`              | 중복·비밀번호·활성 역할 사전 검증(Fail-fast), `dryRun: true` 무쓰기 프리뷰, `scrypt` 해싱 | -                                             |

<!-- snippet:docs/snippets/cli-seeding.ts#cli-bootstrap tabs=ts,esm,cjs -->

::: code-group

```ts [TS]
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
```

```js [JS (ESModule)]
import mongoose from "mongoose";
import { appendPermissionSnapshot, initPermissionSnapshot, seedRoles, seedUsers } from "auth-framework/cli";
import { DEFAULT_AUTH_PERMISSIONS } from "auth-framework/core";
import { createMongooseRepositories } from "auth-framework/mongoose";

const APP_PERMISSIONS = [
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
export async function bootstrapServiceAuth(mongoUri) {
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
```

```js [JS (CommonJS)]
const mongoose = require("mongoose");
const { appendPermissionSnapshot, initPermissionSnapshot, seedRoles, seedUsers } = require("auth-framework/cli");
const { DEFAULT_AUTH_PERMISSIONS } = require("auth-framework/core");
const { createMongooseRepositories } = require("auth-framework/mongoose");

const APP_PERMISSIONS = [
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
async function bootstrapServiceAuth(mongoUri) {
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

module.exports = { bootstrapServiceAuth };
```

:::

<!-- /snippet -->

## 2. DB 없는 테스트 하네스 (`auth-framework/testing`)

`auth-framework/testing`은 호스트 앱이 MongoDB나 외부 메일 서버 없이도 인증·RBAC·비밀번호 초기화 흐름을 초고속으로 검증할 수 있도록 5개 포트의 인메모리 구현체와 픽스처를 제공합니다.

- `InMemoryUserRepository`: Soft Delete 후 `userId` 영구 점유, 원자적 `tokenVersion + 1`, 커스텀 `filterMatcher`/`searchMatcher`/`applyUpdate` 훅 지원
- `InMemoryRoleRepository`: 대문자 `code` 유일성, 활성 조회, 내림차순 페이지네이션
- `InMemoryPermissionSnapshotRepository`: Append-only, `version`/`checksum` 유일성
- `InMemoryRefreshTokenStore`: `await` 없는 동기 check-and-mutate로 `Promise.all` 동시 회전 경합 시 실제 MongoDB와 동일하게 1건만 성공하고 나머지에 `401 AUTH_TOKEN_REUSE_DETECTED` 발생
- `InMemoryPasswordResetTokenStore`: 동기 1회 소비 및 만료 검증
- `MockMailProvider`, `createTestAccessToken`, `createInMemoryRepositories`, `noopLogger`

<!-- snippet:docs/snippets/testing-harness.ts#testing-setup tabs=ts,esm,cjs -->

::: code-group

```ts [TS]
import express from "express";
import { createAuthKit, createErrorHandler, type CoreUser } from "auth-framework";
import { initPermissionSnapshot, seedRoles } from "auth-framework/cli";
import { DEFAULT_AUTH_PERMISSIONS, type DefaultAuthPermissionKey } from "auth-framework/core";
import {
    MockMailProvider,
    createInMemoryRepositories,
    createTestAccessToken,
    noopLogger,
} from "auth-framework/testing";

type TestPermission = DefaultAuthPermissionKey | "reports:export";

export async function createInMemoryTestHarness() {
    const repos = createInMemoryRepositories<CoreUser>();
    const mailProvider = new MockMailProvider();
    const jwtConfig = {
        accessSecret: "test-access-secret-key-at-least-32-chars",
        accessExpiresIn: "15m",
    };

    await initPermissionSnapshot({ permissionSnapshots: repos.permissionSnapshots }, [
        ...DEFAULT_AUTH_PERMISSIONS,
        {
            key: "reports:export",
            resource: "reports",
            action: "export",
            category: "reports",
            description: "리포트 내보내기",
        },
    ]);

    await seedRoles({ roles: repos.roles, permissionSnapshots: repos.permissionSnapshots }, [
        {
            code: "SUPER_ADMIN",
            name: "Super Admin",
            description: "All permissions",
            permissionKeys: [...DEFAULT_AUTH_PERMISSIONS.map((item) => item.key), "reports:export"],
            isSystem: true,
        },
    ]);

    const authKit = createAuthKit<CoreUser, TestPermission>({
        jwt: jwtConfig,
        refreshToken: { ttlDays: 7, transport: "body" },
        repositories: repos,
        logger: noopLogger,
    });

    const app = express();
    app.disable("x-powered-by");
    app.use(express.json());
    app.use("/auth", authKit.routers.createAuthRouter());
    app.get(
        "/reports",
        authKit.middleware.authenticate,
        authKit.middleware.requirePermission("reports:export"),
        (_req, res) => {
            res.json({ ok: true });
        },
    );
    app.use(createErrorHandler(noopLogger));

    const issueTokenFor = (user: Pick<CoreUser, "id" | "userId" | "tokenVersion">) =>
        createTestAccessToken(user, jwtConfig);

    return { app, authKit, repos, mailProvider, issueTokenFor };
}
```

```js [JS (ESModule)]
import express from "express";
import { createAuthKit, createErrorHandler } from "auth-framework";
import { initPermissionSnapshot, seedRoles } from "auth-framework/cli";
import { DEFAULT_AUTH_PERMISSIONS } from "auth-framework/core";
import {
    MockMailProvider,
    createInMemoryRepositories,
    createTestAccessToken,
    noopLogger,
} from "auth-framework/testing";

export async function createInMemoryTestHarness() {
    const repos = createInMemoryRepositories();
    const mailProvider = new MockMailProvider();
    const jwtConfig = {
        accessSecret: "test-access-secret-key-at-least-32-chars",
        accessExpiresIn: "15m",
    };
    await initPermissionSnapshot({ permissionSnapshots: repos.permissionSnapshots }, [
        ...DEFAULT_AUTH_PERMISSIONS,
        {
            key: "reports:export",
            resource: "reports",
            action: "export",
            category: "reports",
            description: "리포트 내보내기",
        },
    ]);
    await seedRoles({ roles: repos.roles, permissionSnapshots: repos.permissionSnapshots }, [
        {
            code: "SUPER_ADMIN",
            name: "Super Admin",
            description: "All permissions",
            permissionKeys: [...DEFAULT_AUTH_PERMISSIONS.map((item) => item.key), "reports:export"],
            isSystem: true,
        },
    ]);
    const authKit = createAuthKit({
        jwt: jwtConfig,
        refreshToken: { ttlDays: 7, transport: "body" },
        repositories: repos,
        logger: noopLogger,
    });
    const app = express();
    app.disable("x-powered-by");
    app.use(express.json());
    app.use("/auth", authKit.routers.createAuthRouter());
    app.get(
        "/reports",
        authKit.middleware.authenticate,
        authKit.middleware.requirePermission("reports:export"),
        (_req, res) => {
            res.json({ ok: true });
        },
    );
    app.use(createErrorHandler(noopLogger));
    const issueTokenFor = (user) => createTestAccessToken(user, jwtConfig);
    return { app, authKit, repos, mailProvider, issueTokenFor };
}
```

```js [JS (CommonJS)]
const express = require("express");
const { createAuthKit, createErrorHandler } = require("auth-framework");
const { initPermissionSnapshot, seedRoles } = require("auth-framework/cli");
const { DEFAULT_AUTH_PERMISSIONS } = require("auth-framework/core");
const {
    MockMailProvider,
    createInMemoryRepositories,
    createTestAccessToken,
    noopLogger,
} = require("auth-framework/testing");

async function createInMemoryTestHarness() {
    const repos = createInMemoryRepositories();
    const mailProvider = new MockMailProvider();
    const jwtConfig = {
        accessSecret: "test-access-secret-key-at-least-32-chars",
        accessExpiresIn: "15m",
    };
    await initPermissionSnapshot({ permissionSnapshots: repos.permissionSnapshots }, [
        ...DEFAULT_AUTH_PERMISSIONS,
        {
            key: "reports:export",
            resource: "reports",
            action: "export",
            category: "reports",
            description: "리포트 내보내기",
        },
    ]);
    await seedRoles({ roles: repos.roles, permissionSnapshots: repos.permissionSnapshots }, [
        {
            code: "SUPER_ADMIN",
            name: "Super Admin",
            description: "All permissions",
            permissionKeys: [...DEFAULT_AUTH_PERMISSIONS.map((item) => item.key), "reports:export"],
            isSystem: true,
        },
    ]);
    const authKit = createAuthKit({
        jwt: jwtConfig,
        refreshToken: { ttlDays: 7, transport: "body" },
        repositories: repos,
        logger: noopLogger,
    });
    const app = express();
    app.disable("x-powered-by");
    app.use(express.json());
    app.use("/auth", authKit.routers.createAuthRouter());
    app.get(
        "/reports",
        authKit.middleware.authenticate,
        authKit.middleware.requirePermission("reports:export"),
        (_req, res) => {
            res.json({ ok: true });
        },
    );
    app.use(createErrorHandler(noopLogger));
    const issueTokenFor = (user) => createTestAccessToken(user, jwtConfig);
    return { app, authKit, repos, mailProvider, issueTokenFor };
}

module.exports = { createInMemoryTestHarness };
```

:::

<!-- /snippet -->
