# 운영 CLI & 테스트 하네스

## 1. 프로그래매틱 운영 유틸리티 (`auth-framework/cli`)

전체 도메인 권한 셋과 역할 프리셋, User 모델은 호스트 앱이 소유합니다. `auth-framework/cli`는 `process.env`, `dotenv`, `mongoose` 의존성 없이 호스트의 부트스트랩·마이그레이션 스크립트에서 직접 호출할 수 있는 6가지 운영 함수를 제공합니다.

| 함수                                              | 역할                                                                                                                                                                                           | 캐시 연동                                     |
| ------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------- |
| `bootstrapAuth(deps, config, options?)`           | `initPermissionSnapshot` → (옵션) `appendPermissionSnapshot` → `seedRoles` → (옵션) `seedUsers`를 보장된 순서로 한 번에 멱등 실행                                                              | 권한·역할 캐시 자동 무효화                    |
| `runAuthCli(options)`                             | 주입된 `argv`에서 표준 서브커맨드(`bootstrap`, `permissions:init`, `permissions:append --note`, `seed:roles`, `seed:users --file --dry-run`)를 파싱·실행하고 오류 시에도 `disconnect()`를 보장 | 하위 커맨드와 동일                            |
| `initPermissionSnapshot(deps, items, options?)`   | 스냅샷이 없을 때만 `v1` 초기 스냅샷 생성(이미 존재 시 스킵)                                                                                                                                    | 생성 시 `cache?.invalidateLatestSnapshot?.()` |
| `appendPermissionSnapshot(deps, items, { note })` | canonical SHA-256 `checksum` 변경 시에만 `version + 1` 불변 스냅샷 추가                                                                                                                        | 추가 시 `cache?.invalidateLatestSnapshot?.()` |
| `seedRoles(deps, presets)`                        | 최신 DB 스냅샷 대비 모든 프리셋 키 사전 검증 후 미존재 역할 생성                                                                                                                               | 생성 시 `cache?.invalidateRoles?.()`          |
| `seedUsers(deps, entries, options?)`              | `roleCodes` 기반 사전 검증(Fail-fast), `dryRun: true` 무쓰기 프리뷰, 단일 패스로 `ALREADY_EXISTS` / `SOFT_DELETED` 구분, `scrypt` 해싱                                                         | -                                             |

### `bootstrapAuth` & `seedUsers` (`roleCodes` + `SOFT_DELETED` 구분)

<!-- snippet:docs/snippets/cli-seeding.ts#cli-bootstrap tabs=ts,esm,cjs -->

::: code-group

```ts [TS]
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
```

```js [JS (ESModule)]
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
const APP_ROLES = [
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
const INITIAL_USERS = [
    {
        userId: "root.admin",
        password: "ChangeMe1234!",
        roleCodes: ["SUPER_ADMIN"],
        status: "ACTIVE",
    },
];
export async function bootstrapServiceAuth(mongoUri) {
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
```

```js [JS (CommonJS)]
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
const APP_ROLES = [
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
const INITIAL_USERS = [
    {
        userId: "root.admin",
        password: "ChangeMe1234!",
        roleCodes: ["SUPER_ADMIN"],
        status: "ACTIVE",
    },
];
async function bootstrapServiceAuth(mongoUri) {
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

module.exports = { bootstrapServiceAuth };
```

:::

<!-- /snippet -->

### 호스트 CLI 래퍼 단순화 (`runAuthCli`)

<!-- snippet:docs/snippets/cli-seeding.ts#cli-runner tabs=ts,esm,cjs -->

::: code-group

```ts [TS]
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
```

```js [JS (ESModule)]
export async function executeHostAuthCli(argv, mongoUri) {
    let connection;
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
```

```js [JS (CommonJS)]
async function executeHostAuthCli(argv, mongoUri) {
    let connection;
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

module.exports = { executeHostAuthCli };
```

:::

<!-- /snippet -->

## 2. DB 없는 테스트 하네스 (`auth-framework/testing` & `createQuickstartAuthKit`)

`auth-framework/testing`은 `auth-framework/core`와 공유하는 5개 포트의 인메모리 저장소와 테스트 픽스처를 re-export하여 MongoDB나 외부 메일 서버 없이도 인증·RBAC·비밀번호 초기화 흐름을 초고속으로 검증할 수 있게 합니다.

- **`createQuickstartAuthKit`**: 권한 스냅샷·역할·시드 계정·인메모리 저장소 5종을 한 번에 준비하는 E2E 테스트·로컬 프로토타입용 원라인 팩토리
- **`InMemoryUserRepository`**: Soft Delete 후 `userId` 영구 점유, 원자적 `approve`/`reject` 상태 전이 가드 및 `tokenVersion + 1`, 커스텀 `filterMatcher`/`searchMatcher`/`applyUpdate` 훅 지원
- **`InMemoryRoleRepository`**: 대문자 `code` 유일성, 활성 조회, 내림차순 페이지네이션
- **`InMemoryPermissionSnapshotRepository`**: Append-only, `version`/`checksum` 유일성
- **`InMemoryRefreshTokenStore`**: `await` 없는 동기 check-and-mutate로 `Promise.all` 동시 회전 경합 시 실제 MongoDB와 동일하게 1건만 성공하고 나머지에 `401 AUTH_TOKEN_REUSE_DETECTED` 발생
- **`InMemoryPasswordResetTokenStore`**: 동기 1회 소비 및 만료 검증
- **`MockMailProvider`**, **`createTestAccessToken`**, **`createInMemoryRepositories`**, **`noopLogger`**

<!-- snippet:docs/snippets/testing-harness.ts#testing-setup tabs=ts,esm,cjs -->

::: code-group

```ts [TS]
import express from "express";
import { ErrorCode, createAuthKit, createErrorHandler, createQuickstartAuthKit, type CoreUser } from "auth-framework";
import { bootstrapAuth } from "auth-framework/cli";
import { DEFAULT_AUTH_PERMISSIONS, type DefaultAuthPermissionKey } from "auth-framework/core";
import {
    MockMailProvider,
    createInMemoryRepositories,
    createTestAccessToken,
    noopLogger,
} from "auth-framework/testing";

type TestPermission = DefaultAuthPermissionKey | "reports:export";

// 1) 최소 보일러플레이트 테스트 하네스 (createQuickstartAuthKit)
export async function createQuickstartTestHarness() {
    const mailProvider = new MockMailProvider();
    const authKit = await createQuickstartAuthKit<CoreUser, TestPermission>({
        extraPermissions: [
            {
                key: "reports:export",
                resource: "reports",
                action: "export",
                category: "reports",
                description: "리포트 내보내기",
            },
        ],
        seedUsers: [{ userId: "admin", password: "ChangeMe1234!", roleCodes: ["SUPER_ADMIN"] }],
        passwordReset: {
            config: {
                enabled: true,
                tokenTtlMinutes: 30,
                resetUrlBase: "https://portal.example.test/reset",
                mailFixedDomain: "example.test",
            },
            mailProvider,
        },
        logger: noopLogger,
    });

    const app = express();
    app.disable("x-powered-by");
    app.use(express.json());
    app.use("/api/v1", authKit.createRouter());
    app.get(
        "/api/v1/reports",
        authKit.middleware.authenticate,
        authKit.middleware.requirePermission("reports:export"),
        (_req, res) => {
            res.json({ ok: true });
        },
    );
    app.use(createErrorHandler({ logger: noopLogger }));

    return { app, authKit, mailProvider };
}

// 2) 세밀한 저장소 제어가 필요한 경우 (createInMemoryRepositories + createAuthKit)
export async function createInMemoryTestHarness() {
    const repos = createInMemoryRepositories<CoreUser>();
    const mailProvider = new MockMailProvider();
    const jwtConfig = {
        algorithm: "HS256" as const,
        accessSecret: "test-access-secret-key-at-least-32-chars",
        accessExpiresIn: "15m",
    };

    await bootstrapAuth(
        {
            permissionSnapshots: repos.permissionSnapshots,
            roles: repos.roles,
            users: repos.users,
        },
        {
            permissions: [
                ...DEFAULT_AUTH_PERMISSIONS,
                {
                    key: "reports:export",
                    resource: "reports",
                    action: "export",
                    category: "reports",
                    description: "리포트 내보내기",
                },
            ],
            roles: [
                {
                    code: "SUPER_ADMIN",
                    name: "Super Admin",
                    description: "All permissions",
                    permissionKeys: [...DEFAULT_AUTH_PERMISSIONS.map((item) => item.key), "reports:export"],
                    isSystem: true,
                },
            ],
        },
    );

    const authKit = createAuthKit<CoreUser, TestPermission>({
        jwt: jwtConfig,
        refreshToken: { ttlDays: 7, transport: "body" },
        repositories: {
            users: repos.users,
            roles: repos.roles,
            permissionSnapshots: repos.permissionSnapshots,
            refreshTokenStore: repos.refreshTokenStore,
        },
        logger: noopLogger,
    });

    const issueTokenFor = (user: Pick<CoreUser, "id" | "userId" | "tokenVersion">) =>
        createTestAccessToken(user, jwtConfig);

    // 최신 ErrorCode 상수 활용 예시 (501 NOT_IMPLEMENTED 등)
    const expectedNotImplementedCode = ErrorCode.NOT_IMPLEMENTED;

    return { authKit, repos, mailProvider, issueTokenFor, expectedNotImplementedCode };
}
```

```js [JS (ESModule)]
import express from "express";
import { ErrorCode, createAuthKit, createErrorHandler, createQuickstartAuthKit } from "auth-framework";
import { bootstrapAuth } from "auth-framework/cli";
import { DEFAULT_AUTH_PERMISSIONS } from "auth-framework/core";
import {
    MockMailProvider,
    createInMemoryRepositories,
    createTestAccessToken,
    noopLogger,
} from "auth-framework/testing";

// 1) 최소 보일러플레이트 테스트 하네스 (createQuickstartAuthKit)
export async function createQuickstartTestHarness() {
    const mailProvider = new MockMailProvider();
    const authKit = await createQuickstartAuthKit({
        extraPermissions: [
            {
                key: "reports:export",
                resource: "reports",
                action: "export",
                category: "reports",
                description: "리포트 내보내기",
            },
        ],
        seedUsers: [{ userId: "admin", password: "ChangeMe1234!", roleCodes: ["SUPER_ADMIN"] }],
        passwordReset: {
            config: {
                enabled: true,
                tokenTtlMinutes: 30,
                resetUrlBase: "https://portal.example.test/reset",
                mailFixedDomain: "example.test",
            },
            mailProvider,
        },
        logger: noopLogger,
    });
    const app = express();
    app.disable("x-powered-by");
    app.use(express.json());
    app.use("/api/v1", authKit.createRouter());
    app.get(
        "/api/v1/reports",
        authKit.middleware.authenticate,
        authKit.middleware.requirePermission("reports:export"),
        (_req, res) => {
            res.json({ ok: true });
        },
    );
    app.use(createErrorHandler({ logger: noopLogger }));
    return { app, authKit, mailProvider };
}
// 2) 세밀한 저장소 제어가 필요한 경우 (createInMemoryRepositories + createAuthKit)
export async function createInMemoryTestHarness() {
    const repos = createInMemoryRepositories();
    const mailProvider = new MockMailProvider();
    const jwtConfig = {
        algorithm: "HS256",
        accessSecret: "test-access-secret-key-at-least-32-chars",
        accessExpiresIn: "15m",
    };
    await bootstrapAuth(
        {
            permissionSnapshots: repos.permissionSnapshots,
            roles: repos.roles,
            users: repos.users,
        },
        {
            permissions: [
                ...DEFAULT_AUTH_PERMISSIONS,
                {
                    key: "reports:export",
                    resource: "reports",
                    action: "export",
                    category: "reports",
                    description: "리포트 내보내기",
                },
            ],
            roles: [
                {
                    code: "SUPER_ADMIN",
                    name: "Super Admin",
                    description: "All permissions",
                    permissionKeys: [...DEFAULT_AUTH_PERMISSIONS.map((item) => item.key), "reports:export"],
                    isSystem: true,
                },
            ],
        },
    );
    const authKit = createAuthKit({
        jwt: jwtConfig,
        refreshToken: { ttlDays: 7, transport: "body" },
        repositories: {
            users: repos.users,
            roles: repos.roles,
            permissionSnapshots: repos.permissionSnapshots,
            refreshTokenStore: repos.refreshTokenStore,
        },
        logger: noopLogger,
    });
    const issueTokenFor = (user) => createTestAccessToken(user, jwtConfig);
    // 최신 ErrorCode 상수 활용 예시 (501 NOT_IMPLEMENTED 등)
    const expectedNotImplementedCode = ErrorCode.NOT_IMPLEMENTED;
    return { authKit, repos, mailProvider, issueTokenFor, expectedNotImplementedCode };
}
```

```js [JS (CommonJS)]
const express = require("express");
const { ErrorCode, createAuthKit, createErrorHandler, createQuickstartAuthKit } = require("auth-framework");
const { bootstrapAuth } = require("auth-framework/cli");
const { DEFAULT_AUTH_PERMISSIONS } = require("auth-framework/core");
const {
    MockMailProvider,
    createInMemoryRepositories,
    createTestAccessToken,
    noopLogger,
} = require("auth-framework/testing");

// 1) 최소 보일러플레이트 테스트 하네스 (createQuickstartAuthKit)
async function createQuickstartTestHarness() {
    const mailProvider = new MockMailProvider();
    const authKit = await createQuickstartAuthKit({
        extraPermissions: [
            {
                key: "reports:export",
                resource: "reports",
                action: "export",
                category: "reports",
                description: "리포트 내보내기",
            },
        ],
        seedUsers: [{ userId: "admin", password: "ChangeMe1234!", roleCodes: ["SUPER_ADMIN"] }],
        passwordReset: {
            config: {
                enabled: true,
                tokenTtlMinutes: 30,
                resetUrlBase: "https://portal.example.test/reset",
                mailFixedDomain: "example.test",
            },
            mailProvider,
        },
        logger: noopLogger,
    });
    const app = express();
    app.disable("x-powered-by");
    app.use(express.json());
    app.use("/api/v1", authKit.createRouter());
    app.get(
        "/api/v1/reports",
        authKit.middleware.authenticate,
        authKit.middleware.requirePermission("reports:export"),
        (_req, res) => {
            res.json({ ok: true });
        },
    );
    app.use(createErrorHandler({ logger: noopLogger }));
    return { app, authKit, mailProvider };
}
// 2) 세밀한 저장소 제어가 필요한 경우 (createInMemoryRepositories + createAuthKit)
async function createInMemoryTestHarness() {
    const repos = createInMemoryRepositories();
    const mailProvider = new MockMailProvider();
    const jwtConfig = {
        algorithm: "HS256",
        accessSecret: "test-access-secret-key-at-least-32-chars",
        accessExpiresIn: "15m",
    };
    await bootstrapAuth(
        {
            permissionSnapshots: repos.permissionSnapshots,
            roles: repos.roles,
            users: repos.users,
        },
        {
            permissions: [
                ...DEFAULT_AUTH_PERMISSIONS,
                {
                    key: "reports:export",
                    resource: "reports",
                    action: "export",
                    category: "reports",
                    description: "리포트 내보내기",
                },
            ],
            roles: [
                {
                    code: "SUPER_ADMIN",
                    name: "Super Admin",
                    description: "All permissions",
                    permissionKeys: [...DEFAULT_AUTH_PERMISSIONS.map((item) => item.key), "reports:export"],
                    isSystem: true,
                },
            ],
        },
    );
    const authKit = createAuthKit({
        jwt: jwtConfig,
        refreshToken: { ttlDays: 7, transport: "body" },
        repositories: {
            users: repos.users,
            roles: repos.roles,
            permissionSnapshots: repos.permissionSnapshots,
            refreshTokenStore: repos.refreshTokenStore,
        },
        logger: noopLogger,
    });
    const issueTokenFor = (user) => createTestAccessToken(user, jwtConfig);
    // 최신 ErrorCode 상수 활용 예시 (501 NOT_IMPLEMENTED 등)
    const expectedNotImplementedCode = ErrorCode.NOT_IMPLEMENTED;
    return { authKit, repos, mailProvider, issueTokenFor, expectedNotImplementedCode };
}

module.exports = { createQuickstartTestHarness, createInMemoryTestHarness };
```

:::

<!-- /snippet -->
