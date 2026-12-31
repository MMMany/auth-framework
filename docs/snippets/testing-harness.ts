// #region testing-setup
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
// #endregion testing-setup
