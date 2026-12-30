// #region testing-setup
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
// #endregion testing-setup
