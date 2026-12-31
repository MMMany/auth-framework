// #region quickstart-prototype
import express, { type Express } from "express";
import { createErrorHandler, createQuickstartAuthKit, notFoundHandler, requestIdMiddleware } from "auth-framework";

export async function createQuickstartApp(): Promise<Express> {
    const authKit = await createQuickstartAuthKit({
        policy: { signupPolicy: "AUTO_ACTIVE" },
        seedUsers: [{ userId: "admin", password: "ChangeMe1234!", roleCodes: ["SUPER_ADMIN"] }],
    });

    const app = express();
    app.disable("x-powered-by");
    app.use(requestIdMiddleware);
    app.use(express.json({ limit: "1mb" }));
    app.use("/api/v1", authKit.createRouter());
    app.use(notFoundHandler);
    app.use(createErrorHandler());
    return app;
}
// #endregion quickstart-prototype
