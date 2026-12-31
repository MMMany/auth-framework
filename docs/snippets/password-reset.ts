// #region password-reset
import cookieParser from "cookie-parser";
import express, { type Express } from "express";
import type { Connection } from "mongoose";
import {
    createAuthKit,
    createErrorHandler,
    notFoundHandler,
    requestIdMiddleware,
    type AuthLogger,
    type CoreUser,
    type ResponseSerializer,
} from "auth-framework";
import { createMongooseErrorMapper, createMongooseRepositories } from "auth-framework/mongoose";
import { HttpMailApiProvider } from "auth-framework/password-reset";
import { createMongoosePasswordResetTokenStore } from "auth-framework/password-reset/mongoose";

export function createAppWithPasswordReset(deps: {
    connection: Connection;
    jwtSecret: string;
    mailApiUrl: string;
    mailApiKey: string;
    serializer?: ResponseSerializer;
    logger: AuthLogger;
}): Express {
    const repositories = createMongooseRepositories({
        connection: deps.connection,
        collectionPrefix: "svc_",
    });

    const tokenStore = createMongoosePasswordResetTokenStore({
        connection: deps.connection,
        collectionName: "svc_password_reset_tokens",
    });

    const mailProvider = new HttpMailApiProvider({
        apiUrl: deps.mailApiUrl,
        apiKey: deps.mailApiKey,
        from: "no-reply@company.internal",
        timeoutMs: 5_000,
        // 사내 Mail API 규격에 맞게 헤더·바디를 코드 수정 없이 커스터마이징
        headers: { "X-Api-Key": deps.mailApiKey },
        buildPayload: (message) => ({
            sender: "no-reply@company.internal",
            recipients: [message.to],
            title: message.subject,
            content: message.html,
        }),
    });

    const authKit = createAuthKit<CoreUser>({
        jwt: { algorithm: "HS256", accessSecret: deps.jwtSecret, accessExpiresIn: "15m" },
        refreshToken: {
            ttlDays: 14,
            transport: "cookie",
            cookie: {
                name: "auth_rt",
                path: "/api/v1/auth",
                secure: true,
                sameSite: "lax",
            },
        },
        repositories,
        http: {
            // /auth/password-reset 포함 전체 라우터가 동일한 ResponseSerializer 공유
            serializer: deps.serializer,
        },
        passwordReset: {
            config: {
                enabled: true,
                tokenTtlMinutes: 30,
                resetUrlBase: "https://portal.company.internal/reset-password",
                resolveRecipient: (user) => `${user.userId}@company.internal`,
            },
            tokenStore,
            mailProvider,
        },
        logger: deps.logger,
    });

    const app = express();
    app.disable("x-powered-by");
    app.use(requestIdMiddleware);
    app.use(express.json({ limit: "1mb" }));
    app.use(cookieParser());

    // /api/v1/auth/password-reset/{request,confirm} 자동 마운트 및 confirm 성공 시 리프레시 쿠키 자동 삭제
    app.use("/api/v1", authKit.createRouter());
    app.use(notFoundHandler);
    app.use(createErrorHandler({ logger: deps.logger, errorMappers: [createMongooseErrorMapper()] }));

    return app;
}
// #endregion password-reset
