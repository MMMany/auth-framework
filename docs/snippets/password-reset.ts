// #region password-reset
import type { Express } from "express";
import type { Connection } from "mongoose";
import type { AuthLogger, RefreshTokenStore, UserRepository } from "auth-framework/core";
import { clearRefreshTokenCookie } from "auth-framework/express";
import type { DefaultUser } from "auth-framework/mongoose";
import { HttpMailApiProvider, PasswordResetService, createPasswordResetRouter } from "auth-framework/password-reset";
import { createMongoosePasswordResetTokenStore } from "auth-framework/password-reset/mongoose";

export function mountPasswordReset(
    app: Express,
    deps: {
        connection: Connection;
        users: UserRepository<DefaultUser, { org: string; partname: string }>;
        refreshTokenStore: RefreshTokenStore;
        mailApiUrl: string;
        mailApiKey: string;
        logger: AuthLogger;
    },
): void {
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

    const resetService = new PasswordResetService<DefaultUser>({
        config: {
            enabled: true,
            tokenTtlMinutes: 30,
            resetUrlBase: "https://portal.company.internal/reset-password",
            resolveRecipient: (user) => `${user.userId}@company.internal`,
        },
        users: deps.users,
        tokenStore,
        refreshTokenStore: deps.refreshTokenStore,
        mailProvider,
        logger: deps.logger,
    });

    app.use(
        "/api/v1/auth/password-reset",
        createPasswordResetRouter<DefaultUser>({
            service: resetService,
            onConfirmSuccess: (res) => {
                clearRefreshTokenCookie(res, {
                    ttlDays: 14,
                    transport: "cookie",
                    cookie: {
                        name: "auth_rt",
                        path: "/api/v1/auth",
                        secure: true,
                        sameSite: "lax",
                    },
                });
            },
        }),
    );
}
// #endregion password-reset
