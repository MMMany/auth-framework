# 비밀번호 초기화 & 메일 어댑터

이메일 기반 비밀번호 초기화 기능은 필요한 서비스만 선택적으로 가져다 쓸 수 있도록 별도 Subpath(`auth-framework/password-reset` 및 `auth-framework/password-reset/mongoose`)로 완전히 분리되어 있습니다.

- `auth-framework/password-reset` 루트는 `mongoose`를 import하지 않으므로, Mongoose를 사용하지 않는 호스트도 커스텀 `PasswordResetTokenStore`와 함께 그대로 사용할 수 있습니다.
- Mongoose 저장소가 필요할 때만 `auth-framework/password-reset/mongoose`에서 `createMongoosePasswordResetTokenStore`를 import합니다.

## 조립 및 사내 Mail API 커스터마이징 예제

<!-- snippet:docs/snippets/password-reset.ts#password-reset tabs=ts,esm,cjs -->

::: code-group

```ts [TS]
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
```

```js [JS (ESModule)]
import { clearRefreshTokenCookie } from "auth-framework/express";
import { HttpMailApiProvider, PasswordResetService, createPasswordResetRouter } from "auth-framework/password-reset";
import { createMongoosePasswordResetTokenStore } from "auth-framework/password-reset/mongoose";

export function mountPasswordReset(app, deps) {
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
    const resetService = new PasswordResetService({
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
        createPasswordResetRouter({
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
```

```js [JS (CommonJS)]
const { clearRefreshTokenCookie } = require("auth-framework/express");
const {
    HttpMailApiProvider,
    PasswordResetService,
    createPasswordResetRouter,
} = require("auth-framework/password-reset");
const { createMongoosePasswordResetTokenStore } = require("auth-framework/password-reset/mongoose");

function mountPasswordReset(app, deps) {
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
    const resetService = new PasswordResetService({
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
        createPasswordResetRouter({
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

module.exports = { mountPasswordReset };
```

:::

<!-- /snippet -->

## 핵심 설정 및 보안 동작

1. **Fail-fast 생성 검증**: `config.enabled: true` 상태에서 `resolveRecipient`와 `mailFixedDomain`이 모두 비어 있거나, `resetUrlBase`가 유효한 URL이 아니거나, `tokenTtlMinutes <= 0`이면 `PasswordResetService` 생성 시점에 즉시 `AppError(500, ErrorCode.INTERNAL_SERVER_ERROR)`를 발생시킵니다.
2. **비활성화 토글 (`enabled: false`)**: `POST /request`, `POST /confirm` 및 서비스 메소드 호출 시 DB 조회나 메일 발송 없이 즉시 `403 FEATURE_DISABLED`를 반환합니다.
3. **계정 열거 방어**: 활성 상태에서 미존재·`PENDING`·`REJECTED`·Soft Delete 계정의 `userId`로 초기화 요청이 들어와도 활성 계정과 **완전히 동일한 `200 OK` 메시지**를 반환하며, `resolveRecipient`, `buildEmail`, `tokenStore`, `mailProvider.send`를 일절 호출하지 않습니다.
4. **원자적 1회 소비 & 즉시 세션 폐기**: `confirmReset`은 토큰 해시(SHA-256)를 1회 원자 소비한 뒤 비밀번호를 `scrypt`로 재해싱하고, `tokenVersion + 1` 및 `refreshTokenStore.revokeAllByUserId()`를 즉시 수행합니다.
5. **메일 프로바이더 옵션**:
    - `ConsoleMailProvider`: 로컬 개발용 (`AuthLogger` 경유, 직접 `console.*` 호출 없음)
    - `HttpMailApiProvider`: `headers` 및 `buildPayload` 훅으로 사내 Mail HTTP API 규격에 맞춰 매핑, 실패/타임아웃 시 `502 MAIL_DELIVERY_FAILED` 반환
    - `buildDefaultPasswordResetEmail`: 기본 HTML 템플릿 제공 (HTML 이스케이프 내장, `config.buildEmail`로 전면 교체 가능)
