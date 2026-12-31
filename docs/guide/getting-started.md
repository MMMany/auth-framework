# 빠른 시작

`auth-framework`는 Node.js `>=24` 환경의 Express 5 업무용 서비스가 **In-process**로 인증·가입 승인·RBAC를 조립할 수 있도록 설계된 Dual ESM/CJS TypeScript 라이브러리입니다.

## 요구 사항

- **Node.js**: `>=24.0.0`
- **Peer Dependencies**:
    - `express` (`^5.0.0`)
    - `zod` (`^4.0.0`)
    - `mongoose` (`^9.0.0`, **optional** — 자체 `UserRepository`/스토어만 사용할 경우 설치하지 않아도 됩니다)
- **Runtime Dependencies**: `jsonwebtoken`, `cookie-parser` (자동 설치)

## 설치

### 1. 사내 Private npm 레지스트리 (SemVer)

```bash
# Mongoose 어댑터를 함께 사용하는 경우
npm install auth-framework express zod mongoose

# Mongoose 없이 자체 영속성 어댑터만 구현하는 경우
npm install auth-framework express zod
```

### 2. 오프라인 / `.tgz` 배포판 직접 설치

```bash
# 라이브러리 저장소에서 Dual ESM/CJS 빌드 및 tarball 생성
npm run build
npm pack
# -> auth-framework-1.0.0.tgz

# 호스트 서비스에서 로컬 배포판 설치
npm install ./auth-framework-1.0.0.tgz express zod mongoose
```

## 최소 조립 예제 (Express 5 + Mongoose)

아래 예제는 호스트의 독립 `mongoose.Connection`을 주입해 `createAuthKit<DefaultUser, AppPermission>`으로 인증·RBAC 라우터와 도메인 보호 엔드포인트를 조립하는 전체 흐름입니다.

<!-- snippet:docs/snippets/quick-start.ts#quick-start tabs=ts,esm,cjs -->

::: code-group

```ts [TS]
import cookieParser from "cookie-parser";
import express, { type Express } from "express";
import mongoose from "mongoose";
import { z } from "zod";
import {
    createDefaultPasswordSchema,
    createDefaultUserIdSchema,
    noopLogger,
    type AuthLogger,
    type DefaultAuthPermissionKey,
} from "auth-framework/core";
import {
    createAuthKit,
    createErrorHandler,
    getAuthContext,
    notFoundHandler,
    requestIdMiddleware,
} from "auth-framework/express";
import {
    createMongooseRepositories,
    type DefaultUser,
    type DefaultUserCreateExtra,
    type DefaultUserListFilter,
    type DefaultUserUpdateExtra,
} from "auth-framework/mongoose";

// 호스트 앱이 소유하는 도메인 권한 유니온
type AppPermission = DefaultAuthPermissionKey | "orders:read" | "orders:write";

const SignupBodySchema = z.object({
    userId: createDefaultUserIdSchema(),
    password: createDefaultPasswordSchema(),
    org: z.string().trim().min(1).max(100),
    partname: z.string().trim().min(1).max(100),
});

export async function createHostApp(
    mongoUri: string,
    jwtSecret: string,
    logger: AuthLogger = noopLogger,
): Promise<Express> {
    const connection = await mongoose.createConnection(mongoUri).asPromise();
    const repositories = createMongooseRepositories({
        connection,
        collectionPrefix: "svc_", // 선택: 컬렉션 네이밍 격리
    });

    const authKit = createAuthKit<
        DefaultUser,
        AppPermission,
        DefaultUserCreateExtra,
        DefaultUserUpdateExtra,
        DefaultUserListFilter
    >({
        jwt: {
            accessSecret: jwtSecret,
            accessExpiresIn: "15m",
        },
        refreshToken: {
            ttlDays: 14,
            transport: "cookie",
            cookie: {
                name: "auth_rt",
                path: "/api/v1/auth", // 마운트 경로와 일치하도록 명시
                secure: true,
                sameSite: "lax",
            },
        },
        repositories,
        logger,
    });

    const app = express();
    app.disable("x-powered-by");
    app.use(requestIdMiddleware);
    app.use(express.json({ limit: "1mb" }));
    app.use(cookieParser());

    // 1) 인증 라우터
    app.use(
        "/api/v1/auth",
        authKit.routers.createAuthRouter({
            signupBodySchema: SignupBodySchema,
            extractSignupExtra: (body) => ({ org: body.org, partname: body.partname }),
        }),
    );

    // 2) 사용자 라우터 선택 마운트 (정적 /me 라우트를 파라미터 /:id 보다 먼저 등록)
    app.use("/api/v1/users", authKit.routers.createUserSelfRouter());
    app.use("/api/v1/users", authKit.routers.createUserAdminActionsRouter());

    // 3) 역할 및 단위 권한 스냅샷 라우터
    app.use("/api/v1/roles", authKit.routers.createRolesRouter());
    app.use("/api/v1/permissions", authKit.routers.createPermissionsRouter());

    // 4) 호스트 도메인 API에 타입 안전한 RBAC 미들웨어 적용
    app.get(
        "/api/v1/orders",
        authKit.middleware.authenticate,
        authKit.middleware.requirePermission("orders:read"),
        (req, res) => {
            const auth = getAuthContext<DefaultUser, AppPermission>(req);
            res.json({
                requestedBy: auth?.user.userId,
                org: auth?.user.org,
                permissions: auth ? Array.from(auth.permissions) : [],
            });
        },
    );

    app.use(notFoundHandler);
    app.use(createErrorHandler(logger));

    return app;
}
```

```js [JS (ESModule)]
import cookieParser from "cookie-parser";
import express from "express";
import mongoose from "mongoose";
import { z } from "zod";
import { createDefaultPasswordSchema, createDefaultUserIdSchema, noopLogger } from "auth-framework/core";
import {
    createAuthKit,
    createErrorHandler,
    getAuthContext,
    notFoundHandler,
    requestIdMiddleware,
} from "auth-framework/express";
import { createMongooseRepositories } from "auth-framework/mongoose";

const SignupBodySchema = z.object({
    userId: createDefaultUserIdSchema(),
    password: createDefaultPasswordSchema(),
    org: z.string().trim().min(1).max(100),
    partname: z.string().trim().min(1).max(100),
});
export async function createHostApp(mongoUri, jwtSecret, logger = noopLogger) {
    const connection = await mongoose.createConnection(mongoUri).asPromise();
    const repositories = createMongooseRepositories({
        connection,
        collectionPrefix: "svc_", // 선택: 컬렉션 네이밍 격리
    });
    const authKit = createAuthKit({
        jwt: {
            accessSecret: jwtSecret,
            accessExpiresIn: "15m",
        },
        refreshToken: {
            ttlDays: 14,
            transport: "cookie",
            cookie: {
                name: "auth_rt",
                path: "/api/v1/auth", // 마운트 경로와 일치하도록 명시
                secure: true,
                sameSite: "lax",
            },
        },
        repositories,
        logger,
    });
    const app = express();
    app.disable("x-powered-by");
    app.use(requestIdMiddleware);
    app.use(express.json({ limit: "1mb" }));
    app.use(cookieParser());
    // 1) 인증 라우터
    app.use(
        "/api/v1/auth",
        authKit.routers.createAuthRouter({
            signupBodySchema: SignupBodySchema,
            extractSignupExtra: (body) => ({ org: body.org, partname: body.partname }),
        }),
    );
    // 2) 사용자 라우터 선택 마운트 (정적 /me 라우트를 파라미터 /:id 보다 먼저 등록)
    app.use("/api/v1/users", authKit.routers.createUserSelfRouter());
    app.use("/api/v1/users", authKit.routers.createUserAdminActionsRouter());
    // 3) 역할 및 단위 권한 스냅샷 라우터
    app.use("/api/v1/roles", authKit.routers.createRolesRouter());
    app.use("/api/v1/permissions", authKit.routers.createPermissionsRouter());
    // 4) 호스트 도메인 API에 타입 안전한 RBAC 미들웨어 적용
    app.get(
        "/api/v1/orders",
        authKit.middleware.authenticate,
        authKit.middleware.requirePermission("orders:read"),
        (req, res) => {
            const auth = getAuthContext(req);
            res.json({
                requestedBy: auth?.user.userId,
                org: auth?.user.org,
                permissions: auth ? Array.from(auth.permissions) : [],
            });
        },
    );
    app.use(notFoundHandler);
    app.use(createErrorHandler(logger));
    return app;
}
```

```js [JS (CommonJS)]
const cookieParser = require("cookie-parser");
const express = require("express");
const mongoose = require("mongoose");
const { z } = require("zod");
const { createDefaultPasswordSchema, createDefaultUserIdSchema, noopLogger } = require("auth-framework/core");
const {
    createAuthKit,
    createErrorHandler,
    getAuthContext,
    notFoundHandler,
    requestIdMiddleware,
} = require("auth-framework/express");
const { createMongooseRepositories } = require("auth-framework/mongoose");

const SignupBodySchema = z.object({
    userId: createDefaultUserIdSchema(),
    password: createDefaultPasswordSchema(),
    org: z.string().trim().min(1).max(100),
    partname: z.string().trim().min(1).max(100),
});
async function createHostApp(mongoUri, jwtSecret, logger = noopLogger) {
    const connection = await mongoose.createConnection(mongoUri).asPromise();
    const repositories = createMongooseRepositories({
        connection,
        collectionPrefix: "svc_", // 선택: 컬렉션 네이밍 격리
    });
    const authKit = createAuthKit({
        jwt: {
            accessSecret: jwtSecret,
            accessExpiresIn: "15m",
        },
        refreshToken: {
            ttlDays: 14,
            transport: "cookie",
            cookie: {
                name: "auth_rt",
                path: "/api/v1/auth", // 마운트 경로와 일치하도록 명시
                secure: true,
                sameSite: "lax",
            },
        },
        repositories,
        logger,
    });
    const app = express();
    app.disable("x-powered-by");
    app.use(requestIdMiddleware);
    app.use(express.json({ limit: "1mb" }));
    app.use(cookieParser());
    // 1) 인증 라우터
    app.use(
        "/api/v1/auth",
        authKit.routers.createAuthRouter({
            signupBodySchema: SignupBodySchema,
            extractSignupExtra: (body) => ({ org: body.org, partname: body.partname }),
        }),
    );
    // 2) 사용자 라우터 선택 마운트 (정적 /me 라우트를 파라미터 /:id 보다 먼저 등록)
    app.use("/api/v1/users", authKit.routers.createUserSelfRouter());
    app.use("/api/v1/users", authKit.routers.createUserAdminActionsRouter());
    // 3) 역할 및 단위 권한 스냅샷 라우터
    app.use("/api/v1/roles", authKit.routers.createRolesRouter());
    app.use("/api/v1/permissions", authKit.routers.createPermissionsRouter());
    // 4) 호스트 도메인 API에 타입 안전한 RBAC 미들웨어 적용
    app.get(
        "/api/v1/orders",
        authKit.middleware.authenticate,
        authKit.middleware.requirePermission("orders:read"),
        (req, res) => {
            const auth = getAuthContext(req);
            res.json({
                requestedBy: auth?.user.userId,
                org: auth?.user.org,
                permissions: auth ? Array.from(auth.permissions) : [],
            });
        },
    );
    app.use(notFoundHandler);
    app.use(createErrorHandler(logger));
    return app;
}

module.exports = { createHostApp };
```

:::

<!-- /snippet -->

## 다음 단계

- [아키텍처 & Subpath 경계](./architecture.md): 8개 Subpath Exports의 책임과 격리 불변식 확인
- [Express 5 통합 (AuthKit)](./express-integration.md): 분리된 `/users` 라우터, `WeakMap` 컨텍스트, 응답 직렬화·에러 핸들링
- [영속성 & 확장 (Mongoose / Redis)](./persistence-and-extensibility.md): 커스텀 `UserRepository`, `RbacCacheAdapter`, Redis `RefreshTokenStore`
- [운영 CLI & 테스트 하네스](./cli-and-testing.md): 초기 권한 스냅샷·역할 시딩 및 DB 없는 단위·통합 테스트
