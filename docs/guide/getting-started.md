# 빠른 시작

`auth-framework`는 Node.js `>=24` 환경의 Express 5 업무용 서비스가 **10줄 제로 DB 프로토타입**으로 시작해 **라우터 코드 변경 없이 프로덕션(Mongoose 9 / 커스텀 DB)**으로 승격할 수 있도록 설계된 Dual ESM/CJS TypeScript Dev Kit입니다.

## 요구 사항

- **Node.js**: `>=24.0.0`
- **Peer Dependencies**:
    - `express` (`^5.0.0`)
    - `zod` (`^4.0.0`)
    - `mongoose` (`^9.0.0`, **optional** — `createQuickstartAuthKit` 또는 자체 `UserRepository`/스토어만 사용할 경우 설치하지 않아도 됩니다)
- **Runtime Dependencies**: `jsonwebtoken`, `cookie-parser` (자동 설치)

## 설치

### 1. 사내 Private npm 레지스트리 (SemVer)

```bash
# Mongoose 어댑터를 함께 사용하는 경우
npm install auth-framework express zod mongoose

# Quickstart 프로토타입 또는 자체 영속성 어댑터만 사용하는 경우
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

## 1단계: 10줄 제로 DB 프로토타입 (`createQuickstartAuthKit`)

MongoDB 연결이나 시딩 스크립트 없이도 `createQuickstartAuthKit`과 통합 `authKit.createRouter()`만으로 전체 인증·사용자·역할·권한 API를 즉시 기동할 수 있습니다.

<!-- snippet:docs/snippets/quickstart-prototype.ts#quickstart-prototype tabs=ts,esm,cjs -->

::: code-group

```ts [TS]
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
```

```js [JS (ESModule)]
import express from "express";
import { createErrorHandler, createQuickstartAuthKit, notFoundHandler, requestIdMiddleware } from "auth-framework";

export async function createQuickstartApp() {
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
```

```js [JS (CommonJS)]
const express = require("express");
const { createErrorHandler, createQuickstartAuthKit, notFoundHandler, requestIdMiddleware } = require("auth-framework");

async function createQuickstartApp() {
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

module.exports = { createQuickstartApp };
```

:::

<!-- /snippet -->

## 2단계: 라우터 변경 없이 프로덕션 승격 (`createAuthKit` + Mongoose 9)

`createQuickstartAuthKit`과 `createAuthKit`은 동일한 `AuthKit` 인터페이스를 반환합니다. 프로덕션 전환 시에는 `createMongooseRepositories`와 `createMongooseErrorMapper()`를 연결하기만 하면 `authKit.createRouter()` 및 도메인 라우트 코드를 그대로 유지할 수 있습니다.

<!-- snippet:docs/snippets/quick-start.ts#quick-start tabs=ts,esm,cjs -->

::: code-group

```ts [TS]
import cookieParser from "cookie-parser";
import express, { type Express } from "express";
import mongoose from "mongoose";
import {
    createAuthKit,
    createErrorHandler,
    createQuickstartAuthKit,
    getAuthContext,
    noopLogger,
    notFoundHandler,
    requestIdMiddleware,
    type AuthKit,
    type AuthLogger,
    type CoreUser,
    type DefaultAuthPermissionKey,
} from "auth-framework";
import { createMongooseErrorMapper, createMongooseRepositories } from "auth-framework/mongoose";

// 호스트 앱이 소유하는 도메인 권한 유니온
type AppPermission = DefaultAuthPermissionKey | "orders:read" | "orders:write";

// Quickstart와 Production이 동일한 라우터 마운트 함수를 공유
function attachAuthAndDomainRoutes(app: Express, authKit: AuthKit<CoreUser, AppPermission>): void {
    // /auth, /users(/me 선행 보장), /roles, /permissions를 단일 마운트로 연결
    app.use("/api/v1", authKit.createRouter());

    // 호스트 도메인 API에 타입 안전한 RBAC 미들웨어 적용
    app.get(
        "/api/v1/orders",
        authKit.middleware.authenticate,
        authKit.middleware.requirePermission("orders:read"),
        (req, res) => {
            const auth = getAuthContext<CoreUser, AppPermission>(req);
            res.json({
                requestedBy: auth?.user.userId,
                permissions: auth ? Array.from(auth.permissions) : [],
            });
        },
    );
}

// 1단계: DB 없이 즉시 실행하는 프로토타입 (In-memory)
export async function createPrototypeApp(): Promise<Express> {
    const authKit = await createQuickstartAuthKit<CoreUser, AppPermission>({
        policy: { signupPolicy: "AUTO_ACTIVE" },
        extraPermissions: [
            {
                key: "orders:read",
                resource: "orders",
                action: "read",
                category: "orders",
                description: "주문 목록 및 상세 조회",
            },
        ],
        seedUsers: [{ userId: "admin", password: "ChangeMe1234!", roleCodes: ["SUPER_ADMIN"] }],
    });

    const app = express();
    app.disable("x-powered-by");
    app.use(requestIdMiddleware);
    app.use(express.json({ limit: "1mb" }));
    attachAuthAndDomainRoutes(app, authKit);
    app.use(notFoundHandler);
    app.use(createErrorHandler());
    return app;
}

// 2단계: 라우터 변경 없이 Mongoose 9 프로덕션 저장소로 승격
export async function createProductionApp(
    mongoUri: string,
    jwtSecret: string,
    logger: AuthLogger = noopLogger,
): Promise<Express> {
    const connection = await mongoose.createConnection(mongoUri).asPromise();
    const repositories = createMongooseRepositories({
        connection,
        collectionPrefix: "svc_", // 선택: 컬렉션 네이밍 격리
    });

    const authKit = createAuthKit<CoreUser, AppPermission>({
        jwt: {
            algorithm: "HS256",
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
    attachAuthAndDomainRoutes(app, authKit);
    app.use(notFoundHandler);
    // Mongoose 에러 매퍼를 명시적으로 주입해 Express 코어의 DB 비의존성 유지
    app.use(createErrorHandler({ logger, errorMappers: [createMongooseErrorMapper()] }));

    return app;
}
```

```js [JS (ESModule)]
import cookieParser from "cookie-parser";
import express from "express";
import mongoose from "mongoose";
import {
    createAuthKit,
    createErrorHandler,
    createQuickstartAuthKit,
    getAuthContext,
    noopLogger,
    notFoundHandler,
    requestIdMiddleware,
} from "auth-framework";
import { createMongooseErrorMapper, createMongooseRepositories } from "auth-framework/mongoose";

// Quickstart와 Production이 동일한 라우터 마운트 함수를 공유
function attachAuthAndDomainRoutes(app, authKit) {
    // /auth, /users(/me 선행 보장), /roles, /permissions를 단일 마운트로 연결
    app.use("/api/v1", authKit.createRouter());
    // 호스트 도메인 API에 타입 안전한 RBAC 미들웨어 적용
    app.get(
        "/api/v1/orders",
        authKit.middleware.authenticate,
        authKit.middleware.requirePermission("orders:read"),
        (req, res) => {
            const auth = getAuthContext(req);
            res.json({
                requestedBy: auth?.user.userId,
                permissions: auth ? Array.from(auth.permissions) : [],
            });
        },
    );
}
// 1단계: DB 없이 즉시 실행하는 프로토타입 (In-memory)
export async function createPrototypeApp() {
    const authKit = await createQuickstartAuthKit({
        policy: { signupPolicy: "AUTO_ACTIVE" },
        extraPermissions: [
            {
                key: "orders:read",
                resource: "orders",
                action: "read",
                category: "orders",
                description: "주문 목록 및 상세 조회",
            },
        ],
        seedUsers: [{ userId: "admin", password: "ChangeMe1234!", roleCodes: ["SUPER_ADMIN"] }],
    });
    const app = express();
    app.disable("x-powered-by");
    app.use(requestIdMiddleware);
    app.use(express.json({ limit: "1mb" }));
    attachAuthAndDomainRoutes(app, authKit);
    app.use(notFoundHandler);
    app.use(createErrorHandler());
    return app;
}
// 2단계: 라우터 변경 없이 Mongoose 9 프로덕션 저장소로 승격
export async function createProductionApp(mongoUri, jwtSecret, logger = noopLogger) {
    const connection = await mongoose.createConnection(mongoUri).asPromise();
    const repositories = createMongooseRepositories({
        connection,
        collectionPrefix: "svc_", // 선택: 컬렉션 네이밍 격리
    });
    const authKit = createAuthKit({
        jwt: {
            algorithm: "HS256",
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
    attachAuthAndDomainRoutes(app, authKit);
    app.use(notFoundHandler);
    // Mongoose 에러 매퍼를 명시적으로 주입해 Express 코어의 DB 비의존성 유지
    app.use(createErrorHandler({ logger, errorMappers: [createMongooseErrorMapper()] }));
    return app;
}
```

```js [JS (CommonJS)]
const cookieParser = require("cookie-parser");
const express = require("express");
const mongoose = require("mongoose");
const {
    createAuthKit,
    createErrorHandler,
    createQuickstartAuthKit,
    getAuthContext,
    noopLogger,
    notFoundHandler,
    requestIdMiddleware,
} = require("auth-framework");
const { createMongooseErrorMapper, createMongooseRepositories } = require("auth-framework/mongoose");

// Quickstart와 Production이 동일한 라우터 마운트 함수를 공유
function attachAuthAndDomainRoutes(app, authKit) {
    // /auth, /users(/me 선행 보장), /roles, /permissions를 단일 마운트로 연결
    app.use("/api/v1", authKit.createRouter());
    // 호스트 도메인 API에 타입 안전한 RBAC 미들웨어 적용
    app.get(
        "/api/v1/orders",
        authKit.middleware.authenticate,
        authKit.middleware.requirePermission("orders:read"),
        (req, res) => {
            const auth = getAuthContext(req);
            res.json({
                requestedBy: auth?.user.userId,
                permissions: auth ? Array.from(auth.permissions) : [],
            });
        },
    );
}
// 1단계: DB 없이 즉시 실행하는 프로토타입 (In-memory)
async function createPrototypeApp() {
    const authKit = await createQuickstartAuthKit({
        policy: { signupPolicy: "AUTO_ACTIVE" },
        extraPermissions: [
            {
                key: "orders:read",
                resource: "orders",
                action: "read",
                category: "orders",
                description: "주문 목록 및 상세 조회",
            },
        ],
        seedUsers: [{ userId: "admin", password: "ChangeMe1234!", roleCodes: ["SUPER_ADMIN"] }],
    });
    const app = express();
    app.disable("x-powered-by");
    app.use(requestIdMiddleware);
    app.use(express.json({ limit: "1mb" }));
    attachAuthAndDomainRoutes(app, authKit);
    app.use(notFoundHandler);
    app.use(createErrorHandler());
    return app;
}
// 2단계: 라우터 변경 없이 Mongoose 9 프로덕션 저장소로 승격
async function createProductionApp(mongoUri, jwtSecret, logger = noopLogger) {
    const connection = await mongoose.createConnection(mongoUri).asPromise();
    const repositories = createMongooseRepositories({
        connection,
        collectionPrefix: "svc_", // 선택: 컬렉션 네이밍 격리
    });
    const authKit = createAuthKit({
        jwt: {
            algorithm: "HS256",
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
    attachAuthAndDomainRoutes(app, authKit);
    app.use(notFoundHandler);
    // Mongoose 에러 매퍼를 명시적으로 주입해 Express 코어의 DB 비의존성 유지
    app.use(createErrorHandler({ logger, errorMappers: [createMongooseErrorMapper()] }));
    return app;
}

module.exports = { createPrototypeApp, createProductionApp };
```

:::

<!-- /snippet -->

## 다음 단계

- [아키텍처 & Subpath 경계](./architecture.md): 8개 Subpath Exports의 책임과 격리 불변식 확인
- [Express 5 통합 (AuthKit)](./express-integration.md): 통합 `createRouter()`, 분리된 `/users` 라우터, `WeakMap` 컨텍스트, 응답 직렬화·에러 핸들링
- [영속성 & 확장 (Mongoose / 커스텀 User / Ops / Redis)](./persistence-and-extensibility.md): 선언적 `MongooseUserExtension`, `createInMemoryRbacCache`, `createInMemoryLoginAttemptLimiter`, `onAuditEvent`, Redis `RefreshTokenStore`
- [운영 CLI & 테스트 하네스](./cli-and-testing.md): `bootstrapAuth`, `runAuthCli` 및 DB 없는 단위·통합 테스트
