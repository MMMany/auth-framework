# `auth-framework`

사내 Express 5 + Mongoose 백엔드 서비스가 **In-process**로 조립·확장할 수 있는 **JWT 인증 + Refresh Token 회전/재사용 탐지 + 가입 승인 + Append-only 단위 권한 스냅샷 기반 RBAC + 선택형 이메일 비밀번호 초기화** Dual ESM/CJS TypeScript 라이브러리입니다.

단독 실행 가능한 풀스택 참조 서버(Winston 로거 + OpenAPI 3.1/Swagger UI + Helmet + Nginx + Docker Compose)도 [examples/reference-app/](examples/reference-app/)에 함께 포함되어 있습니다.

---

## 주요 특징

- **제로 부수효과 & 호스트 친화적 설계**: 라이브러리(`src/`) 내부에 `process.env`, `dotenv`, `declare global`, `console.*`, `winston`, `swagger-ui-express`, `extendZodWithOpenApi`가 전혀 없어 호스트 앱의 전역 타입·로거·OpenAPI 문서와 충돌하지 않습니다.
- **제네릭 기반 고가용성 타이핑(DX)**: `createAuthKit<TUser, TPermission>` 제네릭 팩토리를 통해 호스트 고유의 사용자 타입과 도메인 권한 키 유니온을 서비스·미들웨어(`requirePermission`)·`WeakMap` 컨텍스트(`getAuthContext(req)`) 전반에 자동 전파합니다.
- **5개 영속성 포트 추상화**: `UserRepository`, `RoleRepository`, `PermissionSnapshotRepository`, `RefreshTokenStore`, `PasswordResetTokenStore`가 모두 `string` ID 기반 포트로 분리되어 있어, 기본 Mongoose 어댑터를 쓰거나 호스트의 자체 User 모델·Redis·타 DB로 자유롭게 교체할 수 있습니다.
- **PII 최소화 & 강력한 보안 가드레일**: `CoreUser` 계약에 `email` 컬럼을 강제하지 않으며, Node 내장 `node:crypto`(`scrypt` + `timingSafeEqual`)만 사용합니다. Refresh Token Replay 탐지 시 동일 `familyId` 전체 폐기, `tokenVersion` 즉시 무효화, 타이밍 균일화(`DUMMY_PASSWORD_HASH`), 계정 열거 방어, 시스템 역할/관리자 본인 잠금 방지 가드레일을 코어에서 강제합니다.
- **Append-only 불변 단위 권한 스냅샷 & 선택적 캐싱**: 런타임 RBAC 평가는 항상 DB 최신 스냅샷 기준 `(활성 역할 권한 합집합) ∩ (최신 스냅샷 키 집합)`으로 계산하며, 고트래픽 호스트를 위한 선택적 `RbacCacheAdapter` 훅을 제공합니다.
- **Dual ESM/CJS & Optional `mongoose`**: `Node >= 24` 환경에서 ESM(`import`)과 CommonJS(`require`) 모두 타입 선언(`.d.ts`)과 함께 지원하며, `mongoose`를 설치하지 않은 호스트도 비-Mongoose Subpath(`./core`, `./express`, `./password-reset`, `./cli`, `./testing`)를 그대로 사용할 수 있습니다.

---

## 요구 사항 및 설치

- **Node.js**: `>=24.0.0`
- **Peer Dependencies**: `express` (`^5.0.0`), `zod` (`^4.0.0`), `mongoose` (`^9.0.0`, optional)
- **Runtime Dependencies**: `jsonwebtoken`, `cookie-parser`

### 1. Private npm 레지스트리에서 설치 (SemVer)

```bash
npm install auth-framework express zod mongoose
# Mongoose를 사용하지 않고 자체 Repository를 구현하는 경우:
npm install auth-framework express zod
```

### 2. 오프라인 / `.tgz` 배포판 직접 설치

```bash
# 라이브러리 저장소에서 빌드 및 tarball 생성
npm run build
npm pack
# -> auth-framework-1.0.0.tgz 생성

# 호스트 서비스에서 로컬 배포판 설치
npm install ./auth-framework-1.0.0.tgz express zod mongoose
```

---

## Subpath Exports (8개)

| Subpath                                  | 주요 Export                                                                                                                                                                              | `mongoose` 필요 | 용도                                                  |
| ---------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------- | ----------------------------------------------------- |
| `auth-framework`                         | `createAuthKit`, `AppError`, `ErrorCode`, `getAuthContext`, 핵심 타입                                                                                                                    | 불필요          | Express 조립 및 핵심 타입 편의 진입점                 |
| `auth-framework/core`                    | `AuthService`, `UsersService`, `RolesService`, `PermissionsService`, `RbacEngine`, 5개 포트, `DEFAULT_AUTH_PERMISSIONS`, 순수 Zod 스키마, 보안 유틸, `redactSensitiveData`, `noopLogger` | 불필요          | 프레임워크·DB 비종속 도메인 코어                      |
| `auth-framework/mongoose`                | `createMongooseModels`, `createMongooseRepositories`, `createDefaultMongooseUserRepository`, `MongooseRefreshTokenStore`, `createMongoosePasswordResetTokenStore`                        | 필요            | `Connection`/컬렉션 DI 기반 Mongoose 9 어댑터         |
| `auth-framework/express`                 | `createAuthKit`, `getAuthContext`, `requireAuthContext`, `getValidated`, `validateRequest`, `createErrorHandler`, `notFoundHandler`, 분리된 라우터 6종, 쿠키 유틸                        | 불필요          | Express 5 미들웨어·라우터·컨텍스트 어댑터             |
| `auth-framework/password-reset`          | `PasswordResetService`, `createPasswordResetRouter`, `ConsoleMailProvider`, `HttpMailApiProvider`, `buildDefaultPasswordResetEmail`, `PasswordResetTokenStore` 타입                      | 불필요          | 선택형 비밀번호 초기화 및 메일 어댑터                 |
| `auth-framework/password-reset/mongoose` | `createMongoosePasswordResetTokenStore`, `createPasswordResetTokenModel`, `createPasswordResetTokenSchema`                                                                               | 필요            | 비밀번호 초기화용 Mongoose 토큰 스토어                |
| `auth-framework/cli`                     | `initPermissionSnapshot`, `appendPermissionSnapshot`, `seedRoles`, `seedUsers`                                                                                                           | 불필요          | 호스트 시딩·마이그레이션 스크립트용 프로그래매틱 유틸 |
| `auth-framework/testing`                 | In-memory Repository/Store 5종, `createInMemoryRepositories`, `MockMailProvider`, `createTestAccessToken`, `noopLogger`                                                                  | 불필요          | DB 없는 호스트 단위·통합 테스트 하네스                |

---

## 라이브러리 빠른 시작

### 1. Express 5 + Mongoose 호스트 앱에 조립하기

```ts
import cookieParser from "cookie-parser";
import express from "express";
import mongoose from "mongoose";
import { z } from "zod";
import {
    DEFAULT_AUTH_PERMISSIONS,
    createDefaultPasswordSchema,
    createDefaultUserIdSchema,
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

type AppPermission = DefaultAuthPermissionKey | "orders:read" | "orders:write";

const conn = await mongoose.createConnection(process.env.MONGODB_URI!).asPromise();
const repositories = createMongooseRepositories({
    connection: conn,
    collectionPrefix: "svc_", // 선택: 컬렉션 이름 격리
});

const authKit = createAuthKit<
    DefaultUser,
    AppPermission,
    DefaultUserCreateExtra,
    DefaultUserUpdateExtra,
    DefaultUserListFilter
>({
    jwt: {
        accessSecret: process.env.JWT_ACCESS_SECRET!,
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
    logger: myHostLogger, // AuthLogger 구현체 (생략 시 noopLogger)
});

const app = express();
app.use(requestIdMiddleware);
app.use(express.json({ limit: "1mb" }));
app.use(cookieParser());

// 1) 인증 라우터 마운트
const SignupSchema = z.object({
    userId: createDefaultUserIdSchema(),
    password: createDefaultPasswordSchema(),
    org: z.string().trim().min(1).max(100),
    partname: z.string().trim().min(1).max(100),
});

app.use(
    "/api/v1/auth",
    authKit.routers.createAuthRouter({
        signupBodySchema: SignupSchema,
        extractSignupExtra: (body) => ({ org: body.org, partname: body.partname }),
    }),
);

// 2) 사용자 라우터 선택 마운트 (정적 /me 라우트를 파라미터 /:id 보다 먼저 등록)
app.use("/api/v1/users", authKit.routers.createUserSelfRouter());
app.use("/api/v1/users", authKit.routers.createUserAdminActionsRouter());
app.use("/api/v1/roles", authKit.routers.createRolesRouter());
app.use("/api/v1/permissions", authKit.routers.createPermissionsRouter());

// 3) 호스트 도메인 API에 타입 안전한 RBAC 미들웨어 적용
app.get(
    "/api/v1/orders",
    authKit.middleware.authenticate,
    authKit.middleware.requirePermission("orders:read"), // AppPermission 자동완성 및 컴파일 타임 검증
    (req, res) => {
        const auth = getAuthContext<DefaultUser, AppPermission>(req);
        res.json({ requestedBy: auth?.user.userId, org: auth?.user.org });
    },
);

app.use(notFoundHandler);
app.use(createErrorHandler(myHostLogger));
```

### 2. 선택형 이메일 비밀번호 초기화 마운트 (`auth-framework/password-reset`)

```ts
import { HttpMailApiProvider, PasswordResetService, createPasswordResetRouter } from "auth-framework/password-reset";
import { createMongoosePasswordResetTokenStore } from "auth-framework/password-reset/mongoose";

const resetService = new PasswordResetService<DefaultUser>({
    config: {
        enabled: true,
        tokenTtlMinutes: 30,
        resetUrlBase: "https://portal.company.internal/reset-password",
        // 기본값 `${user.userId}@${mailFixedDomain}` 대신 커스텀 리졸버·템플릿 주입 가능
        resolveRecipient: (user) => `${user.userId}@company.internal`,
    },
    users: repositories.users,
    tokenStore: createMongoosePasswordResetTokenStore({ connection: conn }),
    refreshTokenStore: repositories.refreshTokenStore,
    mailProvider: new HttpMailApiProvider({
        apiUrl: "https://mail-gateway.company.internal/v1/send",
        apiKey: process.env.MAIL_API_KEY!,
        from: "no-reply@company.internal",
    }),
    logger: myHostLogger,
});

app.use("/api/v1/auth/password-reset", createPasswordResetRouter({ service: resetService }));
```

### 3. 호스트 시딩·스냅샷 운영 스크립트 (`auth-framework/cli`)

권한 셋과 역할 프리셋은 호스트 앱이 단독 소유하며, `auth-framework/cli`의 프로그래매틱 함수를 호출해 DB에 반영합니다.

```ts
import { DEFAULT_AUTH_PERMISSIONS, type PermissionItem } from "auth-framework/core";
import { appendPermissionSnapshot, initPermissionSnapshot, seedRoles, seedUsers } from "auth-framework/cli";

const APP_PERMISSIONS: readonly PermissionItem[] = [
    ...DEFAULT_AUTH_PERMISSIONS,
    {
        key: "orders:read",
        resource: "orders",
        action: "read",
        category: "orders",
        description: "주문 조회",
    },
];

await initPermissionSnapshot({ permissionSnapshots: repositories.permissionSnapshots }, APP_PERMISSIONS);
// 이후 권한 변경 시:
await appendPermissionSnapshot({ permissionSnapshots: repositories.permissionSnapshots }, APP_PERMISSIONS, {
    note: "주문 조회 권한 추가",
});
await seedRoles({ roles: repositories.roles, permissionSnapshots: repositories.permissionSnapshots }, [
    {
        code: "SUPER_ADMIN",
        name: "Super Administrator",
        description: "전체 권한",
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
```

### 4. DB 없는 단위·통합 테스트 (`auth-framework/testing`)

```ts
import { createAuthKit } from "auth-framework";
import { createInMemoryRepositories, createTestAccessToken, noopLogger } from "auth-framework/testing";

const repos = createInMemoryRepositories();
const authKit = createAuthKit({
    jwt: { accessSecret: "test-secret-key-at-least-32-chars!!", accessExpiresIn: "15m" },
    refreshToken: { ttlDays: 7, transport: "body" },
    repositories: repos,
    logger: noopLogger,
});
```

---

## 확장 가이드

### 1. 커스텀 `UserRepository<TUser>` & `RbacCacheAdapter`

- 호스트 고유 사용자 스키마(예: `tenantId`, `employeeNo`)가 필요하면 `CoreUser`를 확장한 `AppUser` 타입과 `UserRepository<AppUser, ...>` 구현체를 작성해 `createAuthKit`에 주입합니다.
- 기본 RBAC 평가는 즉시 권한 회수를 보장하기 위해 매 요청 실시간 조회를 수행합니다. 고트래픽 환경에서는 `RbacCacheAdapter`를 주입해 최신 스냅샷·역할 조회를 캐싱할 수 있으며(`null` 반환 = 스냅샷 없음 캐시 히트, `undefined` 반환 = 캐시 미스), 역할 수정/삭제 및 스냅샷 append 시 `invalidate*` 훅이 자동 호출됩니다.

### 2. `RefreshTokenStore`의 Redis 전환 가이드

인증 비즈니스 로직(`AuthService`, `UsersService`, `PasswordResetService`)은 `auth-framework/core`의 `RefreshTokenStore` 인터페이스에만 의존하며, 모든 ID는 `string`입니다.

| `RefreshTokenRecord` 조회 패턴         | 권장 Redis 키 구조     | 자료형 / TTL 전략                                     |
| -------------------------------------- | ---------------------- | ----------------------------------------------------- |
| 단건 레코드 (`tokenId`)                | `rt:id:<tokenId>`      | Hash + `PXAT <expiresAtMs>`                           |
| 해시 역조회 (`findByTokenHash`)        | `rt:hash:<tokenHash>`  | String → `<tokenId>` + `PXAT <expiresAtMs>`           |
| Rotation 체인 (`revokeFamily`)         | `rt:family:<familyId>` | Set (`<tokenId>` 목록) + 패밀리 만료 시점 `PXAT` 갱신 |
| 사용자 전체 세션 (`revokeAllByUserId`) | `rt:user:<userId>`     | Set (`<tokenId>` 목록)                                |

`RedisRefreshTokenStore implements RefreshTokenStore`를 구현(`rotate()`는 Lua 스크립트로 원자적 check-and-rotate 수행, 경합 시 `AppError(401, ErrorCode.AUTH_TOKEN_REUSE_DETECTED)` throw)한 뒤 `createAuthKit({ repositories: { ..., refreshTokenStore } })`에 주입하면 됩니다.

### 3. `HttpMailApiProvider` 사내 Mail API 커스터마이징

`HttpMailApiProvider`는 기본 헤더(`Authorization: Bearer <apiKey>`)와 기본 JSON 바디(`{ from, to, subject, html }`) 외에 `headers` 및 `buildPayload(message)` 옵션을 제공하므로 사내 Mail API 규격에 맞춰 코드 수정 없이 매핑할 수 있습니다.

### 4. `REFRESH_TOKEN_TRANSPORT` (`body` vs `cookie`)

| 항목                       | `transport: 'body'`                   | `transport: 'cookie'`                                                                             |
| -------------------------- | ------------------------------------- | ------------------------------------------------------------------------------------------------- |
| 로그인/리프레시 응답       | `data.refreshToken` 필드로 반환       | `Set-Cookie` 헤더로 발급 (`data.refreshToken` 생략)                                               |
| `/refresh`, `/logout` 요청 | JSON body `{ "refreshToken": "..." }` | `Cookie` 헤더에서 자동 추출                                                                       |
| 쿠키 속성                  | 해당 없음                             | `HttpOnly`, `Path` (`cookie.path` 설정값), `Secure`, `SameSite`, 선택 `Domain`                    |
| 실패 시 정리               | 해당 없음                             | `/refresh` `401` 실패 시(`AUTH_TOKEN_MISSING` 제외), 로그아웃, 비번 변경/초기화 시 쿠키 즉시 삭제 |

> `sameSite: 'none'` 사용 시 브라우저 정책에 따라 HTTPS 환경에서 `secure: true`로 설정해야 합니다.

---

## 참조 앱 (`examples/reference-app/`) 실행 가이드

[examples/reference-app/](examples/reference-app/)는 `auth-framework`의 모든 Subpath를 조립해 완성한 단독 실행 API 서버 예제(Express 5 + Mongoose 9 + Winston + OpenAPI 3.1/Swagger + Helmet)입니다.

### 1. 로컬 개발 환경 실행

```bash
npm install
cp .env.example .env
cp seeds/users.example.json seeds/users.local.json
# .env 의 MONGODB_URI, JWT_ACCESS_SECRET(32자 이상), MAIL_FIXED_DOMAIN 및 seeds/users.local.json 수정

npm run permissions:init
npm run seed:roles
npm run seed:users -- --file ./seeds/users.local.json --dry-run
npm run seed:users -- --file ./seeds/users.local.json
npm run dev
```

- Health Check: `http://localhost:3000/health`
- Swagger UI: `http://localhost:3000/api-docs` (`ENABLE_SWAGGER=true`)
- OpenAPI JSON: `http://localhost:3000/api-docs.json`

### 2. Docker Compose 실행 (Nginx + Reference App + MongoDB)

```bash
cp .env.example .env
cp seeds/users.example.json seeds/users.local.json
docker compose up -d --build
```

컨테이너 기동 후 초기 부트스트랩:

```bash
docker compose exec api node dist-reference-app/examples/reference-app/src/scripts/permissions-init.js
docker compose exec api node dist-reference-app/examples/reference-app/src/scripts/seed-roles.js
docker compose cp seeds/users.local.json api:/tmp/users.seed.json
docker compose exec api node dist-reference-app/examples/reference-app/src/scripts/seed-users.js --file /tmp/users.seed.json
docker compose exec api rm -f /tmp/users.seed.json
```

Nginx 리버스 프록시 및 Rate Limit 설정은 [nginx/default.conf](nginx/default.conf)에서 조정할 수 있습니다.

### 3. 참조 앱 단위 권한 Append-only 운영 절차

1. [examples/reference-app/src/permissions/catalog.ts](examples/reference-app/src/permissions/catalog.ts)의 `PERMISSION_CATALOG`를 수정합니다.
2. 변경 사유와 함께 스냅샷을 추가합니다:

```bash
npm run permissions:append -- --note "감사 로그 조회(audit:read) 권한 추가"
```

### 4. 참조 앱 Winston 로거 포맷 ([winston-logger.ts](examples/reference-app/src/logger/winston-logger.ts))

```text
[YYYY-MM-DD HH:mm:ss.SSS][<I|D|W|E>][<module>] <serialized args...>
```

- `auth-framework/core`의 `AuthLogger` 인터페이스를 구현하며 `redactSensitiveData`로 민감 키(`password`, `passwordHash`, `refreshToken`, `accessToken`, `authorization`, `cookie`, `secret`, `apiKey` 등)를 재귀 마스킹합니다.
- `development`/`test`는 colorize ON(멀티라인), `stage`/`production`은 colorize OFF(compact 한 줄)로 동작합니다.

### 5. 참조 앱 API 엔드포인트 요약

| 그룹        | Method & Path                                                            | 인증 / 필요 권한                        | 설명                                                     |
| ----------- | ------------------------------------------------------------------------ | --------------------------------------- | -------------------------------------------------------- |
| System      | `GET /health`                                                            | 공개                                    | 서버 및 MongoDB 연결 상태                                |
| Docs        | `GET /api-docs`, `GET /api-docs.json`                                    | 공개 (`ENABLE_SWAGGER=true`)            | Swagger UI 및 OpenAPI 3.1 JSON                           |
| Auth        | `POST /api/v1/auth/signup`                                               | 공개                                    | 회원가입 요청 (`PENDING` 생성)                           |
| Auth        | `POST /api/v1/auth/login`                                                | 공개                                    | 로그인 및 Access/Refresh 토큰 발급                       |
| Auth        | `POST /api/v1/auth/refresh`                                              | 공개 (Refresh Token)                    | Refresh Token 회전 및 재발급                             |
| Auth        | `POST /api/v1/auth/logout`                                               | Refresh Token (멱등)                    | 현재 기기 세션 폐기                                      |
| Auth        | `POST /api/v1/auth/logout-all`                                           | 인증 (`ACTIVE`)                         | `tokenVersion` 증가 + 전체 기기 세션 폐기                |
| Reset       | `POST /api/v1/auth/password-reset/request`                               | 공개 (토글)                             | 이메일 비밀번호 초기화 요청                              |
| Reset       | `POST /api/v1/auth/password-reset/confirm`                               | 공개 (토글)                             | 1회용 토큰으로 비밀번호 재설정 확정                      |
| Self        | `GET /api/v1/users/me`                                                   | 인증 (`ACTIVE`)                         | 본인 프로필, 활성 역할 및 유효 권한 조회                 |
| Self        | `PATCH /api/v1/users/me/password`                                        | 인증 (`ACTIVE`)                         | 본인 비밀번호 변경 + 기존 세션 전체 무효화               |
| Admin-Users | `GET /api/v1/users`, `GET /api/v1/users/:id`                             | `users:read`                            | 사용자 목록·상세 조회                                    |
| Admin-Users | `PATCH /api/v1/users/:id/approval`                                       | `users:approve`                         | 회원가입 승인(`APPROVE`) 또는 거절(`REJECT`)             |
| Admin-Users | `PATCH /api/v1/users/:id`                                                | `users:update`                          | 사용자 사내 정보(`org`, `partname`) 수정                 |
| Admin-Users | `DELETE /api/v1/users/:id`                                               | `users:delete`                          | 사용자 Soft 삭제 + 즉시 세션 무효화                      |
| Admin-Users | `POST /api/v1/users/:id/roles`, `DELETE /api/v1/users/:id/roles/:roleId` | `users:roles:assign`                    | 사용자 역할 부여 및 회수                                 |
| Admin-Roles | `GET/POST /api/v1/roles`, `GET/PATCH/DELETE /api/v1/roles/:id`           | `roles:read`/`create`/`update`/`delete` | 역할 CRUD 및 Soft 삭제 (`?force=true`, 시스템 역할 보호) |
| Admin-Perms | `GET /api/v1/permissions`, `GET /api/v1/permissions/snapshots`           | `permissions:read`                      | DB 최신 스냅샷 및 버전 이력 조회                         |

---

## 개발·빌드·테스트·패키징 명령어

```bash
# Prettier 포맷 검사 & 자동 수정
npm run format:check
npm run format

# ESLint 10 (typescript-eslint + SonarJS 2016/Security + Security + 아키텍처 불변식)
npm run lint

# 전체 TypeScript 타입체크 (src + examples/reference-app + docs/snippets + tests)
npm run typecheck

# 라이브러리 Dual ESM/CJS 프로덕션 빌드 (dist/esm + dist/cjs)
npm run build

# 참조 앱 빌드 (dist-reference-app/)
npm run build:reference-app

# 전체 단위·라이브러리 계약·통합·E2E·npm pack(.tgz) 스모크 테스트
npm test

# 배포용 tarball 생성 (dist/ + README.md 포함)
npm pack
```

---

## 라이브러리 문서 및 GitHub Pages 자동 배포 (`docs/`)

라이브러리 사용법 문서는 [docs/guide/](docs/guide/) 아래 마크다운을 단일 원본(SSOT)으로 관리하며, GitHub 리포지토리에서 직접 읽거나 VitePress + TypeDoc 정적 사이트로 빌드해 GitHub Pages에 배포할 수 있습니다.

- **코드 예제 동기화**: [docs/snippets/](docs/snippets/)의 실제 TypeScript 예제는 `npm run typecheck` 및 `npm run lint`로 검증되며, `npm run docs:sync`로 마크다운 가이드에 자동 반영됩니다.
- **코드 변경 시 자동 문서 갱신**: `npm run docs:build` 실행 시 `src/`와 `package.json`에서 8개 Subpath TypeDoc API 문서(`docs/api/`), Subpath/의존성 표, `ErrorCode` 표, 기본 단위 권한 표(`docs/reference/`)를 실시간 생성한 뒤 VitePress 사이트(`docs/.vitepress/dist/`)를 빌드합니다(자동 생성물은 `.gitignore` 대상).
- **로컬 문서 명령어**:

```bash
npm run docs:sync       # docs/snippets/*.ts -> docs/guide/*.md 스니펫 동기화
npm run docs:dev        # 로컬 VitePress 문서 개발 서버 실행
npm run docs:build      # 스니펫 일치 검증 + 메타데이터/TypeDoc 생성 + VitePress 정적 빌드
npm run docs:preview    # 빌드된 문서 사이트 로컬 프리뷰
```

- **GitHub Pages 배포**: 리포지토리 **Settings → Pages → Source: GitHub Actions** 설정 후 [.github/workflows/deploy-pages.yml](.github/workflows/deploy-pages.yml)이 PR에서는 `docs:build` dry-run 검증을, `main` 브랜치 push 및 수동 실행(`workflow_dispatch`)에서는 최신 문서 사이트 자동 빌드·배포를 수행합니다.
