# `auth-framework` 라이브러리화(모듈화) 설계 명세서

- **작성일**: 2026-12-30
- **작업 브랜치**: `refactor/library-modularization` (기준 HEAD: `main` @ `799c011`)
- **목적**: 기존 단독 실행형 API 서버 템플릿(`auth-framework`)의 핵심 기능(JWT 인증, Refresh Token 회전·재사용 탐지, 가입 승인, Append-only 단위 권한 스냅샷 기반 RBAC, 선택적 이메일 비밀번호 초기화)을 사내 Express 5 + Mongoose 서비스가 In-process로 조립·확장할 수 있는 타입 안전한 재사용 라이브러리로 모듈화한다.

---

## 1. 아키텍처 원칙 및 범위

### 1.1 핵심 설계 결정

1. **통합 모델**: 호스트 Express 5 앱에 라우터·미들웨어를 마운트하는 **In-process 모듈**을 1차 타겟으로 한다.
2. **레이어 분리**: Express 5 + Mongoose를 기본 표준으로 삼되, **Core(보안·RBAC·도메인 서비스·포트)**와 **어댑터(Mongoose·Express·Password Reset·CLI·Testing)**의 경계를 엄격히 분리한다.
3. **패키지 구조**: **단일 패키지 + Subpath Exports** 방식을 채택한다.
4. **저장소 전략**: 현재 저장소 루트를 라이브러리 패키지로 재편하고, 기존 단독 실행 서버(`server.ts`, Docker, Nginx, Swagger/OpenAPI, Winston 로거, 사내 표준 프로필 스키마)는 `examples/reference-app/`으로 유지한다.
5. **소유권 경계**:
    - **권한 & 역할 프리셋**: 라이브러리는 RBAC 엔진과 기본 Auth 관리 권한 정의(`DEFAULT_AUTH_PERMISSIONS`)만 제공하며, 전체 도메인 권한 셋과 역할 프리셋은 호스트 앱이 단독 소유한다.
    - **User 모델**: `UserRepository<TUser extends CoreUser>` 포트로 추상화하여 호스트 앱이 User 모델을 직접 정의·소유할 수 있게 위임한다. 동시에 빠른 도입을 위한 선택적 기본 Mongoose 구현(`createDefaultMongooseUserRepository`)도 제공한다.
    - **OpenAPI 문서화**: 라이브러리 코어에서 전역 `openApiRegistry`, `extendZodWithOpenApi`, `swagger-ui-express`를 완전 제거하여 부수효과를 없애고, 모든 모듈·메소드·스키마에 엄격한 TypeScript 타이핑을 제공해 DX를 극대화한다.
6. **런타임·배포**:
    - `Node >= 24` 유지, **ESM + CJS 듀얼 빌드**(`.mjs`, `.cjs`, `.d.mts`, `.d.cts`) 제공.
    - `express`, `zod`, `mongoose`(optional)를 `peerDependencies`로 선언하고, 사내 Private npm 레지스트리 SemVer 배포와 `npm pack`(`.tgz`) 로컬 설치 두 경로 모두 동일 아티팩트로 지원한다.

---

## 2. 디렉터리 및 Subpath Exports 구조

```text
auth-framework/
├── package.json                    # 라이브러리 패키지 매니페스트 (exports, peerDependencies, files)
├── tsup.config.ts                  # Subpath별 ESM/CJS 듀얼 빌드 + .d.ts/.d.cts 생성
├── tsconfig.json                   # 라이브러리 타입체크/컴파일 기준
├── tsconfig.typecheck.json         # src + tests + examples/reference-app 전체 타입체크
├── src/
│   ├── index.ts                    # "." 편의 진입점 (createAuthKit 및 핵심 타입 re-export)
│   ├── core/                       # "./core" — 프레임워크/DB 비종속 도메인 코어
│   │   ├── index.ts
│   │   ├── config/                 # 기능별 Config 인터페이스 및 정책 기본값
│   │   ├── errors/                 # AppError, ErrorCode
│   │   ├── logger/                 # AuthLogger 인터페이스, NoopLogger, redactSensitiveData
│   │   ├── security/               # scrypt password, sha256/token, HS256 JWT
│   │   ├── ports/                  # UserRepository, RoleRepository, PermissionSnapshotRepository,
│   │   │                           # RefreshTokenStore, RbacCacheAdapter
│   │   ├── rbac/                   # evaluateEffectivePermissions, RbacEngine, DEFAULT_AUTH_PERMISSIONS
│   │   ├── schemas/                # 순수 Zod 스키마 (OpenAPI side-effect 없음) + z.infer 타입
│   │   └── services/               # AuthService, UsersService, RolesService, PermissionsService
│   ├── mongoose/                   # "./mongoose" — Mongoose 9 어댑터 (Connection/컬렉션 DI)
│   │   ├── index.ts
│   │   ├── schemas.ts              # User(Default), Role, PermissionSnapshot, RefreshToken 스키마 팩토리
│   │   ├── models.ts               # createMongooseModels(connection, options)
│   │   ├── user.repository.ts      # createDefaultMongooseUserRepository
│   │   ├── role.repository.ts      # MongooseRoleRepository
│   │   ├── permission-snapshot.repository.ts
│   │   └── refresh-token.store.ts  # MongooseRefreshTokenStore (모델 DI)
│   ├── express/                    # "./express" — Express 5 어댑터 & createAuthKit
│   │   ├── index.ts
│   │   ├── context.ts              # WeakMap 기반 getAuthContext / setAuthContext / getValidated
│   │   ├── response.ts             # ResponseSerializer 인터페이스 & 기본 Envelope 직렬화기
│   │   ├── error-handler.ts        # 선택적 createErrorHandler(logger) & notFoundHandler
│   │   ├── validate.ts             # validateRequest (Express 5 req.query 불변 준수)
│   │   ├── cookies.ts              # Refresh Token 쿠키 읽기/설정/삭제 (cookiePath 설정 기반)
│   │   ├── middleware.ts           # createAuthenticateMiddleware, createRequirePermission
│   │   ├── auth-kit.ts             # createAuthKit<TUser, TPermission>(config)
│   │   └── routes/                 # auth.routes, roles.routes, permissions.routes,
│   │                               # users-self.routes, users-admin-actions.routes, users-profile-crud.routes
│   ├── password-reset/             # "./password-reset" — 선택형 비밀번호 초기화 + 메일 모듈
│   │   ├── index.ts
│   │   ├── port.ts                 # PasswordResetTokenStore, MailProvider, 메일 템플릿/수신자 훅
│   │   ├── mail/                   # ConsoleMailProvider, HttpMailApiProvider, 기본 HTML 템플릿
│   │   ├── mongoose.ts             # MongoosePasswordResetTokenStore (Connection/컬렉션 DI)
│   │   ├── service.ts              # PasswordResetService<TUser>
│   │   ├── schema.ts               # 순수 Zod 스키마
│   │   └── express.ts              # createPasswordResetRouter
│   ├── cli/                        # "./cli" — 호스트 스크립트용 프로그래매틱 운영 유틸
│   │   ├── index.ts
│   │   ├── permissions.ts          # initPermissionSnapshot, appendPermissionSnapshot
│   │   ├── roles.ts                # seedRoles
│   │   └── users.ts                # seedUsers<TUser, TCreateInput>
│   └── testing/                    # "./testing" — 호스트 앱 단위·통합 테스트 하네스
│       ├── index.ts
│       ├── in-memory-stores.ts     # 5개 Repository/Store 인메모리 구현체
│       └── fixtures.ts             # 테스트 토큰 발급기, MockMailProvider, NoopLogger, createTestAuthKit
├── examples/
│   └── reference-app/              # 기존 단독 실행 API 서버 (Express + Mongoose + Winston + Swagger + Docker)
└── tests/
    ├── unit/                       # 순수 Core/보안/RBAC/스키마/Config 테스트
    ├── library/                    # Subpath별 계약 테스트 (in-memory, mongoose, express, password-reset, cli, testing)
    ├── integration/                # reference-app 전체 E2E/통합 회귀 테스트
    └── packaging/                  # npm pack .tgz + ESM/CJS 클린 임포트 스모크 테스트
```

### 2.1 `package.json` Exports 및 의존성 계약

- **`exports`**: `.`, `./core`, `./mongoose`, `./express`, `./password-reset`, `./cli`, `./testing` 각각에 대해 `import` (`types` + `default` `.mjs`)와 `require` (`types` + `default` `.cjs`) conditional export를 정의한다.
- **`sideEffects`**: `false`
- **`files`**: `["dist", "README.md"]`
- **`engines`**: `{ "node": ">=24.0.0" }`
- **`peerDependencies`**:
    - `express`: `^5.0.0`
    - `zod`: `^4.0.0`
    - `mongoose`: `^9.0.0` (`peerDependenciesMeta.mongoose.optional: true`)
- **`dependencies`**:
    - `jsonwebtoken`: `^9.0.3`
    - `cookie-parser`: `^1.4.7`
- **`reference-app` 전용으로 이동되는 의존성**: `winston`, `helmet`, `dotenv`, `swagger-ui-express`, `@asteasolutions/zod-to-openapi`, `openapi3-ts` (루트 `devDependencies` 또는 `examples/reference-app/package.json`에서 관리하여 라이브러리 소비자에게 전이되지 않도록 차단).

---

## 3. Core 도메인 모델 및 영속성 포트 계약

### 3.1 `CoreUser` 최소 계약

라이브러리 코어가 인증·승인·역할 할당·세션 무효화에 요구하는 최소 사용자 인터페이스다. PII 최소화를 위해 `email` 필드를 요구하지 않는다.

```ts
export type UserStatus = "PENDING" | "ACTIVE" | "REJECTED";

export interface CoreUser {
    id: string;
    userId: string;
    passwordHash: string;
    status: UserStatus;
    rejectedReason: string | null;
    approvedBy: string | null;
    approvedAt: Date | null;
    roleIds: string[];
    tokenVersion: number;
    deletedAt: Date | null;
    deletedBy: string | null;
    createdAt: Date;
    updatedAt: Date;
}
```

- 기본 사내 참조 구현(`DefaultUser extends CoreUser`)은 `org: string`, `partname: string`을 추가한다.
- 호스트 앱은 자신만의 `AppUser extends CoreUser`를 정의해 `createAuthKit<AppUser, AppPermission>`에 전달할 수 있다.

### 3.2 5개 영속성 포트

모든 포트 인터페이스는 Mongoose/`ObjectId` 타입을 절대 노출하지 않으며 `string` ID를 사용한다.

1. **`UserRepository<TUser extends CoreUser = CoreUser, TCreateExtra = Record<string, never>, TUpdateExtra = Record<string, never>, TListFilter = Record<string, unknown>>`**
    - `existsByUserId(userId: string): Promise<boolean>`
    - `findById(id: string): Promise<TUser | null>`
    - `findActiveById(id: string): Promise<TUser | null>` (`deletedAt === null`)
    - `findByUserId(userId: string): Promise<TUser | null>` (로그인 시 삭제 여부 포함 확인 후 타이밍 균일 처리)
    - `findActiveByUserId(userId: string): Promise<TUser | null>` (`status === 'ACTIVE' && deletedAt === null`)
    - `create(input: CreateCoreUserInput & TCreateExtra): Promise<TUser>`
    - `incrementTokenVersion(id: string): Promise<boolean>`
    - `updatePasswordAndIncrementTokenVersion(id: string, passwordHash: string, options?: { requireActive?: boolean }): Promise<TUser | null>`
    - `approve(id: string, input: { approvedBy: string; approvedAt: Date; roleIds: string[] }): Promise<TUser | null>`
    - `reject(id: string, input: { approvedBy: string; approvedAt: Date; reason: string | null }): Promise<TUser | null>`
    - `addRoles(id: string, roleIds: readonly string[]): Promise<TUser | null>`
    - `removeRole(id: string, roleId: string): Promise<TUser | null>`
    - `softDelete(id: string, input: { deletedBy: string; deletedAt: Date }): Promise<TUser | null>` (원자적으로 `tokenVersion + 1` 포함)
    - `hasActiveUserWithRole(roleId: string): Promise<boolean>`
    - _(선택적 프로필 CRUD 지원 메소드)_:
        - `list?(query: BaseListUsersQuery & TListFilter): Promise<{ items: TUser[]; total: number }>`
        - `updateProfile?(id: string, input: TUpdateExtra): Promise<TUser | null>`

2. **`RoleRepository`**
    - `findById(id: string): Promise<RoleRecord | null>`
    - `findActiveById(id: string): Promise<RoleRecord | null>`
    - `findByCode(code: string): Promise<RoleRecord | null>`
    - `findActiveByCode(code: string): Promise<RoleRecord | null>`
    - `findActiveByIds(ids: readonly string[]): Promise<RoleRecord[]>`
    - `existsByCode(code: string): Promise<boolean>`
    - `list(query: { includeDeleted: boolean; page: number; limit: number }): Promise<{ items: RoleRecord[]; total: number }>`
    - `create(input: CreateRoleRecordInput): Promise<RoleRecord>`
    - `update(id: string, input: UpdateRoleRecordInput): Promise<RoleRecord | null>`
    - `softDelete(id: string, input: { deletedBy: string; deletedAt: Date }): Promise<RoleRecord | null>`

3. **`PermissionSnapshotRepository`**
    - `findLatest(): Promise<PermissionSnapshotRecord | null>`
    - `list(query: { page: number; limit: number }): Promise<{ items: PermissionSnapshotRecord[]; total: number }>`
    - `create(input: CreatePermissionSnapshotInput): Promise<PermissionSnapshotRecord>` (Append-only, 수정/삭제 메소드 없음)

4. **`RefreshTokenStore`** (기존 계약 유지)
    - `create`, `findByTokenHash`, `rotate`, `revokeByTokenId`, `revokeFamily`, `revokeAllByUserId`

5. **`PasswordResetTokenStore`** (`./password-reset`에 위치)
    - `invalidateUnusedByUserId(userId: string, usedAt: Date): Promise<void>`
    - `create(input: CreatePasswordResetTokenInput): Promise<PasswordResetTokenRecord>`
    - `consumeValidByTokenHash(tokenHash: string, now: Date): Promise<PasswordResetTokenRecord | null>` (원자적 1회 소비)

### 3.3 선택적 RBAC 캐시 어댑터 (`RbacCacheAdapter`)

기본값은 캐시 미사용(매 요청 실시간 조회로 즉시 권한 회수 보장). 고트래픽 호스트를 위해 선택적으로 주입할 수 있다.

```ts
export interface RbacCacheAdapter {
    getLatestSnapshot(): Promise<PermissionSnapshotRecord | null | undefined>;
    setLatestSnapshot(snapshot: PermissionSnapshotRecord | null): Promise<void>;
    invalidateLatestSnapshot?(): Promise<void>;
    getRolesByIds?(ids: readonly string[]): Promise<RoleRecord[] | undefined>;
    setRolesByIds?(ids: readonly string[], roles: readonly RoleRecord[]): Promise<void>;
    invalidateRoles?(ids?: readonly string[]): Promise<void>;
}
```

- `undefined` 반환 시 캐시 미스로 간주해 Repository에서 조회한다.
- 역할 수정/삭제 또는 권한 스냅샷 append 시 `invalidate*` 훅을 호출해 무효화를 지원한다.

---

## 4. Config, 로거, 도메인 정책 훅 계약

### 4.1 기능별 Config 분리 (`process.env` 완전 제거)

- `JwtConfig`: `{ accessSecret: string; accessExpiresIn: string }`
- `RefreshTokenConfig`: `{ ttlDays: number; transport: 'cookie' | 'body'; cookie?: RefreshCookieConfig }`
- `RefreshCookieConfig`: `{ name: string; path: string; secure: boolean; sameSite: 'strict' | 'lax' | 'none'; domain?: string }` (기존 하드코딩 `REFRESH_TOKEN_COOKIE_PATH` 제거, 마운트 경로와 명시적 일치)
- `AuthPolicyConfig<TPermission extends string>`:
    - `systemRoleCodes?: { superAdmin?: string; defaultUser?: string }` (기본값: `'SUPER_ADMIN'`, `'USER'`)
    - `routePermissions?: Partial<AuthRoutePermissionMap<TPermission>>` (기본값: `DEFAULT_AUTH_PERMISSION_KEYS`, 호스트가 자체 권한 키로 오버라이드 가능)
    - `passwordSchema?: z.ZodType<string>` (기본값: 8~72자 + 대/소문자·숫자·특수문자 조합)
    - `userIdSchema?: z.ZodType<string>` (기본값: `/^[a-z0-9._-]{3,64}$/` + trim/lowercase)
- `PasswordResetConfig<TUser extends CoreUser>` (`./password-reset`):
    - `enabled: boolean`
    - `tokenTtlMinutes: number`
    - `resetUrlBase: string`
    - `mailFixedDomain?: string` (기본 리졸버용)
    - `resolveRecipient?: (user: TUser) => string | Promise<string>` (기본값: `${user.userId}@${mailFixedDomain}`)
    - `buildEmail?: (params: PasswordResetTemplateInput<TUser>) => { subject: string; html: string }` (기본 HTML 템플릿 제공 + 오버라이드 가능)

### 4.2 최소 로거 인터페이스 & 민감정보 마스킹

```ts
export interface AuthLogger {
    debug(message: string, meta?: unknown): void;
    info(message: string, meta?: unknown): void;
    warn(message: string, meta?: unknown): void;
    error(message: string, meta?: unknown): void;
    child(moduleName: string): AuthLogger;
}
```

- 코어는 `AuthLogger` 인터페이스, `noopLogger`, 순수 함수 `redactSensitiveData`만 제공한다.
- 호스트가 로거를 주입하지 않으면 `noopLogger`로 안전하게 동작하며, `src/` 내부 어디에서도 `console.*`를 직접 호출하지 않는다.

---

## 5. Express 어댑터, 제네릭 DX 및 HTTP 계약

### 5.1 `createAuthKit<TUser, TPermission>`

호스트 앱의 단일 조립 진입점으로, 호스트 고유의 `TUser`와 `TPermission`을 모든 서비스·미들웨어·라우터·컨텍스트 헬퍼에 타입 안전하게 전파한다.

```ts
const authKit = createAuthKit<AppUser, AppPermission>({
  jwt: { accessSecret, accessExpiresIn: '15m' },
  refreshToken: { ttlDays: 14, transport: 'cookie', cookie: { name: 'rt', path: '/api/v1/auth', secure: true, sameSite: 'lax' } },
  repositories: { users, roles, permissionSnapshots, refreshTokens },
  logger: hostLogger,
  cache: optionalCacheAdapter,
  policy: { ... },
  http: {
    serializer: optionalCustomResponseSerializer,
    serializeUser: (user) => ({ id: user.id, userId: user.userId, ... }),
  },
});
```

반환 객체:

- `services`: `{ auth, users, roles, permissions, rbac }`
- `middleware`: `{ authenticate, requirePermission(key: TPermission), requireAnyPermission(keys: readonly TPermission[]) }`
- `context`: `{ getAuthContext(req): AuthUserContext<TUser, TPermission> | undefined, requireAuthContext(req): AuthUserContext<TUser, TPermission> }`
- `routers`:
    - `createAuthRouter(options?)` — `/signup`, `/login`, `/refresh`, `/logout`, `/logout-all` (커스텀 signup body Zod 스키마 및 extra mapper 주입 가능)
    - `createUserSelfRouter()` — `/me`, `/me/password`
    - `createUserAdminActionsRouter()` — `/:id/approval`, `/:id/roles`, `/:id/roles/:roleId`, `DELETE /:id`
    - `createUserProfileCrudRouter(options)` — `GET /`, `GET /:id`, `PATCH /:id` (호스트가 리스트 필터/업데이트 스키마/DTO 직렬화기 주입하거나 기본 프리셋 사용)
    - `createRolesRouter()` — 역할 CRUD
    - `createPermissionsRouter()` — 최신 스냅샷 및 이력 조회

### 5.2 전역 `Express.Request` 비오염 & 에러/응답 계약

- **컨텍스트 저장**: `WeakMap<Request, AuthUserContext<TUser, TPermission>>` 및 `WeakMap<Request, ValidatedRequestData>`를 사용하여 전역 `declare global { namespace Express { ... } }` 충돌을 원천 차단한다. (하위 호환이나 편의를 원하는 호스트를 위한 opt-in 타입 선언은 별도 문서화/보조 타입으로만 제공.)
- **에러 전파**: 모든 미들웨어·컨트롤러는 `AppError`를 `next(err)`로 위임한다. 호스트 앱이 자체 에러 핸들러에서 `err instanceof AppError`로 처리하거나, 라이브러리가 export하는 `createErrorHandler(logger)`를 바로 마운트할 수 있다.
- **응답 직렬화**: 기본값은 기존 표준 Envelope(`{ success: true, data, meta: { requestId, timestamp, ... } }`)이며, `ResponseSerializer` 옵션으로 호스트 규격에 맞게 교체 가능하다.
- **라우트 선언 순서 불변**: 정적 경로(`/me`, `/me/password`, `/snapshots`)는 항상 파라미터 경로(`/:id`)보다 먼저 등록한다.

---

## 6. 보안 불변식 매트릭스 (리팩터링 회귀 방지)

| 보안 불변식                                                                                                  | 보장 위치                                            | 검증 방법                                       |
| ------------------------------------------------------------------------------------------------------------ | ---------------------------------------------------- | ----------------------------------------------- |
| PII 최소화 (`CoreUser`에 `email` 비강제, `passwordHash`/원문 토큰 미노출)                                    | `core/ports`, `core/services`, `core/logger/redact`  | 타입 체크 + 단위/통합 응답·로그 스냅샷 검증     |
| `RefreshTokenStore` 경유 & Replay 시 전체 `familyId` 폐기 (`401 AUTH_TOKEN_REUSE_DETECTED`)                  | `core/services/auth.service.ts`                      | 단위/통합 동시 회전 및 재사용 테스트            |
| 쿠키 모드 `/refresh` 401 실패 시 쿠키 즉시 삭제 (`AUTH_TOKEN_MISSING` 제외)                                  | `express/routes/auth.routes.ts`                      | Express 통합 테스트                             |
| 비번 변경·비번 초기화 확정·전체 로그아웃·Soft Delete 시 `tokenVersion + 1` & 전체 RT 폐기                    | `core/services/*`, `password-reset/service.ts`       | 즉시 Access Token 차단(`401`) 검증              |
| 타이밍 사이드채널 방어 (`DUMMY_PASSWORD_HASH` scrypt)                                                        | `core/services/auth.service.ts`                      | 미존재/삭제 계정 로그인 단위 테스트             |
| 비밀번호 초기화 계정 열거 방어 (동일 `200 OK`, 비활성/삭제/미존재 계정 메일 미발송)                          | `password-reset/service.ts`                          | `password-reset` 단위/통합 테스트               |
| 관리자 가드레일 (`isSystem` 403, 사용 중 역할 409/`?force=true`, 본인 삭제 400, 본인 `SUPER_ADMIN` 회수 400) | `core/services/users.service.ts`, `roles.service.ts` | Core 계약 테스트 + E2E 회귀 테스트              |
| Append-only 스냅샷 불변성 & 런타임 DB 스냅샷 교집합 평가                                                     | `core/rbac`, `core/ports/permission-snapshot`        | `rbac.engine` 단위 + 권한 제거 즉시 차단 테스트 |
| `node:crypto` `scrypt` + `timingSafeEqual` (네이티브 패키지 0개)                                             | `core/security/password.ts`                          | `package.json` 검증 + 보안 단위 테스트          |
| `src/` 내부 `console.*` 호출 0건                                                                             | 라이브러리 전역                                      | CI/검증 grep 게이트                             |
