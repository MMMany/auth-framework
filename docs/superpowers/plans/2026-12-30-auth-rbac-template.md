# 사내 업무용 JWT 인증 & RBAC 범용 템플릿 API 백엔드 구현 계획서

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 사내 업무용 서비스를 위해 JWT 인증(Access + Refresh Rotation), Append-only 단위 권한 스냅샷 기반 RBAC, 가입 승인, 이메일 비밀번호 초기화, Redis 전환 가능 Refresh Token 저장소, OpenAPI/Swagger, Nginx 템플릿을 갖춘 TypeScript Express 백엔드 템플릿을 구축한다.

**Architecture:** 도메인 모듈형(`auth`, `users`, `roles`, `permissions`) Express 5 + Mongoose 구조를 채택하고, Refresh Token은 `RefreshTokenStore` 인터페이스 뒤에 별도 `refresh_tokens` 컬렉션으로 격리한다. 단위 권한은 코드 레지스트리를 CLI 스크립트로 `permission_snapshots`에 불변 append하고, 런타임 인증/인가 미들웨어는 매 요청 DB의 `User`·활성 `Role`·최신 스냅샷을 실시간 조회해 단순 Allow 정확 매칭으로 평가한다.

**Tech Stack:** TypeScript (ESM `NodeNext`), Node.js v24 (`crypto.scrypt`, `util.inspect`), Express 5, Mongoose, Zod, `@asteasolutions/zod-to-openapi`, `swagger-ui-express`, `jsonwebtoken`, `helmet`, `dotenv`, `cookie-parser`, `winston`, Vitest, Supertest, `mongodb-memory-server`, Nginx, Docker Compose.

**Spec:** [2026-12-30-auth-rbac-template-design.md](file:///home/young/git/auth-framework/docs/superpowers/specs/2026-12-30-auth-rbac-template-design.md)

## Global Constraints

- Node.js `>=24`, TypeScript `strict: true`, ESM (`"type": "module"`, `moduleResolution: "NodeNext"`).
- `NODE_ENV`는 `'development' | 'test' | 'stage' | 'production'` 4단계를 지원한다.
- 핵심 스택: `express@^5`, `mongoose`, `zod`, `jsonwebtoken`, `helmet`, `dotenv`, `cookie-parser`, `winston`, `swagger-ui-express`, `@asteasolutions/zod-to-openapi`, `vitest`, `supertest`, `mongodb-memory-server`, `nginx`.
- 로깅은 `winston` `Console` 트랜스포트 기반 `AppLogger`로 통일한다(직접 `console.log` 미사용). Prefix는 `[YYYY-MM-DD HH:mm:ss.SSS][<I|D|W|E>][<module>]`(기본 모듈 `app`), 인자는 민감 키 재귀 `[REDACTED]` 마스킹 후 `util.inspect`로 직렬화하며 `development`/`test`는 colorize ON(멀티라인), `stage`/`production`은 colorize OFF(한 줄 `compact: true, breakLength: Infinity`)를 적용한다.
- 비밀번호 해싱은 Node 내장 `crypto.scrypt` + 16바이트 랜덤 salt + `crypto.timingSafeEqual`만 사용한다(네이티브 모듈 금지).
- PII 최소화: `users` 컬렉션에 `email` 필드를 저장하지 않고 사내 필드 `userId`, `org`, `partname`만 유지하며, 메일 수신 주소는 `${userId}@${MAIL_FIXED_DOMAIN}`으로 동적 조합한다.
- Soft Delete된 `userId`는 사내 감사 추적을 위해 영구 점유하며 재사용을 허용하지 않는다.
- Refresh Token은 별도 `refresh_tokens` 컬렉션(TTL 인덱스 포함)에 저장하되, 인증 비즈니스 로직은 반드시 `RefreshTokenStore` 인터페이스를 통해서만 접근한다(향후 Redis 전환 대비).
- `permission_snapshots` 문서는 append-only 불변이며, 런타임은 DB 최신 스냅샷만 조회한다.
- 모든 API는 `/api/v1` 프리픽스, 표준 JSON Envelope (`{ success, data, error, meta }`), 오프셋 페이지네이션(`page`, `limit`), Zod 입력 검증을 따른다.

## Review Focus

1. **Refresh Token 재사용(Replay) 공격**: 이미 회전되어 폐기된 이전 Refresh Token을 재전송하면 동일 `familyId`의 모든 세션이 즉시 폐기되고 `401 AUTH_TOKEN_REUSE_DETECTED`를 반환해야 한다. (Task 6 테스트에 핀)
2. **최신 스냅샷에서 제거된 단위 권한을 보유한 기존 Role**: v1 시점에 생성된 Role에 v2 스냅샷에서 제거된 권한 키가 남아 있더라도, 런타임 평가에서는 최신 스냅샷과의 교집합만 인정하여 `403 AUTH_FORBIDDEN`을 반환해야 한다. (Task 5 테스트에 핀)
3. **Soft Delete·역할 회수 직후 미만료 Access Token 재사용**: 로그인 후 관리자가 사용자를 Soft Delete하거나 역할을 회수하면, 아직 만료되지 않은 Access Token으로도 즉시 `401`(삭제) 또는 `403`(권한 회수)이 반환되어야 한다. (Task 5, Task 8 테스트에 핀)
4. **이메일 비밀번호 초기화 토글 및 계정 열거 방지**: `ENABLE_EMAIL_PASSWORD_RESET=false`이면 `403 FEATURE_DISABLED`를 반환하고, `true`일 때 미존재·`PENDING`·`REJECTED`·Soft Delete된 `userId` 요청은 토큰 생성·메일 발송 없이 정상 요청과 동일한 `200 OK`를 반환해야 한다. (Task 7 테스트에 핀)
5. **관리자 자가 잠금(Self-lockout) 및 시스템/사용 중 역할 보호**: 관리자 본인 Soft Delete(`400 USER_SELF_ACTION_FORBIDDEN`), 본인 `SUPER_ADMIN` 회수(`400 USER_SELF_ROLE_LOCKOUT`), `isSystem: true` 역할 삭제(`403 ROLE_SYSTEM_PROTECTED`), 할당 사용자 존재 역할의 기본 삭제(`409 ROLE_IN_USE`, `?force=true` 시 허용)가 모두 정확히 동작해야 한다. (Task 8, Task 9 테스트에 핀)

---

### Task 1: 프로젝트 부트스트랩, 환경변수 검증, 로거(`winston`), 보안/HTTP 유틸 및 테스트 하네스

**Files:**

- Create: `package.json`
- Create: `tsconfig.json`
- Create: `vitest.config.ts`
- Create: `.gitignore`
- Create: `src/config/env.ts`
- Create: `src/config/database.ts`
- Create: `src/shared/errors/app-error.ts`
- Create: `src/shared/http/response.ts`
- Create: `src/shared/logger/redact.ts`
- Create: `src/shared/logger/logger.ts`
- Create: `src/shared/security/password.ts`
- Create: `src/shared/security/hash.ts`
- Create: `tests/setup/mongo-memory.ts`
- Test: `tests/unit/env.test.ts`
- Test: `tests/unit/logger.test.ts`
- Test: `tests/unit/security.test.ts`

**Interfaces:**

- Consumes: 없음 (기반 태스크)
- Produces:
    - `loadEnv(raw?: NodeJS.ProcessEnv): AppEnv` (`src/config/env.ts`)
    - `connectDatabase(uri: string): Promise<typeof mongoose>`, `disconnectDatabase(): Promise<void>` (`src/config/database.ts`)
    - `AppError`, `ErrorCode` (`src/shared/errors/app-error.ts`)
    - `sendSuccess<T>(res, data, statusCode?, meta?)`, `buildPaginationMeta(page, limit, total)` (`src/shared/http/response.ts`)
    - `redactSensitiveData(value: unknown): unknown` (`src/shared/logger/redact.ts`)
    - `AppLogger`, `createLogger(options: { nodeEnv: AppEnv['NODE_ENV']; logLevel?: AppEnv['LOG_LEVEL']; moduleName?: string; stream?: NodeJS.WritableStream }): AppLogger` (`src/shared/logger/logger.ts`)
    - `hashPassword(plain: string): Promise<string>`, `verifyPassword(plain: string, stored: string): Promise<boolean>` (`src/shared/security/password.ts`)
    - `sha256Hex(value: string): string`, `generateRandomToken(bytes?: number): string` (`src/shared/security/hash.ts`)
    - `startMemoryMongo(): Promise<string>`, `clearMemoryMongo(): Promise<void>`, `stopMemoryMongo(): Promise<void>` (`tests/setup/mongo-memory.ts`)

- [ ] **Step 1: 프로젝트 설정 파일 작성 및 의존성 설치**

`package.json`(ESM `"type": "module"`, scripts: `dev`, `build`, `start`, `typecheck`, `test`, `test:watch`, `permissions:init`, `permissions:append`, `seed:roles`, `seed:users`), `tsconfig.json`(`strict: true`, `module: "NodeNext"`, `moduleResolution: "NodeNext"`, `target: "ES2023"`), `vitest.config.ts`, `.gitignore`를 생성하고 패키지를 설치한다.

Run: `npm install express mongoose zod@^4 jsonwebtoken helmet dotenv cookie-parser winston swagger-ui-express @asteasolutions/zod-to-openapi@^8 && npm install -D typescript tsx @types/node @types/express @types/jsonwebtoken @types/cookie-parser @types/swagger-ui-express vitest supertest @types/supertest mongodb-memory-server`
Expected: peer dependency 충돌 없이 설치 성공 및 `package-lock.json` 생성 (만약 `@asteasolutions/zod-to-openapi` 최신 버전이 Zod v3을 요구하면 `zod@^3` + `@asteasolutions/zod-to-openapi@^7` 조합으로 통일)

- [ ] **Step 2: 실패 테스트 작성 (`env` 검증 + `winston` 로거 포맷/colorize/마스킹 + `scrypt`/`sha256` 유틸)**

```ts
// tests/unit/env.test.ts
describe("loadEnv", () => {
    it("parses valid required env including stage NODE_ENV and LOG_LEVEL defaults", () => {
        const env = loadEnv({
            NODE_ENV: "stage",
            PORT: "3000",
            MONGODB_URI: "mongodb://localhost:27017/auth_test",
            JWT_ACCESS_SECRET: "a".repeat(32),
            MAIL_FIXED_DOMAIN: "corp.internal",
        });
        expect(env.NODE_ENV).toBe("stage");
        expect(env.REFRESH_TOKEN_TRANSPORT).toBe("body");
        expect(env.ENABLE_EMAIL_PASSWORD_RESET).toBe(false);
        expect(env.MAIL_PROVIDER).toBe("console");
    });

    it("rejects missing JWT_ACCESS_SECRET or short secret (< 32 chars)", () => {
        expect(() =>
            loadEnv({
                MONGODB_URI: "mongodb://localhost/x",
                JWT_ACCESS_SECRET: "short",
                MAIL_FIXED_DOMAIN: "corp.internal",
            }),
        ).toThrow();
    });

    it("requires MAIL_API_URL when MAIL_PROVIDER=http-api and ENABLE_EMAIL_PASSWORD_RESET=true", () => {
        expect(() =>
            loadEnv({
                MONGODB_URI: "mongodb://localhost/x",
                JWT_ACCESS_SECRET: "a".repeat(32),
                MAIL_FIXED_DOMAIN: "corp.internal",
                ENABLE_EMAIL_PASSWORD_RESET: "true",
                MAIL_PROVIDER: "http-api",
            }),
        ).toThrow();
    });
});
```

```ts
// tests/unit/logger.test.ts
describe("Winston Console AppLogger", () => {
    it("formats prefix as [YYYY-MM-DD HH:mm:ss.SSS][I|D|W|E][module] with default app module and child(module)", () => {
        // stream 캡처, NODE_ENV='production' 기준
        // root.info('ready') -> /^\[\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d{3}\]\[I\]\[app\] ready\n$/
        // root.child('auth').warn('denied', { userId: 'jdoe' }) -> /^\[...\]\[W\]\[auth\] denied \{ userId: 'jdoe' \}\n$/
    });

    it("enables ANSI colorize in development and test (when logLevel overridden), and strips ANSI + uses compact single-line in stage and production", () => {
        // development & test(logLevel:'debug') 출력에 /\x1b\[/ 포함 확인
        // stage & production 출력에 /\x1b\[/ 미포함 + 중첩 오브젝트가 단일 라인으로 직렬화되는지 확인
    });

    it("supports console.log-style variadic args, standalone object, Error stack, circular reference safety, and recursive [REDACTED] masking", () => {
        // { userId: 'jdoe', password: 'secret', nested: { refreshToken: 'rt' } } + 순환 참조 객체 전달 시 크래시 없이 [REDACTED] 치환 확인
        // Error 인스턴스 전달 시 메시지 및 stack 포함 확인
    });

    it("defaults to silent in test environment unless LOG_LEVEL is explicitly set", () => {
        // NODE_ENV='test', logLevel=undefined -> 출력 0바이트
        // NODE_ENV='test', logLevel='debug' -> 정상 출력
    });
});
```

```ts
// tests/unit/security.test.ts
describe("password & hash utilities", () => {
    it("hashes with scrypt and verifies matching password while rejecting wrong password", async () => {
        const hashed = await hashPassword("P@ssword123!");
        expect(hashed.startsWith("scrypt$")).toBe(true);
        expect(await verifyPassword("P@ssword123!", hashed)).toBe(true);
        expect(await verifyPassword("wrong", hashed)).toBe(false);
    });

    it("produces unique salt per hash and deterministic sha256Hex", async () => {
        const h1 = await hashPassword("SamePass123");
        const h2 = await hashPassword("SamePass123");
        expect(h1).not.toBe(h2);
        expect(sha256Hex("abc")).toBe(sha256Hex("abc"));
        expect(generateRandomToken(32).length).toBeGreaterThanOrEqual(40);
    });
});
```

- [ ] **Step 3: 테스트 실행하여 실패 확인**

Run: `npx vitest run tests/unit/env.test.ts tests/unit/logger.test.ts tests/unit/security.test.ts`
Expected: FAIL (모듈 미존재)

- [ ] **Step 4: `env.ts`, `database.ts`, `app-error.ts`, `response.ts`, `redact.ts`, `logger.ts`, `password.ts`, `hash.ts`, `mongo-memory.ts` 구현**

- `src/config/env.ts`: `loadEnv(raw = process.env)` — `PORT`, `NODE_ENV`(`'development' | 'test' | 'stage' | 'production'`, 기본 `'development'`), `LOG_LEVEL`(`'error' | 'warn' | 'info' | 'debug' | 'silent'`, optional), `MONGODB_URI`, `JWT_ACCESS_SECRET`(min 32), `JWT_ACCESS_EXPIRES_IN`(기본 `'15m'`), `REFRESH_TOKEN_TTL_DAYS`(기본 `7`), `REFRESH_TOKEN_TRANSPORT`(`'body' | 'cookie'`, 기본 `'body'`), `REFRESH_TOKEN_COOKIE_NAME`(기본 `'refresh_token'`), `COOKIE_SECURE`(boolean), `COOKIE_SAME_SITE`(`'strict' | 'lax' | 'none'`, 기본 `'lax'`), `ENABLE_EMAIL_PASSWORD_RESET`(boolean, 기본 `false`), `MAIL_FIXED_DOMAIN`(필수), `MAIL_PROVIDER`(`'console' | 'http-api'`, 기본 `'console'`), `MAIL_API_URL`(optional), `MAIL_API_KEY`(optional), `MAIL_FROM`(기본 `'no-reply@corp.internal'`), `PASSWORD_RESET_URL_BASE`(기본 `'http://localhost:3000/reset-password'`), `PASSWORD_RESET_TOKEN_TTL_MIN`(기본 `30`), `ENABLE_SWAGGER`(boolean, 기본 `true`).
- `src/shared/logger/redact.ts`: `redactSensitiveData` — 대소문자 무시 민감 키(`password`, `newPassword`, `currentPassword`, `passwordHash`, `refreshToken`, `accessToken`, `token`, `authorization`, `cookie`, `secret`, `apiKey`) 재귀 `[REDACTED]` 치환 + `WeakSet` 순환 참조 방어 + `Date`/`RegExp`/`Error` 보존.
- `src/shared/logger/logger.ts`: `winston.transports.Console` (테스트용 `stream` 옵션 시 `winston.transports.Stream` 지원), `colorize` ON(`development`/`test`) vs OFF(`stage`/`production`), 레벨 배지 `[I]`/`[D]`/`[W]`/`[E]` (`winston.format.colorize()`의 `colorize(rawLevel, badge)`를 조건부 적용), 로컬 시간 `YYYY-MM-DD HH:mm:ss.SSS`, `util.inspect` 직렬화(`dev`/`test`: `{ colors: true, depth: 4, compact: false }`, `stage`/`prod`: `{ colors: false, depth: 4, compact: true, breakLength: Infinity }`), `child(moduleName)` 지원.
- `src/shared/errors/app-error.ts`: `AppError(statusCode, code, message, details?)` 및 설계 명세서의 모든 표준 `ErrorCode` 상수 정의.
- `src/shared/security/password.ts`: `crypto.scrypt` (`N=16384, r=8, p=1, keylen=64`) + `crypto.timingSafeEqual`.
- `src/shared/http/response.ts`: `sendSuccess`, `buildPaginationMeta`.
- `tests/setup/mongo-memory.ts`: `MongoMemoryServer` 싱글톤 시작/초기화/종료 헬퍼.

- [ ] **Step 5: 테스트 및 타입체크 통과 확인**

Run: `npx vitest run tests/unit/env.test.ts tests/unit/logger.test.ts tests/unit/security.test.ts && npm run typecheck`
Expected: PASS, 0 TypeScript errors

- [ ] **Step 6: 커밋**

```bash
git init && git add -A && git commit -m "chore: bootstrap project, env validation, winston console logger, security utils, and test harness"
```

---

### Task 2: Mongoose 도메인 모델 및 Redis 전환 대비 `RefreshTokenStore` 구현

**Files:**

- Create: `src/modules/users/user.model.ts`
- Create: `src/modules/permissions/permission-snapshot.model.ts`
- Create: `src/modules/roles/role.model.ts`
- Create: `src/modules/auth/password-reset-token.model.ts`
- Create: `src/modules/auth/refresh-token.store.ts`
- Create: `src/modules/auth/refresh-token.model.ts`
- Create: `src/modules/auth/mongo-refresh-token.store.ts`
- Test: `tests/integration/refresh-token-store.test.ts`
- Test: `tests/integration/models.test.ts`

**Interfaces:**

- Consumes: `tests/setup/mongo-memory.ts`
- Produces:
    - `UserModel`, `UserDocument`, `UserStatus` (`'PENDING' | 'ACTIVE' | 'REJECTED'`)
    - `PermissionSnapshotModel`, `PermissionSnapshotDocument`, `PermissionItem`
    - `RoleModel`, `RoleDocument`
    - `PasswordResetTokenModel`
    - `RefreshTokenStore`, `RefreshTokenRecord`, `CreateRefreshTokenInput` (`src/modules/auth/refresh-token.store.ts`)
    - `MongoRefreshTokenStore` (`src/modules/auth/mongo-refresh-token.store.ts`)

- [ ] **Step 1: 모델 제약(PII 미저장, `userId` 영구 유니크, TTL 인덱스) 및 `RefreshTokenStore` 계약 테스트 작성**

```ts
// tests/integration/models.test.ts
describe("Domain models constraints", () => {
    it("stores userId, org, partname without email field and enforces permanent unique userId even when soft-deleted", async () => {
        await UserModel.create({
            userId: "jdoe",
            org: "ENG",
            partname: "Platform",
            passwordHash: "h",
            deletedAt: new Date(),
        });
        await expect(
            UserModel.create({ userId: "jdoe", org: "ENG", partname: "Platform", passwordHash: "h" }),
        ).rejects.toThrow();
        expect(UserModel.schema.path("email")).toBeUndefined();
    });

    it("enforces unique version and checksum on PermissionSnapshot", async () => {
        await PermissionSnapshotModel.create({ version: 1, checksum: "c1", permissions: [], note: "init" });
        await expect(PermissionSnapshotModel.create({ version: 1, checksum: "c2", permissions: [] })).rejects.toThrow();
        await expect(PermissionSnapshotModel.create({ version: 2, checksum: "c1", permissions: [] })).rejects.toThrow();
    });
});
```

```ts
// tests/integration/refresh-token-store.test.ts
describe("MongoRefreshTokenStore (RefreshTokenStore contract)", () => {
    it("creates, finds by hash, rotates atomically with replacedByTokenId, revokes family, and revokes all by userId", async () => {
        const store: RefreshTokenStore = new MongoRefreshTokenStore();
        const expiresAt = new Date(Date.now() + 60_000);
        await store.create({
            tokenId: "t1",
            userId: "u1",
            familyId: "f1",
            tokenHash: "h1",
            userAgent: "ua",
            ip: "127.0.0.1",
            expiresAt,
        });

        const rotated = await store.rotate("t1", {
            tokenId: "t2",
            userId: "u1",
            familyId: "f1",
            tokenHash: "h2",
            userAgent: "ua",
            ip: "127.0.0.1",
            expiresAt,
        });
        expect(rotated.tokenId).toBe("t2");

        const oldRec = await store.findByTokenHash("h1");
        expect(oldRec?.revokedAt).toBeInstanceOf(Date);
        expect(oldRec?.replacedByTokenId).toBe("t2");

        await store.revokeFamily("f1");
        expect((await store.findByTokenHash("h2"))?.revokedAt).toBeInstanceOf(Date);

        await store.create({
            tokenId: "t3",
            userId: "u1",
            familyId: "f2",
            tokenHash: "h3",
            userAgent: null,
            ip: null,
            expiresAt,
        });
        await store.revokeAllByUserId("u1");
        expect((await store.findByTokenHash("h3"))?.revokedAt).toBeInstanceOf(Date);
    });
});
```

- [ ] **Step 2: 테스트 실행하여 실패 확인**

Run: `npx vitest run tests/integration/models.test.ts tests/integration/refresh-token-store.test.ts`
Expected: FAIL

- [ ] **Step 3: 4개 Mongoose 모델, `RefreshTokenStore` 인터페이스, `RefreshTokenModel`(TTL 인덱스 포함) 및 `MongoRefreshTokenStore` 구현**

- `user.model.ts`: 설계 명세 4.1의 모든 필드 및 인덱스(`{ userId: 1 }` unique, `email` 필드 없음).
- `permission-snapshot.model.ts`: 설계 명세 4.3 (`version` unique, `checksum` unique, `{ version: -1 }` 인덱스).
- `role.model.ts`: 설계 명세 4.4 (`code` unique, `permissionKeys`, `isSystem`, `deletedAt`, `deletedBy`).
- `password-reset-token.model.ts`: 설계 명세 4.5 (`expiresAt` TTL 인덱스 `expireAfterSeconds: 0`).
- `refresh-token.store.ts` & `mongo-refresh-token.store.ts`: 설계 명세 4.2의 인터페이스 계약 준수, `userId`는 `string` 타입 유지, `refresh_tokens` 컬렉션에 `{ expiresAt: 1 }, { expireAfterSeconds: 0 }` TTL 인덱스 설정.

- [ ] **Step 4: 테스트 및 타입체크 통과 확인**

Run: `npx vitest run tests/integration/models.test.ts tests/integration/refresh-token-store.test.ts && npm run typecheck`
Expected: PASS

- [ ] **Step 5: 커밋**

```bash
git add src/modules tests/integration && git commit -m "feat: add Mongoose models and Redis-ready RefreshTokenStore abstraction"
```

---

### Task 3: 단위 권한 레지스트리, 초기 역할 프리셋 및 4종 운영 CLI 스크립트

**Files:**

- Create: `src/modules/permissions/permissions.registry.ts`
- Create: `src/modules/roles/roles.presets.ts`
- Create: `src/scripts/permissions-init.ts`
- Create: `src/scripts/permissions-append.ts`
- Create: `src/scripts/seed-roles.ts`
- Create: `src/scripts/seed-users.ts`
- Create: `seeds/users.example.json`
- Test: `tests/integration/scripts.test.ts`

**Interfaces:**

- Consumes: `UserModel`, `PermissionSnapshotModel`, `RoleModel`, `hashPassword`, `sha256Hex`, `loadEnv`, `connectDatabase`, `createLogger` (`logger.child('script')`)
- Produces:
    - `PERMISSION_CATALOG: readonly PermissionItem[]`, `computePermissionsChecksum(items: readonly PermissionItem[]): string` (`src/modules/permissions/permissions.registry.ts`)
    - `INITIAL_ROLE_PRESETS`, `SYSTEM_ROLE_CODES` (`SUPER_ADMIN`, `USER`) (`src/modules/roles/roles.presets.ts`)
    - 실행 가능한 함수형 엔트리포인트: `initPermissionSnapshot(items?)`, `appendPermissionSnapshot(items?, note?)`, `seedInitialRoles()`, `seedUsers(rawUsers, options?)`, `parseSeedUsersFile(filePath)`, `parseSeedUsersCliArgs(argv, rawEnv?)` (테스트와 CLI에서 동일 함수 호출)

- [ ] **Step 1: 스크립트 핵심 동작 및 멱등성·중복 append 방지 테스트 작성**

```ts
// tests/integration/scripts.test.ts
describe("Permission snapshot & seeding scripts", () => {
    it("initPermissionSnapshot creates version 1 once and skips if already initialized", async () => {
        const first = await initPermissionSnapshot(PERMISSION_CATALOG);
        expect(first.created).toBe(true);
        expect(first.snapshot.version).toBe(1);

        const second = await initPermissionSnapshot(PERMISSION_CATALOG);
        expect(second.created).toBe(false);
        expect(await PermissionSnapshotModel.countDocuments()).toBe(1);
    });

    it("appendPermissionSnapshot skips identical checksum and appends version 2 when catalog changes", async () => {
        await initPermissionSnapshot(PERMISSION_CATALOG);
        const noChange = await appendPermissionSnapshot(PERMISSION_CATALOG, "no-op");
        expect(noChange.appended).toBe(false);

        const nextCatalog = [
            ...PERMISSION_CATALOG,
            { key: "audit:read", resource: "audit", action: "read", category: "audit", description: "감사 로그 조회" },
        ];
        const appended = await appendPermissionSnapshot(nextCatalog, "add audit:read");
        expect(appended.appended).toBe(true);
        expect(appended.snapshot.version).toBe(2);
        expect(await PermissionSnapshotModel.countDocuments()).toBe(2);
    });

    it("seedInitialRoles fails without permission snapshot, succeeds after init, and seedUsers supports multi-user seeding with fail-fast validation and dry-run", async () => {
        await expect(seedInitialRoles()).rejects.toThrow();
        await initPermissionSnapshot(PERMISSION_CATALOG);
        await seedInitialRoles();
        expect(await RoleModel.findOne({ code: "SUPER_ADMIN", isSystem: true })).not.toBeNull();
        expect(await RoleModel.findOne({ code: "USER", isSystem: true })).not.toBeNull();

        const first = await seedUsers([
            {
                userId: "admin",
                password: "AdminPassword1!",
                org: "HQ",
                partname: "Security",
                roleCodes: ["SUPER_ADMIN"],
            },
            {
                userId: "ops.admin",
                password: "OpsPassword1!",
                org: "HQ",
                partname: "Operations",
                roleCodes: ["SUPER_ADMIN"],
            },
        ]);
        const second = await seedUsers([
            {
                userId: "admin",
                password: "AdminPassword1!",
                org: "HQ",
                partname: "Security",
                roleCodes: ["SUPER_ADMIN"],
            },
        ]);
        expect(first.created).toHaveLength(2);
        expect(second.skipped).toHaveLength(1);
    });
});
```

- [ ] **Step 2: 테스트 실행하여 실패 확인**

Run: `npx vitest run tests/integration/scripts.test.ts`
Expected: FAIL

- [ ] **Step 3: 권한 레지스트리, 역할 프리셋 및 4개 CLI 스크립트 구현**

- `permissions.registry.ts`: 설계 명세 5.2의 v1 10개 단위 권한 정의 + `key` 오름차순 정렬 후 canonical JSON의 `sha256Hex` 계산 함수.
- `permissions-init.ts`: 스냅샷 미존재 시 `version: 1` 삽입. 직접 CLI 실행 시(`import.meta.url` 가드) DB 연결/해제 및 `logger.child('script')` 로깅 처리.
- `permissions-append.ts`: 최신 스냅샷 미존재 시 에러 안내, checksum 동일 시 no-op, 변경 시 `version: latest.version + 1` 불변 문서 삽입(`--note` 인자 지원, `logger.child('script')` 사용).
- `seed-roles.ts`: DB 최신 스냅샷 조회 후 프리셋의 모든 `permissionKeys`가 최신 스냅샷에 존재하는지 검증하고 `SUPER_ADMIN`, `USER` 생성(이미 존재하는 `code`는 보존, `logger.child('script')` 사용).
- `seed-users.ts`: JSON 파일(`--file <path>` 또는 `SEED_USERS_FILE` env) 기반 복수 계정 시딩 — 전체 스키마·중복 `userId`·DB 활성 `roleCodes` 사전 검증(Fail-fast), `--dry-run` 지원, 기존/Soft 삭제 `userId` 멱등 스킵(`logger.child('script')` 사용).

- [ ] **Step 4: 테스트 통과 확인**

Run: `npx vitest run tests/integration/scripts.test.ts && npm run typecheck`
Expected: PASS

- [ ] **Step 5: 커밋**

```bash
git add src/modules/permissions src/modules/roles src/scripts tests/integration/scripts.test.ts && git commit -m "feat: add permission registry, role presets, and snapshot/seed CLI scripts"
```

---

### Task 4: Express 앱 코어, 공통 미들웨어, HTTP 요청 로깅, Health Check 및 Zod OpenAPI/Swagger

**Files:**

- Create: `src/shared/http/request-id.ts`
- Create: `src/shared/http/request-logger.ts`
- Create: `src/shared/http/validate.ts`
- Create: `src/shared/http/error-handler.ts`
- Create: `src/shared/openapi/registry.ts`
- Create: `src/app.ts`
- Create: `src/server.ts`
- Test: `tests/integration/app-core.test.ts`

**Interfaces:**

- Consumes: `AppEnv`, `AppError`, `AppLogger`, `createLogger`, `sendSuccess`
- Produces:
    - `createRequestLoggerMiddleware(logger: AppLogger): RequestHandler` (`src/shared/http/request-logger.ts`)
    - `validateRequest(schemas: { body?, query?, params? }): RequestHandler`
    - `openApiRegistry` 및 `buildOpenApiDocument(): OpenAPIObject` (`src/shared/openapi/registry.ts`)
    - `AppDependencies`, `createApp(deps: AppDependencies): Express` (`src/app.ts`) — 초기에는 `{ env, logger? }`만 받으며 Task 6(`refreshTokenStore`), Task 7(`mailProvider`)에서 주입 필드를 점진 확장

- [ ] **Step 1: 앱 코어 미들웨어(`helmet`, `requestId`, HTTP 요청 로깅, `404`, Zod 에러 포맷, `/health`, `/api-docs` 토글) 테스트 작성**

```ts
// tests/integration/app-core.test.ts
describe("App core middleware & OpenAPI", () => {
    it("returns standard envelope and security headers on GET /health and skips HTTP request log for /health", async () => {
        const res = await request(app).get("/health");
        expect(res.status).toBe(200);
        expect(res.body.success).toBe(true);
        expect(res.headers["x-request-id"]).toBeDefined();
        expect(res.headers["x-content-type-options"]).toBe("nosniff");
        // injected spy/stream logger verified not called for /health
    });

    it("serves /api-docs.json when ENABLE_SWAGGER=true and returns 404 when false", async () => {
        const enabledRes = await request(appWithSwagger).get("/api-docs.json");
        expect(enabledRes.status).toBe(200);
        expect(enabledRes.body.openapi).toMatch(/^3\./);

        const disabledRes = await request(appWithoutSwagger).get("/api-docs.json");
        expect(disabledRes.status).toBe(404);
    });

    it("returns standard error envelope and emits warn HTTP log for unknown routes", async () => {
        const res = await request(app).get("/api/v1/does-not-exist");
        expect(res.status).toBe(404);
        expect(res.body).toMatchObject({ success: false, error: { code: "NOT_FOUND" } });
        // injected logger emits [W][http] GET /api/v1/does-not-exist 404 ...
    });
});
```

- [ ] **Step 2: 테스트 실행하여 실패 확인**

Run: `npx vitest run tests/integration/app-core.test.ts`
Expected: FAIL

- [ ] **Step 3: 공통 미들웨어, HTTP 요청 로거, OpenAPI 레지스트리, `createApp`, `server.ts` 구현**

- `request-logger.ts`: `/health` 경로 제외, `res.on('finish')`에서 `logger.child('http')`로 `METHOD PATH STATUS DURATIONms { requestId, userId? }` 로깅(`5xx → error`, `4xx → warn`, 그 외 → `info`).
- `validate.ts`: `body`, `query`, `params` Zod 파싱 후 실패 시 `400 VALIDATION_ERROR` + 필드별 에러 `details` 전달.
- `error-handler.ts`: `AppError`, `ZodError`, Mongoose duplicate key(`11000` → `409 CONFLICT`), `CastError`(`400 INVALID_ID`), 알 수 없는 에러(`500 INTERNAL_SERVER_ERROR`)를 표준 Envelope로 통일하고 `logger.child('error')`로 기록.
- `registry.ts`: `@asteasolutions/zod-to-openapi`로 OpenAPI 3.1 문서 생성 (`BearerAuth` 보안 스키마 등록), `ENABLE_SWAGGER=true`일 때 `/api-docs` 및 `/api-docs.json` 마운트.
- `app.ts` & `server.ts`: `app.set('trust proxy', 1)`(Nginx 리버스 프록시 IP 전달 대응), `helmet()`, `express.json({ limit: '1mb' })`, `cookieParser()`, `requestIdMiddleware`, `createRequestLoggerMiddleware(logger)`, 라우터 마운트, 404 및 `errorHandler`; `server.ts`는 `logger.child('server')`로 부팅/종료 로깅.

- [ ] **Step 4: 테스트 통과 확인**

Run: `npx vitest run tests/integration/app-core.test.ts && npm run typecheck`
Expected: PASS

- [ ] **Step 5: 커밋**

```bash
git add src/shared/http src/shared/openapi src/app.ts src/server.ts tests/integration/app-core.test.ts && git commit -m "feat: add Express 5 app core, HTTP request logger, error handling, and Zod OpenAPI"
```

---

### Task 5: JWT 서비스, 실시간 DB 인증 미들웨어 & 스냅샷 기반 RBAC 평가 엔진

**Files:**

- Create: `src/shared/security/jwt.ts`
- Create: `src/modules/auth/rbac.engine.ts`
- Create: `src/modules/auth/auth.middleware.ts`
- Test: `tests/unit/rbac-engine.test.ts`
- Test: `tests/integration/auth-middleware.test.ts`

**Interfaces:**

- Consumes: `AppEnv`, `AppError`, `UserModel`, `RoleModel`, `PermissionSnapshotModel`
- Produces:
    - `signAccessToken(payload: AccessTokenPayload, env: AppEnv): string`, `verifyAccessToken(token: string, env: AppEnv): AccessTokenPayload`
    - `evaluateEffectivePermissions(rolePermissionLists: readonly (readonly string[])[], latestSnapshotKeys: ReadonlySet<string>): Set<string>`
    - `resolveUserAuthContext(userId: string): Promise<AuthUserContext>`
    - `createAuthenticateMiddleware(env: AppEnv): RequestHandler`
    - `requirePermission(permissionKey: string): RequestHandler`

- [ ] **Step 1: RBAC 순수 평가 엔진(Review Focus #2 포함) 및 인증 미들웨어(Review Focus #3 포함) 테스트 작성**

```ts
// tests/unit/rbac-engine.test.ts
describe("evaluateEffectivePermissions", () => {
    it("computes exact union of active roles intersected with latest snapshot keys (excludes removed v1 keys)", () => {
        const latestKeys = new Set(["users:read", "roles:read"]);
        const result = evaluateEffectivePermissions(
            [
                ["users:read", "legacy:removed"],
                ["roles:read", "users:*"],
            ],
            latestKeys,
        );
        expect(Array.from(result).sort()).toEqual(["roles:read", "users:read"]);
        expect(result.has("legacy:removed")).toBe(false);
        expect(result.has("users:*")).toBe(false);
    });
});
```

```ts
// tests/integration/auth-middleware.test.ts
describe("authenticate & requirePermission middleware", () => {
    it("immediately rejects unexpired Access Token after tokenVersion bump, soft delete, or status change", async () => {
        // 1. ACTIVE 사용자 + roles:read 권한으로 통과 확인 (200)
        // 2. role soft delete 시 즉시 403 AUTH_FORBIDDEN
        // 3. user.tokenVersion 증가 시 즉시 401 AUTH_TOKEN_REVOKED
        // 4. user.deletedAt 설정 시 즉시 401 AUTH_USER_INACTIVE
    });

    it("excludes permissions removed in snapshot v2 even when Role still contains them (Review Focus #2)", async () => {
        // v1 스냅샷에 legacy:perm 포함하여 Role 생성 -> v2 스냅샷에서 legacy:perm 제거 append -> requirePermission('legacy:perm') 호출 시 403
    });
});
```

- [ ] **Step 2: 테스트 실행하여 실패 확인**

Run: `npx vitest run tests/unit/rbac-engine.test.ts tests/integration/auth-middleware.test.ts`
Expected: FAIL

- [ ] **Step 3: `jwt.ts`, `rbac.engine.ts`, `auth.middleware.ts` 구현**

- `jwt.ts`: `jsonwebtoken` HS256 서명/검증, `type === 'access'` 검증, 만료/위조 시 `401 AUTH_TOKEN_EXPIRED` / `401 AUTH_TOKEN_INVALID`.
- `rbac.engine.ts`: `PermissionSnapshotModel.findOne().sort({ version: -1 }).lean()` + `RoleModel.find({ _id: { $in: user.roleIds }, deletedAt: null }).lean()` 조회 후 `evaluateEffectivePermissions`로 합집합 ∩ 최신 스냅샷 산출.
- `auth.middleware.ts`: 매 요청 DB 실시간 조회로 `deletedAt`, `status === 'ACTIVE'`, `tokenVersion === payload.tv` 검증 후 `req.auth` 주입; `requirePermission(key)`는 `req.auth.permissions.has(key)` 정확 매칭 검사.

- [ ] **Step 4: 테스트 통과 확인**

Run: `npx vitest run tests/unit/rbac-engine.test.ts tests/integration/auth-middleware.test.ts && npm run typecheck`
Expected: PASS

- [ ] **Step 5: 커밋**

```bash
git add src/shared/security/jwt.ts src/modules/auth/rbac.engine.ts src/modules/auth/auth.middleware.ts tests/unit/rbac-engine.test.ts tests/integration/auth-middleware.test.ts && git commit -m "feat: implement JWT auth middleware and snapshot-backed RBAC engine"
```

---

### Task 6: 인증 API (`auth`: 회원가입·로그인·Refresh Rotation·로그아웃) & 일반 사용자 Self-Service

**Files:**

- Create: `src/modules/auth/auth.schema.ts`
- Create: `src/modules/auth/auth.service.ts`
- Create: `src/modules/auth/auth.controller.ts`
- Create: `src/modules/auth/auth.routes.ts`
- Create: `src/modules/users/users.schema.ts`
- Create: `src/modules/users/users.service.ts` (Self-Service 메서드 우선 구현)
- Create: `src/modules/users/users.controller.ts`
- Create: `src/modules/users/users.routes.ts`
- Modify: `src/app.ts` (auth 및 users/me 라우트 마운트)
- Test: `tests/integration/auth.test.ts`
- Test: `tests/integration/self-service.test.ts`

**Interfaces:**

- Consumes: `UserModel`, `RefreshTokenStore`, `hashPassword`, `verifyPassword`, `sha256Hex`, `generateRandomToken`, `signAccessToken`, `createAuthenticateMiddleware`, `openApiRegistry`
- Produces:
    - `AuthService` (`signup`, `login`, `refresh`, `logout`, `logoutAll`)
    - `createAuthRouter(deps)` (`/api/v1/auth/*`)
    - Self-service endpoints: `GET /api/v1/users/me`, `PATCH /api/v1/users/me/password`

- [ ] **Step 1: 인증 전체 흐름, `body`/`cookie` 모드 전환, Refresh Replay 탐지(Review Focus #1), Self-Service 테스트 작성**

```ts
// tests/integration/auth.test.ts
describe("Auth endpoints", () => {
    it("creates PENDING user on signup and blocks login until ACTIVE", async () => {
        // POST /api/v1/auth/signup { userId, password, org, partname } -> 201 status: PENDING
        // POST /api/v1/auth/login -> 403 AUTH_ACCOUNT_NOT_ACTIVE
    });

    it("rotates refresh token and revokes entire family on replay detection (Review Focus #1)", async () => {
        // login -> rt1
        // refresh(rt1) -> rt2
        // replay refresh(rt1) -> 401 AUTH_TOKEN_REUSE_DETECTED
        // subsequent refresh(rt2) -> 401 (family 전체 폐기 확인)
    });

    it("supports REFRESH_TOKEN_TRANSPORT=cookie mode with HttpOnly cookie and omits refreshToken from body", async () => {
        // cookie 모드 앱으로 login -> Set-Cookie에 HttpOnly 포함, body.data.refreshToken === undefined
        // 쿠키로 /auth/refresh 및 /auth/logout 동작 확인
    });

    it("supports multi-device logout (single device) and logout-all (invalidates access + all refresh tokens)", async () => {
        // 기기 A/B 로그인 -> A만 logout -> B refresh 정상 -> logout-all -> B access/refresh 모두 401
    });
});
```

```ts
// tests/integration/self-service.test.ts
describe('User self-service endpoints', () => {
  it('returns own profile (userId, org, partname, roles, permissions) without passwordHash or email', async () => { ... });
  it('changes own password, increments tokenVersion, revokes all refresh tokens, and allows login with new password', async () => { ... });
});
```

- [ ] **Step 2: 테스트 실행하여 실패 확인**

Run: `npx vitest run tests/integration/auth.test.ts tests/integration/self-service.test.ts`
Expected: FAIL

- [ ] **Step 3: `auth` 모듈과 `users/me` Self-Service 구현 및 OpenAPI 경로 등록**

- `auth.service.ts`: `RefreshTokenStore` 인터페이스만 호출하여 토큰 생성/회전/재사용 탐지(`revokeFamily`)/단일 폐기/전체 폐기 구현.
- `auth.controller.ts` & `auth.routes.ts`: `env.REFRESH_TOKEN_TRANSPORT` 값에 따라 `body` 또는 `HttpOnly` 쿠키에서 Refresh Token을 읽고 쓰는 헬퍼 적용. `/auth/logout`은 만료된 Access Token 상황에서도 동작하도록 Refresh Token 기반(미들웨어 비의존)으로 멱등 폐기하고 쿠키를 정리하며, `/auth/logout-all`은 `authenticate` 미들웨어를 필수로 적용.
- `app.ts`: `AppDependencies`에 `refreshTokenStore?: RefreshTokenStore`(기본 `new MongoRefreshTokenStore()`) 추가 및 auth·users 라우트 마운트.
- `users.service.ts`: `getMyProfile(authUserId)`, `changeMyPassword(authUserId, currentPassword, newPassword)` (`tokenVersion += 1` + `refreshTokenStore.revokeAllByUserId`).
- 모든 Zod 스키마를 `openApiRegistry`에 등록.

- [ ] **Step 4: 테스트 통과 확인**

Run: `npx vitest run tests/integration/auth.test.ts tests/integration/self-service.test.ts && npm run typecheck`
Expected: PASS

- [ ] **Step 5: 커밋**

```bash
git add src/modules/auth src/modules/users src/app.ts tests/integration/auth.test.ts tests/integration/self-service.test.ts && git commit -m "feat: implement auth lifecycle, body/cookie refresh transport, and user self-service"
```

---

### Task 7: 이메일 기반 비밀번호 초기화 & `MailProvider` 어댑터

**Files:**

- Create: `src/shared/mail/mail-provider.ts`
- Create: `src/shared/mail/console-mail-provider.ts`
- Create: `src/shared/mail/http-mail-api-provider.ts`
- Create: `src/shared/mail/templates/password-reset.template.ts`
- Create: `src/modules/auth/password-reset.service.ts`
- Modify: `src/modules/auth/auth.schema.ts`
- Modify: `src/modules/auth/auth.controller.ts`
- Modify: `src/modules/auth/auth.routes.ts`
- Modify: `src/app.ts` (`AppDependencies`에 `mailProvider?: MailProvider` 추가)
- Test: `tests/integration/password-reset.test.ts`

**Interfaces:**

- Consumes: `AppEnv`, `AppLogger`, `UserModel`, `PasswordResetTokenModel`, `RefreshTokenStore`, `sha256Hex`, `generateRandomToken`, `hashPassword`
- Produces:
    - `MailMessage`, `MailProvider`, `createMailProvider(env: AppEnv, logger: AppLogger): MailProvider` (`ConsoleMailProvider`는 `logger.child('mail')` 사용)
    - `buildPasswordResetEmail(params: { userId: string; resetUrl: string; expiresInMinutes: number }): { subject: string; html: string }`
    - `PasswordResetService` (`requestReset`, `confirmReset`)
    - Endpoints: `POST /api/v1/auth/password-reset/request`, `POST /api/v1/auth/password-reset/confirm`

- [ ] **Step 1: 토글 제어, 동적 이메일 조합(`${userId}@${MAIL_FIXED_DOMAIN}`), 열거 방지(Review Focus #4), 1회용 토큰 및 세션 무효화 테스트 작성**

```ts
// tests/integration/password-reset.test.ts
describe("Email password reset", () => {
    it("returns 403 FEATURE_DISABLED on request and confirm when ENABLE_EMAIL_PASSWORD_RESET=false (Review Focus #4)", async () => {
        // request -> 403, confirm -> 403
    });

    it("derives recipient as `${userId}@${MAIL_FIXED_DOMAIN}`, sends subject + HTML body via MailProvider, and resets password once", async () => {
        // mock MailProvider capture
        // POST /password-reset/request { userId: 'jdoe' } -> 200, sent.to === 'jdoe@corp.internal', sent.subject & sent.html contain token URL
        // POST /password-reset/confirm { token, newPassword } -> 200, old access/refresh invalidated, new login succeeds
        // repeat confirm with same token -> 400 PASSWORD_RESET_TOKEN_INVALID
    });

    it("returns identical 200 response without sending mail for non-existent, PENDING, REJECTED, or soft-deleted userId (Review Focus #4)", async () => {
        // send spy called 0 times for all 4 cases, response status 200 and identical message
    });
});
```

- [ ] **Step 2: 테스트 실행하여 실패 확인**

Run: `npx vitest run tests/integration/password-reset.test.ts`
Expected: FAIL

- [ ] **Step 3: `MailProvider` 구현체, HTML 템플릿 빌더, `PasswordResetService` 및 라우트 구현**

- `password-reset.template.ts`: XSS 방지용 `escapeHtml` 포함, 제목(`subject`)과 HTML 본문(`html`) 생성.
- `http-mail-api-provider.ts`: `fetch(env.MAIL_API_URL, { method: 'POST', headers: { Authorization: Bearer ..., 'Content-Type': 'application/json' }, body: JSON.stringify({ from, to, subject, html }) })` 스켈레톤 및 사내 Mail API 스펙 매핑 가이드 주석 포함.
- `password-reset.service.ts`: `env.ENABLE_EMAIL_PASSWORD_RESET` 체크 → `ACTIVE` 미삭제 사용자 조회 → 32바이트 랜덤 토큰 생성/해시 저장 → `${user.userId}@${env.MAIL_FIXED_DOMAIN}` 발송; 확정 시 만료·사용 여부 검증 후 비밀번호 교체 + `tokenVersion += 1` + `refreshTokenStore.revokeAllByUserId`.

- [ ] **Step 4: 테스트 통과 확인**

Run: `npx vitest run tests/integration/password-reset.test.ts && npm run typecheck`
Expected: PASS

- [ ] **Step 5: 커밋**

```bash
git add src/shared/mail src/modules/auth tests/integration/password-reset.test.ts && git commit -m "feat: add email password reset with env toggle and MailProvider abstraction"
```

---

### Task 8: 관리자 사용자 관리 모듈 (가입 승인/거절, 조회, 수정, Soft 삭제, 역할 부여/회수)

**Files:**

- Modify: `src/modules/users/users.schema.ts`
- Modify: `src/modules/users/users.service.ts`
- Modify: `src/modules/users/users.controller.ts`
- Modify: `src/modules/users/users.routes.ts`
- Test: `tests/integration/admin-users.test.ts`

**Interfaces:**

- Consumes: `UserModel`, `RoleModel`, `RefreshTokenStore`, `createAuthenticateMiddleware`, `requirePermission`, `SYSTEM_ROLE_CODES`, `openApiRegistry`
- Produces:
    - Endpoints:
        - `GET /api/v1/users` (`users:read`)
        - `GET /api/v1/users/:id` (`users:read`)
        - `PATCH /api/v1/users/:id/approval` (`users:approve`)
        - `PATCH /api/v1/users/:id` (`users:update`)
        - `DELETE /api/v1/users/:id` (`users:delete`)
        - `POST /api/v1/users/:id/roles` (`users:roles:assign`)
        - `DELETE /api/v1/users/:id/roles/:roleId` (`users:roles:assign`)

- [ ] **Step 1: 관리자 사용자 관리 전 기능 + 즉시 무효화(Review Focus #3) + 본인 보호 가드레일(Review Focus #5) 테스트 작성**

```ts
// tests/integration/admin-users.test.ts
describe('Admin user management endpoints', () => {
  it('approves PENDING user (assigns default USER role when roleIds omitted) and rejects with reason', async () => { ... });
  it('lists users with pagination/filters (status, org, partname, search, includeDeleted) and gets detail', async () => { ... });
  it('updates user org and partname', async () => { ... });
  it('assigns and revokes roles with immediate permission effect, and blocks admin from revoking own SUPER_ADMIN (Review Focus #3, #5)', async () => { ... });
  it('soft deletes user, immediately invalidates unexpired access & refresh tokens, and blocks self-delete (Review Focus #3, #5)', async () => { ... });
  it('returns 403 when caller lacks required permission', async () => { ... });
});
```

- [ ] **Step 2: 테스트 실행하여 실패 확인**

Run: `npx vitest run tests/integration/admin-users.test.ts`
Expected: FAIL

- [ ] **Step 3: 관리자 사용자 서비스·컨트롤러·라우트 구현 및 OpenAPI 등록**

- `users.routes.ts`: Express 경로 충돌을 막기 위해 정적 경로(`/me`, `/me/password`)를 반드시 동적 파라미터 경로(`/:id`, `/:id/*`)보다 먼저 등록한다.
- `approveOrRejectUser`: `PENDING` 또는 `REJECTED` → `ACTIVE` 승인(유효한 미삭제 `roleIds` 검증, 미지정 시 기본 `USER` 역할 부여) 또는 `PENDING` → `REJECTED`(`rejectedReason` 기록).
- `updateUser`: `org`, `partname` 수정 (`deletedAt: null` 대상).
- `softDeleteUser`: `actorId === targetId`이면 `400 USER_SELF_ACTION_FORBIDDEN`; 삭제 시 `deletedAt`, `deletedBy`, `tokenVersion += 1`, `refreshTokenStore.revokeAllByUserId(targetId)` 수행.
- `assignRoles` / `revokeRole`: 대상 역할 존재 및 `deletedAt: null` 검증; `actorId === targetId`이고 회수 대상이 `SUPER_ADMIN`이면 `400 USER_SELF_ROLE_LOCKOUT`.

- [ ] **Step 4: 테스트 통과 확인**

Run: `npx vitest run tests/integration/admin-users.test.ts && npm run typecheck`
Expected: PASS

- [ ] **Step 5: 커밋**

```bash
git add src/modules/users tests/integration/admin-users.test.ts && git commit -m "feat: implement admin user approval, CRUD, soft delete, and role assignment"
```

---

### Task 9: 관리자 역할·단위 권한 관리 모듈 (역할 CRUD, 스냅샷 검증, 가드레일)

**Files:**

- Create: `src/modules/permissions/permissions.schema.ts`
- Create: `src/modules/permissions/permissions.service.ts`
- Create: `src/modules/permissions/permissions.controller.ts`
- Create: `src/modules/permissions/permissions.routes.ts`
- Create: `src/modules/roles/roles.schema.ts`
- Create: `src/modules/roles/roles.service.ts`
- Create: `src/modules/roles/roles.controller.ts`
- Create: `src/modules/roles/roles.routes.ts`
- Modify: `src/app.ts` (roles 및 permissions 라우트 마운트)
- Test: `tests/integration/admin-roles-permissions.test.ts`

**Interfaces:**

- Consumes: `RoleModel`, `UserModel`, `PermissionSnapshotModel`, `createAuthenticateMiddleware`, `requirePermission`, `openApiRegistry`
- Produces:
    - Endpoints:
        - `GET /api/v1/permissions` (`permissions:read`)
        - `GET /api/v1/permissions/snapshots` (`permissions:read`)
        - `GET /api/v1/roles` (`roles:read`)
        - `GET /api/v1/roles/:id` (`roles:read`)
        - `POST /api/v1/roles` (`roles:create`)
        - `PATCH /api/v1/roles/:id` (`roles:update`)
        - `DELETE /api/v1/roles/:id` (`roles:delete`)

- [ ] **Step 1: 단위 권한 조회, 역할 CRUD, 최신 스냅샷 검증 및 삭제 가드레일(Review Focus #5) 테스트 작성**

```ts
// tests/integration/admin-roles-permissions.test.ts
describe('Admin roles & permissions endpoints', () => {
  it('returns latest DB permission snapshot and paginated snapshot history', async () => { ... });
  it('creates and updates roles validating permissionKeys against latest DB snapshot, rejecting unknown keys with 400', async () => { ... });
  it('blocks deleting isSystem roles with 403 ROLE_SYSTEM_PROTECTED (Review Focus #5)', async () => { ... });
  it('blocks deleting role assigned to active users with 409 ROLE_IN_USE, and allows soft delete when ?force=true while ignoring it in RBAC evaluation (Review Focus #5)', async () => { ... });
});
```

- [ ] **Step 2: 테스트 실행하여 실패 확인**

Run: `npx vitest run tests/integration/admin-roles-permissions.test.ts`
Expected: FAIL

- [ ] **Step 3: `permissions` 및 `roles` 서비스·컨트롤러·라우트 구현 및 OpenAPI 등록**

- `permissions.service.ts`: `getLatestSnapshot()`, `listSnapshots(page, limit)`.
- `roles.service.ts`:
    - `createRole` / `updateRole`: DB 최신 스냅샷 조회 → 요청 `permissionKeys` 중복 제거 및 스냅샷 내 존재 검증(미존재 키 목록을 `details.invalidKeys`에 담아 `400 PERMISSION_INVALID_KEYS`).
    - `softDeleteRole(id, actorId, force)`: `role.isSystem === true` → `403 ROLE_SYSTEM_PROTECTED`; `force !== true`이고 `UserModel.exists({ roleIds: role._id, deletedAt: null })` → `409 ROLE_IN_USE`; 통과 시 `deletedAt`, `deletedBy` 설정.

- [ ] **Step 4: 테스트 통과 확인**

Run: `npx vitest run tests/integration/admin-roles-permissions.test.ts && npm run typecheck`
Expected: PASS

- [ ] **Step 5: 커밋**

```bash
git add src/modules/permissions src/modules/roles src/app.ts tests/integration/admin-roles-permissions.test.ts && git commit -m "feat: implement admin role CRUD, permission snapshot endpoints, and deletion guardrails"
```

---

### Task 10: 인프라 템플릿 (Nginx, Docker Compose), 환경 템플릿, 문서 및 전체 E2E 검증

**Files:**

- Create: `nginx/default.conf`
- Create: `Dockerfile`
- Create: `docker-compose.yml`
- Create: `.env.example`
- Create: `README.md`
- Test: `tests/integration/e2e-workflow.test.ts`

**Interfaces:**

- Consumes: 전체 애플리케이션(`createApp`, 4종 스크립트, OpenAPI)
- Produces: 배포/로컬 실행용 인프라 템플릿, 사용 설명서, 전체 시나리오 E2E 테스트

- [ ] **Step 1: 종단간(E2E) 시나리오 테스트 작성**

`permissions:init` → `seed:roles` → `seed:users` → 관리자 로그인 → 커스텀 역할 생성 → 일반 사용자 회원가입 요청 → 관리자 가입 승인 + 커스텀 역할 부여 → 일반 사용자 로그인·프로필 조회·권한 기반 API 호출 → `permissions:append`로 신규 스냅샷 v2 추가 → 역할 수정 → 이메일 비밀번호 초기화 요청/확정 → 기존 토큰 무효화 확인 → 관리자 사용자 Soft Delete → OpenAPI 스펙 검증까지 전체 라이프사이클을 하나의 E2E 테스트로 검증한다.

- [ ] **Step 2: 테스트 실행 (아직 E2E 파일 완성 전/초기 확인)**

Run: `npx vitest run tests/integration/e2e-workflow.test.ts`
Expected: PASS (또는 누락된 연동 지점 즉시 발견)

- [ ] **Step 3: Nginx, Docker, `.env.example`, `README.md` 작성**

- `nginx/default.conf`: `api:3000` 업스트림 프록시, `X-Real-IP` / `X-Forwarded-For` / `X-Forwarded-Proto` 전달, `limit_req_zone` (auth 경로 강화 + 일반 API 제한), 보안 헤더(`X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`), `client_max_body_size 1m`.
- `Dockerfile`: Node 24 multi-stage build (`npm ci` → `npm run build` → production slim stage).
- `docker-compose.yml`: `mongodb`, `api`(`TZ: Asia/Seoul` 포함), `nginx` 서비스 및 healthcheck.
- `.env.example`: `env.ts`의 모든 키(`NODE_ENV=development|test|stage|production`, `LOG_LEVEL`, `TZ=Asia/Seoul` 포함)와 설명 주석 포함.
- `README.md`: 빠른 시작, 초기 스크립트 실행 순서(`permissions:init` → `seed:roles` → `seed:users`), 단위 권한 변경 시 `permissions:append` 운영 절차, `RefreshTokenStore`의 Redis 전환 가이드, `HttpMailApiProvider` 사내 메일 API 매핑 가이드, `REFRESH_TOKEN_TRANSPORT`(`body`/`cookie`) 및 `winston` 로거 포맷(`NODE_ENV`/`LOG_LEVEL`) 설정법 정리.

- [ ] **Step 4: 전체 빌드, 타입체크, 전체 테스트 스위트 실행**

Run: `npm run typecheck && npm run build && npx vitest run`
Expected: 모든 단위·통합·E2E 테스트 PASS, `dist/` 빌드 성공

- [ ] **Step 5: 커밋**

```bash
git add nginx Dockerfile docker-compose.yml .env.example README.md tests/integration/e2e-workflow.test.ts && git commit -m "chore: add Nginx/Docker templates, documentation, and full E2E verification"
```
