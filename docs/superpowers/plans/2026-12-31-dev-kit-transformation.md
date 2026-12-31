# Auth-Framework Dev Kit Transformation Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use subagent-driven development to implement this plan task-by-task, verifying each task's tests and quality gates before moving to the next. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Transform `auth-framework` into a progressive Authentication/Authorization Dev Kit that supports 10-line zero-DB prototyping (`createQuickstartAuthKit`) and seamless zero-router-change promotion to production (`createAuthKit`) on Express 5 + Mongoose 9.

**Architecture:** Deepen the library's public interfaces around two identical-return factories (`createQuickstartAuthKit` and `createAuthKit`), a single unified `authKit.createRouter()` mount point (while keeping granular routers), declarative Mongoose custom-user extension seams centered on pure `CoreUser`, production-grade security/ops seams (multi-key/asymmetric JWT, `LoginAttemptLimiter`, best-effort `AuthAuditEvent`, opt-in `InMemoryRbacCacheAdapter`, `signupPolicy`, atomic approval transitions), and a unified `bootstrapAuth` / `runAuthCli` operations layer.

**Tech Stack:** Node.js `>=24`, TypeScript (`strict: true`, `NodeNext`), Express 5, Mongoose 9 (optional peer), Zod 4, `jsonwebtoken`, `cookie-parser`, Vitest, Supertest, `mongodb-memory-server`, esbuild, VitePress, TypeDoc.

**Spec:** Agreed via 3-round `/codebase-design` + `/grill-me` design interview on 2026-12-31 (no breaking-change restriction prior to internal registry release).

## Global Constraints

- `src/` must NEVER read `process.env`, import `dotenv`, call `console.log`/`error`/`warn`, declare `declare global`, or import `winston`, `helmet`, `swagger-ui-express`, `@asteasolutions/zod-to-openapi`.
- `mongoose` imports are strictly isolated to `src/mongoose/**` and `src/password-reset/mongoose.ts`.
- Root `package.json` `dependencies` remain strictly `jsonwebtoken` and `cookie-parser`; `"sideEffects": false` is preserved.
- All local relative imports in `src/` and `examples/` must use `.js` extensions (`NodeNext`).
- ESLint rules enforce `sonarjs/cognitive-complexity <= 15`, no hardcoded secrets/passwords in `src/`, no `Math.random` (use `node:crypto`).
- Security invariants preserved: Refresh token replay revokes entire `familyId` (`401 AUTH_TOKEN_REUSE_DETECTED`); `DUMMY_PASSWORD_HASH` timing equalization on missing/deleted login; non-enumerating `200 OK` on password reset request; `isSystem: true` role deletion blocked even with `?force=true`; admin self-delete and self-`SUPER_ADMIN` revocation blocked; zero exposure of `passwordHash`, raw password, or raw tokens.
- All verification gates must pass: `npm run format:check`, `npm run lint`, `npm run typecheck`, `npm run build`, `npm run build:reference-app`, `npm run docs:build`, `npm test`, and static cleanliness greps.

## Review Focus

1. **JWT algorithm confusion & key rotation mismatch:** A token signed with `HS256` presented to an `RS256` verifier (or an unknown `kid` / mismatched `iss`/`aud` / `alg: "none"`) must always fail with `401 AUTH_TOKEN_INVALID`, never fall back across algorithms. -> Pinned in Task 1.
2. **Audit hook failure isolation:** An `onAuditEvent` listener that throws synchronously or rejects asynchronously must never fail the underlying auth/admin HTTP request or leak sensitive tokens/hashes into audit payloads. -> Pinned in Task 2 & Task 3.
3. **Concurrent approval/rejection TOCTOU:** Simultaneous `APPROVE` and `REJECT` calls on a `PENDING` user must only allow one transition to succeed at the repository atomic filter layer and reject the loser with `409 USER_INVALID_STATUS_TRANSITION`. -> Pinned in Task 3 & Task 4.
4. **Express static vs parameterized route shadowing & password-reset cookie cleanup:** Mounting `authKit.createRouter()` must resolve `/users/me` and `/users/me/password` ahead of `/users/:id`, and confirming password reset in cookie transport mode must clear the refresh cookie without manual host wiring. -> Pinned in Task 5 & Task 6.
5. **CLI seed idempotency with soft-deleted accounts & duplicate detection:** `seedUsers` must distinguish `SOFT_DELETED` from `ALREADY_EXISTS` in a single pass without N+1 host lookups, and `bootstrapAuth` must remain idempotent across repeated runs. -> Pinned in Task 7.

---

## Phase 1: Core Contracts, Security & Operations Foundations

### Task 1: ErrorCode Alignment, Neutral Default Permissions & Multi-Key/Asymmetric JWT

**Files:**

- Modify: `src/core/errors/app-error.ts`
- Modify: `src/core/rbac/default-permissions.ts`
- Modify: `src/core/config/types.ts`
- Modify: `src/core/security/jwt.ts`
- Modify: `src/core/index.ts`
- Test: `tests/unit/security.test.ts`
- Test: `tests/library/core-foundations.test.ts`

**Interfaces:**

- Produces:
    - `ErrorCode.NOT_IMPLEMENTED = "NOT_IMPLEMENTED"` (removes unused dead codes: `AUTH_ACCOUNT_REJECTED`, `AUTH_REFRESH_TOKEN_INVALID`, `AUTH_REFRESH_TOKEN_EXPIRED`, `PASSWORD_CURRENT_INVALID`, `ROLE_ALREADY_EXISTS`)
    - Discriminated union `JwtConfig`:
        - `Hs256JwtConfig`: `{ algorithm?: "HS256"; accessSecret: string; accessExpiresIn: string; kid?: string; verificationSecrets?: readonly string[] | Readonly<Record<string, string>>; issuer?: string; audience?: string | readonly string[] }`
        - `AsymmetricJwtConfig`: `{ algorithm: "RS256" | "ES256"; privateKey: string; publicKey: string; accessExpiresIn: string; kid?: string; verificationKeys?: Readonly<Record<string, string>>; issuer?: string; audience?: string | readonly string[] }`
    - `signAccessToken(payload: AccessTokenPayload, config: JwtConfig): string`
    - `verifyAccessToken(token: string, config: JwtConfig): VerifiedAccessToken`

- [x] **Step 1: Write failing tests in `tests/unit/security.test.ts` and `tests/library/core-foundations.test.ts`**
    - Verify `HS256` key rotation (token signed with old key verifies when old key is in `verificationSecrets` array or `kid` map; unknown `kid` fails with `AUTH_TOKEN_INVALID`).
    - Verify `RS256` and `ES256` sign/verify using `node:crypto.generateKeyPairSync`, plus algorithm confusion rejection (`HS256` token rejected by `RS256` config, `alg: none` rejected).
    - Verify `issuer` and `audience` claim enforcement (`AUTH_TOKEN_INVALID` on mismatch).
    - Verify `ErrorCode.NOT_IMPLEMENTED` exists, removed dead codes do not exist, and `DEFAULT_AUTH_PERMISSIONS` has no `org`/`partname` text.

- [x] **Step 2: Run tests to verify failure**
    - Run: `npx vitest run tests/unit/security.test.ts tests/library/core-foundations.test.ts`
    - Expected: FAIL on new JWT config variants and updated `ErrorCode`.

- [x] **Step 3: Implement updates in `app-error.ts`, `default-permissions.ts`, `config/types.ts`, `security/jwt.ts`, `core/index.ts`**
    - Keep cognitive complexity `<= 15` per function by splitting config validation, key resolution by `kid`, and `jwt.verify` option building into small helpers.
    - Always pin explicit `algorithms: [algorithm]` in `jwt.verify` and never allow cross-algorithm verification.

- [x] **Step 4: Run tests to verify pass**
    - Run: `npx vitest run tests/unit/security.test.ts tests/library/core-foundations.test.ts`
    - Expected: PASS.

---

### Task 2: Ops Seams, Default In-Memory Adapters & Shared In-Memory Store Layer

**Files:**

- Create: `src/core/ports/audit.port.ts`
- Create: `src/core/ports/login-attempt-limiter.port.ts`
- Create: `src/core/cache/in-memory-rbac-cache.ts`
- Create: `src/core/security/in-memory-login-attempt-limiter.ts`
- Create: `src/core/memory/in-memory-user.repository.ts` (moved from `src/testing/`)
- Create: `src/core/memory/in-memory-role.repository.ts` (moved from `src/testing/`)
- Create: `src/core/memory/in-memory-permission-snapshot.repository.ts` (moved from `src/testing/`)
- Create: `src/core/memory/in-memory-refresh-token.store.ts` (moved from `src/testing/`)
- Create: `src/core/memory/in-memory-password-reset-token.store.ts` (moved from `src/testing/`)
- Create: `src/core/memory/index.ts`
- Modify: `src/core/config/types.ts` (add `SignupPolicy = "APPROVAL_REQUIRED" | "AUTO_ACTIVE"`, `AuthPolicyConfig.signupPolicy`)
- Modify: `src/core/index.ts`
- Modify: `src/testing/index.ts` and `src/testing/fixtures.ts` (re-export from `../core/memory/index.js`, remove duplicate files in `src/testing/`)
- Test: `tests/library/core-ops-adapters.test.ts`

**Interfaces:**

- Produces:
    - `AuthAuditEventType`: `"auth.signup" | "auth.login.succeeded" | "auth.login.failed" | "auth.login.locked" | "auth.refresh.succeeded" | "auth.refresh.reuse_detected" | "auth.logout" | "auth.logout_all" | "user.password.changed" | "user.approved" | "user.rejected" | "user.profile.updated" | "user.roles.assigned" | "user.role.revoked" | "user.soft_deleted" | "role.created" | "role.updated" | "role.soft_deleted" | "password_reset.requested" | "password_reset.confirmed"`
    - `AuthAuditEvent`: `{ type: AuthAuditEventType; timestamp: Date; actorId?: string; targetId?: string; userId?: string; ip?: string | null; userAgent?: string | null; metadata?: Record<string, unknown> }`
    - `AuthAuditSink = (event: AuthAuditEvent) => void | Promise<void>`
    - `emitAuditEvent(sink: AuthAuditSink | undefined, event: Omit<AuthAuditEvent, "timestamp">, logger: AuthLogger): Promise<void>` (catches sync throws and async rejections, logs via `logger.error`, never throws)
    - `LoginAttemptCheckResult = { allowed: true } | { allowed: false; retryAfterSeconds?: number }`
    - `LoginAttemptLimiter`: `{ check(key: string): Promise<LoginAttemptCheckResult>; recordFailure(key: string): Promise<void>; reset(key: string): Promise<void> }`
    - `createInMemoryLoginAttemptLimiter(options?: { maxAttempts?: number; windowMs?: number; lockDurationMs?: number; now?: () => number }): LoginAttemptLimiter & { clear(): void }`
    - `createInMemoryRbacCache(options?: { ttlMs?: number; maxRoleEntries?: number; now?: () => number }): RbacCacheAdapter & { clear(): void }`
    - `createInMemoryRepositories(...)` exported from `src/core/memory/index.ts` and re-exported by `src/testing/index.ts`

- [x] **Step 1: Write failing tests in `tests/library/core-ops-adapters.test.ts`**
    - Test `emitAuditEvent` isolates sync throw and async rejection, invokes `logger.error`, attaches `timestamp`.
    - Test `createInMemoryRbacCache`: distinguishes `undefined` (cache miss) vs `null` (cached null snapshot), expires after `ttlMs`, invalidates snapshot/roles selectively and globally, enforces `maxRoleEntries` cap.
    - Test `createInMemoryLoginAttemptLimiter`: allows up to `maxAttempts - 1` failures, blocks with `retryAfterSeconds > 0` once threshold hit, resets on `reset(key)`, unlocks after `lockDurationMs`.
    - Test `InMemoryUserRepository.approve` / `reject` atomic status guard (returns `null` when status does not satisfy expected transition).

- [x] **Step 2: Run test to verify failure**
    - Run: `npx vitest run tests/library/core-ops-adapters.test.ts`
    - Expected: FAIL.

- [x] **Step 3: Implement ports, default adapters, and shared memory stores**
    - Move the 5 in-memory store files from `src/testing/` into `src/core/memory/` and re-export them from `src/testing/index.ts` and `src/testing/fixtures.ts` so `createQuickstartAuthKit` never depends on `./testing`.
    - Update `InMemoryUserRepository.approve` to require `status !== "ACTIVE"` (or optional `expectedStatuses`) and `reject` to require `status === "PENDING"` atomically.

- [x] **Step 4: Run tests to verify pass**
    - Run: `npx vitest run tests/library/core-ops-adapters.test.ts tests/library/testing-harness.test.ts`
    - Expected: PASS.

---

### Task 3: Core Services & PasswordResetService Enhancements

**Files:**

- Modify: `src/core/ports/user.repository.ts` (document atomic status guards on `approve`/`reject`)
- Modify: `src/core/services/auth.service.ts`
- Modify: `src/core/services/users.service.ts`
- Modify: `src/core/services/roles.service.ts`
- Modify: `src/core/services/permissions.service.ts`
- Modify: `src/password-reset/service.ts`
- Test: `tests/library/core-services.test.ts`
- Test: `tests/library/password-reset-subpath.test.ts`

**Interfaces:**

- Consumes: Task 1 (`ErrorCode.NOT_IMPLEMENTED`, `JwtConfig`), Task 2 (`AuthAuditSink`, `emitAuditEvent`, `LoginAttemptLimiter`, `SignupPolicy`).
- Produces:
    - `AuthServiceDependencies` gains optional `signupPolicy?: SignupPolicy`, `systemRoleCodes?: Partial<SystemRoleCodesConfig>`, `roles?: Pick<RoleRepository, "findActiveByCode">`, `loginAttemptLimiter?: LoginAttemptLimiter`, `onAuditEvent?: AuthAuditSink`
    - `UsersServiceDependencies` gains optional `onAuditEvent?: AuthAuditSink`; throws `501 ErrorCode.NOT_IMPLEMENTED` when optional `users.list` / `users.updateProfile` is absent; handles atomic `approve`/`reject` race returning `409 ErrorCode.USER_INVALID_STATUS_TRANSITION`
    - `RolesServiceDependencies` gains optional `onAuditEvent?: AuthAuditSink`
    - `PermissionsServiceDependencies` accepts optional `rbac?: Pick<RbacEngine, "getLatestSnapshot">` so `getLatestSnapshot()` reads through cache when configured
    - `PasswordResetServiceDependencies` gains optional `onAuditEvent?: AuthAuditSink`

- [x] **Step 1: Write failing tests in `tests/library/core-services.test.ts` and `tests/library/password-reset-subpath.test.ts`**
    - Test `signupPolicy: "AUTO_ACTIVE"` creates `ACTIVE` user with default role (`USER`) assigned and `approvedAt` set; fails with `404 ROLE_NOT_FOUND` if default role missing.
    - Test `loginAttemptLimiter` blocks login with `429` (`AppError(429, ErrorCode.AUTH_UNAUTHORIZED, ...)` or dedicated rate-limit details `{ retryAfterSeconds }`) after threshold, records failure on bad password, resets on successful login.
    - Test `onAuditEvent` receives events for signup, login success/fail, refresh reuse, logout, approve, reject, role CRUD, password reset request/confirm; throwing listener does not break operation.
    - Test concurrent `approveOrRejectUser` race throws `409 USER_INVALID_STATUS_TRANSITION`.
    - Test missing `users.list` / `users.updateProfile` throws `501 ErrorCode.NOT_IMPLEMENTED`.
    - Test `PermissionsService.getLatestSnapshot()` uses `rbac.getLatestSnapshot()` when provided.

- [x] **Step 2: Run tests to verify failure**
    - Run: `npx vitest run tests/library/core-services.test.ts tests/library/password-reset-subpath.test.ts`
    - Expected: FAIL.

- [x] **Step 3: Implement service enhancements**
    - Keep `DUMMY_PASSWORD_HASH` timing equalization intact; call `loginAttemptLimiter.check(limiterKey)` before DB/password check and `recordFailure` / `reset` appropriately.
    - For atomic `approve`/`reject` race: if `users.approve`/`reject` returns `null`, re-check `findActiveById(targetId)`; if user still exists, throw `409 USER_INVALID_STATUS_TRANSITION`, else `404 USER_NOT_FOUND`.
    - Never include raw passwords, password hashes, or raw tokens in `AuthAuditEvent.metadata`.

- [x] **Step 4: Run tests to verify pass**
    - Run: `npx vitest run tests/library/core-services.test.ts tests/library/password-reset-subpath.test.ts`
    - Expected: PASS.

---

## Phase 2: Mongoose Pure `CoreUser` & Declarative Custom Extension Seam

### Task 4: Pure `CoreUser` Mongoose Adapter, Custom User Extension Seam, Transaction Option & Error Mapper

**Files:**

- Modify: `src/mongoose/types.ts`
- Modify: `src/mongoose/schemas.ts`
- Modify: `src/mongoose/models.ts`
- Modify: `src/mongoose/user.repository.ts`
- Modify: `src/mongoose/refresh-token.store.ts`
- Create: `src/mongoose/error-mapper.ts`
- Modify: `src/mongoose/index.ts`
- Test: `tests/library/mongoose-adapters.test.ts`

**Interfaces:**

- Consumes: `CoreUser`, `UserRepository`, `RefreshTokenStore`, `ErrorCode` from `src/core/`.
- Produces:
    - `CoreUserDoc` (no `org`/`partname`)
    - `createCoreUserSchema<TDoc extends CoreUserDoc = CoreUserDoc>(options?: CoreUserSchemaOptions<TDoc>): Schema<TDoc>` — supports `extraFields?: SchemaDefinition`, `configureSchema?: (schema: Schema<TDoc>) => void`
    - `MongooseUserRepository<TUser extends CoreUser = CoreUser, TCreateExtra = Record<never, never>, TUpdateExtra = Record<never, never>, TListFilter = Record<never, never>, TDoc extends CoreUserDoc = CoreUserDoc>` + `createMongooseUserRepository(...)` with declarative hooks:
        - `toDomainExtra?: (doc: TDoc & { _id: Types.ObjectId }) => Omit<TUser, keyof CoreUser>`
        - `toCreateDocExtra?: (input: TCreateExtra) => Record<string, unknown>`
        - `toUpdateFields?: (input: TUpdateExtra) => Record<string, unknown>`
        - `buildListFilter?: (query: BaseListUsersQuery & TListFilter, baseFilter: Record<string, unknown>) => Record<string, unknown>`
        - `searchFields?: readonly string[]` (defaults to `["userId"]`)
    - `createMongooseModels(options?: MongooseAdapterOptions)` and `createMongooseRepositories(options?: MongooseAdapterOptions)` use pure `CoreUser` by default, with optional `userExtension` for custom fields
    - `MongooseRefreshTokenStoreOptions`: `{ useTransaction?: boolean }` (default `false` for standalone compatibility; when `true`, runs revoke + create inside `model.db.startSession()` + `withTransaction`)
    - `createMongooseErrorMapper(): ErrorMapper` (maps Mongo `11000` duplicate key -> `409 CONFLICT`, `CastError` -> `400 INVALID_ID`, `ValidationError` -> `400 VALIDATION_ERROR`)
    - Atomic `approve` (`{ _id, deletedAt: null, status: { $ne: "ACTIVE" } }`) and `reject` (`{ _id, deletedAt: null, status: "PENDING" }`)

- [x] **Step 1: Write failing tests in `tests/library/mongoose-adapters.test.ts`**
    - Test default `createMongooseRepositories` works with pure `CoreUser` (no `org`/`partname` required).
    - Test custom extension seam (`extraFields` + `toDomainExtra` + `toCreateDocExtra` + `toUpdateFields` + `buildListFilter` + `searchFields`) with custom fields (e.g., `department`, `employeeNo`).
    - Test atomic `approve`/`reject` on Mongoose returns `null` when user status already transitioned.
    - Test `createMongooseErrorMapper()` maps Mongo duplicate key, `CastError`, and `ValidationError`.
    - Test `MongooseRefreshTokenStore` default CAS rotation and replay detection still pass.

- [x] **Step 2: Run test to verify failure**
    - Run: `npx vitest run tests/library/mongoose-adapters.test.ts`
    - Expected: FAIL.

- [x] **Step 3: Implement Mongoose refactoring and error mapper**
    - Keep `src/mongoose/error-mapper.ts` compatible with `ErrorMapper` type exported from `src/express/error-handler.ts` (or define `ErrorMapper` / `NormalizedErrorResponse` type in `src/core/errors/` so neither `mongoose` nor `express` depends on the other).
    - Verify `mongoose` stays strictly isolated to `src/mongoose/**` and `src/password-reset/mongoose.ts`.

- [x] **Step 4: Run tests to verify pass**
    - Run: `npx vitest run tests/library/mongoose-adapters.test.ts`
    - Expected: PASS.

---

## Phase 3: Express Unified Mount, `password-reset` Seam Alignment & Quickstart Factory

### Task 5: Unify `password-reset` Express Seam, Decouple `error-handler.ts` & Clean `AuthKitRepositories`

**Files:**

- Modify: `src/core/errors/app-error.ts` (add `NormalizedErrorResponse` and `ErrorMapper` pure types)
- Modify: `src/express/error-handler.ts` (accept `{ logger?, errorMappers? }` or `AuthLogger` overload; remove hardcoded Mongo/Mongoose checks from default `express` handler; keep clean HTTP/JWT/Zod/AppError mapping)
- Modify: `src/express/routes/auth.routes.ts` (add optional `rateLimiters?: { signup?: RequestHandler; login?: RequestHandler; refresh?: RequestHandler }`)
- Modify: `src/password-reset/express.ts` (use shared `ResponseSerializer`, `validateRequest`, `getRequestId`, optional `rateLimiters?: { request?: RequestHandler; confirm?: RequestHandler }`, and automatic cookie clear option via `refreshToken?: RefreshTokenConfig`)
- Modify: `src/password-reset/index.ts`
- Test: `tests/library/password-reset-subpath.test.ts`

**Interfaces:**

- Consumes: `ResponseSerializer`, `sendSerializedSuccess`, `validateRequest`, `clearRefreshTokenCookie` from `src/express/`.
- Produces:
    - `ErrorMapper = (err: unknown) => NormalizedErrorResponse | null`
    - `createErrorHandler(options?: AuthLogger | { logger?: AuthLogger; errorMappers?: readonly ErrorMapper[] }): ErrorRequestHandler`
    - `PasswordResetRouterDependencies` aligned to `serializer?: ResponseSerializer`, `refreshToken?: RefreshTokenConfig`, `onConfirmSuccess?: (res: Response) => void`, `rateLimiters?: { request?: RequestHandler; confirm?: RequestHandler }`

- [x] **Step 1: Write failing tests in `tests/library/password-reset-subpath.test.ts`**
    - Verify `createPasswordResetRouter` respects WeakMap `requestIdMiddleware`, custom `ResponseSerializer`, `rateLimiters`, and automatically clears refresh cookie on `/confirm` when `refreshToken` cookie config is provided.
    - Verify `createErrorHandler({ logger, errorMappers: [createMongooseErrorMapper()] })` maps Mongo errors via injected mapper while default `createErrorHandler()` stays DB-agnostic.

- [x] **Step 2: Run test to verify failure**
    - Run: `npx vitest run tests/library/password-reset-subpath.test.ts`
    - Expected: FAIL.

- [x] **Step 3: Implement Seam alignment in `error-handler.ts`, `auth.routes.ts`, and `password-reset/express.ts`**
    - Ensure `src/password-reset/express.ts` never imports `mongoose`.

- [x] **Step 4: Run tests to verify pass**
    - Run: `npx vitest run tests/library/password-reset-subpath.test.ts`
    - Expected: PASS.

---

### Task 6: Unified `authKit.createRouter()`, `createQuickstartAuthKit()` & Top-Level Exports

**Files:**

- Modify: `src/express/auth-kit.ts`
- Create: `src/express/quickstart.ts`
- Modify: `src/express/index.ts`
- Modify: `src/index.ts`
- Test: `tests/library/express-auth-kit.test.ts`

**Interfaces:**

- Consumes: Task 1-5 (`JwtConfig`, `AuthAuditSink`, `LoginAttemptLimiter`, `createInMemoryRepositories`, `bootstrapAuth` or core memory seed logic, `PasswordResetService`, `createPasswordResetRouter`).
- Produces:
    - `AuthKitRepositories`: canonical `{ users, roles, permissionSnapshots, refreshTokenStore }` (no duplicate `refreshTokens` alias)
    - `AuthKitConfig`: adds optional `onAuditEvent?: AuthAuditSink`, `loginAttemptLimiter?: LoginAttemptLimiter`, `passwordReset?: { config: PasswordResetConfig<TUser>; tokenStore: PasswordResetTokenStore; mailProvider: MailProvider }`
    - `AuthKit`:
        - `services.passwordReset?: PasswordResetService<TUser>`
        - `createRouter(options?: AuthKitRouterOptions<...>): Router` — mounts `/auth/password-reset` (when configured), `/auth`, `/users` (`self` -> `profileCrud` -> `adminActions` guaranteed order), `/roles`, `/permissions` under one Express `Router`
        - `routers`: retains all 6 granular router factories + optional `createPasswordResetRouter`
    - `createQuickstartAuthKit<TUser, TPermission, TCreateExtra, TUpdateExtra, TListFilter>(options?: QuickstartAuthKitOptions<...>): Promise<QuickstartAuthKit<...>>`
        - Returns standard `AuthKit` (plus `repositories` and `bootstrapResult` handle for inspection/tests)
        - Uses `generateRandomToken(32)` for ephemeral HS256 secret when `jwt` is omitted (never hardcoded secret!)
        - Automatically runs in-memory bootstrap for `DEFAULT_AUTH_PERMISSIONS` (plus any custom `permissions`), default `SUPER_ADMIN`/`USER` roles (plus custom `roles`), and optional `seedUsers`
        - Defaults `policy.signupPolicy` to `"APPROVAL_REQUIRED"` (overrideable with `"AUTO_ACTIVE"` in 1 line)

- [x] **Step 1: Write failing tests in `tests/library/express-auth-kit.test.ts`**
    - Test 10-line quickstart app: `await createQuickstartAuthKit({ seedUsers: [...] })` + `app.use("/api/v1", kit.createRouter())` supports login, `/users/me` (not shadowed by `/:id`), `/users`, `/roles`, `/permissions`.
    - Test `createQuickstartAuthKit({ policy: { signupPolicy: "AUTO_ACTIVE" } })` lets newly signed-up user log in immediately.
    - Test `createAuthKit({ passwordReset: ... })` mounts `/auth/password-reset/request` and `/confirm` inside `kit.createRouter()` and clears refresh cookie on confirm.
    - Test `rateLimiters` middleware slot is invoked on `/auth/login`.
    - Test same Express route wiring works identically with `createQuickstartAuthKit` and `createAuthKit` (Progressive Adoption proof).

- [x] **Step 2: Run test to verify failure**
    - Run: `npx vitest run tests/library/express-auth-kit.test.ts`
    - Expected: FAIL.

- [x] **Step 3: Implement `auth-kit.ts`, `quickstart.ts`, `express/index.ts`, `src/index.ts`**
    - Keep `src/express/quickstart.ts` strictly free of `mongoose`, `process.env`, `console.*`, and hardcoded secrets.

- [x] **Step 4: Run tests to verify pass**
    - Run: `npx vitest run tests/library/express-auth-kit.test.ts`
    - Expected: PASS.

---

## Phase 4: Operations CLI (`src/cli`) & `seeds/` Cleanup

### Task 7: `bootstrapAuth`, Unified `seedUsers` (`roleCodes` + `SOFT_DELETED`), `runAuthCli` & Move `seeds/`

**Files:**

- Modify: `src/cli/users.ts`
- Create: `src/cli/bootstrap.ts`
- Create: `src/cli/runner.ts`
- Modify: `src/cli/index.ts`
- Move: `seeds/users.example.json` -> `examples/reference-app/seeds/users.example.json` (update `.gitignore` if needed)
- Test: `tests/library/cli-utils.test.ts`

**Interfaces:**

- Produces:
    - `SeedUserEntry<TCreateExtra>`: `{ userId: string; password: string; roleCodes: readonly string[]; status?: UserStatus; extra?: TCreateExtra }` (canonical `roleCodes`, matching JSON seed format)
    - `SkippedSeedUser`: `{ userId: string; reason: "ALREADY_EXISTS" | "SOFT_DELETED"; status: UserStatus }` (uses `users.findByUserId` directly in `seedUsers` to eliminate N+1 re-lookup in hosts)
    - `bootstrapAuth(deps, config, options?): Promise<BootstrapAuthResult>` — runs `initPermissionSnapshot` (or `appendPermissionSnapshot` when `appendNote` is provided and snapshot exists) -> `seedRoles` -> optional `seedUsers` idempotently in guaranteed order
    - `runAuthCli(options: AuthCliRunnerOptions): Promise<AuthCliRunResult>` — parses standard CLI subcommands/flags (`permissions:init`, `permissions:append --note`, `seed:roles`, `seed:users --file --dry-run`, `bootstrap`) from injected `argv` without touching `process.env`, executes host-supplied lifecycle hooks (`connect`, `disconnect`, `createDeps`, `loadSeedUsers`), and returns structured exit code/result

- [x] **Step 1: Write failing tests in `tests/library/cli-utils.test.ts`**
    - Test `seedUsers` accepts `roleCodes` and distinguishes `ALREADY_EXISTS` vs `SOFT_DELETED` with accurate `status`.
    - Test `bootstrapAuth` initializes permissions -> roles -> users on empty DB and is idempotent on second run.
    - Test `runAuthCli` dispatches `bootstrap`, `permissions:init`, `permissions:append --note "..."`, `seed:roles`, `seed:users --dry-run` using injected `argv` and hooks, and cleanly calls `disconnect` even on error.

- [x] **Step 2: Run test to verify failure**
    - Run: `npx vitest run tests/library/cli-utils.test.ts`
    - Expected: FAIL.

- [x] **Step 3: Implement `cli/users.ts`, `cli/bootstrap.ts`, `cli/runner.ts`, `cli/index.ts` and move `seeds/`**
    - Move `seeds/users.example.json` to `examples/reference-app/seeds/users.example.json` and update `.gitignore` rule to cover `examples/reference-app/seeds/*.json` while preserving `users.example.json`.

- [x] **Step 4: Run tests to verify pass**
    - Run: `npx vitest run tests/library/cli-utils.test.ts`
    - Expected: PASS.

---

## Phase 5: Reference App Reassembly, Packaging & Documentation Sync

### Task 8: Reassemble `examples/reference-app/` Using New Dev Kit Seams

**Files:**

- Create: `examples/reference-app/src/users/reference-user.ts` (declares `ReferenceUser`, `org`/`partname` Zod schemas, and Mongoose custom-user extension using `createMongooseUserSchema` + `createMongooseUserRepository`)
- Modify: `examples/reference-app/src/app.ts` (uses `authKit.createRouter()`, integrated `passwordReset`, `createMongooseErrorMapper()`, `createInMemoryRbacCache()` opt-in or config-driven)
- Modify: `examples/reference-app/src/scripts/permissions-init.ts`, `permissions-append.ts`, `seed-roles.ts`, `seed-users.ts` (simplified via `runAuthCli` / updated `seedUsers` without N+1 workaround)
- Modify: `tests/integration/*.test.ts` (update imports/assertions for new pure `CoreUser` + `ReferenceUser` + cleaned `ErrorCode` where needed)

- [x] **Step 1: Update `examples/reference-app/` to consume the new Dev Kit seams**
    - `examples/reference-app/src/users/reference-user.ts` becomes the canonical reference example of extending `CoreUser` with `org` and `partname`.
    - `app.ts` mounts all auth/users/roles/permissions/password-reset endpoints via `app.use("/api/v1", authKit.createRouter(...))` and registers `createErrorHandler({ logger, errorMappers: [createMongooseErrorMapper()] })`.
    - `seed-users.ts` delegates directly to `seedUsersCli` without re-querying `findByUserId` per skipped user.

- [x] **Step 2: Run integration tests & reference-app build**
    - Run: `npx vitest run tests/integration/ && npm run build:reference-app`
    - Expected: PASS with 0 errors.

---

### Task 9: Packaging, Docs Sync & Full Verification Gates

**Files:**

- Modify: `scripts/docs-generate.ts` (sync updated `ErrorCode` metadata including `NOT_IMPLEMENTED`, updated subpath descriptions)
- Modify: `docs/snippets/*.ts` (add/update quickstart 10-line snippet, custom user Mongoose extension snippet, unified `createRouter()`, CLI `bootstrapAuth`/`runAuthCli`)
- Modify: `docs/guide/*.md` (`getting-started.md`, `express-integration.md`, `persistence-and-extensibility.md`, `security.md`, `cli-and-testing.md`, `password-reset.md`)
- Modify: `tests/packaging/pack-smoke.test.ts` (verify new exports `createQuickstartAuthKit`, `createMongooseUserRepository`, `createMongooseErrorMapper`, `createInMemoryRbacCache`, `createInMemoryLoginAttemptLimiter`, `bootstrapAuth`, `runAuthCli` in both ESM and CJS from packed `.tgz`)
- Modify: `AGENTS.md` (reflect updated architecture & `examples/reference-app/seeds/` path if needed)

- [x] **Step 1: Update `scripts/docs-generate.ts`, `docs/snippets/*`, `docs/guide/*`, and `tests/packaging/pack-smoke.test.ts`**
    - Run `npm run docs:sync` so guide code blocks stay in sync with typechecked snippets.

- [x] **Step 2: Run full project verification gates**
    - Run:
        ```bash
        npm run format:check
        npm run lint
        npm run typecheck
        npm run build
        npm run build:reference-app
        npm run docs:build
        npm test
        grep -rn "console\.\(log\|error\|warn\)" src/ || echo "ZERO_CONSOLE"
        grep -rn "declare global\|process\.env\|dotenv\|zod-to-openapi\|swagger-ui-express\|winston" src/ || echo "ZERO_LEAKS"
        ```
    - Expected: All commands exit 0, `ZERO_CONSOLE`, `ZERO_LEAKS`.
