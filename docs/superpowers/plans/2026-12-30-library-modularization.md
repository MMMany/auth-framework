# `auth-framework` Library Modularization Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Refactor `auth-framework` (on branch `refactor/library-modularization` branched from `main` @ `799c011`) into a dual ESM/CJS, subpath-exported TypeScript library (`core`, `mongoose`, `express`, `password-reset`, `cli`, `testing`) while preserving the existing standalone server as `examples/reference-app` with zero security or functional regressions.

**Architecture:** Extract all domain logic, RBAC evaluation, security primitives, and 5 persistence ports into a framework/DB-agnostic `src/core` layer; implement Mongoose 9 (with `Connection`/collection DI) in `src/mongoose`, Express 5 (`createAuthKit<TUser, TPermission>` + `WeakMap` request context) in `src/express`, optional password-reset/mail in `src/password-reset`, programmatic operational helpers in `src/cli`, and in-memory test harnesses in `src/testing`. Migrate the existing Express/Winston/Swagger standalone app into `examples/reference-app` consuming these subpaths, then package with `tsup` for dual ESM/CJS and validate both SemVer registry publishing and `npm pack` `.tgz` local installation.

**Tech Stack:** Node.js `>=24`, TypeScript (`strict: true`, `NodeNext`), Express 5 (`peerDependency`), Zod v4 (`peerDependency`), Mongoose 9 (optional `peerDependency`), `jsonwebtoken`, `cookie-parser`, `tsup`, Vitest, Supertest, `mongodb-memory-server`.

**Spec:** `docs/superpowers/specs/2026-12-30-library-modularization-design.md`

## Global Constraints

- Work strictly on branch `refactor/library-modularization` (created from `main` @ `799c011`); never rewrite `main`.
- Runtime floor: Node.js `>=24.0.0`; package must emit dual ESM (`.mjs` + `.d.mts`) and CJS (`.cjs` + `.d.cts`) with `"sideEffects": false`.
- All local relative TypeScript imports in `src/` must keep explicit `.js` extensions (`moduleResolution: "NodeNext"`).
- Zero direct `console.log`/`console.error`/`console.warn` calls anywhere in `src/`.
- Zero `process.env` or `dotenv` reads anywhere inside library `src/`.
- Zero `declare global` augmentation in library `src/` (no global `Express.Request` pollution) and zero global `extendZodWithOpenApi` or `openApiRegistry` side effects in library `src/`.
- Zero Mongoose/`ObjectId` types leaked into `src/core/**` or `src/express/**` or `src/cli/**` or `src/testing/**` interfaces; all port IDs are `string`.
- Password hashing must use Node built-in `node:crypto` `scrypt` + `timingSafeEqual` only (no native binary packages).
- Preserve every security invariant from `AGENTS.md` and `.agents/rules/security-review-gates.md`: no `email` column forced on `CoreUser`, no secret/passwordHash/raw token in responses or logs, refresh token replay family revocation, `tokenVersion` bump + session wipe on password change/reset/logout-all/soft-delete, `DUMMY_PASSWORD_HASH` timing equalization, password-reset anti-enumeration, `isSystem` role protection (`403`), in-use role `409`/`?force=true`, self-delete `400`, self-`SUPER_ADMIN` revoke `400`, and append-only permission snapshot immutability.
- Peer dependencies in root `package.json`: `express` (`^5.0.0`), `zod` (`^4.0.0`), `mongoose` (`^9.0.0`, optional); runtime `dependencies`: `jsonwebtoken`, `cookie-parser` only.

## Review Focus

- **Circular metadata in `redactSensitiveData` & invalid JWT config** — passing a circular object (e.g., Express error/socket) to `redactSensitiveData` must not throw `RangeError: Maximum call stack size exceeded` (replace cycle with `'[Circular]'`), and empty/short JWT secrets must throw synchronously on token sign/verify. _(Pinned in Task 1)_
- **`RbacCacheAdapter` cache hit `null` vs cache miss `undefined`** — returning `null` from `getLatestSnapshot()` means "cached absence of snapshot" and must NOT fall through to DB, whereas returning `undefined` means cache miss and MUST query `PermissionSnapshotRepository.findLatest()`; users with empty `roleIds` must skip both cache and DB. _(Pinned in Task 2)_
- **Concurrent refresh token rotation race in `InMemoryRefreshTokenStore`** — two simultaneous `rotate(oldTokenId, ...)` calls for the same `oldTokenId` must let exactly one succeed and reject the second with `AppError(401, ErrorCode.AUTH_TOKEN_REUSE_DETECTED)`, matching MongoDB's atomic conditional update. _(Pinned in Task 3)_
- **Misconfigured `PasswordResetService` & anti-enumeration hook isolation** — constructing `PasswordResetService` with `enabled: true` and neither `resolveRecipient` nor `mailFixedDomain` must fail fast with an explicit error; when `requestReset` receives a non-existent, `PENDING`, `REJECTED`, or soft-deleted `userId`, neither `resolveRecipient` nor `mailProvider.send` may be invoked. _(Pinned in Task 5)_
- **Non-default Express mount path cookie isolation & host `req.auth` coexistence** — mounting the auth router at `/custom/identity` with `cookie.path: '/custom/identity'` must emit `Path=/custom/identity` on both set and clear cookies, and a host middleware setting its own arbitrary `req.auth` property must remain completely untouched by the library's `WeakMap`-backed `getAuthContext(req)`. _(Pinned in Task 7)_

---

### Task 1: Core Foundations — Errors, Logger Port, Redaction, Config Types & Security

**Files:**

- Create: `src/core/errors/app-error.ts`
- Create: `src/core/logger/logger.ts`
- Create: `src/core/logger/redact.ts`
- Create: `src/core/config/types.ts`
- Create: `src/core/config/defaults.ts`
- Create: `src/core/security/hash.ts`
- Create: `src/core/security/password.ts`
- Create: `src/core/security/jwt.ts`
- Test: `tests/library/core-foundations.test.ts`

**Interfaces:**

- Consumes: Node built-in `node:crypto`, `jsonwebtoken`, `zod`
- Produces:
    - `AppError`, `ErrorCode` (`src/core/errors/app-error.ts`)
    - `AuthLogger`, `noopLogger` (`src/core/logger/logger.ts`)
    - `redactSensitiveData(value: unknown): unknown` (`src/core/logger/redact.ts`)
    - `JwtConfig`, `RefreshCookieConfig`, `RefreshTokenConfig`, `SystemRoleCodesConfig`, `AuthPolicyConfig<TPermission extends string>` (`src/core/config/types.ts`)
    - `DEFAULT_SYSTEM_ROLE_CODES`, `DEFAULT_USER_ID_REGEX`, `createDefaultUserIdSchema()`, `createDefaultPasswordSchema()` (`src/core/config/defaults.ts`)
    - `sha256Hex(value: string): string`, `generateRandomToken(byteLength?: number): string` (`src/core/security/hash.ts`)
    - `hashPassword(password: string): Promise<string>`, `verifyPassword(password: string, storedHash: string): Promise<boolean>`, `DUMMY_PASSWORD_HASH: string` (`src/core/security/password.ts`)
    - `AccessTokenPayload`, `VerifiedAccessToken`, `signAccessToken(payload: AccessTokenPayload, config: JwtConfig): string`, `verifyAccessToken(token: string, config: JwtConfig): VerifiedAccessToken` (`src/core/security/jwt.ts`)

- [ ] **Step 1: Write the failing test in `tests/library/core-foundations.test.ts`**

```ts
import { describe, expect, it } from "vitest";
import { AppError, ErrorCode } from "../../src/core/errors/app-error.js";
import { noopLogger } from "../../src/core/logger/logger.js";
import { redactSensitiveData } from "../../src/core/logger/redact.js";
import { signAccessToken, verifyAccessToken } from "../../src/core/security/jwt.js";
import { hashPassword, verifyPassword } from "../../src/core/security/password.js";

describe("core foundations", () => {
    it("signs and verifies access token with narrow JwtConfig (no AppEnv)", () => {
        const config = { accessSecret: "x".repeat(32), accessExpiresIn: "15m" };
        const token = signAccessToken({ sub: "u1", userId: "alice", tv: 2 }, config);
        const verified = verifyAccessToken(token, config);
        expect(verified).toMatchObject({ sub: "u1", userId: "alice", tv: 2 });
    });

    it("rejects blank JwtConfig.accessSecret synchronously", () => {
        expect(() =>
            signAccessToken({ sub: "u1", userId: "alice", tv: 0 }, { accessSecret: "   ", accessExpiresIn: "15m" }),
        ).toThrow(AppError);
    });

    it("handles circular references and redacts sensitive keys in redactSensitiveData", () => {
        const circular: Record<string, unknown> = { password: "secret", nested: { refreshToken: "rt" } };
        circular.self = circular;
        const redacted = redactSensitiveData(circular) as Record<string, unknown>;
        expect(redacted.password).toBe("[REDACTED]");
        expect((redacted.nested as Record<string, unknown>).refreshToken).toBe("[REDACTED]");
        expect(redacted.self).toBe("[Circular]");
    });

    it("hashes and verifies passwords with scrypt and supports noopLogger.child()", async () => {
        const hash = await hashPassword("Abcd1234!");
        expect(await verifyPassword("Abcd1234!", hash)).toBe(true);
        expect(await verifyPassword("Wrong1234!", hash)).toBe(false);
        expect(() => noopLogger.child("auth").info("ok")).not.toThrow();
    });
});
```

- [ ] **Step 2: Run test to verify it fails**

Run: `npx vitest run tests/library/core-foundations.test.ts`
Expected: FAIL with module-not-found errors for `../../src/core/...`

- [ ] **Step 3: Implement Core foundation modules**

- Copy/adapt `ErrorCode` & `AppError` into `src/core/errors/app-error.ts` preserving all existing error codes verbatim.
- Implement `AuthLogger` interface (`debug`, `info`, `warn`, `error`, `child`) and frozen `noopLogger` in `src/core/logger/logger.ts` (zero `winston` import).
- Port `redactSensitiveData` to `src/core/logger/redact.ts`, adding a `WeakSet<object>` cycle guard that returns `'[Circular]'` on repeated references while preserving all sensitive key masking rules.
- Implement `src/core/config/types.ts` and `src/core/config/defaults.ts` with `JwtConfig`, `RefreshCookieConfig`, `RefreshTokenConfig`, `SystemRoleCodesConfig`, `AuthPolicyConfig<TPermission>`, `DEFAULT_SYSTEM_ROLE_CODES = { superAdmin: 'SUPER_ADMIN', defaultUser: 'USER' }`, and Zod builders for default `userId` (`/^[a-z0-9._-]{3,64}$/` trim/lowercase) and password (8..72 chars, upper/lower/digit/special).
- Port `hash.ts` and `password.ts` (exporting `DUMMY_PASSWORD_HASH`) into `src/core/security/`.
- Implement `src/core/security/jwt.ts` accepting `JwtConfig` instead of `AppEnv`, throwing `AppError(500, ErrorCode.INTERNAL_SERVER_ERROR, ...)` if `config.accessSecret.trim().length === 0`, and mapping `TokenExpiredError` → `401 AUTH_TOKEN_EXPIRED` and other JWT errors → `401 AUTH_TOKEN_INVALID`.

- [ ] **Step 4: Run test and typecheck to verify pass**

Run: `npx vitest run tests/library/core-foundations.test.ts && npm run typecheck`
Expected: PASS (4/4 tests, 0 type errors)

- [ ] **Step 5: Commit**

```bash
git add src/core/errors src/core/logger src/core/config src/core/security tests/library/core-foundations.test.ts
git commit -m "refactor(core): add framework-agnostic errors, logger port, config types, and security"
```

---

### Task 2: Core Ports, RBAC Engine (with Optional Cache) & Pure Zod Schemas

**Files:**

- Create: `src/core/ports/user.repository.ts`
- Create: `src/core/ports/role.repository.ts`
- Create: `src/core/ports/permission-snapshot.repository.ts`
- Create: `src/core/ports/refresh-token.store.ts`
- Create: `src/core/ports/rbac-cache.adapter.ts`
- Create: `src/core/rbac/default-permissions.ts`
- Create: `src/core/rbac/canonicalize.ts`
- Create: `src/core/rbac/rbac.engine.ts`
- Create: `src/core/schemas/common.schema.ts`
- Create: `src/core/schemas/auth.schema.ts`
- Create: `src/core/schemas/users.schema.ts`
- Create: `src/core/schemas/roles.schema.ts`
- Create: `src/core/schemas/permissions.schema.ts`
- Test: `tests/library/core-rbac-and-schemas.test.ts`

**Interfaces:**

- Consumes: `src/core/security/hash.ts`, `src/core/config/defaults.ts`, `zod`
- Produces:
    - `UserStatus`, `CoreUser`, `CreateCoreUserInput`, `BaseListUsersQuery`, `UserRepository<TUser, TCreateExtra, TUpdateExtra, TListFilter>`
    - `RoleRecord`, `CreateRoleRecordInput`, `UpdateRoleRecordInput`, `RoleRepository`
    - `PermissionItem`, `PermissionSnapshotRecord`, `CreatePermissionSnapshotInput`, `PermissionSnapshotRepository`
    - `RefreshTokenRecord`, `CreateRefreshTokenInput`, `RefreshTokenStore`
    - `RbacCacheAdapter`
    - `DEFAULT_AUTH_PERMISSIONS: readonly PermissionItem[]`, `DefaultAuthPermissionKey`, `AuthRoutePermissionMap<TPermission>`, `DEFAULT_AUTH_ROUTE_PERMISSIONS`
    - `canonicalizePermissionItems(items: readonly PermissionItem[]): PermissionItem[]`, `computePermissionsChecksum(items: readonly PermissionItem[]): string`
    - `AuthUserContext<TUser extends CoreUser = CoreUser, TPermission extends string = string>` (`{ user: TUser; id: string; userId: string; roleCodes: string[]; permissions: ReadonlySet<TPermission> }`)
    - `evaluateEffectivePermissions<TPermission extends string>(rolePermissionLists: readonly (readonly string[])[], latestSnapshotKeys: ReadonlySet<string>): Set<TPermission>`
    - `RbacEngine<TUser extends CoreUser, TPermission extends string>` (`resolveUserAuthContext(user: TUser): Promise<AuthUserContext<TUser, TPermission>>`, `getLatestSnapshot(): Promise<PermissionSnapshotRecord | null>`, `invalidateSnapshot(): Promise<void>`, `invalidateRoles(ids?: readonly string[]): Promise<void>`)
    - Pure Zod schemas and inferred types (zero `.openapi()` calls, zero `extendZodWithOpenApi` import): `createSignupBodySchema`, `createLoginBodySchema`, `RefreshBodySchema`, `LogoutBodySchema`, `ChangePasswordBodySchema`, `ApprovalBodySchema`, `AssignRolesBodySchema`, `BaseListUsersQuerySchema`, `CreateRoleBodySchema`, `UpdateRoleBodySchema`, `ListRolesQuerySchema`, `DeleteRoleQuerySchema`, `ListPermissionSnapshotsQuerySchema`

- [ ] **Step 1: Write the failing test in `tests/library/core-rbac-and-schemas.test.ts`**

```ts
import { describe, expect, it, vi } from "vitest";
import { RbacEngine, evaluateEffectivePermissions } from "../../src/core/rbac/rbac.engine.js";
import { DEFAULT_AUTH_PERMISSIONS } from "../../src/core/rbac/default-permissions.js";
import { createLoginBodySchema } from "../../src/core/schemas/auth.schema.js";
import type { CoreUser } from "../../src/core/ports/user.repository.js";
import type { RbacCacheAdapter } from "../../src/core/ports/rbac-cache.adapter.js";

describe("core RBAC engine and pure schemas", () => {
    const baseUser: CoreUser = {
        id: "u1",
        userId: "alice",
        passwordHash: "h",
        status: "ACTIVE",
        rejectedReason: null,
        approvedBy: null,
        approvedAt: null,
        roleIds: ["r1"],
        tokenVersion: 0,
        deletedAt: null,
        deletedBy: null,
        createdAt: new Date(),
        updatedAt: new Date(),
    };

    it("intersects active role keys with latest snapshot keys", () => {
        const out = evaluateEffectivePermissions<"users:read" | "orders:write">(
            [["users:read", "removed:key"]],
            new Set(["users:read", "orders:write"]),
        );
        expect(Array.from(out)).toEqual(["users:read"]);
    });

    it("distinguishes cached null snapshot (hit) from undefined (miss) and skips DB for empty roleIds", async () => {
        const findLatest = vi.fn().mockResolvedValue(null);
        const findActiveByIds = vi.fn().mockResolvedValue([]);
        const cache: RbacCacheAdapter = {
            getLatestSnapshot: vi.fn().mockResolvedValueOnce(null).mockResolvedValueOnce(undefined),
            setLatestSnapshot: vi.fn().mockResolvedValue(undefined),
        };

        const engine = new RbacEngine({
            permissionSnapshots: { findLatest, list: vi.fn(), create: vi.fn() },
            roles: {
                findById: vi.fn(),
                findActiveById: vi.fn(),
                findByCode: vi.fn(),
                findActiveByCode: vi.fn(),
                findActiveByIds,
                existsByCode: vi.fn(),
                list: vi.fn(),
                create: vi.fn(),
                update: vi.fn(),
                softDelete: vi.fn(),
            },
            cache,
        });

        // Empty roleIds skips both cache and DB
        const noRoleCtx = await engine.resolveUserAuthContext({ ...baseUser, roleIds: [] });
        expect(noRoleCtx.permissions.size).toBe(0);
        expect(cache.getLatestSnapshot).not.toHaveBeenCalled();

        // First call: cache returns null -> hit, findLatest NOT called
        await engine.resolveUserAuthContext(baseUser);
        expect(findLatest).not.toHaveBeenCalled();

        // Second call: cache returns undefined -> miss, findLatest called once & cached
        await engine.resolveUserAuthContext(baseUser);
        expect(findLatest).toHaveBeenCalledTimes(1);
        expect(cache.setLatestSnapshot).toHaveBeenCalledWith(null);
    });

    it("exports default auth permissions and pure Zod schemas without OpenAPI side effects", () => {
        expect(DEFAULT_AUTH_PERMISSIONS.length).toBe(10);
        const parsed = createLoginBodySchema().parse({ userId: " Alice ", password: "pw" });
        expect(parsed.userId).toBe("alice");
    });
});
```

- [ ] **Step 2: Run test to verify it fails**

Run: `npx vitest run tests/library/core-rbac-and-schemas.test.ts`
Expected: FAIL with module-not-found errors

- [ ] **Step 3: Implement ports, RBAC engine, and pure Zod schemas**

- Define the 5 port files in `src/core/ports/` strictly using `string` IDs (no `mongoose` imports).
- Implement `DEFAULT_AUTH_PERMISSIONS`, `DEFAULT_AUTH_ROUTE_PERMISSIONS`, `canonicalizePermissionItems`, `computePermissionsChecksum` in `src/core/rbac/`.
- Implement `RbacEngine<TUser, TPermission>` in `src/core/rbac/rbac.engine.ts`:
    - Short-circuit empty `user.roleIds` before hitting cache or repositories.
    - Check `cache?.getLatestSnapshot()`: only query `permissionSnapshots.findLatest()` when result is `undefined`, then persist via `cache?.setLatestSnapshot(snapshot)`.
    - Check `cache?.getRolesByIds?.(uniqueRoleIds)`: only query `roles.findActiveByIds(uniqueRoleIds)` when result is `undefined`.
    - Compute `evaluateEffectivePermissions` and return `AuthUserContext<TUser, TPermission>` carrying `user`, `id`, `userId`, `roleCodes`, and `permissions`.
- Implement pure Zod schemas in `src/core/schemas/*.ts` (deduplicating `QueryBooleanSchema`, pagination query, and Mongo/generic string ID param schemas into `common.schema.ts`; zero `@asteasolutions/zod-to-openapi` imports).

- [ ] **Step 4: Run test and typecheck**

Run: `npx vitest run tests/library/core-rbac-and-schemas.test.ts && npm run typecheck`
Expected: PASS (3/3 tests, 0 type errors)

- [ ] **Step 5: Commit**

```bash
git add src/core/ports src/core/rbac src/core/schemas tests/library/core-rbac-and-schemas.test.ts
git commit -m "refactor(core): add persistence ports, cacheable RBAC engine, and pure Zod schemas"
```

---

### Task 3: Testing Subpath — In-Memory Stores & Test Harness (`src/testing/`)

**Files:**

- Create: `src/testing/in-memory-user.repository.ts`
- Create: `src/testing/in-memory-role.repository.ts`
- Create: `src/testing/in-memory-permission-snapshot.repository.ts`
- Create: `src/testing/in-memory-refresh-token.store.ts`
- Create: `src/testing/in-memory-password-reset-token.store.ts`
- Create: `src/testing/fixtures.ts`
- Create: `src/testing/index.ts`
- Test: `tests/library/testing-harness.test.ts`

**Interfaces:**

- Consumes: `src/core/ports/*`, `src/core/errors/app-error.ts`, `src/core/security/jwt.ts`, `src/core/logger/logger.ts`, `src/password-reset/port.ts` (type-only port contracts created in Step 1 of this task)
- Produces:
    - `InMemoryUserRepository<TUser extends CoreUser = CoreUser, TCreateExtra = Record<string, never>, TUpdateExtra = Record<string, never>, TListFilter = Record<string, unknown>>`
    - `InMemoryRoleRepository`
    - `InMemoryPermissionSnapshotRepository`
    - `InMemoryRefreshTokenStore`
    - `InMemoryPasswordResetTokenStore`
    - `MockMailProvider` (`sentMessages: MailMessage[]`, `clear()`)
    - `createInMemoryRepositories<TUser>(options?)`
    - `createTestAccessToken(user: Pick<CoreUser, 'id' | 'userId' | 'tokenVersion'>, jwtConfig: JwtConfig): string`

- [ ] **Step 1: Create `src/password-reset/port.ts` type-only contracts & write failing test `tests/library/testing-harness.test.ts`**

Create `src/password-reset/port.ts` defining `PasswordResetTokenRecord`, `CreatePasswordResetTokenInput`, `PasswordResetTokenStore`, `MailMessage`, `MailProvider`, `PasswordResetEmailTemplateContext`, `PasswordResetConfig<TUser>`.

Then write `tests/library/testing-harness.test.ts`:

```ts
import { describe, expect, it } from "vitest";
import { AppError, ErrorCode } from "../../src/core/errors/app-error.js";
import {
    InMemoryRefreshTokenStore,
    InMemoryUserRepository,
    InMemoryPasswordResetTokenStore,
    MockMailProvider,
} from "../../src/testing/index.js";

describe("testing harness in-memory stores", () => {
    it("enforces atomic rotation race in InMemoryRefreshTokenStore", async () => {
        const store = new InMemoryRefreshTokenStore();
        const expiresAt = new Date(Date.now() + 60_000);
        await store.create({
            tokenId: "t1",
            userId: "u1",
            familyId: "f1",
            tokenHash: "h1",
            userAgent: null,
            ip: null,
            expiresAt,
        });

        const results = await Promise.allSettled([
            store.rotate("t1", {
                tokenId: "t2",
                userId: "u1",
                familyId: "f1",
                tokenHash: "h2",
                userAgent: null,
                ip: null,
                expiresAt,
            }),
            store.rotate("t1", {
                tokenId: "t3",
                userId: "u1",
                familyId: "f1",
                tokenHash: "h3",
                userAgent: null,
                ip: null,
                expiresAt,
            }),
        ]);

        const fulfilled = results.filter((r) => r.status === "fulfilled");
        const rejected = results.filter((r): r is PromiseRejectedResult => r.status === "rejected");
        expect(fulfilled).toHaveLength(1);
        expect(rejected).toHaveLength(1);
        expect(rejected[0].reason).toBeInstanceOf(AppError);
        expect((rejected[0].reason as AppError).code).toBe(ErrorCode.AUTH_TOKEN_REUSE_DETECTED);
    });

    it("enforces permanent userId reservation after softDelete and single-use reset token consumption", async () => {
        const users = new InMemoryUserRepository();
        const created = await users.create({ userId: "alice", passwordHash: "h", status: "ACTIVE", roleIds: [] });
        await users.softDelete(created.id, { deletedBy: "admin", deletedAt: new Date() });
        expect(await users.existsByUserId("alice")).toBe(true);
        expect(await users.findActiveById(created.id)).toBeNull();

        const resetStore = new InMemoryPasswordResetTokenStore();
        await resetStore.create({ userId: created.id, tokenHash: "th1", expiresAt: new Date(Date.now() + 60_000) });
        expect(await resetStore.consumeValidByTokenHash("th1", new Date())).not.toBeNull();
        expect(await resetStore.consumeValidByTokenHash("th1", new Date())).toBeNull();

        const mail = new MockMailProvider();
        await mail.send({ to: "alice@example.com", subject: "s", html: "<p>x</p>" });
        expect(mail.sentMessages).toHaveLength(1);
    });
});
```

- [ ] **Step 2: Run test to verify it fails**

Run: `npx vitest run tests/library/testing-harness.test.ts`
Expected: FAIL with module-not-found for `../../src/testing/index.js`

- [ ] **Step 3: Implement all 5 In-memory stores and fixtures in `src/testing/`**

- `InMemoryRefreshTokenStore.rotate`: synchronously check `existing.revokedAt !== null` before mutating (no `await` between check and mark) so concurrent `Promise.all` calls guarantee single winner and throw `AppError(401, ErrorCode.AUTH_TOKEN_REUSE_DETECTED, ...)` for losers.
- `InMemoryUserRepository`: preserve permanent `userId` uniqueness even after `softDelete`, bump `tokenVersion` atomically on `softDelete` and `updatePasswordAndIncrementTokenVersion`, support optional custom `filterMatcher` and `applyUpdate` hooks for host `TUser` extensions.
- `InMemoryRoleRepository`: enforce unique uppercase `code`, active-only queries (`deletedAt === null`), pagination.
- `InMemoryPermissionSnapshotRepository`: enforce unique `version` and `checksum`, descending version ordering.
- `InMemoryPasswordResetTokenStore`: `invalidateUnusedByUserId`, `create`, atomic single-use `consumeValidByTokenHash`.
- `MockMailProvider` + `createInMemoryRepositories` + `createTestAccessToken` exported from `src/testing/index.ts`.

- [ ] **Step 4: Run test and typecheck**

Run: `npx vitest run tests/library/testing-harness.test.ts && npm run typecheck`
Expected: PASS (2/2 tests, 0 type errors)

- [ ] **Step 5: Commit**

```bash
git add src/password-reset/port.ts src/testing tests/library/testing-harness.test.ts
git commit -m "feat(testing): add in-memory repositories, refresh/reset stores, and test fixtures"
```

---

### Task 4: Core Domain Services (`AuthService`, `UsersService`, `RolesService`, `PermissionsService`) & `src/core/index.ts`

**Files:**

- Create: `src/core/services/auth.service.ts`
- Create: `src/core/services/users.service.ts`
- Create: `src/core/services/roles.service.ts`
- Create: `src/core/services/permissions.service.ts`
- Create: `src/core/index.ts`
- Test: `tests/library/core-services.test.ts`

**Interfaces:**

- Consumes: Task 1 (`AppError`, `AuthLogger`, `JwtConfig`, `RefreshTokenConfig`, `AuthPolicyConfig`, security utils), Task 2 (ports, `RbacEngine`, schemas)
- Produces:
    - `AuthService<TUser extends CoreUser = CoreUser, TCreateExtra = Record<string, never>, TPermission extends string = string>` (`signup`, `login`, `refresh`, `logout`, `logoutAll`)
    - `UsersService<TUser extends CoreUser = CoreUser, TUpdateExtra = Record<string, never>, TListFilter = Record<string, unknown>, TPermission extends string = string>` (`getMyProfile`, `changeMyPassword`, `listUsers`, `getUserById`, `approveOrRejectUser`, `updateUserProfile`, `softDeleteUser`, `assignRoles`, `revokeRole`)
    - `RolesService` (`listRoles`, `getRoleById`, `createRole`, `updateRole`, `softDeleteRole`)
    - `PermissionsService` (`getLatestSnapshot`, `listSnapshots`)
    - `src/core/index.ts` barrel re-exporting all `./core` public APIs and types

- [ ] **Step 1: Write the failing test in `tests/library/core-services.test.ts`**

Cover all core service workflows & security guardrails purely against `InMemory*` stores (no MongoDB):

- `AuthService`: signup (`PENDING`), login fails (`401` invalid / `403 AUTH_ACCOUNT_NOT_ACTIVE` for `PENDING`/`REJECTED`), active login issues access+refresh tokens, refresh rotates token and revokes entire family on replay (`401 AUTH_TOKEN_REUSE_DETECTED`), `logout` revokes single token, `logoutAll` bumps `tokenVersion` and revokes all user refresh tokens.
- `UsersService`: `changeMyPassword` validates current password, bumps `tokenVersion`, revokes all refresh tokens; `approveOrRejectUser` assigns configurable `systemRoleCodes.defaultUser` (e.g., custom `'MEMBER'`) when `roleIds` omitted; `softDeleteUser` blocks self-delete (`400 USER_SELF_ACTION_FORBIDDEN`), bumps `tokenVersion`, revokes all refresh tokens; `revokeRole` blocks revoking configurable `systemRoleCodes.superAdmin` from self (`400 USER_SELF_ROLE_LOCKOUT`).
- `RolesService`: validates permission keys against latest snapshot (`400 PERMISSION_INVALID_KEYS`), blocks `isSystem: true` deletion even with `force: true` (`403 ROLE_SYSTEM_PROTECTED`), blocks in-use role deletion (`409 ROLE_IN_USE`) unless `force: true`, invokes `rbac.invalidateRoles()` on update/delete.
- `PermissionsService`: returns latest snapshot or throws `404 PERMISSION_SNAPSHOT_NOT_FOUND`, paginates snapshots descending.

- [ ] **Step 2: Run test to verify it fails**

Run: `npx vitest run tests/library/core-services.test.ts`
Expected: FAIL with module-not-found for `../../src/core/index.js`

- [ ] **Step 3: Implement the 4 Core services and `src/core/index.ts`**

- Implement `AuthService`, `UsersService`, `RolesService`, `PermissionsService` accepting narrow dependencies (`jwt`, `refreshToken`, `policy`, `users`, `roles`, `permissionSnapshots`, `refreshTokenStore`, `rbac`, `logger = noopLogger`).
- Return generic `TUser` (or clean core record DTOs without `passwordHash`) so Express/host serializers control wire format while guaranteeing `passwordHash` is stripped from `PublicCoreUser<TUser>` (`Omit<TUser, 'passwordHash'>`).
- Keep `DUMMY_PASSWORD_HASH` scrypt verification on non-existent/deleted login attempts.
- Call `rbac.invalidateRoles([roleId])` in `RolesService.updateRole` and `RolesService.softDeleteRole`.
- Export everything cleanly through `src/core/index.ts` (zero Mongoose/Express/OpenAPI imports).

- [ ] **Step 4: Run test and typecheck**

Run: `npx vitest run tests/library/core-services.test.ts && npm run typecheck`
Expected: PASS (all tests green, 0 type errors)

- [ ] **Step 5: Commit**

```bash
git add src/core/services src/core/index.ts tests/library/core-services.test.ts
git commit -m "feat(core): implement port-driven Auth, Users, Roles, and Permissions services"
```

---

### Task 5: Independent Password-Reset & Mail Subpath (`src/password-reset/`)

**Files:**

- Modify: `src/password-reset/port.ts` (refine if needed)
- Create: `src/password-reset/mail/console-mail.provider.ts`
- Create: `src/password-reset/mail/http-mail-api.provider.ts`
- Create: `src/password-reset/mail/default-template.ts`
- Create: `src/password-reset/schema.ts`
- Create: `src/password-reset/service.ts`
- Create: `src/password-reset/mongoose.ts`
- Create: `src/password-reset/express.ts`
- Create: `src/password-reset/index.ts`
- Test: `tests/library/password-reset-subpath.test.ts`

**Interfaces:**

- Consumes: `src/core/*`, `zod` (peer), `express` (peer), `mongoose` (optional peer for `mongoose.ts`). `src/password-reset/express.ts` validates `req.body` directly with Zod and accepts an optional `serializer` callback defaulting to the standard envelope, keeping zero dependency on `src/express`.
- Produces:
    - `PasswordResetTokenStore`, `MailProvider`, `MailMessage`, `PasswordResetConfig<TUser>`
    - `ConsoleMailProvider`, `HttpMailApiProvider`, `buildDefaultPasswordResetEmail`
    - `PasswordResetService<TUser>` (`requestReset(userId: string)`, `confirmReset(token: string, newPassword: string)`)
    - `createMongoosePasswordResetTokenStore(connection: Connection, options?: { collectionName?: string; modelName?: string })`
    - `createPasswordResetRouter<TUser>(deps)` (`POST /request`, `POST /confirm`)
    - `PasswordResetRequestBodySchema`, `createPasswordResetConfirmBodySchema(passwordSchema?)`

- [ ] **Step 1: Write the failing test in `tests/library/password-reset-subpath.test.ts`**

Test cases:

1. Constructing `PasswordResetService` with `{ enabled: true, tokenTtlMinutes: 30, resetUrlBase: 'https://app.local/reset' }` (neither `resolveRecipient` nor `mailFixedDomain`) throws synchronously.
2. When `enabled: false`, `requestReset` and `confirmReset` both throw `AppError(403, ErrorCode.FEATURE_DISABLED)`.
3. Anti-enumeration & hook isolation: calling `requestReset` for non-existent, `PENDING`, `REJECTED`, or soft-deleted user returns identical generic `200`-equivalent message and invokes neither `resolveRecipient` nor `mailProvider.send`.
4. Active user `requestReset` invalidates prior unused tokens, creates new hashed token, calls custom `resolveRecipient(user)` and custom `buildEmail(ctx)`, sends email; `confirmReset` atomically consumes token once, updates password, increments `tokenVersion`, revokes all refresh tokens, and rejects replay of the same token (`400 PASSWORD_RESET_TOKEN_INVALID`).
5. `createPasswordResetRouter` mounted on Express 5 handles `POST /request` and `POST /confirm` end-to-end with `InMemory*` stores and `MockMailProvider`.

- [ ] **Step 2: Run test to verify it fails**

Run: `npx vitest run tests/library/password-reset-subpath.test.ts`
Expected: FAIL with module-not-found for `../../src/password-reset/index.js`

- [ ] **Step 3: Implement `src/password-reset/`**

- Implement `ConsoleMailProvider` (using `AuthLogger`, zero `console.*`), `HttpMailApiProvider` (configurable `endpoint`, `apiKey`, `from`, `timeoutMs`, optional `buildPayload`/`headers` hooks), and `buildDefaultPasswordResetEmail`.
- Implement `PasswordResetService<TUser>` with fail-fast constructor validation when `config.enabled && !config.resolveRecipient && !config.mailFixedDomain`.
- Implement `createMongoosePasswordResetTokenStore(connection, options)` using `connection.models[modelName] ?? connection.model(...)` with TTL index `{ expiresAt: 1 }, { expireAfterSeconds: 0 }` and atomic `findOneAndUpdate` single-use consumption (`userId: String` — no `ObjectId` coupling!).
- Implement `createPasswordResetRouter` and export everything from `src/password-reset/index.ts`.

- [ ] **Step 4: Run test and typecheck**

Run: `npx vitest run tests/library/password-reset-subpath.test.ts && npm run typecheck`
Expected: PASS (all tests green, 0 type errors)

- [ ] **Step 5: Commit**

```bash
git add src/password-reset tests/library/password-reset-subpath.test.ts
git commit -m "feat(password-reset): extract standalone password-reset and mail subpath"
```

---

### Task 6: Mongoose 9 Adapter Subpath (`src/mongoose/`)

**Files:**

- Create: `src/mongoose/types.ts`
- Create: `src/mongoose/schemas.ts`
- Create: `src/mongoose/models.ts`
- Create: `src/mongoose/user.repository.ts`
- Create: `src/mongoose/role.repository.ts`
- Create: `src/mongoose/permission-snapshot.repository.ts`
- Create: `src/mongoose/refresh-token.store.ts`
- Create: `src/mongoose/index.ts`
- Test: `tests/library/mongoose-adapters.test.ts`

**Interfaces:**

- Consumes: `mongoose` (peer), `src/core/ports/*`, `src/core/errors/app-error.ts`
- Produces:
    - `DefaultUser` (`CoreUser & { org: string; partname: string }`), `DefaultUserCreateExtra`, `DefaultUserUpdateExtra`, `DefaultUserListFilter`
    - `MongooseAdapterOptions` (`{ connection?: Connection; collectionPrefix?: string; modelPrefix?: string; collections?: { users?: string; roles?: string; permissionSnapshots?: string; refreshTokens?: string }; modelNames?: { user?: string; role?: string; permissionSnapshot?: string; refreshToken?: string } }`)
    - `createMongooseModels(options?: MongooseAdapterOptions)`
    - `createDefaultMongooseUserRepository(userModel)`
    - `MongooseRoleRepository`, `MongoosePermissionSnapshotRepository`, `MongooseRefreshTokenStore`
    - `createMongooseRepositories(options?: MongooseAdapterOptions)` returning `{ models, users, roles, permissionSnapshots, refreshTokenStore }`

- [ ] **Step 1: Write the failing test in `tests/library/mongoose-adapters.test.ts`**

Using `mongodb-memory-server` with **two isolated `mongoose.createConnection()` instances** (and non-default `collectionPrefix: 'svc_'`):

1. Verify models register on each injected `Connection` without polluting global `mongoose.models`, and write to `svc_users`, `svc_roles`, `svc_permission_snapshots`, `svc_refresh_tokens`.
2. Verify `DefaultUserRepository` preserves permanent `userId` uniqueness after `softDelete`, bumps `tokenVersion`, validates `hasActiveUserWithRole`, supports `list` (search/org/partname/status/includeDeleted) and `updateProfile`.
3. Verify `MongooseRefreshTokenStore` enforces atomic rotation race (`Promise.all` → 1 success + 1 `AUTH_TOKEN_REUSE_DETECTED`) and family/user revocation.
4. Verify `MongooseRoleRepository` and `MongoosePermissionSnapshotRepository` enforce unique `code`, unique `version`/`checksum`, and descending snapshot listing.
5. Verify `createMongoosePasswordResetTokenStore` works on the custom `Connection` with custom collection name.

- [ ] **Step 2: Run test to verify it fails**

Run: `npx vitest run tests/library/mongoose-adapters.test.ts`
Expected: FAIL with module-not-found for `../../src/mongoose/index.js`

- [ ] **Step 3: Implement `src/mongoose/`**

- Create schema factories in `src/mongoose/schemas.ts` keeping all indexes from the original models (permanent unique `userId`, `{ org: 1, partname: 1 }`, `{ status: 1, deletedAt: 1 }`, `{ roleIds: 1, deletedAt: 1 }`, unique uppercase `role.code`, unique snapshot `version`/`checksum`, TTL index on `refresh_tokens.expiresAt`).
- In `models.ts`, resolve `connection = options?.connection ?? mongoose.connection`, apply `collectionPrefix` / `collections` / `modelPrefix` / `modelNames`, and reuse `connection.models[name]` when already registered on that connection.
- Map `_id`, `roleIds`, `approvedBy`, `deletedBy` cleanly between Mongoose `ObjectId` and port `string` (handling invalid ObjectId strings gracefully by returning `null` or `[]` instead of throwing raw `CastError`).
- Implement `MongooseRefreshTokenStore` accepting injected `Model<RefreshTokenDoc>` (reproducing the exact atomic `findOneAndUpdate` rotation race handling).

- [ ] **Step 4: Run test and typecheck**

Run: `npx vitest run tests/library/mongoose-adapters.test.ts && npm run typecheck`
Expected: PASS (all tests green, 0 type errors)

- [ ] **Step 5: Commit**

```bash
git add src/mongoose tests/library/mongoose-adapters.test.ts
git commit -m "feat(mongoose): add connection-injectable Mongoose 9 repositories and model factories"
```

---

### Task 7: Express 5 Adapter, `WeakMap` Context & `createAuthKit<TUser, TPermission>` (`src/express/`, `src/index.ts`)

**Files:**

- Create: `src/express/context.ts`
- Create: `src/express/response.ts`
- Create: `src/express/error-handler.ts`
- Create: `src/express/validate.ts`
- Create: `src/express/cookies.ts`
- Create: `src/express/middleware.ts`
- Create: `src/express/routes/auth.routes.ts`
- Create: `src/express/routes/users-self.routes.ts`
- Create: `src/express/routes/users-admin-actions.routes.ts`
- Create: `src/express/routes/users-profile-crud.routes.ts`
- Create: `src/express/routes/roles.routes.ts`
- Create: `src/express/routes/permissions.routes.ts`
- Create: `src/express/auth-kit.ts`
- Create: `src/express/index.ts`
- Create: `src/index.ts`
- Test: `tests/library/express-auth-kit.test.ts`

**Interfaces:**

- Consumes: `express` (peer), `cookie-parser`, `zod` (peer), `src/core/*`
- Produces:
    - `getAuthContext<TUser extends CoreUser = CoreUser, TPermission extends string = string>(req: Request): AuthUserContext<TUser, TPermission> | undefined`
    - `requireAuthContext<TUser, TPermission>(req: Request): AuthUserContext<TUser, TPermission>`
    - `getValidated<TBody, TQuery, TParams>(req: Request)`
    - `ResponseSerializer`, `defaultResponseSerializer`, `sendSerializedSuccess`
    - `createErrorHandler(logger?: AuthLogger): ErrorRequestHandler`, `notFoundHandler: RequestHandler`, `requestIdMiddleware: RequestHandler`
    - `validateRequest(schemas: ValidationSchemas): RequestHandler`
    - `createAuthKit<TUser extends CoreUser = CoreUser, TPermission extends string = DefaultAuthPermissionKey, TCreateExtra = Record<string, never>, TUpdateExtra = Record<string, never>, TListFilter = Record<string, unknown>>(config: AuthKitConfig<...>)`
    - `src/index.ts` re-exporting `createAuthKit`, `AppError`, `ErrorCode`, and core types

- [ ] **Step 1: Write the failing test in `tests/library/express-auth-kit.test.ts`**

Using Supertest + `createInMemoryRepositories()` (zero MongoDB required):

1. Custom `AppUser extends CoreUser` (`{ tenantId: string }`) and custom `AppPermission = DefaultAuthPermissionKey | 'orders:read'` work end-to-end with `createAuthKit<AppUser, AppPermission>`, including type-safe `middleware.requirePermission('orders:read')` and `context.getAuthContext(req)?.user.tenantId`.
2. **Non-default mount path cookie isolation**: mount `authKit.routers.createAuthRouter()` at `/custom/identity` with `cookie.path: '/custom/identity'`; verify `POST /custom/identity/login` sets `Path=/custom/identity`, `POST /custom/identity/refresh` on invalid/reused token returns `401` and clears cookie with `Path=/custom/identity` (while missing cookie returns `401 AUTH_TOKEN_MISSING` without clearing), and `POST /custom/identity/logout` clears cookie with `Path=/custom/identity`.
3. **Host `req.auth` non-collision**: mount a host middleware that sets `(req as Record<string, unknown>).auth = { hostCustom: 123 }` before `authKit.middleware.authenticate`; verify `getAuthContext(req)` returns the library `AuthUserContext` and `(req as Record<string, unknown>).auth` remains `{ hostCustom: 123 }`.
4. **Separated `/users` routers**: mount `createUserSelfRouter` + `createUserAdminActionsRouter` without `createUserProfileCrudRouter`, verify `/me`, `/me/password`, `/:id/approval`, `/:id/roles`, `DELETE /:id` work and `/me` beats `/:id`; then mount `createUserProfileCrudRouter` with custom filter/update schemas and verify `GET /`, `GET /:id`, `PATCH /:id`.
5. **Custom response serializer & error propagation**: verify `AppError` propagates to host error handler via `next(err)` and custom `ResponseSerializer` replaces the envelope format cleanly.

- [ ] **Step 2: Run test to verify it fails**

Run: `npx vitest run tests/library/express-auth-kit.test.ts`
Expected: FAIL with module-not-found for `../../src/express/index.js`

- [ ] **Step 3: Implement `src/express/` and `src/index.ts`**

- Implement `context.ts` using module-scoped `WeakMap<Request, AuthUserContext<any, any>>` and `WeakMap<Request, ValidatedRequestData>` (zero `declare global`!).
- Implement `validate.ts` without ever mutating `req.query` (Express 5 readonly getter compliance).
- Implement `cookies.ts` taking `RefreshTokenConfig` so cookie path comes from `config.cookie.path` (never hardcoded `/api/v1/auth`).
- Implement `middleware.ts` (`createAuthenticateMiddleware`, `createRequirePermission`, `createRequireAnyPermission`) reading `user` via `UserRepository.findById` (no `mongoose.isValidObjectId` in Express layer!).
- Implement all 6 route factories ensuring static routes (`/me`, `/me/password`, `/snapshots`) precede parameterized routes (`/:id`).
- Implement `createAuthKit` wiring services, middleware, context helpers, and routers with full generic propagation.
- Export `src/express/index.ts` and `src/index.ts`.

- [ ] **Step 4: Run test and typecheck**

Run: `npx vitest run tests/library/express-auth-kit.test.ts && npm run typecheck`
Expected: PASS (all tests green, 0 type errors)

- [ ] **Step 5: Commit**

```bash
git add src/express src/index.ts tests/library/express-auth-kit.test.ts
git commit -m "feat(express): add WeakMap context, separated routers, and generic createAuthKit"
```

---

### Task 8: Programmatic Operational Utilities Subpath (`src/cli/`)

**Files:**

- Create: `src/cli/permissions.ts`
- Create: `src/cli/roles.ts`
- Create: `src/cli/users.ts`
- Create: `src/cli/index.ts`
- Test: `tests/library/cli-utils.test.ts`

**Interfaces:**

- Consumes: `src/core/ports/*`, `src/core/rbac/canonicalize.ts`, `src/core/security/password.ts`, `src/core/logger/logger.ts`
- Produces:
    - `initPermissionSnapshot(deps: { permissionSnapshots: PermissionSnapshotRepository; cache?: RbacCacheAdapter }, items: readonly PermissionItem[], options?: { note?: string }): Promise<InitPermissionSnapshotResult>`
    - `appendPermissionSnapshot(deps: { permissionSnapshots: PermissionSnapshotRepository; cache?: RbacCacheAdapter }, items: readonly PermissionItem[], options: { note: string }): Promise<AppendPermissionSnapshotResult>`
    - `RolePreset`, `seedRoles(deps: { roles: RoleRepository; permissionSnapshots: PermissionSnapshotRepository; cache?: RbacCacheAdapter }, presets: readonly RolePreset[]): Promise<SeedRolesResult>`
    - `SeedUserEntry<TCreateExtra>`, `seedUsers<TUser extends CoreUser, TCreateExtra>(deps: { users: UserRepository<TUser, TCreateExtra>; roles: RoleRepository; logger?: AuthLogger }, entries: readonly SeedUserEntry<TCreateExtra>[], options?: { dryRun?: boolean }): Promise<SeedUsersResult>`

- [ ] **Step 1: Write the failing test in `tests/library/cli-utils.test.ts`**

Test against `InMemory*` stores:

1. `initPermissionSnapshot` creates v1 on empty store and is idempotent on second call (`created: false`).
2. `appendPermissionSnapshot` skips unchanged catalog (`appended: false`), appends v2 when items change (`appended: true`), and calls `cache.invalidateLatestSnapshot?.()`.
3. `seedRoles` rejects presets referencing keys absent from latest snapshot before creating any role, creates valid roles, skips existing codes.
4. `seedUsers` supports `dryRun: true` (zero writes), validates role codes exist, hashes passwords via `scrypt`, skips duplicate `userId`s, and passes custom `extra` fields through to `users.create`.

- [ ] **Step 2: Run test to verify it fails**

Run: `npx vitest run tests/library/cli-utils.test.ts`
Expected: FAIL with module-not-found for `../../src/cli/index.js`

- [ ] **Step 3: Implement `src/cli/`**

- Implement pure programmatic functions with zero `dotenv`, zero `process.env`, zero `process.exitCode`, and zero Mongoose imports.
- Export all functions and result types from `src/cli/index.ts`.

- [ ] **Step 4: Run test and typecheck**

Run: `npx vitest run tests/library/cli-utils.test.ts && npm run typecheck`
Expected: PASS (all tests green, 0 type errors)

- [ ] **Step 5: Commit**

```bash
git add src/cli tests/library/cli-utils.test.ts
git commit -m "feat(cli): add programmatic permission snapshot and role/user seeding utilities"
```

---

### Task 9: Migrate Standalone Server to `examples/reference-app/` & Verify Full Regression

**Files:**

- Create/Move to `examples/reference-app/src/`:
    - `app.ts` (assembles `createMongooseRepositories`, `createAuthKit<DefaultUser, DefaultAuthPermissionKey>`, `createPasswordResetRouter`, Winston `AppLogger`, `helmet`, Swagger/OpenAPI)
    - `server.ts`
    - `config/env.ts`, `config/database.ts`
    - `logger/winston-logger.ts` (implements `AuthLogger` using `winston` + `redactSensitiveData` from library)
    - `openapi/registry.ts`, `openapi/routes.ts` (host-owned OpenAPI 3.1 registration & Swagger UI mount)
    - `permissions/catalog.ts`, `roles/presets.ts` (host-owned catalog & presets)
    - `scripts/permissions-init.ts`, `permissions-append.ts`, `seed-roles.ts`, `seed-users.ts`, `export-openapi.ts` (thin CLI wrappers calling `src/cli` programmatic helpers)
- Remove legacy monolithic files under `src/app.ts`, `src/server.ts`, `src/config/`, `src/modules/`, `src/shared/`, `src/scripts/`
- Modify: `tests/integration/*.test.ts`, `tests/unit/*.test.ts` (point integration/reference tests to `examples/reference-app/src/` and library unit tests to `src/core/`)
- Modify: `tsconfig.typecheck.json`, `Dockerfile`, `package.json` scripts (`dev`, `start`, `permissions:*`, `seed:*`, `docs:openapi`)

**Interfaces:**

- Consumes: `src/{index,core,mongoose,express,password-reset,cli}`
- Produces: Fully working `examples/reference-app` preserving 100% of original API endpoints, HTTP status codes, envelopes, OpenAPI spec, Winston log format, and CLI behaviors.

- [ ] **Step 1: Scaffold `examples/reference-app/src/` consuming the new library modules**

- Build `examples/reference-app/src/app.ts` using `createMongooseRepositories`, `createAuthKit<DefaultUser, DefaultAuthPermissionKey>`, `createPasswordResetRouter`, `createMongoosePasswordResetTokenStore`, `ConsoleMailProvider`/`HttpMailApiProvider`, Winston `AppLogger`, `helmet`, `cookie-parser`, and host-owned `mountSwagger`.
- Build thin CLI wrappers in `examples/reference-app/src/scripts/` delegating to `src/cli/*`.

- [ ] **Step 2: Repoint existing `tests/unit/*` and `tests/integration/*` to library + `examples/reference-app` and remove legacy `src/{app,server,config,modules,shared,scripts}`**

- Keep every existing assertion in `tests/integration/*.test.ts` intact (zero weakening of security or API contract assertions).
- Update `tsconfig.typecheck.json` to include `src/**/*.ts`, `examples/reference-app/src/**/*.ts`, `tests/**/*.ts`, `vitest.config.ts`.

- [ ] **Step 3: Run full test suite & typecheck**

Run: `npm run typecheck && npm test`
Expected: PASS — all existing unit/integration/E2E tests + all new `tests/library/*` tests green with 0 errors.

- [ ] **Step 4: Verify static cleanliness invariants**

Run: `grep -rn "console\.\(log\|error\|warn\)" src/ || echo "ZERO_CONSOLE"` and `grep -rn "declare global\|process\.env\|dotenv\|zod-to-openapi\|swagger-ui-express\|winston" src/ || echo "ZERO_LEAKS"`
Expected: `ZERO_CONSOLE` and `ZERO_LEAKS`

- [ ] **Step 5: Commit**

```bash
git add -A
git commit -m "refactor(reference-app): migrate standalone server onto library subpaths and remove legacy monolith"
```

---

### Task 10: Dual ESM/CJS Build (`tsup`), Packaging Metadata & `.tgz` Smoke Tests

**Files:**

- Create: `tsup.config.ts`
- Modify: `package.json` (`exports`, `main`, `types`, `files`, `sideEffects`, `peerDependencies`, `peerDependenciesMeta`, `dependencies`, `devDependencies`, `scripts`)
- Modify: `tsconfig.json` (`include: ["src/**/*.ts"]`, `declaration: true`)
- Create: `tests/packaging/pack-smoke.test.ts`
- Modify: `AGENTS.md` (update directory structure, subpath architecture, and verification commands)

**Interfaces:**

- Consumes: All 7 entrypoints in `src/`
- Produces:
    - `dist/{index,core/index,mongoose/index,express/index,password-reset/index,cli/index,testing/index}.{mjs,cjs,d.mts,d.cts}`
    - Publishable package tarball via `npm pack` verifiable in clean ESM & CJS host apps

- [ ] **Step 1: Write the failing packaging smoke test `tests/packaging/pack-smoke.test.ts`**

Test performs:

1. Verifies `package.json` metadata: `peerDependencies` contains `express`, `zod`, `mongoose` (with `peerDependenciesMeta.mongoose.optional === true`); `dependencies` does NOT contain `winston`, `helmet`, `dotenv`, `swagger-ui-express`, `@asteasolutions/zod-to-openapi`, `express`, `mongoose`, `zod`; `sideEffects === false`; all 7 `exports` entries exist on disk under `dist/`.
2. Runs `npm pack --pack-destination <tmpDir>` to build the actual `.tgz` artifact (same artifact used for both private registry `npm publish` and offline/local `.tgz` unpacking).
3. Unpacks/resolves the `.tgz` into a temp directory and runs two child Node `>=24` verification scripts:
    - **ESM check** (`node --input-type=module`): dynamically imports all 7 subpaths (`.`, `/core`, `/mongoose`, `/express`, `/password-reset`, `/cli`, `/testing`) and asserts key exports (`createAuthKit`, `RbacEngine`, `createMongooseRepositories`, `PasswordResetService`, `initPermissionSnapshot`, `InMemoryUserRepository`) are functions/defined.
    - **CJS check** (`node -e`): `require()`s all 7 subpaths and asserts the exact same exports exist.

- [ ] **Step 2: Configure `tsup.config.ts` and `package.json` and run `npm run build`**

- Install `tsup` as a `devDependency` (`npm install -D tsup`) and create `tsup.config.ts` with `entry` for all 7 subpaths, `format: ['esm', 'cjs']`, `dts: true`, `clean: true`, `sourcemap: true`, `splitting: false`, and `external: ['express', 'mongoose', 'zod', 'jsonwebtoken', 'cookie-parser']`.
- Configure `package.json` conditional `exports`:
    ```json
    ".": {
      "import": { "types": "./dist/index.d.mts", "default": "./dist/index.mjs" },
      "require": { "types": "./dist/index.d.cts", "default": "./dist/index.cjs" }
    }
    ```
    (and identically for `./core`, `./mongoose`, `./express`, `./password-reset`, `./cli`, `./testing`).
- Move `winston`, `helmet`, `dotenv`, `swagger-ui-express`, `@asteasolutions/zod-to-openapi` out of `dependencies` into `devDependencies` (used by `examples/reference-app` and tests), keeping only `jsonwebtoken` and `cookie-parser` in `dependencies` and `express`/`zod`/`mongoose` in `peerDependencies`.
- Run: `npm run build`
- Expected: `dist/` contains `.mjs`, `.cjs`, `.d.mts`, `.d.cts` for all 7 subpaths with 0 build errors.

- [ ] **Step 3: Run packaging smoke test & full verification suite**

Run: `npm run typecheck && npm run build && npm test`
Expected: PASS — every unit, library, reference-app integration/E2E, and packaging ESM/CJS `.tgz` smoke test passes.

- [ ] **Step 4: Update `AGENTS.md` to reflect library + `examples/reference-app` architecture**

Update directory layout, invariants (including zero `process.env`/global `Express.Request`/OpenAPI in `src/`), and verification commands (`npm run typecheck && npm run build && npm test`).

- [ ] **Step 5: Commit**

```bash
git add tsup.config.ts package.json tsconfig.json tests/packaging/pack-smoke.test.ts AGENTS.md
git commit -m "build(packaging): configure dual ESM/CJS exports, peerDependencies, and npm pack smoke tests"
```
