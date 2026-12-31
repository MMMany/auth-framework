# 영속성 & 확장 (Mongoose DI / 커스텀 User / Ops / Redis)

라이브러리 코어는 5개의 영속성 포트(`UserRepository`, `RoleRepository`, `PermissionSnapshotRepository`, `RefreshTokenStore`, `PasswordResetTokenStore`)에만 의존합니다.

## 1. 순수 `CoreUser` Mongoose 9 어댑터 (`Connection` & 컬렉션 DI)

`auth-framework/mongoose`는 전역 `mongoose.model()` 싱글톤에 강결합하지 않고, 호스트가 생성한 `mongoose.Connection`과 컬렉션·모델명 프리픽스를 주입받습니다.

- 기본 사용자 스키마(`createCoreUserSchema`)는 순수 `CoreUser` 필드만 포함하며, 특정 도메인 필드나 `email`을 강제하지 않습니다.
- `createMongooseRepositories({ connection, collectionPrefix, modelPrefix, collections, modelNames, userExtension, refreshTokenStoreOptions })`
- `createMongooseErrorMapper()`: Express `createErrorHandler({ logger, errorMappers: [createMongooseErrorMapper()] })`에 주입해 MongoDB 중복 키(`11000`), `CastError`, `ValidationError`를 표준 `NormalizedErrorResponse`로 매핑합니다.
- `refreshTokenStoreOptions: { useTransaction?: boolean }`: 기본값은 `false`(단독 MongoDB 호환 CAS 회전)이며, Replica Set / Sharded Cluster 환경에서는 `true`로 설정해 `rotate()`의 폐기+생성을 단일 MongoDB 트랜잭션으로 실행할 수 있습니다.
- `approve` / `reject`는 상태 조건 필터(`status: { $ne: "ACTIVE" }` / `status: "PENDING"`)를 원자적으로 적용해 동시 승인·거절 경합 시 `409 USER_INVALID_STATUS_TRANSITION`을 보장합니다.
- 동일 커넥션 재호출 시 `connection.models[name]`을 재사용하며, 잘못된 ObjectId 문자열 조회 시 raw `CastError` 대신 `null` / `false` / `[]`로 안전하게 처리합니다.

## 2. 선언적 커스텀 사용자 확장 (`MongooseUserExtension`) & 커스텀 `UserRepository`

사내 서비스마다 사용자 필드(`tenantId`, `employeeNo`, `org`, `partname` 등)가 다른 경우, Mongoose 저장소 전체를 다시 작성할 필요 없이 `createMongooseRepositories({ userExtension })`(또는 `createMongooseUserRepository`)로 스키마·매핑·필터·검색 필드를 선언적으로 확장할 수 있습니다.

<!-- snippet:docs/snippets/custom-user-and-cache.ts#custom-user tabs=ts,esm,cjs -->

::: code-group

```ts [TS]
export interface TenantUser extends CoreUser {
    tenantId: string;
    employeeNo: string;
}

export interface TenantUserDoc extends CoreUserDoc {
    tenantId: string;
    employeeNo: string;
}

export interface TenantUserCreateExtra {
    tenantId: string;
    employeeNo: string;
}

export interface TenantUserUpdateExtra {
    tenantId?: string;
    employeeNo?: string;
}

export interface TenantUserListFilter {
    tenantId?: string;
}

export function createTenantRepositories(connection: Connection) {
    return createMongooseRepositories<
        TenantUser,
        TenantUserCreateExtra,
        TenantUserUpdateExtra,
        TenantUserListFilter,
        TenantUserDoc
    >({
        connection,
        collectionPrefix: "svc_",
        userExtension: {
            extraFields: {
                tenantId: { type: String, required: true, trim: true, maxlength: 64 },
                employeeNo: { type: String, required: true, trim: true, maxlength: 32 },
            },
            configureSchema: (schema) => {
                schema.index({ tenantId: 1, employeeNo: 1 });
            },
            toDomainExtra: (doc) => ({
                tenantId: doc.tenantId,
                employeeNo: doc.employeeNo,
            }),
            toCreateDocExtra: (input) => ({
                tenantId: input.tenantId,
                employeeNo: input.employeeNo,
            }),
            toUpdateFields: (input) => ({
                ...(input.tenantId !== undefined ? { tenantId: input.tenantId } : {}),
                ...(input.employeeNo !== undefined ? { employeeNo: input.employeeNo } : {}),
            }),
            buildListFilter: (query, baseFilter) => ({
                ...baseFilter,
                ...(query.tenantId ? { tenantId: query.tenantId } : {}),
            }),
            searchFields: ["userId", "tenantId", "employeeNo"],
        },
    });
}
```

```js [JS (ESModule)]
export function createTenantRepositories(connection) {
    return createMongooseRepositories({
        connection,
        collectionPrefix: "svc_",
        userExtension: {
            extraFields: {
                tenantId: { type: String, required: true, trim: true, maxlength: 64 },
                employeeNo: { type: String, required: true, trim: true, maxlength: 32 },
            },
            configureSchema: (schema) => {
                schema.index({ tenantId: 1, employeeNo: 1 });
            },
            toDomainExtra: (doc) => ({
                tenantId: doc.tenantId,
                employeeNo: doc.employeeNo,
            }),
            toCreateDocExtra: (input) => ({
                tenantId: input.tenantId,
                employeeNo: input.employeeNo,
            }),
            toUpdateFields: (input) => ({
                ...(input.tenantId !== undefined ? { tenantId: input.tenantId } : {}),
                ...(input.employeeNo !== undefined ? { employeeNo: input.employeeNo } : {}),
            }),
            buildListFilter: (query, baseFilter) => ({
                ...baseFilter,
                ...(query.tenantId ? { tenantId: query.tenantId } : {}),
            }),
            searchFields: ["userId", "tenantId", "employeeNo"],
        },
    });
}
```

```js [JS (CommonJS)]
function createTenantRepositories(connection) {
    return createMongooseRepositories({
        connection,
        collectionPrefix: "svc_",
        userExtension: {
            extraFields: {
                tenantId: { type: String, required: true, trim: true, maxlength: 64 },
                employeeNo: { type: String, required: true, trim: true, maxlength: 32 },
            },
            configureSchema: (schema) => {
                schema.index({ tenantId: 1, employeeNo: 1 });
            },
            toDomainExtra: (doc) => ({
                tenantId: doc.tenantId,
                employeeNo: doc.employeeNo,
            }),
            toCreateDocExtra: (input) => ({
                tenantId: input.tenantId,
                employeeNo: input.employeeNo,
            }),
            toUpdateFields: (input) => ({
                ...(input.tenantId !== undefined ? { tenantId: input.tenantId } : {}),
                ...(input.employeeNo !== undefined ? { employeeNo: input.employeeNo } : {}),
            }),
            buildListFilter: (query, baseFilter) => ({
                ...baseFilter,
                ...(query.tenantId ? { tenantId: query.tenantId } : {}),
            }),
            searchFields: ["userId", "tenantId", "employeeNo"],
        },
    });
}

module.exports = { createTenantRepositories };
```

:::

<!-- /snippet -->

Mongoose 외 타 DB를 위해 `UserRepository<TUser, TCreateExtra, TUpdateExtra, TListFilter>`를 직접 구현할 때는 아래 계약을 지켜야 합니다.

1. **`userId` 영구 점유**: `softDelete` 이후에도 `findByUserId` / `existsByUserId`가 삭제 계정을 인식해 동일 `userId` 재가입을 차단합니다.
2. **원자적 상태 전이 & `tokenVersion` 증가**: `approve` / `reject`는 예상 상태일 때만 전이(불일치 시 `null` 반환)하고, `softDelete()`와 `updatePasswordAndIncrementTokenVersion()`은 단일 원자 연산으로 `tokenVersion + 1`을 수행합니다.
3. **선택 메소드 미구현 처리**: 호스트가 `list` 또는 `updateProfile`을 구현하지 않은 경우 `UsersService`는 자동으로 `501 ErrorCode.NOT_IMPLEMENTED`를 반환합니다.

## 3. 내장 Ops 어댑터 (`RbacCache`, `LoginAttemptLimiter`, `onAuditEvent`, `signupPolicy`)

기본 RBAC 평가는 권한 회수 즉시성을 보장하기 위해 매 요청 DB를 실시간 조회합니다. 고트래픽 환경이나 운영 보안 요건에 따라 코어가 제공하는 내장 어댑터와 훅을 선택적으로 연결할 수 있습니다.

- **`createInMemoryRbacCache({ ttlMs, maxRoleEntries })`**: `RbacCacheAdapter` 기본 구현체. `getLatestSnapshot()`에서 `null`은 "스냅샷 없음 캐시 히트", `undefined`는 "캐시 미스"로 엄격히 구분되며, `PermissionsService.getLatestSnapshot()`도 캐시를 자동 활용합니다. 역할 변경·스냅샷 추가 시 `invalidate*`가 자동 호출됩니다.
- **`createInMemoryLoginAttemptLimiter({ maxAttempts, windowMs, lockDurationMs })`**: 계정별 반복 로그인 실패를 제한하고 임계치 초과 시 `429 AUTH_UNAUTHORIZED`(`details.retryAfterSeconds`)를 반환합니다. 다중 인스턴스 환경에서는 동일 `LoginAttemptLimiter` 포트를 Redis 구현체로 교체할 수 있습니다.
- **`onAuditEvent`**: 로그인·토큰 재사용 탐지·승인/거절·역할 변경·비밀번호 초기화 등 20종의 `AuthAuditEvent`를 수신합니다. 동기 예외·비동기 거절이 발생해도 `emitAuditEvent`가 내부 로거로 기록하고 삼켜 원 요청을 실패시키지 않습니다.
- **`policy.signupPolicy`**: 기본값 `"APPROVAL_REQUIRED"`(`PENDING` 생성 후 관리자 승인) 또는 `"AUTO_ACTIVE"`(가입 즉시 `ACTIVE` + 기본 `USER` 역할 자동 부여)를 선택합니다.

<!-- snippet:docs/snippets/custom-user-and-cache.ts#rbac-cache tabs=ts,esm,cjs -->

::: code-group

```ts [TS]
export function createProductionAuthKitWithOps(
    connection: Connection,
    jwtSecret: string,
    logger: AuthLogger,
    publishAudit: (event: AuthAuditEvent) => Promise<void>,
) {
    const repositories = createTenantRepositories(connection);
    const cache = createInMemoryRbacCache({ ttlMs: 30_000, maxRoleEntries: 500 });
    const loginAttemptLimiter = createInMemoryLoginAttemptLimiter({
        maxAttempts: 5,
        windowMs: 15 * 60_000,
        lockDurationMs: 15 * 60_000,
    });

    return createAuthKit<
        TenantUser,
        DefaultAuthPermissionKey,
        TenantUserCreateExtra,
        TenantUserUpdateExtra,
        TenantUserListFilter
    >({
        jwt: { algorithm: "HS256", accessSecret: jwtSecret, accessExpiresIn: "15m" },
        refreshToken: { ttlDays: 14, transport: "body" },
        repositories,
        cache,
        loginAttemptLimiter,
        policy: {
            // 기본값 "APPROVAL_REQUIRED" 대신 즉시 활성화가 필요한 경우 "AUTO_ACTIVE" 선택
            signupPolicy: "APPROVAL_REQUIRED",
        },
        onAuditEvent: async (event) => {
            // 예외가 발생해도 인증/관리 요청을 실패시키지 않음 (best-effort 격리)
            await publishAudit(event);
        },
        logger,
    });
}
```

```js [JS (ESModule)]
export function createProductionAuthKitWithOps(connection, jwtSecret, logger, publishAudit) {
    const repositories = createTenantRepositories(connection);
    const cache = createInMemoryRbacCache({ ttlMs: 30_000, maxRoleEntries: 500 });
    const loginAttemptLimiter = createInMemoryLoginAttemptLimiter({
        maxAttempts: 5,
        windowMs: 15 * 60_000,
        lockDurationMs: 15 * 60_000,
    });
    return createAuthKit({
        jwt: { algorithm: "HS256", accessSecret: jwtSecret, accessExpiresIn: "15m" },
        refreshToken: { ttlDays: 14, transport: "body" },
        repositories,
        cache,
        loginAttemptLimiter,
        policy: {
            // 기본값 "APPROVAL_REQUIRED" 대신 즉시 활성화가 필요한 경우 "AUTO_ACTIVE" 선택
            signupPolicy: "APPROVAL_REQUIRED",
        },
        onAuditEvent: async (event) => {
            // 예외가 발생해도 인증/관리 요청을 실패시키지 않음 (best-effort 격리)
            await publishAudit(event);
        },
        logger,
    });
}
```

```js [JS (CommonJS)]
function createProductionAuthKitWithOps(connection, jwtSecret, logger, publishAudit) {
    const repositories = createTenantRepositories(connection);
    const cache = createInMemoryRbacCache({ ttlMs: 30_000, maxRoleEntries: 500 });
    const loginAttemptLimiter = createInMemoryLoginAttemptLimiter({
        maxAttempts: 5,
        windowMs: 15 * 60_000,
        lockDurationMs: 15 * 60_000,
    });
    return createAuthKit({
        jwt: { algorithm: "HS256", accessSecret: jwtSecret, accessExpiresIn: "15m" },
        refreshToken: { ttlDays: 14, transport: "body" },
        repositories,
        cache,
        loginAttemptLimiter,
        policy: {
            // 기본값 "APPROVAL_REQUIRED" 대신 즉시 활성화가 필요한 경우 "AUTO_ACTIVE" 선택
            signupPolicy: "APPROVAL_REQUIRED",
        },
        onAuditEvent: async (event) => {
            // 예외가 발생해도 인증/관리 요청을 실패시키지 않음 (best-effort 격리)
            await publishAudit(event);
        },
        logger,
    });
}

module.exports = { createProductionAuthKitWithOps };
```

:::

<!-- /snippet -->

## 4. `RefreshTokenStore`의 Redis 전환 가이드

`RefreshTokenStore`의 모든 식별자(`tokenId`, `userId`, `familyId`)는 `string`이므로 Redis 등으로 코드 침투 없이 교체할 수 있습니다.

| 조회 패턴                              | 권장 Redis 키 구조     | 자료형 / TTL 전략                                |
| -------------------------------------- | ---------------------- | ------------------------------------------------ |
| 단건 레코드 (`tokenId`)                | `rt:id:<tokenId>`      | Hash + `PXAT <expiresAtMs>`                      |
| 해시 역조회 (`findByTokenHash`)        | `rt:hash:<tokenHash>`  | String → `<tokenId>` + `PXAT <expiresAtMs>`      |
| Rotation 패밀리 (`revokeFamily`)       | `rt:family:<familyId>` | Set (`<tokenId>` 목록) + 패밀리 만료 `PXAT` 갱신 |
| 사용자 전체 세션 (`revokeAllByUserId`) | `rt:user:<userId>`     | Set (`<tokenId>` 목록)                           |

- `rotate(oldTokenId, nextRecord)`는 반드시 **Lua 스크립트 또는 원자적 조건부 갱신**으로 구현해, 동시 회전 경합 시 단 1건만 성공하고 나머지는 `new AppError(401, ErrorCode.AUTH_TOKEN_REUSE_DETECTED, ...)`를 던지도록 해야 합니다.
- 구현한 인스턴스를 `createAuthKit({ repositories: { ..., refreshTokenStore: new RedisRefreshTokenStore(redis) } })`에 전달하면 즉시 전환됩니다.
