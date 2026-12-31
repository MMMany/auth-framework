# 영속성 & 확장 (Mongoose DI / 커스텀 User / 캐시 / Redis)

라이브러리 코어는 5개의 영속성 포트(`UserRepository`, `RoleRepository`, `PermissionSnapshotRepository`, `RefreshTokenStore`, `PasswordResetTokenStore`)에만 의존합니다.

## 1. Mongoose 9 어댑터 (`Connection` & 컬렉션 DI)

`auth-framework/mongoose`는 전역 `mongoose.model()` 싱글톤에 강결합하지 않고, 호스트가 생성한 `mongoose.Connection`과 컬렉션·모델명 프리픽스를 주입받습니다.

- `createMongooseRepositories({ connection, collectionPrefix, modelPrefix, collections, modelNames })`
- 동일 커넥션 재호출 시 `connection.models[name]`을 재사용하며, 커스텀 `Connection` 사용 시 전역 `mongoose.models`를 오염시키지 않습니다.
- 잘못된 ObjectId 문자열 조회 시 raw `CastError` 대신 `null` / `false` / `[]`로 안전하게 처리합니다.

## 2. 커스텀 `UserRepository<TUser>` 구현

사내 서비스마다 사용자 필드(`tenantId`, `employeeNo`, `department` 등)가 다른 경우 `CoreUser`를 확장한 도메인 타입을 정의하고 `UserRepository<TUser, TCreateExtra, TUpdateExtra, TListFilter>`를 직접 구현해 주입합니다.

<!-- snippet:docs/snippets/custom-user-and-cache.ts#custom-user -->

```ts
export interface TenantUser extends CoreUser {
    tenantId: string;
    employeeNo: string;
}

export interface TenantUserCreateExtra {
    tenantId: string;
    employeeNo: string;
}
```

<!-- /snippet -->

커스텀 `UserRepository` 구현 시 아래 3가지 계약을 반드시 지켜야 합니다.

1. **`userId` 영구 점유**: `softDelete` 이후에도 `existsByUserId(userId)`는 `true`를 반환해 동일 `userId` 재가입을 차단합니다.
2. **원자적 `tokenVersion` 증가**: `softDelete()`와 `updatePasswordAndIncrementTokenVersion()`은 단일 원자 연산으로 `tokenVersion + 1`을 수행해야 합니다.
3. **PII 최소화**: `CoreUser`는 `email` 필드를 강제하지 않으며, 응답 직렬화 시 `passwordHash`가 절대 노출되지 않도록 합니다.

## 3. 고트래픽 호스트를 위한 `RbacCacheAdapter`

기본 RBAC 평가는 권한 회수 즉시성을 보장하기 위해 매 요청 DB를 실시간 조회합니다. 고트래픽 환경에서는 선택적 `RbacCacheAdapter`를 주입해 최신 스냅샷 및 역할 조회를 캐싱할 수 있습니다.

- `getLatestSnapshot()`에서 **`null`은 "스냅샷 없음 캐시 히트"** (DB 조회 생략), **`undefined`는 "캐시 미스"** (DB 조회 후 `setLatestSnapshot` 호출)로 엄격히 구분됩니다.
- `user.roleIds`가 비어 있는 사용자는 캐시와 DB를 모두 조회하지 않고 즉시 단축 반환합니다.
- `RolesService.updateRole` / `softDeleteRole`, `cli.initPermissionSnapshot` / `appendPermissionSnapshot` / `seedRoles` 호출 시 `invalidate*` 훅이 자동으로 호출됩니다.

<!-- snippet:docs/snippets/custom-user-and-cache.ts#rbac-cache tabs=ts,esm,cjs -->

::: code-group

```ts [TS]
export function createSimpleTtlRbacCache(ttlMs = 30_000): RbacCacheAdapter {
    let cachedSnapshot: { value: PermissionSnapshotRecord | null; expiresAt: number } | undefined;
    const roleCache = new Map<string, { value: RoleRecord[]; expiresAt: number }>();

    return {
        async getLatestSnapshot() {
            if (!cachedSnapshot || cachedSnapshot.expiresAt <= Date.now()) {
                return undefined; // 캐시 미스 -> Repository 조회
            }
            return cachedSnapshot.value; // null이면 "스냅샷 없음" 캐시 히트
        },
        async setLatestSnapshot(snapshot) {
            cachedSnapshot = { value: snapshot, expiresAt: Date.now() + ttlMs };
        },
        async invalidateLatestSnapshot() {
            cachedSnapshot = undefined;
        },
        async getRolesByIds(ids) {
            const key = [...ids].sort().join(",");
            const entry = roleCache.get(key);
            if (!entry || entry.expiresAt <= Date.now()) {
                return undefined;
            }
            return entry.value;
        },
        async setRolesByIds(ids, roles) {
            const key = [...ids].sort().join(",");
            roleCache.set(key, { value: [...roles], expiresAt: Date.now() + ttlMs });
        },
        async invalidateRoles() {
            roleCache.clear();
        },
    };
}
```

```js [JS (ESModule)]
export function createSimpleTtlRbacCache(ttlMs = 30_000) {
    let cachedSnapshot;
    const roleCache = new Map();
    return {
        async getLatestSnapshot() {
            if (!cachedSnapshot || cachedSnapshot.expiresAt <= Date.now()) {
                return undefined; // 캐시 미스 -> Repository 조회
            }
            return cachedSnapshot.value; // null이면 "스냅샷 없음" 캐시 히트
        },
        async setLatestSnapshot(snapshot) {
            cachedSnapshot = { value: snapshot, expiresAt: Date.now() + ttlMs };
        },
        async invalidateLatestSnapshot() {
            cachedSnapshot = undefined;
        },
        async getRolesByIds(ids) {
            const key = [...ids].sort().join(",");
            const entry = roleCache.get(key);
            if (!entry || entry.expiresAt <= Date.now()) {
                return undefined;
            }
            return entry.value;
        },
        async setRolesByIds(ids, roles) {
            const key = [...ids].sort().join(",");
            roleCache.set(key, { value: [...roles], expiresAt: Date.now() + ttlMs });
        },
        async invalidateRoles() {
            roleCache.clear();
        },
    };
}
```

```js [JS (CommonJS)]
function createSimpleTtlRbacCache(ttlMs = 30_000) {
    let cachedSnapshot;
    const roleCache = new Map();
    return {
        async getLatestSnapshot() {
            if (!cachedSnapshot || cachedSnapshot.expiresAt <= Date.now()) {
                return undefined; // 캐시 미스 -> Repository 조회
            }
            return cachedSnapshot.value; // null이면 "스냅샷 없음" 캐시 히트
        },
        async setLatestSnapshot(snapshot) {
            cachedSnapshot = { value: snapshot, expiresAt: Date.now() + ttlMs };
        },
        async invalidateLatestSnapshot() {
            cachedSnapshot = undefined;
        },
        async getRolesByIds(ids) {
            const key = [...ids].sort().join(",");
            const entry = roleCache.get(key);
            if (!entry || entry.expiresAt <= Date.now()) {
                return undefined;
            }
            return entry.value;
        },
        async setRolesByIds(ids, roles) {
            const key = [...ids].sort().join(",");
            roleCache.set(key, { value: [...roles], expiresAt: Date.now() + ttlMs });
        },
        async invalidateRoles() {
            roleCache.clear();
        },
    };
}

module.exports = { createSimpleTtlRbacCache };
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
