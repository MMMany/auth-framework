# 사내 업무용 JWT 인증 & RBAC 범용 템플릿 API 백엔드 설계 명세서

- **작성일**: 2026-12-30
- **상태**: 초안 (사용자 검토 대기)
- **대상 워크스페이스**: `/home/young/git/auth-framework`

---

## 1. 개요 및 목표 (Intent & Why)

사내 업무용 백엔드 서비스를 빠르게 구축할 수 있도록 **JWT 기반 사용자 인증**, **가입 승인 워크플로우**, **Append-only 단위 권한 스냅샷 기반 RBAC**, **이메일 기반 비밀번호 초기화(어댑터 추상화)**를 제공하는 범용 TypeScript API 템플릿을 구축한다.

### 목표 (Goals)

- **PII 저장 최소화**: DB에 이메일을 저장하지 않고, 사내 식별자 `userId`와 고정 도메인(`MAIL_FIXED_DOMAIN`)을 조합하여 메일 발송 시점에만 동적으로 이메일 주소를 산출한다.
- **즉시성 있는 보안 제어**: Access Token + Refresh Token Rotation + `tokenVersion` 검증 + 매 요청 DB 실시간 조회로 로그아웃·비밀번호 변경·계정 삭제·역할 회수가 즉시 반영된다.
- **Redis 전환 대비 세션 모델링**: Refresh Token을 별도 컬렉션(`refresh_tokens`)과 `RefreshTokenStore` 인터페이스로 분리하여 향후 Redis로 저장소를 교체할 때 비즈니스 로직 변경이 없도록 설계한다.
- **추적 가능한 단위 권한 운영**: 코드베이스의 단위 권한을 Append-only 불변 스냅샷으로 DB화하고, 런타임은 DB의 최신 스냅샷만 참조하여 권한 목록 조회·역할 검증·권한 평가를 수행한다.
- **독립 테스트 및 운영 템플릿 완비**: `mongodb-memory-server` 기반 Vitest 테스트, Zod 기반 OpenAPI/Swagger 문서, `nginx/default.conf` + `docker-compose.yml`을 기본 제공한다.

### 비목표 (Non-Goals)

- 소셜 로그인(OAuth2/OIDC/SAML), MFA(2FA/WebAuthn)
- AWS IAM의 `Explicit Deny`, 와일드카드(`users:*`), 리소스 조건식(ABAC) 평가
- 실제 사내 Mail API 클라이언트 상세 연동(어댑터 인터페이스와 HTTP 스켈레톤까지 제공, 실 매핑은 서비스별 구현)
- 프론트엔드 UI 구현

### 반목표 (Anti-Goals)

- `email` 등 불필요한 개인정보(PII)가 DB 스키마나 로그에 저장되는 구조
- Refresh Token 로직이 Mongoose 모델에 강결합되어 Redis 이전 시 인증 서비스를 전면 수정해야 하는 구조
- 런타임 코드가 DB 스냅샷을 우회해 정적 코드 상수만으로 권한을 검증하는 구조

---

## 2. 전역 제약 사항 (Global Constraints)

- **런타임 & 언어**: Node.js `>=24`, TypeScript `strict: true`, ESM (`"type": "module"`, `moduleResolution: "NodeNext"`).
- **실행 환경 (`NODE_ENV`)**: `'development' | 'test' | 'stage' | 'production'` 4단계 지원.
- **핵심 기술 스택**: `express@^5`, `mongoose`, `zod`, `jsonwebtoken`, `helmet`, `dotenv`, `cookie-parser`, `winston`, `swagger-ui-express`, `@asteasolutions/zod-to-openapi`, `vitest`, `supertest`, `mongodb-memory-server`, `nginx`.
- **로깅 규약**: `winston` `Console` 트랜스포트 기반 `AppLogger`로 전체 로깅을 통일한다(직접 `console.log` 미사용). Prefix는 `[YYYY-MM-DD HH:mm:ss.SSS][<I|D|W|E>][<module>]`(기본 모듈 `app`), 인자는 민감 키 재귀 `[REDACTED]` 마스킹 후 `node:util` `inspect`로 직렬화한다. `development`/`test`는 colorize ON(멀티라인), `stage`/`production`은 colorize OFF(한 줄 `compact: true, breakLength: Infinity`)를 적용한다.
- **비밀번호 해싱**: 네이티브 빌드 의존성을 배제하고 Node 내장 `node:crypto` `scrypt` + 사용자별 16바이트 랜덤 salt + `crypto.timingSafeEqual`을 사용한다.
- **PII 최소화**: `users` 컬렉션에 `email` 필드를 두지 않으며, 사내 업무 필드는 `userId`, `org`, `partname`으로 제한한다. 메일 발송 주소는 `${userId}@${MAIL_FIXED_DOMAIN}`으로 동적 조합한다.
- **Soft Delete 영구 점유**: 삭제된 사용자의 `userId`는 사내 감사 추적을 위해 영구 점유하며 재사용을 허용하지 않는다.
- **API 규약**: 모든 비즈니스 API는 `/api/v1` 프리픽스를 사용하고, 표준 JSON Envelope (`{ success, data, error, meta }`) 및 오프셋 페이지네이션(`page`, `limit`)을 따른다. 모든 입력은 Zod 스키마로 검증한다.
- **Refresh Token 저장소 분리**: 인증 서비스는 Mongoose `RefreshToken` 모델에 직접 접근하지 않고 `RefreshTokenStore` 인터페이스를 통해서만 접근한다.
- **Append-only 스냅샷 불변성**: `permission_snapshots` 문서는 생성 후 수정·삭제하지 않으며, 권한 변경은 전용 CLI 스크립트를 통한 신규 버전 스냅샷 append로만 수행한다.

---

## 3. 고려한 접근 방식 및 결정 (Approaches)

### 3.1 RBAC 계층 구조

- **검토한 대안**:
    1. 3계층 DB (`Permission → Policy → Role → User` + Policy CRUD)
    2. **2계층 DB (`PermissionSnapshot ↔ Role ↔ User`) + 코드 기반 권한 레지스트리/프리셋 (채택)**
- **채택 이유**: 단순 Allow 정확 매칭 평가 규칙에서 Role 자체가 권한 조합(Policy) 역할을 수행한다. Policy CRUD 레이어를 생략하여 템플릿 복잡도를 줄이면서도, 코드 레지스트리·프리셋과 DB 스냅샷을 통해 단위 권한 관리 편의성을 확보한다.

### 3.2 단위 권한 DB 동기화 방식

- **검토한 대안**:
    1. 단일 `permissions` 컬렉션 upsert + `isActive` 토글
    2. **Append-only 불변 스냅샷 컬렉션 (`permission_snapshots`) (채택)**
- **채택 이유**: 단위 권한 변경 이력을 버전 단위로 완벽히 보존할 수 있고, 런타임은 항상 최신 스냅샷 1건만 조회하므로 조회 단순성과 감사 추적성을 동시에 달성한다.

### 3.3 Refresh Token 저장소 구조

- **검토한 대안**:
    1. `User` 문서 내부 배열에 세션 저장
    2. **별도 `refresh_tokens` 컬렉션 + `RefreshTokenStore` 포트/어댑터 추상화 (채택)**
- **채택 이유**: TTL 인덱스(`expireAfterSeconds: 0`), `tokenId`·`familyId`·`userId` 기반 조회 키 설계가 Redis의 `SET EX` + `SADD` 세션 구조와 1:1로 대응되어 향후 Redis 전환 비용을 최소화한다.

---

## 4. 도메인 데이터 모델 (MongoDB Collections & Indexes)

### 4.1 `users` (`User`)

| 필드                      | 타입                                  | 제약/설명                                                                                               |
| ------------------------- | ------------------------------------- | ------------------------------------------------------------------------------------------------------- |
| `_id`                     | `ObjectId`                            | PK                                                                                                      |
| `userId`                  | `string`                              | `unique`, 소문자 정규화, `/^[a-z0-9._-]{3,64}$/` (이메일 local-part 호환), Soft Delete 후에도 영구 점유 |
| `org`                     | `string`                              | 필수, 소속 조직 (1~100자)                                                                               |
| `partname`                | `string`                              | 필수, 파트/부서명 (1~100자)                                                                             |
| `passwordHash`            | `string`                              | 필수, `scrypt$16384$8$1$<saltHex>$<keyHex>`                                                             |
| `status`                  | `'PENDING' \| 'ACTIVE' \| 'REJECTED'` | 기본값 `'PENDING'`                                                                                      |
| `rejectedReason`          | `string \| null`                      | 기본값 `null`                                                                                           |
| `approvedBy`              | `ObjectId \| null`                    | 승인/거절 처리 관리자 `_id`                                                                             |
| `approvedAt`              | `Date \| null`                        | 승인/거절 시각                                                                                          |
| `roleIds`                 | `ObjectId[]`                          | `Role` 참조 배열, 기본값 `[]`                                                                           |
| `tokenVersion`            | `number`                              | 기본값 `0`, 비밀번호 변경·전체 로그아웃·초기화·Soft Delete 시 증가                                      |
| `deletedAt`               | `Date \| null`                        | 기본값 `null` (Soft Delete 타임스탬프)                                                                  |
| `deletedBy`               | `ObjectId \| null`                    | 삭제 수행 관리자 `_id`                                                                                  |
| `createdAt` / `updatedAt` | `Date`                                | Mongoose timestamps                                                                                     |

- **인덱스**: `{ userId: 1 }` (unique), `{ status: 1, deletedAt: 1 }`, `{ roleIds: 1, deletedAt: 1 }`, `{ org: 1, partname: 1 }`.

### 4.2 `refresh_tokens` (`RefreshToken` — Redis 전환 친화 모델)

| 필드                | 타입             | 제약/설명                                                | Redis 대응 키 설계                  |
| ------------------- | ---------------- | -------------------------------------------------------- | ----------------------------------- |
| `tokenId`           | `string`         | UUID v4, `unique`                                        | `rt:id:<tokenId>`                   |
| `userId`            | `string`         | `User._id.toString()`, `index`                           | `rt:user:<userId>` (Set)            |
| `familyId`          | `string`         | UUID v4, `index` (Rotation 체인 식별자)                  | `rt:family:<familyId>` (Set)        |
| `tokenHash`         | `string`         | SHA-256 hex, `unique`                                    | `rt:hash:<tokenHash>` → `<tokenId>` |
| `revokedAt`         | `Date \| null`   | 기본값 `null`                                            | Hash field `revokedAt`              |
| `replacedByTokenId` | `string \| null` | 회전 시 신규 `tokenId`                                   | Hash field `replacedByTokenId`      |
| `userAgent`         | `string \| null` | 선택                                                     | Hash field                          |
| `ip`                | `string \| null` | 선택                                                     | Hash field                          |
| `expiresAt`         | `Date`           | TTL 인덱스 `{ expiresAt: 1 }, { expireAfterSeconds: 0 }` | `PXAT <expiresAtMs>`                |
| `createdAt`         | `Date`           | 생성 시각                                                | Hash field                          |

> **참고**: `RefreshTokenStore`에서 `userId`를 `string`으로 통일하여 MongoDB `ObjectId` 의존성을 인터페이스에서 완전히 제거한다.

#### `RefreshTokenStore` 인터페이스

```ts
export interface RefreshTokenRecord {
    tokenId: string;
    userId: string;
    familyId: string;
    tokenHash: string;
    revokedAt: Date | null;
    replacedByTokenId: string | null;
    userAgent: string | null;
    ip: string | null;
    expiresAt: Date;
    createdAt: Date;
}

export interface RefreshTokenStore {
    create(
        record: Omit<RefreshTokenRecord, "revokedAt" | "replacedByTokenId" | "createdAt">,
    ): Promise<RefreshTokenRecord>;
    findByTokenHash(tokenHash: string): Promise<RefreshTokenRecord | null>;
    rotate(
        oldTokenId: string,
        nextRecord: Omit<RefreshTokenRecord, "revokedAt" | "replacedByTokenId" | "createdAt">,
    ): Promise<RefreshTokenRecord>;
    revokeByTokenId(tokenId: string, revokedAt?: Date): Promise<void>;
    revokeFamily(familyId: string, revokedAt?: Date): Promise<void>;
    revokeAllByUserId(userId: string, revokedAt?: Date): Promise<void>;
}
```

### 4.3 `permission_snapshots` (`PermissionSnapshot` — Append-only 불변)

| 필드          | 타입               | 제약/설명                                                                      |
| ------------- | ------------------ | ------------------------------------------------------------------------------ |
| `version`     | `number`           | `unique`, `1`부터 단조 증가                                                    |
| `checksum`    | `string`           | `unique`, 정렬된 `permissions` canonical JSON의 SHA-256 hex (중복 append 방지) |
| `permissions` | `PermissionItem[]` | `{ key, resource, action, description, category }`                             |
| `note`        | `string`           | 변경 사유/메모 (기본값 `''`)                                                   |
| `createdAt`   | `Date`             | 생성 시각                                                                      |

- **인덱스**: `{ version: -1 }` (최신 스냅샷 O(1) 조회), `{ checksum: 1 }` (unique).

### 4.4 `roles` (`Role`)

| 필드                      | 타입               | 제약/설명                                                   |
| ------------------------- | ------------------ | ----------------------------------------------------------- |
| `code`                    | `string`           | `unique`, `/^[A-Z0-9_]{2,64}$/` (예: `SUPER_ADMIN`, `USER`) |
| `name`                    | `string`           | 필수, 표시명 (1~100자)                                      |
| `description`             | `string`           | 기본값 `''`                                                 |
| `permissionKeys`          | `string[]`         | 중복 제거된 단위 권한 키 배열                               |
| `isSystem`                | `boolean`          | 기본값 `false` (`true`인 역할은 Soft Delete 불가)           |
| `deletedAt`               | `Date \| null`     | 기본값 `null`                                               |
| `deletedBy`               | `ObjectId \| null` | 삭제 수행 관리자 `_id`                                      |
| `createdAt` / `updatedAt` | `Date`             | Mongoose timestamps                                         |

- **인덱스**: `{ code: 1 }` (unique), `{ deletedAt: 1 }`.

### 4.5 `password_reset_tokens` (`PasswordResetToken`)

| 필드        | 타입           | 제약/설명                                                |
| ----------- | -------------- | -------------------------------------------------------- |
| `userId`    | `ObjectId`     | `User` 참조, `index`                                     |
| `tokenHash` | `string`       | SHA-256 hex, `unique`                                    |
| `usedAt`    | `Date \| null` | 기본값 `null` (1회용 사용 처리)                          |
| `expiresAt` | `Date`         | TTL 인덱스 `{ expiresAt: 1 }, { expireAfterSeconds: 0 }` |
| `createdAt` | `Date`         | 생성 시각                                                |

---

## 5. 인증, RBAC 평가 엔진 & 보안 가드레일

### 5.1 JWT & 세션 흐름

- **Access Token**: HS256 서명 (`JWT_ACCESS_SECRET`, 기본 TTL `15m`). 페이로드 `{ sub: user._id.toString(), userId: user.userId, tv: user.tokenVersion, type: 'access' }`.
- **Refresh Token**: 암호학적 난수 48바이트 base64url 문자열(JWT가 아닌 opaque token) → SHA-256 해시만 `RefreshTokenStore`에 저장. 기본 TTL `7d`.
- **전송 모드 (`REFRESH_TOKEN_TRANSPORT=body|cookie`)**:
    - `body`: 로그인/리프레시 응답의 `data.refreshToken`에 포함, `/auth/refresh` 및 `/auth/logout` 요청 body의 `refreshToken`에서 수신.
    - `cookie`: `HttpOnly`, `Secure`(`COOKIE_SECURE`), `SameSite`(`COOKIE_SAME_SITE`), `Path=/api/v1/auth` 쿠키(`REFRESH_TOKEN_COOKIE_NAME`, 기본 `refresh_token`)로 송수신. 응답 JSON에는 `refreshToken`을 노출하지 않음.
- **Rotation & 재사용 탐지**:
    - `/auth/refresh` 호출 시 기존 토큰이 `revokedAt !== null`이면 토큰 탈취/재사용으로 간주하고 해당 `familyId` 전체를 즉시 폐기한 뒤 `401 AUTH_TOKEN_REUSE_DETECTED` 반환.
    - 유효한 경우 `store.rotate(oldTokenId, nextRecord)`로 기존 토큰을 폐기(`replacedByTokenId` 연결)하고 동일 `familyId`의 신규 토큰 발급.
- **인증 미들웨어 (`authenticate`)**:
    1. `Authorization: Bearer <token>` 검증.
    2. DB에서 `User` 조회 (`_id: payload.sub`).
    3. `deletedAt !== null`, `status !== 'ACTIVE'`, `tokenVersion !== payload.tv` 중 하나라도 해당하면 `401` 반환.
    4. 사용자의 활성 `roles`와 최신 `PermissionSnapshot`을 조회하여 `req.auth = { id, userId, org, partname, roleCodes, permissions }` 주입.

### 5.2 RBAC 평가 규칙 & 초기 단위 권한 카탈로그

- **평가 공식**:
  $$\text{effectivePermissions}(u) = \left(\bigcup_{r \in \text{activeRoles}(u)} r.\text{permissionKeys}\right) \cap \text{latestSnapshot.keys}$$
- **인가 미들웨어 (`requirePermission(key)`)**: `req.auth.permissions.has(key)` 정확 일치 검사. 실패 시 `403 AUTH_FORBIDDEN`.
- **초기 단위 권한 카탈로그 (v1)**:
    | Key                  | Resource      | Action         | Category                | 설명                                     |
    | -------------------- | ------------- | -------------- | ----------------------- | ---------------------------------------- |
    | `users:read`         | `users`       | `read`         | `user-management`       | 사용자 목록 및 상세 조회                 |
    | `users:approve`      | `users`       | `approve`      | `user-management`       | 회원가입 요청 승인 및 거절               |
    | `users:update`       | `users`       | `update`       | `user-management`       | 사용자 사내 정보(`org`, `partname`) 수정 |
    | `users:delete`       | `users`       | `delete`       | `user-management`       | 사용자 Soft 삭제                         |
    | `users:roles:assign` | `users`       | `roles:assign` | `user-management`       | 사용자 역할 부여 및 회수                 |
    | `roles:read`         | `roles`       | `read`         | `role-management`       | 역할 목록 및 상세 조회                   |
    | `roles:create`       | `roles`       | `create`       | `role-management`       | 역할 생성                                |
    | `roles:update`       | `roles`       | `update`       | `role-management`       | 역할 정보 및 단위 권한 수정              |
    | `roles:delete`       | `roles`       | `delete`       | `role-management`       | 역할 Soft 삭제                           |
    | `permissions:read`   | `permissions` | `read`         | `permission-management` | 최신 단위 권한 및 스냅샷 이력 조회       |
- **초기 역할 프리셋**:
    - `SUPER_ADMIN` (`isSystem: true`): 초기 v1 전체 단위 권한 포함
    - `USER` (`isSystem: true`): 추가 관리자 단위 권한 없음(`[]`) — 인증된 `ACTIVE` 사용자의 Self-Service(`/users/me`, `/users/me/password`, `/auth/logout*`) 이용 가능

### 5.3 관리자 가드레일

- `isSystem: true` 역할 삭제 시도 → `403 ROLE_SYSTEM_PROTECTED`.
- 활성(`deletedAt: null`) 사용자에게 할당된 역할 삭제 시도 → 기본 `409 ROLE_IN_USE` (`?force=true` 쿼리 지정 시 Soft Delete 허용, 평가 시 삭제된 역할은 자동 무시).
- 관리자 본인 계정 Soft Delete 시도 → `400 USER_SELF_ACTION_FORBIDDEN`.
- 관리자 본인에게서 `SUPER_ADMIN` 역할 회수 시도 → `400 USER_SELF_ROLE_LOCKOUT`.
- 역할 생성/수정 시 요청된 `permissionKeys` 중 DB 최신 스냅샷에 존재하지 않는 키가 포함되면 → `400 PERMISSION_INVALID_KEYS` (유효하지 않은 키 목록 포함).

---

## 6. 이메일 기반 비밀번호 초기화 & 메일 어댑터

- **활성 토글**: `ENABLE_EMAIL_PASSWORD_RESET=false`이면 `/auth/password-reset/request` 및 `/auth/password-reset/confirm` 모두 `403 FEATURE_DISABLED` 반환.
- **수신자 조합**: `${user.userId}@${MAIL_FIXED_DOMAIN}`.
- **요청 처리 (`POST /auth/password-reset/request`)**:
    - 입력: `{ userId }`.
    - `ACTIVE`이며 `deletedAt === null`인 사용자가 존재하는 경우에만: 기존 미사용 토큰 무효화(선택) 후 랜덤 32바이트 토큰 생성 → SHA-256 해시 + TTL(`PASSWORD_RESET_TOKEN_TTL_MIN`, 기본 30분) 저장 → `buildPasswordResetEmail`로 `{ subject, html }` 생성 → `MailProvider.send({ to, subject, html })` 호출.
    - 미존재·`PENDING`·`REJECTED`·Soft Delete 계정도 동일한 `200 OK` 응답을 반환하여 계정 열거 공격을 차단한다.
- **확정 처리 (`POST /auth/password-reset/confirm`)**:
    - 입력: `{ token, newPassword }`.
    - 토큰 해시 조회 → 미존재·만료·이미 사용됨(`usedAt !== null`) 시 `400 PASSWORD_RESET_TOKEN_INVALID`.
    - 비밀번호 해시 교체, `tokenVersion += 1`, 해당 사용자의 모든 Refresh Token 폐기, 토큰 `usedAt = now` 기록.
- **메일 어댑터 추상화**:
    - `MailProvider` 인터페이스: `send(message: { to: string; subject: string; html: string }): Promise<void>`.
    - `ConsoleMailProvider`: 로컬/테스트용 로그 출력 구현체.
    - `HttpMailApiProvider`: 사내 Mail HTTP API 연동을 위한 스켈레톤 구현체(`MAIL_API_URL`, `MAIL_API_KEY`, `MAIL_FROM` 환경변수 주입 + payload 매핑 포인트 명시).

---

## 7. 운영 스크립트 (CLI Scripts)

| npm script           | 파일                                | 동작                                                                                                                                                                                                                                                |
| -------------------- | ----------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `permissions:init`   | `src/scripts/permissions-init.ts`   | `permission_snapshots`가 비어 있을 때만 코드 레지스트리 기준 `version: 1` 스냅샷 생성 (이미 존재하면 idempotent 안내 후 종료)                                                                                                                       |
| `permissions:append` | `src/scripts/permissions-append.ts` | 최신 스냅샷과 코드 레지스트리 checksum 비교 → 변경 사항이 있을 때만 `version + 1` 불변 스냅샷 append (`--note "..."` 지원, 변경 없으면 no-op 종료)                                                                                                  |
| `seed:roles`         | `src/scripts/seed-roles.ts`         | 최신 DB 스냅샷 존재 여부 및 프리셋 권한 키 유효성 검증 후 `SUPER_ADMIN`, `USER` 초기 역할 upsert(기존 역할 보존, 미존재 역할만 생성)                                                                                                                |
| `seed:users`         | `src/scripts/seed-users.ts`         | JSON 파일(`--file <path>` 또는 `SEED_USERS_FILE` env) 기반 복수 계정 시딩(`userId`, `password`, `org`, `partname`, `roleCodes`, `status?`). 전체 스키마·중복·DB 활성 역할 사전 검증(Fail-fast), `--dry-run` 지원, 기존/Soft 삭제 `userId` 멱등 스킵 |

---

## 8. 로깅 설계 (`winston` Console Logger & HTTP 요청 로깅)

### 8.1 Prefix & 출력 포맷

- **Prefix 규칙**: `[YYYY-MM-DD HH:mm:ss.SSS][<I|D|W|E>][<module>] <serialized args...>`
    - 타임스탬프는 로컬 시간(컨테이너 `TZ` env 기준, 기본 예시 `Asia/Seoul`)을 사용한다.
    - 레벨 배지는 대문자 1글자 대괄호로 표기한다: `info → [I]`, `debug → [D]`, `warn → [W]`, `error → [E]`.
    - 3개의 대괄호 블록(`[datetime][level][module]`) 사이는 공백 없이 밀착 표기하고, 마지막 `]` 뒤 공백 1칸 후 본문을 출력한다.
    - 루트 로거 직접 호출 시 기본 `<module>`은 `app`으로 고정하며, 모듈별 로거는 `logger.child('auth')`, `logger.child('http')`, `logger.child('server')`, `logger.child('error')`, `logger.child('mail')`, `logger.child('script')` 형태로 생성한다.

### 8.2 환경별 정책

| `NODE_ENV`    | 기본 `LOG_LEVEL` (`LOG_LEVEL` env 오버라이드 가능) | Colorize                            | `util.inspect` 직렬화 옵션                                          |
| ------------- | -------------------------------------------------- | ----------------------------------- | ------------------------------------------------------------------- |
| `development` | `debug`                                            | **ON** (레벨 배지 + `inspect` 컬러) | `{ colors: true, depth: 4, compact: false }`                        |
| `test`        | `silent`                                           | **ON** (레벨 배지 + `inspect` 컬러) | `{ colors: true, depth: 4, compact: false }`                        |
| `stage`       | `info`                                             | **OFF** (ANSI 코드 완전 미포함)     | `{ colors: false, depth: 4, compact: true, breakLength: Infinity }` |
| `production`  | `info`                                             | **OFF** (ANSI 코드 완전 미포함)     | `{ colors: false, depth: 4, compact: true, breakLength: Infinity }` |

### 8.3 `AppLogger` 인터페이스 및 직렬화·마스킹

```ts
export interface AppLogger {
    debug(...args: unknown[]): void;
    info(...args: unknown[]): void;
    warn(...args: unknown[]): void;
    error(...args: unknown[]): void;
    child(moduleName: string): AppLogger;
    readonly raw: winston.Logger;
}
```

- **가변 인자 직렬화**: `console.log`와 동일하게 전달된 인자들을 공백으로 연결한다. 문자열은 원문 출력, `Error`는 메시지 + stack trace 출력, 그 외 오브젝트/배열은 민감 키 마스킹 후 `node:util`의 `inspect`로 직렬화한다.
- **민감 키 재귀 마스킹 (`src/shared/logger/redact.ts`)**: 대소문자 무시 기준으로 `password`, `newPassword`, `currentPassword`, `passwordHash`, `refreshToken`, `accessToken`, `token`, `authorization`, `cookie`, `secret`, `apiKey` 키의 값을 `'[REDACTED]'`로 치환한다. `WeakSet`으로 순환 참조를 안전하게 방어하고 `Date`, `RegExp`, `Error` 인스턴스를 보존한다.
- **HTTP 요청 자동 로깅 (`src/shared/http/request-logger.ts`)**: `/health`를 제외한 모든 요청의 응답 완료 시(`res.on('finish')`) `logger.child('http')`로 `METHOD PATH STATUS DURATIONms { requestId, userId? }`를 기록한다(`5xx → error`, `4xx → warn`, 그 외 → `info`).
- **사용 범위 통일**: `server.ts`, `error-handler.ts`, `request-logger.ts`, `ConsoleMailProvider`, 4종 CLI 스크립트(`src/scripts/*`) 모두 `AppLogger`를 사용한다.

---

## 9. API 엔드포인트 명세 (`/api/v1`)

### 공통 응답 Envelope

- 성공: `{ "success": true, "data": ..., "meta": { "page"?, "limit"?, "total"?, "totalPages"?, "requestId" } }`
- 실패: `{ "success": false, "error": { "code": "ERROR_CODE", "message": "...", "details"?: ... }, "meta": { "requestId" } }`

### 엔드포인트 목록

| 그룹        | Method & Path                              | 인증/권한                    | 설명                                                                                                        |
| ----------- | ------------------------------------------ | ---------------------------- | ----------------------------------------------------------------------------------------------------------- |
| System      | `GET /health`                              | 공개                         | 서버 및 MongoDB 연결 상태                                                                                   |
| Docs        | `GET /api-docs`, `GET /api-docs.json`      | 공개 (`ENABLE_SWAGGER=true`) | Zod 기반 OpenAPI 3.1 / Swagger UI                                                                           |
| Auth        | `POST /api/v1/auth/signup`                 | 공개                         | 회원가입 요청 (`userId`, `password`, `org`, `partname`) → `PENDING`                                         |
| Auth        | `POST /api/v1/auth/login`                  | 공개                         | 로그인 (`userId`, `password`) → Access + Refresh 발급                                                       |
| Auth        | `POST /api/v1/auth/refresh`                | 공개(Refresh Token)          | 토큰 회전 및 재발급                                                                                         |
| Auth        | `POST /api/v1/auth/logout`                 | 인증 또는 Refresh Token      | 현재 기기 Refresh Token 폐기                                                                                |
| Auth        | `POST /api/v1/auth/logout-all`             | 인증(`ACTIVE`)               | `tokenVersion` 증가 + 사용자 전체 Refresh Token 폐기                                                        |
| Auth        | `POST /api/v1/auth/password-reset/request` | 공개 (env 토글)              | 이메일 비밀번호 초기화 요청 (`{ userId }`)                                                                  |
| Auth        | `POST /api/v1/auth/password-reset/confirm` | 공개 (env 토글)              | 임시 토큰으로 비밀번호 재설정 (`{ token, newPassword }`)                                                    |
| Self        | `GET /api/v1/users/me`                     | 인증(`ACTIVE`)               | 본인 Profile 조회 (`userId`, `org`, `partname`, `status`, `roles`, `permissions`)                           |
| Self        | `PATCH /api/v1/users/me/password`          | 인증(`ACTIVE`)               | 본인 비밀번호 변경 (`currentPassword`, `newPassword`) + 기존 세션 무효화                                    |
| Admin-Users | `GET /api/v1/users`                        | `users:read`                 | 사용자 목록 조회 (페이지네이션, `status`/`org`/`partname`/`search`/`includeDeleted` 필터)                   |
| Admin-Users | `GET /api/v1/users/:id`                    | `users:read`                 | 사용자 상세 조회                                                                                            |
| Admin-Users | `PATCH /api/v1/users/:id/approval`         | `users:approve`              | 가입 승인(`ACTIVE`, 선택적 초기 `roleIds`, 미지정 시 기본 `USER` 역할 부여) 또는 거절(`REJECTED`, `reason`) |
| Admin-Users | `PATCH /api/v1/users/:id`                  | `users:update`               | 사용자 사내 정보(`org`, `partname`) 수정                                                                    |
| Admin-Users | `DELETE /api/v1/users/:id`                 | `users:delete`               | 사용자 Soft 삭제 + `tokenVersion` 증가 + 전체 Refresh Token 폐기                                            |
| Admin-Users | `POST /api/v1/users/:id/roles`             | `users:roles:assign`         | 사용자에게 역할 부여 (`{ roleIds: string[] }`)                                                              |
| Admin-Users | `DELETE /api/v1/users/:id/roles/:roleId`   | `users:roles:assign`         | 사용자에게서 역할 회수 (본인 `SUPER_ADMIN` 회수 차단)                                                       |
| Admin-Roles | `GET /api/v1/roles`                        | `roles:read`                 | 역할 목록 조회 (페이지네이션, `includeDeleted` 옵션)                                                        |
| Admin-Roles | `GET /api/v1/roles/:id`                    | `roles:read`                 | 역할 상세 조회                                                                                              |
| Admin-Roles | `POST /api/v1/roles`                       | `roles:create`               | 역할 생성 (`code`, `name`, `description`, `permissionKeys` 최신 스냅샷 검증)                                |
| Admin-Roles | `PATCH /api/v1/roles/:id`                  | `roles:update`               | 역할 수정 (`name`, `description`, `permissionKeys` 최신 스냅샷 검증)                                        |
| Admin-Roles | `DELETE /api/v1/roles/:id`                 | `roles:delete`               | 역할 Soft 삭제 (`?force=true` 옵션, `isSystem` 보호)                                                        |
| Admin-Perms | `GET /api/v1/permissions`                  | `permissions:read`           | DB 최신 스냅샷 기준 단위 권한 목록 조회                                                                     |
| Admin-Perms | `GET /api/v1/permissions/snapshots`        | `permissions:read`           | 단위 권한 스냅샷 버전 이력 조회 (페이지네이션)                                                              |

---

## 10. 디렉터리 구조 및 인프라

```text
auth-framework/
├── nginx/
│   └── default.conf                 # 리버스 프록시, 보안 헤더, auth Rate Limit
├── Dockerfile
├── docker-compose.yml               # nginx + api + mongodb
├── .env.example
├── package.json
├── tsconfig.json
├── vitest.config.ts
├── src/
│   ├── server.ts                    # 진입점 (DB 연결 + HTTP 서버 + graceful shutdown)
│   ├── app.ts                       # Express 앱 조립 (의존성 주입 가능)
│   ├── config/
│   │   ├── env.ts                   # Zod 기반 환경변수 검증
│   │   └── database.ts              # Mongoose 연결 관리
│   ├── shared/
│   │   ├── errors/app-error.ts      # AppError 및 표준 에러 코드 상수
│   │   ├── http/
│   │   │   ├── response.ts          # 표준 Envelope & 페이지네이션 헬퍼
│   │   │   ├── validate.ts          # Zod 요청 검증 미들웨어
│   │   │   ├── request-id.ts        # 요청 추적 ID 미들웨어
│   │   │   ├── request-logger.ts    # HTTP 요청 완료 자동 로깅 미들웨어
│   │   │   └── error-handler.ts     # 전역 에러 핸들러 (Zod/Mongoose/JWT/AppError)
│   │   ├── logger/
│   │   │   ├── redact.ts            # 민감 키 재귀 마스킹 & 순환 참조 보호
│   │   │   └── logger.ts            # Winston Console 로거 & AppLogger 래퍼
│   │   ├── security/
│   │   │   ├── password.ts          # crypto.scrypt 해싱/검증
│   │   │   ├── hash.ts              # SHA-256, 랜덤 토큰 생성
│   │   │   └── jwt.ts               # Access Token 서명/검증
│   │   ├── mail/
│   │   │   ├── mail-provider.ts     # MailProvider 인터페이스 + 팩토리
│   │   │   ├── console-mail-provider.ts
│   │   │   ├── http-mail-api-provider.ts
│   │   │   └── templates/password-reset.template.ts
│   │   └── openapi/
│   │       └── registry.ts          # Zod OpenAPI 레지스트리 및 Swagger 마운트
│   ├── modules/
│   │   ├── permissions/
│   │   │   ├── permissions.registry.ts   # 코드베이스 단위 권한 정의 & canonical checksum
│   │   │   ├── permission-snapshot.model.ts
│   │   │   ├── permissions.service.ts
│   │   │   ├── permissions.controller.ts
│   │   │   ├── permissions.schema.ts
│   │   │   └── permissions.routes.ts
│   │   ├── roles/
│   │   │   ├── roles.presets.ts          # 초기 시스템 역할 프리셋
│   │   │   ├── role.model.ts
│   │   │   ├── roles.service.ts
│   │   │   ├── roles.controller.ts
│   │   │   ├── roles.schema.ts
│   │   │   └── roles.routes.ts
│   │   ├── auth/
│   │   │   ├── refresh-token.store.ts       # Redis 전환 대비 추상 인터페이스
│   │   │   ├── refresh-token.model.ts       # MongoDB 컬렉션 스키마
│   │   │   ├── mongo-refresh-token.store.ts # MongoDB Store 구현체
│   │   │   ├── password-reset-token.model.ts
│   │   │   ├── rbac.engine.ts               # 권한 평가 순수 함수 + 조회기
│   │   │   ├── auth.middleware.ts           # authenticate, requirePermission
│   │   │   ├── auth.service.ts
│   │   │   ├── password-reset.service.ts
│   │   │   ├── auth.controller.ts
│   │   │   ├── auth.schema.ts
│   │   │   └── auth.routes.ts
│   │   └── users/
│   │       ├── user.model.ts
│   │       ├── users.service.ts
│   │       ├── users.controller.ts
│   │       ├── users.schema.ts
│   │       └── users.routes.ts
│   └── scripts/
│       ├── permissions-init.ts
│       ├── permissions-append.ts
│       ├── seed-roles.ts
│       └── seed-users.ts
├── seeds/
│   └── users.example.json           # 복수 계정 시딩 예시 (seeds/*.json 은 .gitignore 제외)
└── tests/
    ├── setup/
    │   └── mongo-memory.ts          # mongodb-memory-server 테스트 헬퍼
    ├── unit/
    └── integration/
```

---

## 11. 구현자 위임 사항 (Left to Builder)

- 비밀번호 복잡도 규칙의 세부 정책(기본 제안: 최소 8자 이상, 영문+숫자 조합)은 Zod 스키마 상수로 집중 관리하여 서비스별 조정이 쉽도록 둔다.
- `HttpMailApiProvider`의 실제 사내 Mail API 요청 바디 키 이름(`to`, `subject`, `html` 등)은 표준 JSON POST 스켈레톤으로 구현하고 매핑 주석을 명시한다.
- Nginx Rate Limit 임계값(예: `/api/v1/auth/` 분당 20회, 일반 API 초당 30회)은 환경에 맞게 조정 가능한 변수/주석 형태로 구성한다.
