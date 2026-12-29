# Auth & RBAC API Template

사내 업무용 백엔드 서비스를 빠르게 구축하기 위한 **JWT 인증 + 가입 승인 워크플로우 + Append-only 단위 권한 스냅샷 기반 RBAC + 이메일 비밀번호 초기화** 범용 TypeScript API 템플릿입니다.

## 주요 특징

- **PII 최소화**: DB(`users`)에 `email`을 저장하지 않고 사내 식별자(`userId`, `org`, `partname`)만 보관합니다. 메일 발송 시점에만 `${userId}@${MAIL_FIXED_DOMAIN}`으로 동적 조합합니다.
- **즉시성 있는 세션/권한 제어**: Access Token(HS256) + Opaque Refresh Token Rotation(재사용 탐지 시 `familyId` 전체 폐기) + `tokenVersion` + 매 요청 DB 실시간 조회를 통해 로그아웃, 비밀번호 변경, 계정 삭제, 역할 변경/회수가 미만료 토큰에도 즉시 반영됩니다.
- **Redis 전환 대비 Refresh Token 저장소**: `RefreshTokenStore` 포트/어댑터 추상화로 비즈니스 로직과 MongoDB(`refresh_tokens`)를 분리했습니다.
- **Append-only 불변 단위 권한 스냅샷**: 코드 레지스트리(`permissions.registry.ts`)를 CLI 스크립트로 `permission_snapshots`에 불변 적재하며, 런타임은 항상 DB 최신 스냅샷만 참조합니다.
- **표준 API 및 운영 템플릿 완비**: `/api/v1` 프리픽스, 표준 JSON Envelope(`{ success, data, error, meta }`), Zod 기반 OpenAPI 3.1/Swagger UI, `winston` Console 로거, Nginx + Docker Compose 구성을 기본 제공합니다.

## 기술 스택

- **Runtime & Language**: Node.js `>=24`, TypeScript (`strict: true`, ESM `NodeNext`)
- **Web & Validation**: Express 5, Zod, `@asteasolutions/zod-to-openapi`, `swagger-ui-express`, `helmet`, `cookie-parser`
- **Database & Auth**: Mongoose (MongoDB 8), `jsonwebtoken`, Node 내장 `node:crypto` (`scrypt` + `timingSafeEqual`, 네이티브 의존성 없음)
- **Logging**: `winston` (`Console` 트랜스포트 + 민감 키 재귀 마스킹)
- **Testing & Infra**: Vitest, Supertest, `mongodb-memory-server`, Nginx 1.27, Docker Compose

---

## 빠른 시작

### 1. 로컬 개발 환경 실행

1. 의존성 설치 및 환경변수 파일 생성:

```bash
npm install
cp .env.example .env
```

2. `.env`에서 최소한 `MONGODB_URI`, `JWT_ACCESS_SECRET`(32자 이상), `MAIL_FIXED_DOMAIN` 값을 환경에 맞게 수정합니다.
3. 예시 시드 파일을 복사해 초기 계정(복수 관리자 및 일반 계정)을 정의합니다 (`seeds/*.json`은 `.gitignore`에 의해 Git 커밋에서 자동 제외됩니다):

```bash
cp seeds/users.example.json seeds/users.local.json
# seeds/users.local.json 의 userId, password, org, partname, roleCodes 를 환경에 맞게 수정하세요.
```

4. MongoDB가 실행 중인 상태에서 초기 부트스트랩 스크립트를 순서대로 실행합니다:

```bash
npm run permissions:init
npm run seed:roles
npm run seed:users -- --file ./seeds/users.local.json
```

*(운영 반영 전 `--dry-run` 플래그를 추가하면 DB 쓰기 없이 전체 검증과 생성/스킵 예정 건수만 사전 점검할 수 있습니다.)*

5. 개발 서버 실행:

```bash
npm run dev
```

- Health Check: `http://localhost:3000/health`
- Swagger UI: `http://localhost:3000/api-docs` (`ENABLE_SWAGGER=true`일 때)
- OpenAPI JSON: `http://localhost:3000/api-docs.json`

### 2. Docker Compose 실행 (Nginx + API + MongoDB)

```bash
cp .env.example .env
cp seeds/users.example.json seeds/users.local.json
# .env 파일의 JWT_ACCESS_SECRET, MAIL_FIXED_DOMAIN 및 seeds/users.local.json 을 수정하세요.
docker compose up -d --build
```

컨테이너 기동 후 초기 부트스트랩 스크립트를 API 컨테이너 내부에서 실행합니다:

```bash
docker compose exec api node dist/scripts/permissions-init.js
docker compose exec api node dist/scripts/seed-roles.js
docker compose cp seeds/users.local.json api:/tmp/users.seed.json
docker compose exec api node dist/scripts/seed-users.js --file /tmp/users.seed.json
docker compose exec api rm -f /tmp/users.seed.json
```

- Nginx 엔트리포인트: `http://localhost/health`, `http://localhost/api/v1/...`, `http://localhost/api-docs`
- Rate Limit 및 보안 헤더 설정은 [nginx/default.conf](nginx/default.conf)에서 환경에 맞게 조정할 수 있습니다.

---

## 초기 부트스트랩 및 운영 스크립트 실행 순서

초기 환경 구축 시 반드시 아래 순서대로 실행합니다. 모든 스크립트는 멱등성(idempotent)을 보장합니다.

| 순서 | npm script | 빌드 후 실행 경로 | 역할 |
|---|---|---|---|
| 1 | `npm run permissions:init` | `node dist/scripts/permissions-init.js` | `permission_snapshots`가 비어 있을 때 `version: 1` 초기 스냅샷 생성 (이미 존재 시 스킵) |
| 2 | `npm run seed:roles` | `node dist/scripts/seed-roles.js` | 최신 DB 스냅샷 검증 후 시스템 역할 `SUPER_ADMIN`, `USER` 생성 (기존 역할 보존) |
| 3 | `npm run seed:users -- --file <path>` | `node dist/scripts/seed-users.js --file <path>` | JSON 파일(`--file` 또는 `SEED_USERS_FILE` env) 기반 복수 계정 시딩 — 전체 사전 검증(Fail-fast), `--dry-run` 지원, 기존/Soft 삭제 `userId` 멱등 스킵 |

---

## 단위 권한 변경 시 Append-only 스냅샷 운영 절차

`permission_snapshots` 컬렉션의 문서는 생성 후 수정·삭제하지 않는 불변(Append-only) 이력입니다. 서비스 기능 확장으로 단위 권한을 추가·수정·제거할 때는 아래 절차를 따릅니다.

1. [src/modules/permissions/permissions.registry.ts](src/modules/permissions/permissions.registry.ts)의 `PERMISSION_CATALOG` 배열을 수정합니다.
2. 변경 사유(`--note`)와 함께 스냅샷 append 스크립트를 실행합니다:

```bash
npm run permissions:append -- --note "감사 로그 조회(audit:read) 권한 추가"
```

- 코드 카탈로그의 canonical SHA-256 `checksum`이 최신 스냅샷과 동일하면 중복 적재 없이 no-op으로 종료됩니다.
- 변경 사항이 감지되면 `version + 1` 스냅샷이 새로 생성되며, 런타임 API(`GET /api/v1/permissions`, 역할 생성/수정 검증, RBAC 권한 평가)에 즉시 반영됩니다.
- 이전 스냅샷에서 제거된 권한 키가 기존 `Role.permissionKeys`에 남아 있더라도, 런타임 RBAC 평가는 항상 `(활성 역할 권한 합집합) ∩ (최신 스냅샷 키 집합)`으로 계산하므로 제거된 권한은 즉시 무효화됩니다.

---

## `RefreshTokenStore`의 Redis 전환 구현 가이드

인증 비즈니스 로직(`AuthService`, `PasswordResetService`, `UsersService`)은 Mongoose 모델이 아니라 [src/modules/auth/refresh-token.store.ts](src/modules/auth/refresh-token.store.ts)의 `RefreshTokenStore` 인터페이스에만 의존합니다. `userId`는 `string` 타입으로 통일되어 MongoDB `ObjectId` 의존성이 없습니다.

### 구현해야 할 인터페이스 메서드

```ts
export interface RefreshTokenStore {
  create(record: CreateRefreshTokenInput): Promise<RefreshTokenRecord>;
  findByTokenHash(tokenHash: string): Promise<RefreshTokenRecord | null>;
  rotate(oldTokenId: string, nextRecord: CreateRefreshTokenInput): Promise<RefreshTokenRecord>;
  revokeByTokenId(tokenId: string, revokedAt?: Date): Promise<void>;
  revokeFamily(familyId: string, revokedAt?: Date): Promise<void>;
  revokeAllByUserId(userId: string, revokedAt?: Date): Promise<void>;
}
```

### 권장 Redis 키 설계 매핑

| `RefreshTokenRecord` 필드 / 조회 패턴 | Redis 키 구조 | 자료형 / TTL 전략 |
|---|---|---|
| 단건 레코드 (`tokenId`) | `rt:id:<tokenId>` | Hash (`tokenId`, `userId`, `familyId`, `tokenHash`, `revokedAt`, `replacedByTokenId`, `userAgent`, `ip`, `expiresAt`, `createdAt`) + `PXAT <expiresAtMs>` |
| 해시 역조회 (`findByTokenHash`) | `rt:hash:<tokenHash>` | String → `<tokenId>` + `PXAT <expiresAtMs>` |
| Rotation 체인 (`revokeFamily`) | `rt:family:<familyId>` | Set (`<tokenId>` 목록) + 패밀리 만료 시점 `PXAT` 갱신 |
| 사용자 전체 세션 (`revokeAllByUserId`) | `rt:user:<userId>` | Set (`<tokenId>` 목록) |

### 전환 절차

1. `RedisRefreshTokenStore implements RefreshTokenStore` 클래스를 작성합니다.
   - `rotate()`는 `MULTI/EXEC` 또는 Lua 스크립트로 기존 토큰의 `revokedAt`/`replacedByTokenId` 기록과 신규 토큰 생성을 원자적으로 처리합니다.
   - `revokeFamily()`와 `revokeAllByUserId()`는 각각 `SMEMBERS`로 소속 `tokenId`를 조회해 `revokedAt`을 설정합니다.
2. [src/app.ts](src/app.ts)의 `createApp({ env, refreshTokenStore: new RedisRefreshTokenStore(redisClient) })`에 주입하면 기존 인증 로직 수정 없이 저장소 교체가 완료됩니다.

---

## `HttpMailApiProvider` 사내 Mail API 매핑 가이드

이메일 비밀번호 초기화(`ENABLE_EMAIL_PASSWORD_RESET=true`) 활성화 시, 메일 발송은 `MailProvider` 인터페이스를 통해 수행됩니다.

- `MAIL_PROVIDER=console`: `ConsoleMailProvider`가 `logger.child('mail')`로 발송 정보를 출력합니다.
- `MAIL_PROVIDER=http-api`: [src/shared/mail/http-mail-api-provider.ts](src/shared/mail/http-mail-api-provider.ts)의 `HttpMailApiProvider`가 사내 Mail HTTP API로 요청을 전송합니다.

사내 Mail API 규격에 맞게 아래 두 지점을 매핑하세요:

1. **인증 헤더**: 기본 구현은 `MAIL_API_KEY`가 설정된 경우 `Authorization: Bearer <MAIL_API_KEY>`를 전송합니다. 사내 게이트웨이가 `X-API-Key` 등 별도 헤더를 요구하면 `send()` 내부의 `headers` 구성을 수정합니다.
2. **요청 Payload**: 기본 JSON 바디는 `{ from, to, subject, html }`입니다. 사내 API가 `sender`, `recipients`, `title`, `content` 등 다른 필드명을 사용한다면 `send()` 내부의 `payload` 매핑을 조정합니다.
3. 수신자 주소(`to`)는 항상 `${user.userId}@${MAIL_FIXED_DOMAIN}`으로 전달됩니다.

---

## `REFRESH_TOKEN_TRANSPORT` (`body` vs `cookie`) 설정 가이드

| 항목 | `REFRESH_TOKEN_TRANSPORT=body` (기본값) | `REFRESH_TOKEN_TRANSPORT=cookie` |
|---|---|---|
| 로그인/리프레시 응답 | `data.refreshToken` 필드로 반환 | `Set-Cookie` 헤더로 발급 (`data.refreshToken` 생략) |
| `/auth/refresh`, `/auth/logout` 요청 | JSON body `{ "refreshToken": "..." }`로 전송 | `Cookie` 헤더에서 자동 추출 |
| 쿠키 보안 속성 | 해당 없음 | `HttpOnly`, `Path=/api/v1/auth`, `Secure`(`COOKIE_SECURE`), `SameSite`(`COOKIE_SAME_SITE`), 이름(`REFRESH_TOKEN_COOKIE_NAME`) |
| 권장 클라이언트 | 모바일 앱, 사내 CLI, 서버-투-서버 연동 | 사내 웹 SPA / 브라우저 클라이언트 (XSS 토큰 탈취 방어) |

> **주의**: `COOKIE_SAME_SITE=none` 사용 시 브라우저 정책에 따라 반드시 HTTPS 환경에서 `COOKIE_SECURE=true`로 함께 설정해야 합니다.

---

## `winston` Console 로거 포맷 안내

애플리케이션 전역 로깅은 [src/shared/logger/logger.ts](src/shared/logger/logger.ts)의 `AppLogger`로 통일되어 있습니다(직접 `console.log` 미사용).

### 출력 Prefix 포맷

```text
[YYYY-MM-DD HH:mm:ss.SSS][<I|D|W|E>][<module>] <serialized args...>
```

- **타임스탬프**: 로컬 시간(`TZ` 환경변수 기준, 기본 예시 `Asia/Seoul`)
- **레벨 배지**: `info → [I]`, `debug → [D]`, `warn → [W]`, `error → [E]`
- **모듈명**: 루트 로거 기본값 `app`, 서브 로거는 `logger.child('http' | 'auth' | 'server' | 'error' | 'mail' | 'script')` 형태로 출력
- **민감 정보 마스킹**: `password`, `newPassword`, `currentPassword`, `passwordHash`, `refreshToken`, `accessToken`, `token`, `authorization`, `cookie`, `secret`, `apiKey` 키는 재귀적으로 `[REDACTED]`로 치환되며 순환 참조를 안전하게 방어합니다.
- **HTTP 자동 로깅**: `/health`를 제외한 모든 요청 완료 시 `logger.child('http')`로 `METHOD PATH STATUS DURATIONms { requestId, userId? }`를 기록합니다(`5xx → error`, `4xx → warn`, 그 외 → `info`).

### `NODE_ENV`별 동작 정책

| `NODE_ENV` | 기본 `LOG_LEVEL` (`LOG_LEVEL`로 오버라이드 가능) | Colorize | `util.inspect` 직렬화 |
|---|---|---|---|
| `development` | `debug` | **ON** | `{ colors: true, depth: 4, compact: false }` (멀티라인) |
| `test` | `silent` | **ON** | `{ colors: true, depth: 4, compact: false }` (멀티라인) |
| `stage` | `info` | **OFF** | `{ colors: false, depth: 4, compact: true, breakLength: Infinity }` (한 줄) |
| `production` | `info` | **OFF** | `{ colors: false, depth: 4, compact: true, breakLength: Infinity }` (한 줄) |

---

## API 엔드포인트 요약

모든 비즈니스 API는 `/api/v1` 프리픽스를 사용하며, 보호된 엔드포인트는 `Authorization: Bearer <accessToken>` 헤더를 요구합니다. 상세 요청/응답 스키마는 `/api-docs` 또는 `/api-docs.json`에서 확인할 수 있습니다.

| 그룹 | Method & Path | 인증 / 필요 권한 | 설명 |
|---|---|---|---|
| System | `GET /health` | 공개 | 서버 및 MongoDB 연결 상태 |
| Docs | `GET /api-docs`, `GET /api-docs.json` | 공개 (`ENABLE_SWAGGER=true`) | Swagger UI 및 OpenAPI 3.1 JSON |
| Auth | `POST /api/v1/auth/signup` | 공개 | 회원가입 요청 (`PENDING` 상태 생성) |
| Auth | `POST /api/v1/auth/login` | 공개 | 로그인 및 Access/Refresh 토큰 발급 |
| Auth | `POST /api/v1/auth/refresh` | 공개 (Refresh Token) | Refresh Token 회전 및 토큰 재발급 |
| Auth | `POST /api/v1/auth/logout` | Refresh Token (멱등) | 현재 기기 Refresh Token 폐기 |
| Auth | `POST /api/v1/auth/logout-all` | 인증 (`ACTIVE`) | `tokenVersion` 증가 + 전체 기기 세션 폐기 |
| Auth | `POST /api/v1/auth/password-reset/request` | 공개 (env 토글) | 이메일 비밀번호 초기화 요청 |
| Auth | `POST /api/v1/auth/password-reset/confirm` | 공개 (env 토글) | 1회용 토큰으로 비밀번호 재설정 확정 |
| Self | `GET /api/v1/users/me` | 인증 (`ACTIVE`) | 본인 프로필, 활성 역할 및 유효 권한 조회 |
| Self | `PATCH /api/v1/users/me/password` | 인증 (`ACTIVE`) | 본인 비밀번호 변경 + 기존 세션 전체 무효화 |
| Admin-Users | `GET /api/v1/users` | `users:read` | 사용자 목록 조회 (페이지네이션/필터) |
| Admin-Users | `GET /api/v1/users/:id` | `users:read` | 사용자 상세 조회 |
| Admin-Users | `PATCH /api/v1/users/:id/approval` | `users:approve` | 회원가입 승인(`APPROVE`) 또는 거절(`REJECT`) |
| Admin-Users | `PATCH /api/v1/users/:id` | `users:update` | 사용자 사내 정보(`org`, `partname`) 수정 |
| Admin-Users | `DELETE /api/v1/users/:id` | `users:delete` | 사용자 Soft 삭제 + 즉시 세션 무효화 |
| Admin-Users | `POST /api/v1/users/:id/roles` | `users:roles:assign` | 사용자에게 역할 부여 |
| Admin-Users | `DELETE /api/v1/users/:id/roles/:roleId` | `users:roles:assign` | 사용자에게서 역할 회수 |
| Admin-Roles | `GET /api/v1/roles` | `roles:read` | 역할 목록 조회 (페이지네이션) |
| Admin-Roles | `GET /api/v1/roles/:id` | `roles:read` | 역할 상세 조회 |
| Admin-Roles | `POST /api/v1/roles` | `roles:create` | 커스텀 역할 생성 (최신 스냅샷 검증) |
| Admin-Roles | `PATCH /api/v1/roles/:id` | `roles:update` | 역할 수정 (최신 스냅샷 검증) |
| Admin-Roles | `DELETE /api/v1/roles/:id` | `roles:delete` | 역할 Soft 삭제 (`?force=true`, 시스템 역할 보호) |
| Admin-Perms | `GET /api/v1/permissions` | `permissions:read` | DB 최신 스냅샷 단위 권한 목록 조회 |
| Admin-Perms | `GET /api/v1/permissions/snapshots` | `permissions:read` | 단위 권한 스냅샷 버전 이력 조회 |

---

## 테스트 및 검증 실행 방법

모든 통합/E2E 테스트는 `mongodb-memory-server`를 사용하므로 별도 MongoDB 설치 없이 단독 실행됩니다.

```bash
# 전체 단위·통합·E2E 테스트 실행
npm test

# Watch 모드 테스트
npm run test:watch

# TypeScript 엄격 타입 검사
npm run typecheck

# 프로덕션 빌드 (dist/ 생성)
npm run build

# GitHub Pages용 OpenAPI 3.1 JSON 재생성
npm run docs:openapi
```

---

## GitHub Pages API 가이드 배포 (`docs/github-pages`)

`docs/github-pages/` 폴더에는 빌드 도구 없이 즉시 서빙되는 한국어 API 통합 가이드(`index.html`)와 Scalar 기반 인터랙티브 OpenAPI 3.1 레퍼런스(`reference.html`, `openapi.json`)가 포함되어 있습니다.

- **로컬 스펙 동기화**: API 스키마를 변경한 뒤 `npm run docs:openapi`를 실행하면 `src/shared/openapi/registry.ts` 기준으로 `docs/github-pages/openapi.json`이 갱신됩니다.
- **GitHub Pages 활성화 방법**:
  1. GitHub 리포지토리의 **Settings → Pages**로 이동합니다.
  2. **Build and deployment → Source**를 **GitHub Actions**로 선택합니다.
  3. `main` 브랜치에 push(또는 Actions 탭에서 `Deploy API Docs to GitHub Pages` 수동 실행)하면 [.github/workflows/deploy-pages.yml](.github/workflows/deploy-pages.yml)이 최신 `openapi.json`을 생성하고 `docs/github-pages`를 자동 배포합니다.
