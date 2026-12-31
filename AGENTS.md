# Project Agent Guide — `auth-framework`

이 문서는 **Claude Code**와 **Antigravity**가 공통으로 참조하는 프로젝트 시스템 프롬프트(Single Source of Truth)입니다.
새로운 기능 개발, 리팩토링, 버그 수정, 코드 리뷰 시 아래 아키텍처 불변식과 작업 규약을 반드시 준수하세요.

---

## 1. 프로젝트 개요 & 기술 스택

- **목적**: 사내 Express 5 + Mongoose 업무용 서비스가 In-process로 조립·확장할 수 있는 **JWT 인증 + Refresh Token 회전/재사용 탐지 + 가입 승인 + Append-only 단위 권한 스냅샷 기반 RBAC + 선택적 이메일 비밀번호 초기화** TypeScript 라이브러리(`auth-framework`) 및 단독 실행 참조 서버(`examples/reference-app/`)
- **런타임 & 언어**: Node.js `>=24`, TypeScript (`strict: true`, ESM `"type": "module"`, `moduleResolution: "NodeNext"`)
- **패키징**: Dual ESM + CJS 빌드 (`scripts/build-dual.mjs`: `tsc` → `dist/esm`, `esbuild` → `dist/cjs`), `"sideEffects": false`, Private npm 레지스트리 SemVer 배포 및 오프라인 `npm pack` `.tgz` 설치 동시 지원
- **라이브러리 의존성 경계**:
    - `dependencies`: `jsonwebtoken`, `cookie-parser` 전용
    - `peerDependencies`: `express` (`^5.0.0`), `zod` (`^4.0.0`), `mongoose` (`^9.0.0`, optional)
- **참조 앱(`examples/reference-app/`) 스택**: Express 5, Mongoose 9, Zod v4, `@asteasolutions/zod-to-openapi` v9, `swagger-ui-express`, `helmet`, `winston`, `dotenv`, Nginx (`nginx/default.conf`), Docker Compose (`docker-compose.yml`)
- **테스트 스택**: Vitest, Supertest, `mongodb-memory-server`
- **상세 설계 문서**:
    - Dev Kit 전환 구현 계획서: `docs/superpowers/plans/2026-12-31-dev-kit-transformation.md`
    - 라이브러리 모듈화 명세서: `docs/superpowers/specs/2026-12-30-library-modularization-design.md`
    - 라이브러리 모듈화 구현 계획서: `docs/superpowers/plans/2026-12-30-library-modularization.md`
    - 초기 Auth/RBAC 설계 명세서: `docs/superpowers/specs/2026-12-30-auth-rbac-template-design.md`

---

## 2. 디렉터리 구조 & Subpath Exports

```text
auth-framework/
├── package.json                        # 라이브러리 매니페스트 (8 Subpath exports, peerDependencies, files)
├── tsconfig.json                       # 라이브러리 ESM + .d.ts 빌드 설정 (outDir: dist/esm)
├── tsconfig.typecheck.json             # src + examples/reference-app + tests 전체 타입체크
├── scripts/
│   └── build-dual.mjs                  # Dual ESM(tsc) + CJS(esbuild) 결정적 빌드 스크립트
├── src/
│   ├── index.ts                        # "." 편의 진입점 (createQuickstartAuthKit, createAuthKit 및 핵심 타입 re-export)
│   ├── core/                           # "./core" — 프레임워크/DB 비종속 도메인 코어
│   │   ├── cache/                      # InMemoryRbacCacheAdapter (createInMemoryRbacCache)
│   │   ├── config/                     # JwtConfig(HS256/RS256/ES256 멀티키), RefreshTokenConfig, AuthPolicyConfig(signupPolicy), 기본 Zod 빌더
│   │   ├── errors/                     # AppError, ErrorCode 상수, ErrorMapper 타입
│   │   ├── logger/                     # AuthLogger 인터페이스, noopLogger, redactSensitiveData
│   │   ├── memory/                     # 공유 인메모리 저장소 5종 (createInMemoryRepositories)
│   │   ├── ports/                      # UserRepository, RoleRepository, PermissionSnapshotRepository,
│   │   │                               # RefreshTokenStore, RbacCacheAdapter, AuthAuditSink, LoginAttemptLimiter
│   │   ├── rbac/                       # evaluateEffectivePermissions, RbacEngine, DEFAULT_AUTH_PERMISSIONS
│   │   ├── schemas/                    # 순수 Zod 스키마 (OpenAPI 부수효과 없음)
│   │   ├── security/                   # scrypt password, sha256/token, HS256/RS256/ES256 JWT, InMemoryLoginAttemptLimiter
│   │   └── services/                   # AuthService, UsersService, RolesService, PermissionsService
│   ├── mongoose/                       # "./mongoose" — Mongoose 9 어댑터 (순수 CoreUser + MongooseUserExtension, createMongooseErrorMapper)
│   ├── express/                        # "./express" — Express 5 어댑터, WeakMap 컨텍스트, createQuickstartAuthKit, createAuthKit, createRouter()
│   ├── password-reset/                 # "./password-reset" — 선택형 비밀번호 초기화 + 메일 모듈
│   │   └── mongoose.ts                 # "./password-reset/mongoose" — optional mongoose 전용 토큰 스토어
│   ├── cli/                            # "./cli" — 호스트 스크립트용 운영 유틸 (bootstrapAuth, runAuthCli, init/append/seed)
│   └── testing/                        # "./testing" — 인메모리 스토어 re-export, MockMailProvider, 픽스처
├── examples/
│   └── reference-app/                  # 단독 실행 참조 API 서버 (Winston + Swagger + Helmet + CLI 래퍼)
│       └── seeds/
│           └── users.example.json      # 복수 계정 시딩 예시 (seeds/*.json 은 .gitignore 제외)
└── tests/
    ├── setup/mongo-memory.ts           # mongodb-memory-server 테스트 하네스
    ├── unit/                           # 순수 단위 테스트
    ├── library/                        # Subpath별 계약 테스트
    ├── integration/                    # reference-app API·모델·스크립트·E2E 통합 회귀 테스트
    └── packaging/                      # npm pack .tgz + ESM/CJS/TS 스모크 테스트
```

### Subpath Exports (8개)

| Subpath                     | 진입점                           | 역할 및 의존 경계                                                                                                        |
| --------------------------- | -------------------------------- | ------------------------------------------------------------------------------------------------------------------------ |
| `.`                         | `src/index.ts`                   | `createQuickstartAuthKit`, `createAuthKit`, `AppError`, `ErrorCode` 및 핵심 편의 진입점 (`mongoose` 비의존)              |
| `./core`                    | `src/core/index.ts`              | 프레임워크/DB 비종속 도메인 서비스, 포트, 멀티키/비대칭 JWT, 인메모리 어댑터, RBAC 엔진, 순수 Zod 스키마                 |
| `./mongoose`                | `src/mongoose/index.ts`          | `Connection`/컬렉션 DI 기반 순수 `CoreUser` 스키마·`MongooseUserExtension`(`createMongooseUserRepository`), 에러 매퍼    |
| `./express`                 | `src/express/index.ts`           | `createQuickstartAuthKit`, `createAuthKit`, 통합 `createRouter()`, `WeakMap` 컨텍스트, 미들웨어, 분리 라우터/에러 핸들러 |
| `./password-reset`          | `src/password-reset/index.ts`    | `PasswordResetService`, `createPasswordResetRouter`, 메일 어댑터 (`mongoose` 비의존)                                     |
| `./password-reset/mongoose` | `src/password-reset/mongoose.ts` | `createMongoosePasswordResetTokenStore` / `createPasswordResetTokenModel` 전용 진입점                                    |
| `./cli`                     | `src/cli/index.ts`               | `bootstrapAuth`, `runAuthCli`, `initPermissionSnapshot`, `appendPermissionSnapshot`, `seedRoles`, `seedUsers`            |
| `./testing`                 | `src/testing/index.ts`           | 5개 인메모리 저장소, `MockMailProvider`, 테스트 토큰 픽스처 (`mongoose` 비의존)                                          |

---

## 3. 절대 불변 아키텍처 규칙 (Invariants)

1. **라이브러리 격리 및 부수효과 제로 (`src/`)**
    - `src/` 내부에서 `process.env` 또는 `dotenv`를 직접 읽지 마세요. 모든 설정은 명시적 Config 객체로 DI 합니다.
    - `src/` 내부에서 `declare global`을 선언하지 마세요(호스트의 `Express.Request` 전역 타입 충돌 방지). 요청 컨텍스트와 검증 결과는 `WeakMap` 기반 `getAuthContext(req)` / `getValidated(req)`로만 관리합니다.
    - `src/` 내부에서 `winston`, `helmet`, `swagger-ui-express`, `@asteasolutions/zod-to-openapi`, `extendZodWithOpenApi`를 import하지 마세요. OpenAPI·Swagger·Winston·Helmet은 호스트(`examples/reference-app/`) 책임입니다.
    - `mongoose` import는 `src/mongoose/**`와 `src/password-reset/mongoose.ts`로만 엄격히 격리합니다. `./password-reset` 루트 진입점 등 타 subpath에 `mongoose`가 누출되지 않아야 합니다.
    - `src/core/**`, `src/express/**`, `src/cli/**`, `src/testing/**`의 포트와 인터페이스에 Mongoose/`ObjectId` 타입을 노출하지 마세요(`string` ID 유지).
    - 루트 `package.json`의 `dependencies`는 `jsonwebtoken`과 `cookie-parser`만 유지하고, `"sideEffects": false`를 지킵니다.

2. **PII 저장 최소화**
    - 순수 `CoreUser` 계약 및 기본 Mongoose 스키마(`createCoreUserSchema`)에 `email`이나 조직 필드를 강제하지 마세요. 호스트별 확장 필드(예: 참조 앱의 `org`, `partname`)는 `MongooseUserExtension`으로 선언적으로 확장합니다.
    - 메일 발송 주소는 발송 시점에만 `resolveRecipient(user)` 훅 또는 `${user.userId}@${mailFixedDomain}`으로 동적 조합합니다.
    - Soft Delete된 사용자의 `userId`는 사내 감사 추적을 위해 영구 점유합니다(Partial Unique Index로 재사용을 허용하지 않음).
    - 어떤 API 응답이나 로그에도 `passwordHash`, 원문 비밀번호, 원문 토큰을 노출하지 마세요.

3. **5개 영속성 포트 추상화 (Redis·타 DB 전환 대비)**
    - 도메인 서비스는 반드시 `src/core/ports/*` 및 `src/password-reset/port.ts`의 포트 인터페이스(`UserRepository`, `RoleRepository`, `PermissionSnapshotRepository`, `RefreshTokenStore`, `PasswordResetTokenStore`)만 사용하세요.
    - Mongoose 모델은 `src/mongoose/**`와 `src/password-reset/mongoose.ts` 외부에서 직접 import하지 마세요.

4. **Append-only 단위 권한 스냅샷 & RBAC 평가**
    - `permission_snapshots` 문서는 불변입니다. 기존 스냅샷을 수정·삭제하지 말고 `appendPermissionSnapshot` / `permissions:append`로 신규 버전을 추가하세요.
    - 런타임 코드는 코드 상수 카탈로그를 직접 참조하지 말고 반드시 `PermissionSnapshotRepository.findLatest()`(또는 선택적 `RbacCacheAdapter`)를 통해 DB 최신 스냅샷만 조회하세요.
    - `RbacCacheAdapter`에서 `null`은 "스냅샷 없음 캐시 히트", `undefined`는 "캐시 미스"로 엄격히 구분하며, `roleIds`가 비어 있으면 캐시와 DB 모두 조회하지 않습니다.
    - 권한 평가는 단순 Allow 정확 매칭 `(활성 역할 권한 합집합) ∩ (최신 스냅샷 키 집합)`으로 수행합니다(와일드카드·Explicit Deny 미사용).

5. **로깅 규약**
    - `src/` 내부에서 `console.log`/`console.error`/`console.warn`을 직접 호출하지 마세요.
    - 라이브러리는 `AuthLogger` 인터페이스(`logger.child('<module>')`)와 `noopLogger`, 순환 참조 안전한 `redactSensitiveData`만 사용합니다.
    - `examples/reference-app/`에서는 Winston 구현체(`examples/reference-app/src/logger/winston-logger.ts`)로 Prefix `[YYYY-MM-DD HH:mm:ss.SSS][<I|D|W|E>][<module>]`, 환경별 colorize 정책(`development`/`test` ON, `stage`/`production` OFF + compact 한 줄), 민감 키 재귀 마스킹을 유지합니다.

6. **Express 5 & TypeScript ESM/CJS 규약**
    - `src/` 및 `examples/`의 모든 로컬 상대 import는 `.js` 확장자를 명시하세요(`NodeNext`).
    - Express 5에서 `req.query`는 읽기 전용 getter입니다. `req.query`를 재할당하지 말고 `validateRequest`가 채우는 `getValidated(req)`를 사용하세요.
    - 라우터 등록 시 정적 경로(`/me`, `/me/password`, `/snapshots`)를 파라미터 경로(`/:id`)보다 먼저 등록하세요.
    - 비밀번호 해싱은 Node 내장 `node:crypto` `scrypt` + `timingSafeEqual`만 사용합니다(네이티브 바이너리 패키지 금지).

7. **보안 가드레일 유지**
    - Refresh Token 재사용(Replay) 탐지 시 동일 `familyId` 전체를 즉시 폐기하고 `401 AUTH_TOKEN_REUSE_DETECTED`를 반환합니다.
    - 비밀번호 변경·비밀번호 초기화 확정·전체 로그아웃·Soft Delete 시 `tokenVersion + 1` 및 전체 Refresh Token을 즉시 폐기합니다.
    - 로그인 미존재/삭제 계정에 대해 `DUMMY_PASSWORD_HASH`로 `scrypt` 검증 시간을 균일화합니다.
    - `isSystem: true` 역할은 `?force=true`를 전달해도 삭제를 차단합니다(`403 ROLE_SYSTEM_PROTECTED`).
    - 활성 사용자에게 할당된 일반 역할은 기본 `409 ROLE_IN_USE`, `?force=true` 시 Soft Delete를 허용합니다.
    - 관리자의 본인 계정 Soft Delete(`400 USER_SELF_ACTION_FORBIDDEN`) 및 본인 `SUPER_ADMIN` 역할 회수(`400 USER_SELF_ROLE_LOCKOUT`)를 차단합니다.
    - 이메일 비밀번호 초기화는 `enabled: false` 시 `403 FEATURE_DISABLED`, 활성 시 미존재·비활성·삭제 계정에 대해서도 동일 `200 OK`를 반환하고 훅/메일을 호출하지 않아 계정 열거를 방지합니다.

---

## 4. 표준 검증 및 운영 명령어

코드 수정 후 커밋 전 반드시 아래 검증을 모두 통과시키세요:

```bash
npm run format:check          # Prettier 코드 스타일 검사 (printWidth 120, 4-space TS, doubleQuote)
npm run lint                  # ESLint 10 + typescript-eslint + SonarJS(2016+Security) + Security + 아키텍처 불변식 (0 errors 필수)
npm run typecheck             # src + examples/reference-app + docs/snippets + tests 전체 타입체크 (0 errors 필수)
npm run build                 # dist/esm + dist/cjs Dual ESM/CJS 프로덕션 빌드
npm run build:reference-app   # dist-reference-app/ 참조 앱 빌드
npm run docs:build            # 스니펫 검증 + 메타데이터/TypeDoc 생성 + VitePress 정적 사이트 빌드
npm test                      # Vitest 전체 unit + library + integration + packaging(.tgz) 테스트
```

정적 청결성 게이트:

```bash
grep -rn "console\.\(log\|error\|warn\)" src/ || echo "ZERO_CONSOLE"
grep -rn "declare global\|process\.env\|dotenv\|zod-to-openapi\|swagger-ui-express\|winston" src/ || echo "ZERO_LEAKS"
```

참조 앱 초기 부트스트랩 및 시딩 CLI:

```bash
npm run permissions:init
npm run permissions:append -- --note "변경 사유"
npm run seed:roles
npm run seed:users -- --file ./examples/reference-app/seeds/users.local.json --dry-run
npm run seed:users -- --file ./examples/reference-app/seeds/users.local.json
```

라이브러리 문서 동기화 및 로컬 빌드:

```bash
npm run docs:sync
npm run docs:dev
npm run docs:build
```

---

## 5. 변경 시 동기화 체크리스트

- **새 Subpath 또는 공개 API 추가**: `src/<subpath>/index.ts` export → `package.json` `exports` (`import`/`require` + `types` 선배치) → `scripts/build-dual.mjs` 검증 목록 반영 → `tests/library/` 계약 테스트 + `tests/packaging/pack-smoke.test.ts` 스모크 테스트 추가.
- **새 API 엔드포인트 추가**: `src/core/schemas/` 순수 Zod 스키마 정의 → `src/express/routes/` `validateRequest` + 표준 직렬화 응답 → `examples/reference-app/src/openapi/routes.ts` OpenAPI 문서 반영 → `tests/library/` + `tests/integration/` 테스트 추가.
- **새 단위 권한 추가**: 기본 Auth 권한은 `src/core/rbac/default-permissions.ts`, 참조 앱 카탈로그는 `examples/reference-app/src/permissions/catalog.ts` 반영 → `permissions:append` 실행 → 라우트에 `requirePermission('<key>')` 연결.
- **새 환경변수 추가 (`reference-app`)**: `examples/reference-app/src/config/env.ts` Zod 스키마 추가 → `.env.example` 주석 포함 반영 → `tests/unit/env.test.ts` 테스트 추가(라이브러리 `src/`는 명시적 Config 필드로만 수용).
- **커스텀 규칙 확장 위치**:
    - 공통 규칙: `AGENTS.md` (본 문서)
    - Claude Code 전용/경로별 규칙: `CLAUDE.md`, `.claude/rules/*.md`
    - Antigravity 전용 규칙: `.agents/rules/*.md`
