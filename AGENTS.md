# Project Agent Guide — `auth-framework`

이 문서는 **Claude Code**와 **Antigravity**가 공통으로 참조하는 프로젝트 시스템 프롬프트(Single Source of Truth)입니다.
새로운 기능 개발, 리팩토링, 버그 수정, 코드 리뷰 시 아래 아키텍처 불변식과 작업 규약을 반드시 준수하세요.

---

## 1. 프로젝트 개요 & 기술 스택

- **목적**: 사내 업무용 서비스를 위한 **JWT 인증 + 가입 승인 + Append-only 단위 권한 스냅샷 기반 RBAC + 이메일 비밀번호 초기화** 범용 API 백엔드 템플릿
- **런타임 & 언어**: Node.js `>=24`, TypeScript (`strict: true`, ESM `"type": "module"`, `moduleResolution: "NodeNext"`)
- **핵심 스택**: Express 5, Mongoose (MongoDB), Zod v4, `@asteasolutions/zod-to-openapi` v9, `swagger-ui-express`, `jsonwebtoken`, `helmet`, `cookie-parser`, `winston`, `dotenv`
- **테스트 & 인프라**: Vitest, Supertest, `mongodb-memory-server`, Nginx (`nginx/default.conf`), Docker Compose (`docker-compose.yml`)
- **상세 설계 문서**:
  - 설계 명세서: `docs/superpowers/specs/2026-12-30-auth-rbac-template-design.md`
  - 구현 계획서: `docs/superpowers/plans/2026-12-30-auth-rbac-template.md`

---

## 2. 디렉터리 구조

```text
src/
├── app.ts                      # Express 앱 조립 (DI 가능한 AppDependencies)
├── server.ts                   # HTTP 서버 부팅 및 graceful shutdown
├── config/                     # env.ts (Zod 검증), database.ts (Mongoose)
├── shared/
│   ├── errors/                 # AppError, ErrorCode 상수
│   ├── http/                   # envelope, validate, request-id, request-logger, error-handler
│   ├── logger/                 # winston Console AppLogger, redactSensitiveData
│   ├── mail/                   # MailProvider 인터페이스, Console/HTTP 어댑터, HTML 템플릿
│   ├── openapi/                # Zod OpenAPI 3.1 레지스트리 및 Swagger 마운트
│   └── security/               # scrypt password, sha256/token, HS256 JWT
├── modules/
│   ├── auth/                   # RefreshTokenStore(포트/Mongo), RBAC 엔진, 인증/인가 미들웨어, 인증·비번초기화 API
│   ├── users/                  # User 모델, Self-Service(/me) 및 관리자 사용자 관리 API
│   ├── roles/                  # Role 모델, 시스템 프리셋, 역할 CRUD API
│   └── permissions/            # PermissionSnapshot 모델, 코드 레지스트리(스크립트 전용), 권한 조회 API
└── scripts/                    # permissions-init, permissions-append, seed-roles, seed-users
seeds/
└── users.example.json          # 복수 계정 시딩 예시 (seeds/*.json 은 .gitignore 제외)
tests/
├── setup/mongo-memory.ts       # mongodb-memory-server 테스트 하네스
├── unit/                       # 순수 단위 테스트
└── integration/                # API·모델·스크립트·E2E 통합 테스트
```

---

## 3. 절대 불변 아키텍처 규칙 (Invariants)

1. **PII 저장 최소화**
   - `UserModel`에 `email` 필드를 추가하지 마세요. 사내 사용자 필드는 `userId`, `org`, `partname`을 기준으로 유지합니다.
   - 메일 발송 주소는 발송 시점에만 `${user.userId}@${env.MAIL_FIXED_DOMAIN}`으로 동적 조합합니다.
   - Soft Delete된 사용자의 `userId`는 사내 감사 추적을 위해 영구 점유합니다(Partial Unique Index로 재사용을 허용하지 않음).
   - 어떤 API 응답이나 로그에도 `passwordHash`, 원문 비밀번호, 원문 토큰을 노출하지 마세요.

2. **`RefreshTokenStore` 저장소 추상화 (Redis 전환 대비)**
   - 인증·사용자 비즈니스 로직은 반드시 `src/modules/auth/refresh-token.store.ts`의 `RefreshTokenStore` 인터페이스만 사용하세요.
   - `RefreshTokenModel`을 `refresh-token.model.ts`와 `mongo-refresh-token.store.ts` 외부에서 직접 import하지 마세요.
   - `RefreshTokenStore` 인터페이스에 Mongoose/`ObjectId` 타입을 누출하지 마세요(`userId: string` 유지).

3. **Append-only 단위 권한 스냅샷 & RBAC 평가**
   - `permission_snapshots` 문서는 불변입니다. 기존 스냅샷을 수정·삭제하지 말고 `permissions:append`로 신규 버전을 추가하세요.
   - 런타임 코드(`rbac.engine.ts`, `permissions.service.ts`, `roles.service.ts` 등)는 `permissions.registry.ts`를 import하지 말고 반드시 DB 최신 `PermissionSnapshot`만 조회하세요.
   - 권한 평가는 단순 Allow 정확 매칭 `(활성 역할 권한 합집합) ∩ (최신 스냅샷 키 집합)`으로 수행합니다(와일드카드·Explicit Deny 미사용).

4. **로깅 규약 (`winston` Console Logger)**
   - `src/` 내부에서 `console.log`/`console.error`/`console.warn`을 직접 호출하지 마세요.
   - 반드시 `AppLogger` (`logger.child('<module>')`)를 사용하세요.
   - Prefix 형식 `[YYYY-MM-DD HH:mm:ss.SSS][<I|D|W|E>][<module>]`, 환경별 colorize 정책(`development`/`test` ON, `stage`/`production` OFF + compact 한 줄), 민감 키 재귀 마스킹(`redactSensitiveData`)을 유지하세요.

5. **Express 5 & TypeScript ESM 규약**
   - 모든 로컬 상대 import는 `.js` 확장자를 명시하세요(`NodeNext`).
   - Express 5에서 `req.query`는 읽기 전용 getter입니다. `req.query`를 재할당하지 말고 `validateRequest`가 채우는 `req.validated`를 사용하세요.
   - 라우터 등록 시 정적 경로(`/me`, `/me/password`, `/snapshots`)를 파라미터 경로(`/:id`)보다 먼저 등록하세요.
   - 비밀번호 해싱은 Node 내장 `node:crypto` `scrypt` + `timingSafeEqual`만 사용합니다(네이티브 바이너리 패키지 금지).

6. **보안 가드레일 유지**
   - `isSystem: true` 역할은 `?force=true`를 전달해도 삭제를 차단합니다(`403 ROLE_SYSTEM_PROTECTED`).
   - 활성 사용자에게 할당된 일반 역할은 기본 `409 ROLE_IN_USE`, `?force=true` 시 Soft Delete를 허용합니다.
   - 관리자의 본인 계정 Soft Delete(`400 USER_SELF_ACTION_FORBIDDEN`) 및 본인 `SUPER_ADMIN` 역할 회수(`400 USER_SELF_ROLE_LOCKOUT`)를 차단합니다.
   - 이메일 비밀번호 초기화는 `ENABLE_EMAIL_PASSWORD_RESET=false` 시 `403 FEATURE_DISABLED`, 활성 시 미존재·비활성·삭제 계정에 대해서도 동일 `200 OK`를 반환해 계정 열거를 방지합니다.

---

## 4. 표준 검증 및 운영 명령어

코드 수정 후 커밋 전 반드시 아래 검증을 통과시키세요:

```bash
npm run typecheck   # src + tests 전체 타입체크 (0 errors 필수)
npm run build       # dist/ 프로덕션 ESM 빌드
npm test            # Vitest 전체 단위/통합/E2E 테스트 (외부 MongoDB 불필요)
```

초기 부트스트랩 및 시딩 CLI:

```bash
npm run permissions:init
npm run permissions:append -- --note "변경 사유"
npm run seed:roles
npm run seed:users -- --file ./seeds/users.local.json --dry-run
npm run seed:users -- --file ./seeds/users.local.json
```

---

## 5. 변경 시 동기화 체크리스트

- **새 API 엔드포인트 추가**: Zod 스키마 정의 → `openApiRegistry` 모듈 레벨 등록 → `validateRequest` 적용 → 표준 Envelope(`sendSuccess`) 응답 → 통합 테스트 추가.
- **새 단위 권한 추가**: `src/modules/permissions/permissions.registry.ts` 수정 → `permissions:append` 실행 → 라우트에 `requirePermission('<key>')` 연결.
- **새 환경변수 추가**: `src/config/env.ts` Zod 스키마 추가 → `.env.example` 주석 포함 반영 → `tests/unit/env.test.ts` 테스트 추가.
- **커스텀 규칙 확장 위치**:
  - 공통 규칙: `AGENTS.md` (본 문서)
  - Claude Code 전용/경로별 규칙: `CLAUDE.md`, `.claude/rules/*.md`
  - Antigravity 전용 규칙: `.agents/rules/*.md`
