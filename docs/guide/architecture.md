# 아키텍처 & Subpath 경계

`auth-framework`는 단일 npm 패키지로 배포되지만, 내부는 프레임워크·DB 비종속 도메인 코어와 선택형 어댑터로 엄격히 계층화되어 있으며 **8개의 Subpath Exports**를 제공합니다.

## 8개 Subpath 구조

| Subpath                                  | 주요 역할                                                                                                                                                   | `mongoose` 필요 |
| ---------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------- | :-------------: |
| `auth-framework`                         | `createQuickstartAuthKit`, `createAuthKit`, `createInMemoryRbacCache`, `createInMemoryLoginAttemptLimiter`, `AppError`, `ErrorCode` 등 핵심 편의 진입점     |     아니오      |
| `auth-framework/core`                    | 도메인 서비스 4종, 포트 5종, `RbacEngine`, 멀티키/비대칭 JWT, `InMemoryRbacCacheAdapter`, `InMemoryLoginAttemptLimiter`, `AuthAuditEvent`, 순수 Zod 스키마  |     아니오      |
| `auth-framework/mongoose`                | `Connection`·컬렉션 DI 기반 순수 `CoreUser` 스키마·선언적 `MongooseUserExtension`(`createMongooseUserRepository`), `createMongooseErrorMapper`, 토큰 스토어 |       예        |
| `auth-framework/express`                 | `createQuickstartAuthKit`, `createAuthKit`, 통합 `createRouter()`, 분리된 라우터 6종, `WeakMap` 컨텍스트, 미들웨어, 직렬화기·확장형 `createErrorHandler`    |     아니오      |
| `auth-framework/password-reset`          | 선택형 `PasswordResetService`, `createPasswordResetRouter`(`ResponseSerializer`·쿠키 자동 정리 통합), `ConsoleMailProvider`, `HttpMailApiProvider`          |     아니오      |
| `auth-framework/password-reset/mongoose` | Optional `mongoose` 격리 전용 `createMongoosePasswordResetTokenStore` / 모델 팩토리                                                                         |       예        |
| `auth-framework/cli`                     | 호스트 스크립트에서 호출하는 `bootstrapAuth`, `runAuthCli`, `initPermissionSnapshot`, `appendPermissionSnapshot`, `seedRoles`, `seedUsers`                  |     아니오      |
| `auth-framework/testing`                 | DB 없는 테스트용 In-memory 저장소 5종, `MockMailProvider`, 테스트 토큰 픽스처                                                                               |     아니오      |

> 최신 `package.json` 기준 ESM/CJS 산출물 경로 및 의존성 표는 자동 생성되는 [Subpath Exports & 의존성 레퍼런스](../reference/subpaths.md)에서 항상 최신 상태를 확인할 수 있습니다.

## 점진적 도입 (Progressive Dev Kit) 구조

`auth-framework`는 동일한 `AuthKit` 반환 인터페이스를 공유하는 두 가지 팩토리로 로컬 프로토타이핑에서 프로덕션까지 끊김 없이 승격할 수 있습니다.

1. **제로 DB 프로토타입 (`createQuickstartAuthKit`)**: 인메모리 저장소 5종, 임시 CSPRNG HS256 키, 기본 권한/역할/시드 계정 부트스트랩을 한 번에 구성합니다.
2. **프로덕션 승격 (`createAuthKit`)**: `createMongooseRepositories` 또는 커스텀 저장소·캐시·감사 훅·로그인 시도 제한기를 주입해 동일한 `authKit.createRouter()` 및 `authKit.middleware` 코드를 그대로 재사용합니다.

## 호스트 충돌 방지 불변식 (Zero Side-Effects)

라이브러리는 `"sideEffects": false`를 유지하며 `src/` 전역에서 아래 규칙을 ESLint와 정적 게이트로 강제합니다.

1. **`process.env` / `dotenv` 직접 참조 금지**: 모든 설정(`JwtConfig`, `RefreshTokenConfig`, `AuthPolicyConfig`, `PasswordResetConfig`)은 명시적 Config 객체로 DI합니다.
2. **전역 `declare global` 금지**: `Express.Request` 전역 타입을 오염시키지 않습니다. 인증 컨텍스트와 검증 결과는 내부 `WeakMap` 기반의 `getAuthContext(req)` / `getValidated(req)`로만 접근합니다.
3. **로거·OpenAPI·보안 헤더 분리**: `winston`, `helmet`, `swagger-ui-express`, `@asteasolutions/zod-to-openapi`는 호스트 앱 책임입니다. 라이브러리는 최소 `AuthLogger` 인터페이스(`noopLogger` 기본값)와 순수 Zod v4 스키마만 제공합니다.
4. **Optional `mongoose` 엄격 격리**: `mongoose` import는 `auth-framework/mongoose`와 `auth-framework/password-reset/mongoose`로만 격리되며, 모든 도메인 포트 ID는 `ObjectId`가 아닌 `string`을 사용합니다. Express `createErrorHandler`도 기본적으로 DB 비종속이며 필요 시 `createMongooseErrorMapper()`를 주입합니다.
5. **소유권 분리**:
    - **권한 & 역할 프리셋**: 라이브러리는 RBAC 엔진과 기본 Auth 관리 권한 정의(`DEFAULT_AUTH_PERMISSIONS`)만 제공합니다. 전체 서비스 권한 셋과 역할 프리셋은 호스트 앱이 단독 소유합니다.
    - **User 모델**: 기본 Mongoose 스키마는 순수 `CoreUser`(`createCoreUserSchema`)만 포함합니다. 호스트 고유 필드(`tenantId`, `org`, `partname` 등)는 `MongooseUserExtension`으로 선언적 확장하거나 자체 `UserRepository<TUser extends CoreUser>` 구현체를 주입합니다.

## 참조 앱 (`examples/reference-app/`)

단독 실행 가능한 풀스택 예제(Express 5 + Mongoose 9 + Winston + Helmet + Swagger/OpenAPI + Docker/Nginx + `examples/reference-app/seeds/users.example.json`)는 저장소의 `examples/reference-app/` 디렉터리에서 라이브러리 조립 레퍼런스로 확인할 수 있습니다.
