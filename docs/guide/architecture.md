# 아키텍처 & Subpath 경계

`auth-framework`는 단일 npm 패키지로 배포되지만, 내부는 프레임워크·DB 비종속 도메인 코어와 선택형 어댑터로 엄격히 계층화되어 있으며 **8개의 Subpath Exports**를 제공합니다.

## 8개 Subpath 구조

| Subpath                                  | 주요 역할                                                                                                                             | `mongoose` 필요 |
| ---------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------- | :-------------: |
| `auth-framework`                         | `createAuthKit`, `AppError`, `ErrorCode` 및 핵심 타입 편의 진입점                                                                     |     아니오      |
| `auth-framework/core`                    | 도메인 서비스 4종, 포트 5종, `RbacEngine`, `DEFAULT_AUTH_PERMISSIONS`, 보안 유틸, 순수 Zod 스키마, `AuthLogger`/`redactSensitiveData` |     아니오      |
| `auth-framework/mongoose`                | `Connection`·컬렉션 DI 기반 Mongoose 9 모델·리포지토리·토큰 스토어 팩토리                                                             |       예        |
| `auth-framework/express`                 | `createAuthKit`, `WeakMap` 컨텍스트, 미들웨어, 분리된 라우터 6종, 쿠키 유틸, 응답 직렬화기·에러 핸들러                                |     아니오      |
| `auth-framework/password-reset`          | 선택형 `PasswordResetService`, `createPasswordResetRouter`, `ConsoleMailProvider`, `HttpMailApiProvider`                              |     아니오      |
| `auth-framework/password-reset/mongoose` | Optional `mongoose` 격리 전용 `createMongoosePasswordResetTokenStore` / 모델 팩토리                                                   |       예        |
| `auth-framework/cli`                     | 호스트 스크립트에서 호출하는 프로그래매틱 스냅샷·역할·사용자 시딩 유틸                                                                |     아니오      |
| `auth-framework/testing`                 | DB 없는 테스트용 In-memory 저장소 5종, `MockMailProvider`, 테스트 토큰 픽스처                                                         |     아니오      |

> 최신 `package.json` 기준 ESM/CJS 산출물 경로 및 의존성 표는 자동 생성되는 [Subpath Exports & 의존성 레퍼런스](../reference/subpaths.md)에서 항상 최신 상태를 확인할 수 있습니다.

## 호스트 충돌 방지 불변식 (Zero Side-Effects)

라이브러리는 `"sideEffects": false`를 유지하며 `src/` 전역에서 아래 규칙을 ESLint와 정적 게이트로 강제합니다.

1. **`process.env` / `dotenv` 직접 참조 금지**: 모든 설정(`JwtConfig`, `RefreshTokenConfig`, `AuthPolicyConfig`, `PasswordResetConfig`)은 명시적 Config 객체로 DI합니다.
2. **전역 `declare global` 금지**: `Express.Request` 전역 타입을 오염시키지 않습니다. 인증 컨텍스트와 검증 결과는 내부 `WeakMap` 기반의 `getAuthContext(req)` / `getValidated(req)`로만 접근합니다.
3. **로거·OpenAPI·보안 헤더 분리**: `winston`, `helmet`, `swagger-ui-express`, `@asteasolutions/zod-to-openapi`는 호스트 앱 책임입니다. 라이브러리는 최소 `AuthLogger` 인터페이스(`noopLogger` 기본값)와 순수 Zod v4 스키마만 제공합니다.
4. **Optional `mongoose` 엄격 격리**: `mongoose` import는 `auth-framework/mongoose`와 `auth-framework/password-reset/mongoose`로만 격리되며, 모든 도메인 포트 ID는 `ObjectId`가 아닌 `string`을 사용합니다.
5. **소유권 분리**:
    - **권한 & 역할 프리셋**: 라이브러리는 RBAC 엔진과 기본 Auth 관리 권한 정의(`DEFAULT_AUTH_PERMISSIONS`)만 제공합니다. 전체 서비스 권한 셋과 역할 프리셋은 호스트 앱이 단독 소유합니다.
    - **User 모델**: `UserRepository<TUser extends CoreUser>` 포트로 추상화되어 있어 호스트가 자체 User 스키마를 소유하거나 기본 `DefaultUser` 어댑터를 선택 사용할 수 있습니다.

## 참조 앱 (`examples/reference-app/`)

단독 실행 가능한 풀스택 예제(Express 5 + Mongoose 9 + Winston + Helmet + Swagger/OpenAPI + Docker/Nginx)는 저장소의 `examples/reference-app/` 디렉터리에서 라이브러리 조립 레퍼런스로 확인할 수 있습니다.
