# Express 5 통합 (`createQuickstartAuthKit` & `createAuthKit`)

`auth-framework/express`(및 루트 `auth-framework`)는 호스트 Express 5 앱에 인증·RBAC·비밀번호 초기화 미들웨어와 라우터를 타입 안전하게 마운트하는 두 가지 동형 팩토리 `createQuickstartAuthKit`과 `createAuthKit`을 제공합니다.

## 제네릭 타입 전파

`createAuthKit<TUser, TPermission, TCreateExtra, TUpdateExtra, TListFilter>(config)`(또는 `createQuickstartAuthKit`)를 한 번 생성하면 아래 구성 요소 전체로 호스트 고유의 타입이 자동 전파됩니다.

- **`services`**: `auth`, `users`, `roles`, `permissions`, `rbac`, 선택적 `passwordReset` (`passwordReset` 설정 시 활성화)
- **`middleware`**:
    - `authenticate`: Bearer Access Token 검증 → 사용자 활성/미삭제 확인 → `tokenVersion` 일치 확인 → 실시간(또는 캐시 경유) RBAC 권한 평가 → `WeakMap` 컨텍스트 저장
    - `requirePermission(key: TPermission)`: 단일 단위 권한 정확 매칭
    - `requireAnyPermission(keys: readonly TPermission[])`: 복수 권한 중 하나 이상 보유 확인
- **`context`**:
    - `getAuthContext(req)`: `AuthUserContext<TUser, TPermission> | undefined`
    - `requireAuthContext(req)`: 미인증 시 `AppError(401, ErrorCode.AUTH_UNAUTHORIZED)` throw
- **`createRouter(options?)`**: 전체 서브 라우터를 안전한 순서로 한 번에 마운트하는 통합 라우터 팩토리
- **`routers`**: 세밀한 경로 커스터마이징이 필요할 때 사용하는 목적별 분리 라우터 팩토리 (`createPasswordResetRouter` 포함 최대 7종)

> `AuthKitRepositories`의 리프레시 토큰 저장소 키는 `refreshTokenStore` 단일 이름으로 통일되어 있습니다 (`{ users, roles, permissionSnapshots, refreshTokenStore }`).

## 통합 마운트: `authKit.createRouter(options?)`

대부분의 서비스는 단일 마운트 한 줄로 모든 인증·RBAC 라우트를 안전하게 연결할 수 있습니다.

```ts
app.use("/api/v1", authKit.createRouter());
```

`authKit.createRouter(options?)`는 내부적으로 아래 경로와 순서를 보장합니다.

1. `/auth/password-reset` (`createAuthKit({ passwordReset })` 구성 시 자동 마운트, `passwordReset: false`로 비활성화 가능)
2. `/auth` (`signup`, `login`, `refresh`, `logout`, `logout-all` — `auth.rateLimiters` 슬롯 지원)
3. `/users`: **정적 경로(`/me`, `/me/password`)를 파라미터 경로(`/:id`)보다 항상 먼저 등록** (`userSelf` → `userProfileCrud` → `userAdminActions`)
4. `/roles`
5. `/permissions`

특정 서브 라우터가 불필요하거나 호스트가 자체 구현을 소유할 때는 각 키에 `false`를 전달해 선택적으로 제외할 수 있습니다(예: `authKit.createRouter({ userProfileCrud: false })`).

## 분리된 라우터 팩토리 (고급 커스터마이징)

호스트가 경로 prefix를 독립적으로 배치해야 한다면 `authKit.routers.*`를 직접 마운트할 수 있습니다.

| 라우터 팩토리                           | 제공 엔드포인트                                                                      | 마운트 시 주의사항                                                                    |
| --------------------------------------- | ------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------- |
| `createAuthRouter(options?)`            | `POST /signup`, `/login`, `/refresh`, `/logout`, `/logout-all`                       | 커스텀 `signupBodySchema`, `extractSignupExtra`, `rateLimiters` 주입 가능             |
| `createPasswordResetRouter?.(options?)` | `POST /request`, `POST /confirm`                                                     | `passwordReset` 설정 시 제공, `ResponseSerializer`·쿠키 자동 정리·`rateLimiters` 지원 |
| `createUserSelfRouter()`                | `GET /me`, `PATCH /me/password`                                                      | **반드시 `/:id` 파라미터 라우터보다 먼저 마운트**                                     |
| `createUserProfileCrudRouter(options?)` | `GET /`, `GET /:id`, `PATCH /:id`                                                    | 호스트가 자체 프로필 API를 작성할 경우 생략 가능                                      |
| `createUserAdminActionsRouter()`        | `PATCH /:id/approval`, `POST /:id/roles`, `DELETE /:id/roles/:roleId`, `DELETE /:id` | 가입 승인·역할 부여/회수·Soft Delete 전용                                             |
| `createRolesRouter()`                   | `GET /`, `POST /`, `GET /:id`, `PATCH /:id`, `DELETE /:id`                           | 최신 DB 권한 스냅샷 기반 키 검증                                                      |
| `createPermissionsRouter()`             | `GET /`, `GET /snapshots`                                                            | 정적 `/snapshots`가 선행 등록됨                                                       |

## `WeakMap` 컨텍스트와 Express 5 `req.query` 준수

- 호스트 앱이 자체 미들웨어에서 `(req as any).auth`를 다른 타입으로 사용하더라도 `auth-framework`의 `WeakMap` 컨텍스트와 절대 충돌하지 않습니다.
- Express 5에서 `req.query`는 읽기 전용 getter이므로 `validateRequest`는 `req.query`를 재할당하지 않고 내부 `WeakMap`에 저장하며, 핸들러에서는 `getValidated(req)`로 검증된 `body`, `query`, `params`를 조회합니다.

## Refresh Token 전송 모드 (`body` vs `cookie`)

| 항목                        | `transport: "body"`                   | `transport: "cookie"`                                                                                                                                                                |
| --------------------------- | ------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| 로그인·리프레시 응답        | `data.refreshToken` 필드로 반환       | `Set-Cookie` 헤더로 발급(`data.refreshToken` 생략)                                                                                                                                   |
| `/refresh`, `/logout` 입력  | JSON body `{ "refreshToken": "..." }` | `Cookie` 헤더에서 자동 추출(`cookie-parser` 선행 필요)                                                                                                                               |
| 쿠키 경로 (`cookie.path`)   | 해당 없음                             | **하드코딩 없음** — 마운트 경로(예: `"/api/v1/auth"` 또는 `"/custom/identity"`)를 명시적으로 설정                                                                                    |
| 실패·세션 종료 시 쿠키 정리 | 해당 없음                             | `/refresh` `401` 실패(`AUTH_TOKEN_MISSING` 제외), `/logout`, `/logout-all`, `/me/password`, `/auth/password-reset/confirm` 시 동일 `path`/`sameSite`/`secure`/`domain`으로 자동 삭제 |

> `cookie.sameSite: "none"` 사용 시 브라우저 정책에 따라 HTTPS 환경에서 `cookie.secure: true`를 함께 지정해야 합니다.

## 응답 직렬화 & DB 비종속 에러 핸들링

- **에러 전파 및 `ErrorMapper`**: 모든 미들웨어·라우터는 `AppError`를 `next(err)`로 위임합니다. `createErrorHandler({ logger, errorMappers })`는 기본적으로 특정 DB 드라이버에 의존하지 않으며, Mongoose를 사용할 때는 `auth-framework/mongoose`의 `createMongooseErrorMapper()`를 주입해 `11000` 중복 키(`409 CONFLICT`), `CastError`(`400 INVALID_ID`), `ValidationError`(`400 VALIDATION_ERROR`)를 정규화합니다.
- **성공 응답 직렬화**: 기본 Envelope은 `{ success: true, data, meta: { requestId?, timestamp, pagination? } }`이며, `http.serializer` 옵션으로 호스트 표준 포맷으로 교체하면 `password-reset`을 포함한 모든 라우터에 일괄 적용됩니다.
- **식별자 파라미터 검증**: Mongoose 24-hex ObjectId 등 호스트 고유 ID 형식이 필요하면 `http.idParamSchema` / `http.userRoleParamSchema` 옵션으로 Zod 스키마를 주입합니다.
