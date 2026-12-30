# Express 5 통합 (`createAuthKit`)

`auth-framework/express`는 호스트 Express 5 앱에 인증·RBAC 미들웨어와 라우터를 타입 안전하게 마운트하는 단일 조립 진입점 `createAuthKit<TUser, TPermission>`을 제공합니다.

## 제네릭 타입 전파

`createAuthKit<TUser, TPermission, TCreateExtra, TUpdateExtra, TListFilter>(config)`를 한 번 생성하면 아래 구성 요소 전체로 호스트 고유의 타입이 자동 전파됩니다.

- **`services`**: `auth`, `users`, `roles`, `permissions`, `rbac`
- **`middleware`**:
    - `authenticate`: Bearer Access Token 검증 → 사용자 활성/미삭제 확인 → `tokenVersion` 일치 확인 → 실시간 RBAC 권한 평가 → `WeakMap` 컨텍스트 저장
    - `requirePermission(key: TPermission)`: 단일 단위 권한 정확 매칭
    - `requireAnyPermission(keys: readonly TPermission[])`: 복수 권한 중 하나 이상 보유 확인
- **`context`**:
    - `getAuthContext(req)`: `AuthUserContext<TUser, TPermission> | undefined`
    - `requireAuthContext(req)`: 미인증 시 `AppError(401, ErrorCode.AUTH_UNAUTHORIZED)` throw
- **`routers`**: 목적별로 분리된 6개 라우터 팩토리

## 분리된 라우터 6종과 마운트 순서

`/users` 엔드포인트는 호스트가 자체 프로필 CRUD를 소유하는 경우를 고려해 3개로 분리되어 있습니다.

| 라우터 팩토리                           | 제공 엔드포인트                                                                      | 마운트 시 주의사항                                          |
| --------------------------------------- | ------------------------------------------------------------------------------------ | ----------------------------------------------------------- |
| `createAuthRouter(options?)`            | `POST /signup`, `/login`, `/refresh`, `/logout`, `/logout-all`                       | 커스텀 `signupBodySchema` 및 `extractSignupExtra` 주입 가능 |
| `createUserSelfRouter()`                | `GET /me`, `PATCH /me/password`                                                      | **반드시 `/:id` 파라미터 라우터보다 먼저 마운트**           |
| `createUserProfileCrudRouter(options?)` | `GET /`, `GET /:id`, `PATCH /:id`                                                    | 호스트가 자체 프로필 API를 작성할 경우 생략 가능            |
| `createUserAdminActionsRouter()`        | `PATCH /:id/approval`, `POST /:id/roles`, `DELETE /:id/roles/:roleId`, `DELETE /:id` | 가입 승인·역할 부여/회수·Soft Delete 전용                   |
| `createRolesRouter()`                   | `GET /`, `POST /`, `GET /:id`, `PATCH /:id`, `DELETE /:id`                           | 최신 DB 권한 스냅샷 기반 키 검증                            |
| `createPermissionsRouter()`             | `GET /`, `GET /snapshots`                                                            | 정적 `/snapshots`가 선행 등록됨                             |

## `WeakMap` 컨텍스트와 Express 5 `req.query` 준수

- 호스트 앱이 자체 미들웨어에서 `(req as any).auth`를 다른 타입으로 사용하더라도 `auth-framework`의 `WeakMap` 컨텍스트와 절대 충돌하지 않습니다.
- Express 5에서 `req.query`는 읽기 전용 getter이므로 `validateRequest`는 `req.query`를 재할당하지 않고 내부 `WeakMap`에 저장하며, 핸들러에서는 `getValidated(req)`로 검증된 `body`, `query`, `params`를 조회합니다.

## Refresh Token 전송 모드 (`body` vs `cookie`)

| 항목                        | `transport: "body"`                   | `transport: "cookie"`                                                                                                                                |
| --------------------------- | ------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------- |
| 로그인·리프레시 응답        | `data.refreshToken` 필드로 반환       | `Set-Cookie` 헤더로 발급(`data.refreshToken` 생략)                                                                                                   |
| `/refresh`, `/logout` 입력  | JSON body `{ "refreshToken": "..." }` | `Cookie` 헤더에서 자동 추출(`cookie-parser` 선행 필요)                                                                                               |
| 쿠키 경로 (`cookie.path`)   | 해당 없음                             | **하드코딩 없음** — 마운트 경로(예: `"/api/v1/auth"` 또는 `"/custom/identity"`)를 명시적으로 설정                                                    |
| 실패·세션 종료 시 쿠키 정리 | 해당 없음                             | `/refresh` `401` 실패(`AUTH_TOKEN_MISSING` 제외), `/logout`, `/logout-all`, `/me/password` 시 동일 `path`/`sameSite`/`secure`/`domain`으로 즉시 삭제 |

> `cookie.sameSite: "none"` 사용 시 브라우저 정책에 따라 HTTPS 환경에서 `cookie.secure: true`를 함께 지정해야 합니다.

## 응답 직렬화 & 에러 전파

- **에러 전파**: 모든 미들웨어·라우터는 `AppError`를 `next(err)`로 위임합니다. 호스트 에러 핸들러에서 `err instanceof AppError`로 직접 처리하거나, 라이브러리의 `createErrorHandler(logger)`를 바로 마운트할 수 있습니다.
- **성공 응답 직렬화**: 기본 Envelope은 `{ success: true, data, meta: { requestId?, timestamp, pagination? } }`이며, `http.serializer` 옵션으로 호스트 표준 포맷으로 교체할 수 있습니다.
- **식별자 파라미터 검증**: Mongoose 24-hex ObjectId 등 호스트 고유 ID 형식이 필요하면 `http.idParamSchema` / `http.userRoleParamSchema` 옵션으로 Zod 스키마를 주입합니다.
