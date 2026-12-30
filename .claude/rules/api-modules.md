---
paths:
    - "src/modules/**"
    - "src/shared/**"
---

# API 모듈 및 공용 레이어 개발 규칙

이 경로의 코드를 추가하거나 수정할 때 아래 항목을 반드시 확인하세요.

1. **입력 검증 & Express 5 안전성**
    - 모든 `body`, `query`, `params`는 Zod 스키마 + `validateRequest`로 검증합니다.
    - 쿼리 불리언 파라미터는 `z.coerce.boolean()` 대신 `z.enum(['true', 'false']).default('false').transform((v) => v === 'true')` 패턴을 사용하세요(`'false'`가 `true`로 변환되는 함정 방지).
    - Express 5의 `req.query`는 재할당하지 않고 `req.validated`에서 파싱된 값을 읽습니다.

2. **응답 & 에러 포맷 통일**
    - 성공 응답은 `sendSuccess(res, data, statusCode, meta)`로 반환합니다.
    - 비즈니스 예외는 `AppError(statusCode, ErrorCode.<CODE>, message, details?)`를 사용하며, 새 에러 코드는 `src/shared/errors/app-error.ts`에 추가합니다.
    - 목록 조회는 `buildPaginationMeta(page, limit, total)`를 사용하고, 사용자 입력 기반 `RegExp` 검색은 반드시 메타문자를 이스케이프하세요.

3. **OpenAPI & 라우팅**
    - 새 엔드포인트는 해당 모듈의 `*.schema.ts` 모듈 최상위에서 `openApiRegistry.registerPath(...)`로 1회만 등록합니다(`createApp()` 반복 호출 시 중복 등록 방지).
    - 정적 경로(`/me`, `/snapshots` 등)는 항상 동적 파라미터 경로(`/:id`)보다 먼저 등록합니다.

4. **격리 경계**
    - `RefreshTokenModel`은 `mongo-refresh-token.store.ts` 외부에서 import하지 않습니다.
    - `permissions.registry.ts`는 런타임 서비스/미들웨어에서 import하지 않습니다.
    - 로깅은 `logger.child('<module>')`만 사용하며 `console.*`를 호출하지 않습니다.
