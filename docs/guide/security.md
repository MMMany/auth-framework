# 보안 모델 & 가드레일

`auth-framework`는 호스트 앱이 커스텀 저장소나 라우터 구성을 조합하더라도 아래 보안 불변식을 코어 레벨에서 일관되게 강제합니다.

## 1. 인증 & 비밀번호 저장

- **네이티브 의존성 없는 암호화**: Node.js 내장 `node:crypto`의 `scrypt`(`N=16384, r=8, p=1, keylen=64`)와 `timingSafeEqual`만 사용합니다.
- **타이밍 사이드채널 완화**: 로그인 시 미존재하거나 Soft Delete된 계정에 대해서도 `DUMMY_PASSWORD_HASH`로 동일한 `scrypt` 검증 연산을 수행해 응답 시간 차이를 균일화합니다.
- **멀티키 회전 & 비대칭 JWT (`JwtConfig`)**:
    - `HS256` 대칭 키 회전: `kid` 헤더와 `verificationSecrets`(배열 또는 `kid` 맵)으로 무중단 키 교체를 지원합니다.
    - `RS256` / `ES256` 비대칭 서명: `privateKey` / `publicKey` 및 `verificationKeys`(`kid` 맵)을 지원합니다.
    - **알고리즘 혼동 차단**: `verifyAccessToken`은 설정된 단일 알고리즘만 `algorithms: [algorithm]`으로 고정 검증하며, `alg: "none"`, 타 알고리즘 토큰, 미등록 `kid`, `issuer`/`audience` 불일치를 모두 `401 AUTH_TOKEN_INVALID`로 거부합니다.
- **로그인 시도 제한 (`LoginAttemptLimiter`) & Rate Limiter 슬롯**:
    - `createInMemoryLoginAttemptLimiter` 또는 커스텀(예: Redis) `LoginAttemptLimiter`를 주입하면 반복 로그인 실패 시 `429 AUTH_UNAUTHORIZED`(`details.retryAfterSeconds`)로 계정을 보호하고 로그인 성공 시 카운터를 초기화합니다.
    - `auth.rateLimiters` (`signup`, `login`, `refresh`) 및 `passwordReset.rateLimiters` (`request`, `confirm`) 슬롯으로 IP 기반 Express Rate Limiter 미들웨어를 결합할 수 있습니다.
- **PII 및 비밀 정보 비노출**:
    - 순수 `CoreUser` 계약에 `email` 필드를 강제하지 않습니다.
    - 모든 서비스 DTO와 `defaultSerializeUser`는 `passwordHash`(및 내부 `tokenVersion`)를 제거해 반환합니다.
    - `redactSensitiveData`는 `password`, `newPassword`, `currentPassword`, `passwordHash`, `refreshToken`, `accessToken`, `token`, `authorization`, `cookie`, `secret`, `apiKey` 키를 대소문자 구분 없이 재귀 마스킹하며 순환 참조(`WeakSet`)를 `"[Circular]"`로 안전하게 처리합니다.

## 2. 세션 회전 · 재사용(Replay) 탐지 · 즉시 무효화

- **Opaque Refresh Token Rotation**: Refresh Token 원문은 클라이언트에 한 번만 반환되며 저장소에는 SHA-256 해시만 기록합니다.
- **Replay 탐지 시 Family 전체 폐기**: 이미 회전·폐기된 Refresh Token이 재전송되거나 동시 회전 경합이 발생하면 동일 `familyId` 체인 전체를 즉시 폐기하고 `401 AUTH_TOKEN_REUSE_DETECTED`를 반환합니다.
- **즉시성 있는 토큰 무효화**: 아래 4가지 이벤트에서는 `tokenVersion + 1`과 `refreshTokenStore.revokeAllByUserId()`가 함께 실행되어, 아직 만료되지 않은 Access Token도 다음 요청에서 즉시 `401 AUTH_TOKEN_REVOKED` 또는 `401 AUTH_USER_INACTIVE`로 차단됩니다.
    1. 본인 비밀번호 변경 (`PATCH /me/password`)
    2. 이메일 비밀번호 초기화 확정 (`POST /auth/password-reset/confirm`)
    3. 전체 기기 로그아웃 (`POST /auth/logout-all`)
    4. 관리자 사용자 Soft Delete (`DELETE /users/:id`)

## 3. 가입 정책 · Append-only RBAC · 관리자 잠금 방지 가드레일

- **가입 승인 정책 (`signupPolicy`)**: 기본값 `"APPROVAL_REQUIRED"`는 신규 가입자를 `PENDING`으로 생성해 승인 전 로그인을 `403 AUTH_ACCOUNT_NOT_ACTIVE`로 차단하며, 동시 `APPROVE`/`REJECT` 요청은 저장소의 원자적 상태 조건 필터로 1건만 성공시키고 패자에게 `409 USER_INVALID_STATUS_TRANSITION`을 반환합니다. 즉시 활성화가 필요한 서비스는 `"AUTO_ACTIVE"`를 선택할 수 있습니다.
- **권한 교집합 평가**: 런타임 유효 권한은 항상 `(활성 역할 권한 합집합) ∩ (최신 DB 권한 스냅샷 키 집합)`으로 계산합니다. 와일드카드(`*`)나 Explicit Deny를 두지 않아 권한 해석이 결정적이며, 신규 스냅샷에서 제거된 권한은 기존 역할에 남아 있더라도 즉시 무효화됩니다.
- **시스템 역할 보호**: `isSystem: true` 역할은 `?force=true`를 전달해도 삭제가 차단됩니다(`403 ROLE_SYSTEM_PROTECTED`).
- **사용 중 역할 보호**: 활성 사용자에게 할당된 일반 역할은 기본 `409 ROLE_IN_USE`로 차단되며, `?force=true` 명시 시에만 Soft Delete를 허용합니다.
- **관리자 본인 잠금 방지**:
    - 본인 계정 Soft Delete 차단 (`400 USER_SELF_ACTION_FORBIDDEN`)
    - 본인 시스템 관리자 역할(`systemRoleCodes.superAdmin`, 기본 `SUPER_ADMIN`) 회수 차단 (`400 USER_SELF_ROLE_LOCKOUT`)
- **Soft Delete 감사 추적**: 삭제된 계정의 `userId`는 영구 점유되어 재가입으로 기존 감사 이력이 덮어씌워지는 것을 방지합니다.
- **감사 이벤트 훅 (`onAuditEvent`)**: 20종의 주요 보안·관리 이벤트(`auth.login.locked`, `auth.refresh.reuse_detected`, `user.approved`, `role.soft_deleted` 등)를 외부 SIEM/감사 로그로 전달할 수 있으며, 리스너의 동기 예외나 비동기 거절은 내부 격리되어 인증/관리 흐름을 중단시키지 않고 비밀번호·해시·원문 토큰을 페이로드에 포함하지 않습니다.

> 전체 에러 코드 목록은 자동 생성되는 [ErrorCode 레퍼런스](../reference/error-codes.md)를 참고하세요.
