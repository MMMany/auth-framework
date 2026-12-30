---
trigger: model_decision
description: Apply these security review gates whenever modifying authentication, JWT, refresh tokens, RBAC evaluation, password reset, user deletion, or role deletion logic.
---

# Security Review Gates (Antigravity Workspace Rule)

인증·세션·RBAC·비밀번호·삭제 로직을 수정할 때 아래 보안 게이트를 반드시 검증하세요.

1. **Refresh Token 저장소 & Replay 방어**
    - `RefreshTokenStore` 인터페이스를 통해서만 세션에 접근(`RefreshTokenModel` 직접 import 금지).
    - 폐기/회전된 Refresh Token 재전송 또는 동시 회전 경합 시 동일 `familyId` 전체를 폐기하고 `401 AUTH_TOKEN_REUSE_DETECTED` 반환.
    - `REFRESH_TOKEN_TRANSPORT=cookie` 모드에서 `/auth/refresh`가 `401` 실패(`AUTH_TOKEN_MISSING` 제외)하면 `HttpOnly` 쿠키를 즉시 정리.

2. **즉시성 있는 토큰 무효화 & 실시간 권한 평가**
    - 비밀번호 변경, 비밀번호 초기화 확정, 전체 로그아웃, 사용자 Soft Delete 시 `tokenVersion` 증가 + `refreshTokenStore.revokeAllByUserId()` 호출.
    - 미만료 Access Token이라도 사용자 삭제·비활성화(`401`), 역할 회수/삭제(`403`), 최신 스냅샷에서 제거된 권한(`403`)이 즉시 차단되는지 확인.

3. **사이드채널 & 계정 열거 방어**
    - 로그인 시 미존재·삭제 계정에도 `DUMMY_PASSWORD_HASH`로 동일 `scrypt` 연산을 수행해 타이밍 차이를 최소화.
    - 이메일 비밀번호 초기화 요청 시 미존재·`PENDING`·`REJECTED`·Soft Delete 계정에도 토큰 생성·메일 발송 없이 활성 계정과 동일한 `200 OK` 반환.

4. **관리자 가드레일**
    - `isSystem: true` 역할 삭제 차단 (`403 ROLE_SYSTEM_PROTECTED`, `?force=true` 포함).
    - 활성 사용자에게 할당된 역할 삭제는 기본 `409 ROLE_IN_USE`, `?force=true` 시 Soft Delete 허용.
    - 관리자 본인 Soft Delete(`400 USER_SELF_ACTION_FORBIDDEN`) 및 본인 `SUPER_ADMIN` 회수(`400 USER_SELF_ROLE_LOCKOUT`) 차단.
