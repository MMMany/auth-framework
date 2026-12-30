---
layout: home

hero:
    name: auth-framework
    text: Express 5 + Mongoose 인증·RBAC 라이브러리
    tagline: JWT 인증, Refresh Token 회전·재사용 탐지, 가입 승인, Append-only 단위 권한 스냅샷 RBAC, 선택형 비밀번호 초기화를 In-process로 조립하는 Dual ESM/CJS TypeScript 라이브러리
    actions:
        - theme: brand
          text: 빠른 시작
          link: /guide/getting-started
        - theme: alt
          text: 아키텍처 & Subpath
          link: /guide/architecture
        - theme: alt
          text: TypeScript API 문서
          link: /api/

features:
    - title: 제로 부수효과 & 호스트 친화적 설계
      details: process.env, dotenv, declare global, console.*, winston, OpenAPI 부수효과를 코어에서 완전히 제거해 호스트 앱과 충돌 없이 결합됩니다.
    - title: 제네릭 기반 고가용성 DX
      details: createAuthKit<TUser, TPermission> 제네릭 팩토리로 호스트 고유의 User 모델과 도메인 권한 유니온을 미들웨어·라우터·WeakMap 컨텍스트까지 타입 안전하게 전파합니다.
    - title: 5개 영속성 포트 & Optional Mongoose
      details: User, Role, PermissionSnapshot, RefreshToken, PasswordResetToken을 string ID 포트로 분리해 Mongoose DI, 커스텀 User 모델, Redis, In-memory 테스트 하네스를 자유롭게 교체합니다.
    - title: 보안 가드레일 기본 내장
      details: scrypt + timingSafeEqual, Refresh Token Family Replay 폐기, tokenVersion 즉시 무효화, 타이밍 균일화, 계정 열거 방어, 시스템 역할·관리자 본인 잠금 차단을 코어에서 강제합니다.
---
