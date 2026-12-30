---
trigger: model_decision
description: Apply this checklist when adding or modifying API endpoints, RBAC permissions, domain models, environment variables, or CLI scripts in auth-framework.
---

# Backend Change Checklist (Antigravity Workspace Rule)

새로운 API, 단위 권한, 환경변수 또는 CLI 스크립트를 추가·수정할 때 아래 체크리스트를 적용하세요.

## 1. 새 API 엔드포인트 추가 시

- [ ] Zod 요청/응답 스키마 정의 (`*.schema.ts`) 및 `openApiRegistry` 모듈 레벨 1회 등록
- [ ] `validateRequest` 적용 및 `req.validated` 사용 (`req.query` 직접 재할당 금지)
- [ ] 정적 라우트(`/me`, `/snapshots`)가 파라미터 라우트(`/:id`)보다 위에 선언되었는지 확인
- [ ] 관리자 API에 `authenticate` + `requirePermission('<key>')` 미들웨어 연결
- [ ] 응답 DTO에 `passwordHash`, `email` 등 금지 필드가 포함되지 않는지 확인
- [ ] `tests/integration/`에 정상·권한 거부(`403`)·입력 오류(`400`) 테스트 추가

## 2. 단위 권한 추가/변경 시

- [ ] `src/modules/permissions/permissions.registry.ts`의 `PERMISSION_CATALOG` 수정
- [ ] 런타임 코드가 `permissions.registry.ts`를 직접 참조하지 않는지 확인(DB 최신 스냅샷만 사용)
- [ ] 변경 반영 절차(`npm run permissions:append -- --note "..."`) 및 영향받는 역할/테스트 업데이트

## 3. 환경변수 추가/변경 시

- [ ] `src/config/env.ts` Zod 스키마 및 조건부 검증(`superRefine`) 반영
- [ ] `.env.example`에 한국어 주석과 기본 예시 추가 (`loadEnv(dotenv.parse(...))` 통과 확인)
- [ ] `tests/unit/env.test.ts` 테스트 케이스 추가

## 4. 완료 전 필수 검증

- [ ] `npm run typecheck && npm run build && npm test` 전부 통과
- [ ] `src/` 내 직접 `console.*` 호출 0건 유지
