---
paths:
    - "src/scripts/**"
    - "seeds/**"
---

# 운영 CLI 스크립트 및 시드 데이터 규칙

이 경로의 파일을 추가하거나 수정할 때 아래 항목을 반드시 확인하세요.

1. **멱등성 & Fail-fast 검증**
    - 모든 시딩/마이그레이션 스크립트는 여러 번 재실행해도 기존 데이터를 덮어쓰거나 손상시키지 않는 멱등(idempotent) 동작을 보장해야 합니다.
    - DB 쓰기 전에 전체 입력 파일·스키마·중복 키·참조 역할 존재 여부를 사전 검증하고, 오류가 있으면 0건 반영 후 실패 종료합니다.

2. **테스트 가능 구조 & CLI 엔트리포인트**
    - 비즈니스 로직은 순수 export 함수(`initPermissionSnapshot`, `appendPermissionSnapshot`, `seedInitialRoles`, `seedUsers`)로 분리해 통합 테스트에서 직접 호출할 수 있게 유지하세요.
    - CLI 실행부는 `isDirectExecution(import.meta.url)` 가드로 감싸고, `finally`에서 반드시 `disconnectDatabase()`를 호출하세요.
    - 출력은 모두 `createLogger(...).child('script')`를 사용하며, 비밀번호나 시크릿 원문은 절대 로깅하지 마세요.

3. **시드 파일 보안**
    - 실제 비밀번호나 운영 계정 정보가 담긴 `seeds/*.json` 파일은 절대 Git에 커밋하지 마세요(`.gitignore`에 의해 `seeds/*.example.json`만 예외 허용).
    - 스키마가 바뀌면 `seeds/users.example.json`과 `tests/integration/scripts.test.ts`를 함께 갱신하세요.
