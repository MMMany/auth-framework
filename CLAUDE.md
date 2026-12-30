# Claude Code Project Instructions

@AGENTS.md

---

## Claude Code 전용 작업 지침

1. **공통 규칙 우선**: 프로젝트 아키텍처, 불변식, 검증 명령어는 위 `@AGENTS.md`를 단일 진실 원천(SSOT)으로 따릅니다. 공통 규칙을 수정할 때는 `CLAUDE.md`가 아닌 `AGENTS.md`를 갱신하세요.
2. **경로별 세부 규칙**: 특정 디렉터리를 수정할 때 `.claude/rules/`의 경로 스코프 규칙이 자동 적용됩니다.
    - `.claude/rules/api-modules.md` (`src/modules/**`, `src/shared/**`)
    - `.claude/rules/scripts-and-seeds.md` (`src/scripts/**`, `seeds/**`)
3. **작업 흐름**:
    - 비자명한 기능 변경이나 버그 수정은 실패 테스트 작성(Red) → 최소 구현(Green) → `npm run typecheck && npm run build && npm test` 검증 순서로 진행하세요.
    - 변경 범위 밖의 기존 코드를 임의로 포맷팅하거나 리팩토링하지 마세요.
4. **개인 로컬 오버라이드**: 개인 개발 환경 전용 지침이 필요하면 Git에서 무시되는 `CLAUDE.local.md`를 생성해 사용하세요.
