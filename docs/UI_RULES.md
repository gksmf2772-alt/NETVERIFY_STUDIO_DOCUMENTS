# UI Rules

## 1. 기본 원칙

- 사용자가 요청하지 않은 UI 변경을 하지 않는다.
- 기존 색상, 간격, 폰트, 버튼 스타일과 레이아웃을 임의 변경하지 않는다.
- 기능 수정 중 디자인 개선을 끼워 넣지 않는다.
- UI 수정 전 Lazyweb 근거 조사와 기존 화면 캡처를 수행한다.
- UI 수정 후 변경 전후 캡처와 상호작용 검증을 남긴다.
- `NETVERIFY_STUDIO_DESIGN_GUIDE.md`의 token, IA, 접근성 계약을 따른다.

## 2. 변경 가능 항목

사용자가 명시적으로 요청했거나 해당 capability 수직 slice가 승인된 경우에만 다음을 변경한다.

- 색상
- 폰트
- 간격
- 레이아웃
- 메뉴 구조
- 아이콘
- 버튼 스타일
- 카드 스타일
- 모달 디자인
- 반응형 동작

## 3. 제품 고유 불변 규칙

- navigation과 action은 build capability manifest에서 파생한다.
- 미구현 기능은 disabled placeholder가 아니라 완전히 숨긴다.
- V1에는 Run pause/resume이 없다. Viewer의 `표시 일시정지`와 혼합하지 않는다.
- `FAILED`, `INCONCLUSIVE`, `ERROR`, `ABORTED_ENGINE_CRASH`를 손실 없이 구분한다.
- Safety class는 단일 위험도로 축약하지 않고 독립 행의 집합으로 표시한다.
- Listener readiness는 local bind, firewall, remote probe를 독립 표시한다.
- NETCONF candidate confirmed-commit은 장비 지원과 모든 안전 gate가 유효할 때만 활성화한다.
- Candidate regular-commit, writable-running과 Watchdog UI는 V1에 만들지 않는다.
- SECRET_BEARING 원본은 기본 화면·clipboard·bundle에서 평문으로 노출하지 않는다.

## 4. UI 수정 시 필수 확인

- 데스크톱 화면 확인
- 1366×768 및 1920×1080 확인
- 100/125/150/200% DPI 확인
- Light/Dark/High Contrast 확인
- Keyboard-only 및 focus return 확인
- NVDA accessible name/role/state 확인
- 주요 버튼·입력·스크롤 확인
- 콘솔·네트워크 오류 확인
- 변경 전후 캡처 저장

## 5. 캡처 저장 위치

```text
docs/verification/screenshots/<YYYY-MM-DD>/<task-name>/
```
