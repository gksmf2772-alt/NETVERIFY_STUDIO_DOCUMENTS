# NetVerify Studio

NetVerify Studio는 Windows 11에서 통신장비의 표준 프로토콜 기능을 검증하고 원본·정규화 결과·환경·손실 정보를 하나의 증적 계약으로 보존하는 데스크톱 워크벤치입니다.

현재 저장소는 **M0/E1 bootstrap 단계**입니다. 이 첫 수직 조각에는 다음만 구현되어 있습니다.

- 프로젝트의 Run/Step/Safety 상태 어휘
- V1 NETCONF `candidate + confirmed-commit` 쓰기 preflight 정책
- POST-V1 `candidate regular-commit`/`writable-running` 선행 차단
- typed secret redaction
- AES-256-GCM secret artifact envelope
- Windows DPAPI `CurrentUser` data-key wrapping
- 기획서 FR/Capability/AC 집계 검사
- 전체 FR 257개/Capability 95개/AC 59개의 추적성 원장과 양방향 drift 검사
- RFC Editor 원문·공개 errata 해시를 고정한 NETCONF O-02 승인 후보
- RFC 5277/6241/6242/8525 기반 NETCONF 골든 픽스처 12종과 변조 검증기
- Netopeer2/libnetconf2/ncclient 검증 전용 소스 태그·커밋·아카이브 해시
- CPython 3.12/cryptography 고정 dependency lock

추적성 원장의 실행 가능한 acceptance edge 270개는 아직 비어 있습니다. NETCONF 골든 픽스처는 로컬 검증을 통과했고 독립 oracle 소스도 선정했지만, pinned runtime을 이용한 외부 상호운용 검증과 owner 승인은 아직 없습니다. 따라서 NETCONF wire adapter, Engine/API, 저장소 writer, PySide6 UI는 구현되지 않았고 NETCONF capability도 지원 완료로 표시하지 않습니다.

## 기준 문서

- `NETVERIFY_STUDIO_PROJECT_SPEC.md` — 기능·안전·데이터·API·수용 계약
- `NETVERIFY_STUDIO_DESIGN_GUIDE.md` — IA·화면·접근성·시각 검수 계약
- `docs/requirements/traceability.yaml` — 기계 판독 가능한 전체 FR/Capability/AC 원장
- `docs/protocol-baseline.yaml` — O-02 protocol 문서·errata·승인 gate
- `tests/fixtures/netconf/manifest.yaml` — NETCONF 골든 픽스처 해시·RFC·예상 의미
- `docs/PROJECT_STATE.md` — 현재 상태와 다음 세션 인계
- `docs/VERIFICATION.md` — 실제 검증 명령

## 개발 환경

- 기준: CPython 3.12 x64
- 현재 런타임 의존성: `cryptography`
- 대상 OS: Windows 11 x64

의존성을 설치할 수 있는 Python 3.12 환경에서:

```powershell
uv sync --frozen --python 3.12
```

## 검증

```powershell
uv run python -m unittest discover -s tests -t . -v
uv run python tools/check_spec_counts.py
uv run python -m tools.traceability check
uv run python -m tools.netconf_fixtures check
uv run python -m tools.protocol_baseline
uv run python -m compileall -q src tests tools
```

현재 머신의 기본 `python`이 3.10이면 위 검증은 호환성 smoke로만 간주합니다. 지원 판정은 Python 3.12 x64에서 다시 실행해야 합니다.

`tools.traceability check --release-gate`는 270개 executable edge가 모두 연결될 때까지, `tools.protocol_baseline --require-approved`는 골든 픽스처의 외부 검증·독립 oracle 상호운용·owner 승인이 끝날 때까지 의도적으로 실패합니다. 일반 구조 검사는 미완료 상태를 숨기지 않고 pending/unsupported로 보고하면서 통과합니다.

## 안전 경계

NETCONF 쓰기는 임의 XML 전송 API가 아닙니다. 다음 조건을 모두 만족한 `candidate.confirmed` 경로만 V1 preflight를 통과합니다.

- 대상 allowlist
- Lab opt-in
- 장비의 candidate/confirmed-commit/cancel-commit capability
- 승인된 exact YANG schema 또는 exact XML fixture
- 대상·scenario·parameter·inventory·policy·fixture·before snapshot·timeout에 결합된 유효 승인
- before snapshot
- 30~600초 confirmed timeout

독립 Recovery Watchdog가 필요한 regular-commit과 writable-running 자동화는 V1에서 차단됩니다.
