# NetVerify Studio

NetVerify Studio는 Windows 11에서 통신장비의 표준 프로토콜 기능을 검증하고 원본·정규화 결과·환경·손실 정보를 하나의 증적 계약으로 보존하는 데스크톱 워크벤치입니다.

현재 저장소는 **로컬 기능 구현 단계**입니다. 출시 승인·전체 acceptance 연결은 아직
진행 중이지만, 아래 기반 기능과 protocol/storage/NMS 기능군을 로컬에서 실행할 수 있습니다.

- 프로젝트의 Run/Step/Safety 상태 어휘
- V1 NETCONF `candidate + confirmed-commit` 쓰기 preflight와 exact-fixture 실행기
- transport-agnostic NETCONF base:1.0/1.1 incremental framing codec
- verified SSH channel을 주입받는 NETCONF session/RPC correlation worker
- capability-aware NETCONF get/get-config/close-session 및 subtree/XPath 요청 빌더
- RFC 8525 YANG Library module/revision/feature/deviation inventory, 의미 hash와
  exact raw/unknown XML 보존
- RFC 5277 capability-bound create-subscription, stream/subtree/XPath/replay 요청과
  interleave·replayComplete·notificationComplete 수명주기
- AsyncSSH 기반 strict host-key/algorithm/credential/raw-subsystem transport adapter와
  실제 localhost TCP client/server loopback
- POST-V1 `candidate regular-commit`/`writable-running` public API 미노출
- typed secret redaction
- AES-256-GCM secret artifact envelope
- Windows DPAPI `CurrentUser` data-key wrapping
- 기획서 FR/Capability/AC 집계 검사
- 전체 FR 257개/Capability 95개/AC 59개의 추적성 원장과 양방향 drift 검사
- RFC Editor 원문·공개 errata 해시를 고정한 NETCONF O-02 승인 후보
- RFC 5277/6241/6242/8525 기반 NETCONF 골든 픽스처 12종과 변조 검증기
- Netopeer2/libnetconf2/ncclient 검증 전용 소스 태그·커밋·아카이브 해시
- CPython 3.12/AsyncSSH/cryptography/PySide6 고정 dependency lock
- build capability manifest 기반 PySide6/Qt Widgets 데스크톱 셸
- collector/storage와 독립된 viewer-only 표시 일시정지, bounded catch-up/sampling과 follow 상태
- 1천만 행 server-cursor fixture를 위한 max 200 pagination, bounded cache와 sampled live update 기반 PySide6 대량 표
- POST-V1·미구현 기능과 topology/assignment·일반 export/compare·Run pause/resume·위험 NETCONF 경로를 차단하는 V1 UI 노출 정책
- UI/Engine/worker/storage/CLI Windows process entrypoint와 portable bundle 사전 검증기

추적성 원장에는 NETCONF read edge 6개, RFC 5277 notification edge 1개와 candidate
write edge 6개, 합계 13개가 executable case로 연결되었고 나머지 acceptance edge
257개는 pending입니다.
NETCONF 골든 픽스처는 로컬 검증을 통과했고 독립 oracle 소스도 선정했으며,
AsyncSSH adapter는 실제 localhost TCP에서 password·encrypted private key 인증,
NETCONF hello와 read RPC를 왕복했습니다. 읽기 요청 빌더는 get/get-config/
close-session, subtree filter와 peer capability가 있을 때만 사용하는 XPath filter를
결정적으로 생성합니다. YANG Library parser는 로컬 read 필수 FR 6/6을 채우고 exact
raw reply/library/unknown extension을 보존합니다. Write executor는 승인된 exact XML
fixture에 한해 lock/edit/optional validate/confirmed/post-check/confirm/unlock과
실패·cancel cleanup, session 종료 후 timeout before-state hash 검증을 수행합니다.
RFC 5277 subscriber는 default/explicit stream, NETCONF-qualified subtree/XPath
filter, timezone-aware replay/stopTime을 결정적으로 만들고 exact notification
XML/hash와 completion marker 상태를 보존합니다. non-interleave session은
close-session만 허용하고 bounded replay의 replayComplete 이후에는 정상 RPC
window를 엽니다.
confirmed-commit reply 대기 중 취소로 서버 적용 여부가 불명확하면 이를 명시적으로
기록하고 cancel을 시도한 뒤 session을 종료해 재사용을 차단합니다.
물리·가상 장비, 독립 oracle, 별도 Engine process-kill과 owner 승인은 아직 없습니다.
따라서 로컬 구현이 존재하더라도 실제 장비·독립 oracle·portable executable과 전체
acceptance 근거가 없는 capability는 release-ready로 표시하지 않습니다.

## 기준 문서

- `NETVERIFY_STUDIO_PROJECT_SPEC.md` — 기능·안전·데이터·API·수용 계약
- `NETVERIFY_STUDIO_DESIGN_GUIDE.md` — IA·화면·접근성·시각 검수 계약
- `docs/requirements/traceability.yaml` — 기계 판독 가능한 전체 FR/Capability/AC 원장
- `docs/protocol-baseline.yaml` — O-02 protocol 문서·errata·승인 gate
- `tests/fixtures/netconf/manifest.yaml` — NETCONF 골든 픽스처 해시·RFC·예상 의미
- `docs/PROJECT_STATE.md` — 현재 상태와 다음 세션 인계
- `docs/FEATURE_PROGRESS.md` — 전체 capability 진행률과 완료·부분 완료 범위
- `docs/VERIFICATION.md` — 실제 검증 명령

## 개발 환경

- 기준: CPython 3.12 x64
- 현재 런타임 의존성: `asyncssh==2.24.0`, `cryptography==48.0.1`, `pyyaml==6.0.3`, `pyarrow==25.0.0`, `duckdb==1.5.5`, `pyside6==6.10.1`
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

## Portable 빌드

승인된 `PyInstaller==6.21.0` build dependency가 설치된 Windows CPython 3.12 x64
환경에서 다음 명령으로 shared one-dir folder, manifest와 ZIP을 생성한다.

```powershell
.venv\Scripts\python.exe tools\build_portable.py --version 1.0.0 --build-id <build-id>
.venv\Scripts\python.exe tools\smoke_portable.py .codex-tmp\portable-build\NetVerifyStudio-1.0.0-windows-x64.zip --receipt .codex-tmp\portable-build\offline-smoke-receipt.json
```

빌드에는 `README_FIRST.md`, schema, fixture, profile, build capability manifest와
설치된 runtime dependency/license 문서가 포함된다. 스모크 명령은 ZIP을 새 임시 폴더에
풀고 UI/Engine/worker/storage/CLI를 별도 프로세스로 실행하며 loopback Syslog와 프로그램
폴더 무변경을 확인한다.

현재 머신의 기본 `python`이 3.10이면 위 검증은 호환성 smoke로만 간주합니다. 지원 판정은 Python 3.12 x64에서 다시 실행해야 합니다.

`tools.traceability check --release-gate`는 남은 257개 executable edge가 모두 연결될
때까지, `tools.protocol_baseline --require-approved`는 골든 픽스처의 외부
검증·독립 oracle 상호운용·owner 승인이 끝날 때까지 의도적으로 실패합니다. 일반
구조 검사는 미완료 상태를 숨기지 않고 pending/unsupported로 보고하면서 통과합니다.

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
Generic NETCONF session은 read/subscription operation만 허용합니다. Write RPC는
승인 context, exact fixture hash, live target/capability와 expiry를 다시 검사하는
전용 executor의 private single-operation 경로에서만 전송됩니다. 정상 경로는
lock/edit/optional validate/confirmed/post-check/confirm/unlock이고, 실패·cancel은
stage-correct cancel/discard/unlock을 시도합니다. 이 로컬 scripted-peer 근거는 실제
DUT나 별도 Engine process-kill rollback 증거가 아닙니다.
AsyncSSH adapter는 port 830, 명시적 fingerprint pin 또는 known-hosts, exact
algorithm allowlist와 단일 password/private-key 인증 방식만 허용합니다.
localhost loopback은 logical port 830 요청을 먼저 검증한 뒤 충돌을 피하도록
OS-assigned listener port에만 연결하는 시험 connector를 사용합니다. 이는 실제
socket 근거이지만 장비 또는 독립 oracle 상호운용 근거는 아닙니다.
