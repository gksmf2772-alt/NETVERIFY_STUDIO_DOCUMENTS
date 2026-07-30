# Project State

## 1. 프로젝트 개요

- 목적: Windows 11에서 벤더 비종속 표준 프로토콜 기반 통신장비 기능을 재현 가능하게 검증하고 증적을 보존한다.
- 주요 사용자: 검증 엔지니어, 자동화 엔지니어, protocol 개발자, 결과 리뷰어
- 핵심 기능: protocol client/server/collector/generator, safe scenario, 통합 판정·증적, 시험용 NMS
- 기술 스택: CPython 3.12 x64, PySide6/Qt Widgets, asyncio/qasync, SQLite, Parquet, DuckDB

## 2. 현재 작업

- 작업명: 저장소 bootstrap, 추적성 원장, NETCONF O-02/쓰기·골든 픽스처·증적 암호화 기반
- 작업 브랜치: `feature/bootstrap-netconf-write`
- 시작일: 2026-07-30
- 현재 상태: M0 정의 원장, NETCONF 골든 픽스처 12종, O-02 oracle 소스 pin을 포함한 bootstrap 수직 조각 구현·로컬 검증 완료. 외부 상호운용과 owner 승인은 pending이며 전체 프로젝트는 진행 중
- 관련 파일:
  - `NETVERIFY_STUDIO_PROJECT_SPEC.md`
  - `NETVERIFY_STUDIO_DESIGN_GUIDE.md`
  - `docs/requirements/traceability.yaml`
  - `docs/protocol-baseline.yaml`
  - `tests/fixtures/netconf/`
  - `schemas/`
  - `src/netverify/netconf/write_policy.py`
  - `src/netverify/security/`
  - `tests/`
  - `tools/netconf_fixtures.py`
  - `tools/protocol_baseline.py`
  - `uv.lock`

## 3. 요구사항

### 포함 범위

- 새 Git 저장소와 별도 작업 브랜치
- V1 NETCONF candidate confirmed-commit write를 필수 capability로 승격
- NETCONF write가 wire I/O 전에 거쳐야 할 안전 preflight
- regular-commit/writable-running POST-V1 선행 차단
- typed secret redaction
- AES-256-GCM secret artifact envelope
- DPAPI CurrentUser data-key wrapping
- 기획서 집계 자동 검사
- 전체 FR/Capability/AC 정의와 matrix 양방향 추적성 원장
- executable case edge와 release gate 분리
- NETCONF RFC/errata exact byte/hash O-02 승인 후보
- NETCONF wire/state/fault 골든 픽스처 12종과 O-02 역할 10개 로컬 검증
- Netopeer2/libnetconf2/ncclient 검증 전용 소스 태그·커밋·아카이브 SHA-256 pin
- O-02 owner/fixture/oracle 미승인 capability의 `unsupported` 강제
- 기본 프로젝트·검증·UI 보존 문서

### 제외 범위

- NETCONF SSH/XML wire adapter
- 실제 장비에 대한 RPC 송신
- 독립 oracle binary/container build와 외부 상호운용 실행
- Engine/API/SQLite/Parquet 구현
- PySide6 UI 구현 및 UI 변경
- Recovery Watchdog
- candidate regular-commit과 writable-running 자동화
- MSI, Windows Service, 코드 서명

### 미정 사항

- O-02 NETCONF owner 승인
- 독립 oracle runtime OCI digest와 양방향 상호운용 결과
- 영구 vault와 durable nonce reservation 저장 schema
- 실제 NETCONF library 선택 ADR

### 사용자 확인 사항

- 사용자가 2026-07-30에 V1 NETCONF write 포함을 명시했다.
- 암호화와 기타 세부사항은 안전한 기본값으로 Codex가 결정하도록 위임했다.

## 4. 결정 사항

| 날짜 | 결정 | 이유 | 영향 범위 |
|---|---|---|---|
| 2026-07-30 | V1 `candidate.confirmed`를 MUST로 승격 | 쓰기 동작을 검증해야 하는 시험 제품 | Spec, design, NETCONF policy, tests |
| 2026-07-30 | regular/running 자동화는 POST-V1 유지 | 독립 failure-domain rollback 부재 | Capability 노출, preflight |
| 2026-07-30 | SECRET_BEARING 보호를 V1 MUST로 승격 | 평문 증적 유출 방지 | Spec, crypto, DPAPI, export 계약 |
| 2026-07-30 | AES-256-GCM + DPAPI CurrentUser 사용 | Windows interactive profile과 기존 보안 계약 일치 | Runtime dependency, vault |
| 2026-07-30 | 원장을 JSON-compatible YAML 1.2로 저장 | 추가 YAML dependency 없이 결정적 생성·검증 | Traceability/O-02 schema와 tooling |
| 2026-07-30 | O-02를 client/mock-server 역할별 pending record로 분리 | 역할 간 support 승격 전파 방지 | 모든 `CAP.NETCONF.*` support gate |
| 2026-07-30 | NETCONF exact wire corpus 12종을 해시 결합 | framing·쓰기 rollback·notification·mock 상태 회귀를 재현 | `tests/fixtures/netconf/`, fixture validator |
| 2026-07-30 | Netopeer2/libnetconf2/ncclient를 검증 전용 oracle 소스로 pin | client/server/native parser의 독립 검증 경로 확보 | O-02 artifacts; product dependency에는 영향 없음 |
| 2026-07-30 | source pin과 상호운용 승인을 분리 | 소스 선정만으로 지원 완료를 오판하지 않기 위함 | O-02는 계속 `pending/unsupported` |

## 5. 변경 이력

| 날짜 | 변경 내용 | 파일 | 이유 |
|---|---|---|---|
| 2026-07-30 | Git 저장소 및 feature branch 생성 | `.git` | main 직접 작업 방지 |
| 2026-07-30 | NETCONF/암호화 기준선 v0.5 반영 | 기획서·디자인 기준서 | 사용자 결정 반영 |
| 2026-07-30 | 프로젝트·도메인·정책·보안 기반 추가 | `pyproject.toml`, `src/` | 첫 수직 구현 |
| 2026-07-30 | 단위·문서 집계 검사 추가 | `tests/`, `tools/` | 회귀와 추적성 기반 |
| 2026-07-30 | Python 3.12 dependency lock 생성 | `uv.lock` | 재현 가능한 개발환경 |
| 2026-07-30 | 전체 추적성 원장·schema·generator·validator 추가 | `docs/requirements/`, `schemas/`, `tools/traceability.py` | 257 FR/95 capability/59 AC drift 차단 |
| 2026-07-30 | NETCONF O-02 snapshot·schema·validator 추가 | `docs/protocol-baseline.yaml`, `tools/protocol_baseline.py` | 미승인 protocol support 선행 차단 |
| 2026-07-30 | 추적성/O-02 결정 기록 | `docs/architecture/adr/0002-*.md` | 다음 세션에서 승인 경계 보존 |
| 2026-07-30 | NETCONF 골든 fixture 12종·schema·generator·validator 추가 | `tests/fixtures/netconf/`, `schemas/netconf-fixture-manifest.schema.json`, `tools/netconf_fixtures.py` | exact byte와 의미·O-02 역할 drift 차단 |
| 2026-07-30 | 독립 oracle 소스 3종 pin과 artifact 검증 강화 | `docs/protocol-baseline.yaml`, `schemas/protocol-baseline.schema.json`, `tools/protocol_baseline.py` | source selection과 실제 interop 승인 분리 |
| 2026-07-30 | fixture/oracle 결정 기록 | `docs/architecture/adr/0003-*.md` | 후속 runtime 상호운용 및 구현 선택 경계 보존 |

## 6. 검증 이력

| 날짜 | 검증 항목 | 명령/방법 | 결과 | 비고 |
|---|---|---|---|---|
| 2026-07-30 | 기준 Python 환경 | CPython 3.12.13 임시 venv + editable install | 통과 | `cryptography==46.0.3` |
| 2026-07-30 | 전체 단위 테스트 | `python -m unittest discover -s tests -t . -v` | 25개 통과 | AES-GCM, AAD, DPAPI 실제 왕복, NETCONF gate 포함 |
| 2026-07-30 | Spec inventory | `python tools/check_spec_counts.py` | 통과 | 257 FR, 95 capability, 59 AC |
| 2026-07-30 | Compile smoke | `python -m compileall -q src tests tools` | 통과 | CPython 3.12.13 |
| 2026-07-30 | Lint/format | Ruff 0.12.7 `check` 및 `format --check` | 통과 | 전체 Python 파일 |
| 2026-07-30 | Dependency lock | `uv lock --check` | 통과 | CPython 3.12, 4 package resolution |
| 2026-07-30 | Git whitespace | `git diff --check` | 통과 | 추적 전 파일은 별도 formatter/검사로 확인 |
| 2026-07-30 | Traceability 구조 | `python -m tools.traceability check` | 통과 | 257 FR, 95 capability, 59 AC; executable edge 270개 pending |
| 2026-07-30 | Traceability release gate | `python -m tools.traceability check --release-gate` | 예상 차단 | 미작성 executable edge 270개를 정확히 거부 |
| 2026-07-30 | O-02 구조와 cached snapshot | `python -m tools.protocol_baseline --snapshot-dir .codex-tmp/protocol-baseline` | 통과 | RFC/errata 8개 exact byte/SHA-256 재확인 |
| 2026-07-30 | O-02 approval gate | `python -m tools.protocol_baseline --require-approved` | 예상 차단 | client/mock-server owner·fixture·oracle 승인 pending |
| 2026-07-30 | 전체 회귀 재검증 | CPython 3.12.13 `python -m unittest discover -s tests -t . -v` | 36개 통과 | 기존 25개 + traceability/O-02 실패 주입·승인 해시 11개 |
| 2026-07-30 | 최종 lint/format/lock | Ruff 0.12.7, `uv lock --check` | 통과 | Python 22개 파일, dependency 4개 |
| 2026-07-30 | NETCONF golden corpus | `python -m tools.netconf_fixtures check` | 통과 | exact artifact 12개, O-02 역할 10개 |
| 2026-07-30 | Fixture/O-02 실패 주입 | `python -m unittest tests.test_netconf_fixtures tests.test_protocol_baseline -v` | 20개 통과 | byte/hash/chunk/DTD/role/schema/oracle cache 변조 차단 |
| 2026-07-30 | O-02 cached evidence 재검증 | `python -m tools.protocol_baseline --snapshot-dir .codex-tmp/protocol-baseline --oracle-source-dir .codex-tmp/oracle-sources` | 통과 | RFC/errata 8개와 oracle source archive 3개 exact byte/SHA-256 |
| 2026-07-30 | JSON Schema 2020-12 | host `jsonschema` verifier로 O-02와 fixture manifest 검증 | 통과 | schema 2개와 instance 2개; product dependency 추가 없음 |
| 2026-07-30 | 전체 회귀 최종 검증 | CPython 3.12.13 `python -m unittest discover -s tests -t . -v` | 50개 통과 | 기존 기능과 신규 NETCONF fixture/O-02 artifact 검사 |
| 2026-07-30 | 전체 정적·lock 검증 | Ruff 0.12.7 `check .`, `format --check src tests tools`, `uv lock --check` | 통과 | Python 24개 파일, dependency 4개 |
| 2026-07-30 | Release gate 원인 검증 | traceability/O-02 stricter commands | 예상 차단 | 미연결 edge 270개, pending O-02 record 2개만 차단 |

## 7. UI 검증 자료

| 날짜 | 화면 | 변경 전 캡처 | 변경 후 캡처 | 비고 |
|---|---|---|---|---|
| 2026-07-30 | 해당 없음 | 해당 없음 | 해당 없음 | 이번 slice는 UI를 변경하지 않음 |

## 8. 남은 작업

- [x] O-02 NETCONF RFC/errata exact snapshot 승인 후보 생성
- [x] NETCONF golden fixture 12종 로컬 생성·검증
- [x] 독립 oracle 공식 source tag·commit·archive hash 선정
- [ ] pinned oracle runtime build와 양방향 상호운용 검증
- [ ] O-02 NETCONF owner·golden fixture·독립 oracle 최종 승인
- [x] Traceability YAML 전체 정의 원장 생성
- [ ] Traceability executable acceptance edge 270개 연결
- [ ] Engine/API/repository E1 골격
- [ ] NETCONF worker
- [ ] DPAPI 다른 Windows 사용자 접근 거부 fixture
- [ ] Durable nonce reservation repository와 재사용 방지
- [ ] 권한·목적·만료·감사에 결합된 secure viewer/export

## 9. 다음 세션 인계 메모

- 현재 브랜치: `feature/bootstrap-netconf-write`
- 마지막으로 완료한 작업: NETCONF 골든 fixture 12종과 변조 검증기, Netopeer2/libnetconf2/ncclient source pin, O-02 artifact 검증 강화
- 다음에 해야 할 작업: pinned oracle runtime을 구성해 corpus 양방향 상호운용 증거를 만들거나 Engine/API/repository E1 골격 진행
- 주의해야 할 점:
  - 시스템 기본 Python은 3.10.11이며 검증용 3.12.13은 `.codex-tmp/`에만 존재한다.
  - 현재 NETCONF 코드는 preflight뿐이며 wire capability를 implemented로 표시하면 안 된다.
  - O-02 두 record는 fixture가 로컬 검증되고 oracle source가 선정되었지만 외부 interop·owner 미승인이므로 `unsupported`를 유지한다.
  - oracle source를 제품 NETCONF 구현으로 채택하면 같은 lineage를 sole oracle로 사용하지 말고 독립 oracle을 추가한다.
  - `*.wire`는 exact byte hash에 결합되므로 줄바꿈을 정규화하지 않는다.
  - Traceability 구조 검사는 통과하지만 release gate는 executable edge 270개가 없어 의도적으로 실패한다.
  - regular-commit/writable-running 요청은 반드시 wire 전 차단한다.
  - durable nonce reservation repository는 아직 없다.
- 실행 명령: 아직 애플리케이션 entry point 없음
- 검증 명령:
  - `python -m unittest discover -s tests -t . -v`
  - `python tools/check_spec_counts.py`
  - `python -m tools.traceability check`
  - `python -m tools.netconf_fixtures check`
  - `python -m tools.protocol_baseline`
  - `python -m compileall -q src tests tools`

## Project Commands

### Install

- `uv sync --frozen --python 3.12`

### Dev

- 아직 없음

### Test

- `uv run python -m unittest discover -s tests -t . -v`

### Lint

- `uvx --from ruff==0.12.7 ruff check .`
- `uvx --from ruff==0.12.7 ruff format --check src tests tools`

### Typecheck

- 아직 도구 미선정

### Build

- 아직 없음

### Preview

- 아직 없음
