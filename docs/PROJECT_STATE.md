# Project State

## 2026-08-10 Workbench product entry-point completion

- Branch: `feature/bootstrap-netconf-write`.
- The normal `nvs-ui` / `python -m netverify.ui` entry point and `--runtime-smoke` now create the same real `WorkbenchWindow`; the legacy capability-list window remains available only as a non-product builder for its existing tests.
- Portable smoke now passes its external data directory through both `NVS_DATA_ROOT` and `NVS_DATA_DIR`, then requires a visible, locally API-ready 19-page Workbench receipt.
- Frozen Workbench startup resolves the staged manifest at `data/build-capability-manifest.json` beside `NetVerifyStudio.exe`.
- Focused verification: 2 entry-point tests passed; entry-point, GUI coverage, and CLI jump together passed 5 tests; all 11 Workbench modules passed 37 tests; target `py_compile` and `git diff --check` passed.
- No visual tokens, layout, navigation, dependencies, release gate, or unsupported capability exposure changed. The full Ultra regression and Windows restricted-token worker checks remain intentionally deferred by the user.

## 2026-08-10 전체 로컬 사용자 기능 GUI 통합 감사

- 작업 브랜치: `feature/bootstrap-netconf-write`
- 현재 상태: 사용자 조작형 로컬 capability를 19개 Workbench 화면으로 모두 연결했음을 runtime service, Local API, page와 action control 기준으로 대조했다.
- 실행 계약: `tests/test_workbench_gui_coverage.py`가 side/compact navigation, 19개 page, 대표 실행 control과 POST-V1 금지 navigation을 검사한다. 실제 좌측 navigation 클릭과 390px selector 전환, API background task 완료, context 동기화, visible horizontal scroll 부재도 검증한다. 결과 화면의 기존 보호 증적 버튼에는 시각 변화 없이 안정적인 object attribute를 부여했다.
- 검증: 직접 관련 Workbench GUI·서비스 34개에 새 실제 navigation 계약 1개를 추가했다. 이번 집중 재검증은 GUI 계약 2개와 CLI jump 1개, `DESIGN.md` compliance, `git diff --check`가 통과했다.
- 근거: `docs/GUI_INTEGRATION_AUDIT.md`, `.superloopy/evidence/frontend/2026-08-10-gui-integration-audit/`, `docs/verification/screenshots/2026-08-10/gui-integration-runtime/`의 19개 desktop page 캡처, 390/768 shell·수정 화면, SHA-256 runtime receipt.
- 범위 경계: 내부 safety/runtime capability는 별도 사용자 화면이 필요하지 않다. unsupported·POST-V1 기능은 안전 노출 정책상 계속 숨긴다. 전체 저장소 suite, 장시간, 실제 장비·독립 oracle, NVDA/DPI matrix는 최종 Ultra 검증에 남겨두며 현재 변경은 아직 커밋하지 않았다.
- 완료 게이트: Superloopy가 과거 전체 suite를 재실행했을 때 697개 중 26 failure, 3 error, 1 skip이었다. 이 중 26건의 source/profile/traceability/manifest hash drift는 프로필 16개, 실행 사례 21개와 공식 생성 manifest를 동기화해 직접 관련 60개 테스트 및 `tools.traceability check`, `tools.capability_manifest check` 통과로 복구했다. 남은 3건은 GUI와 무관한 Windows worker privilege 제한 토큰 실행 환경 오류이며, 사용자 지시에 따라 장시간 전체 suite 재실행은 최종 Ultra 검증에 남겼다. 직접 관련 Workbench GUI·서비스 34개는 통과 상태를 유지한다.

## 2026-08-10 대화형 자격 증명 금고 GUI 통합

- 브랜치/상태: `feature/bootstrap-netconf-write`; CurrentUser DPAPI 자격 증명의 생성, 동일 ID CAS 교체, 확인 기반 tombstone 폐기, 접근 감사 조회를 Workbench와 인증 Local API에 통합했다. 전체 GUI 통합 목표는 계속 진행 중이며 아직 커밋하지 않았다.
- 비밀 경계: GUI와 API는 공개 메타데이터·비밀 필드 이름·버전만 제공하며 평문은 반환하거나 표시하지 않는다. `SECRET_VIEW`와 현재 소비 경로가 없는 `API_TOKEN`은 제품 UI에서 제외했다.
- 실제 검증: DPAPI 생성 → version 2 교체 → 새 비밀 resolve → 허용/거부 감사 → 폐기 → 폐기 후 resolve 실패를 확인했다. 기존 `kind` 생략 생성은 NETCONF 암호 기본값으로 호환된다.
- 검증: 자격 증명·금고·Workbench runtime 27개 테스트와 1280/768/390 Qt 캡처가 통과했다. 자료는 `docs/verification/screenshots/2026-08-10/credential-vault-gui/`와 `.superloopy/evidence/frontend/2026-08-10-credential-vault-gui/`에 있다.

## 1. 프로젝트 개요

- 목적: Windows 11에서 벤더 비종속 표준 프로토콜 기반 통신장비 기능을 재현 가능하게 검증하고 증적을 보존한다.
- 주요 사용자: 검증 엔지니어, 자동화 엔지니어, protocol 개발자, 결과 리뷰어
- 핵심 기능: protocol client/server/collector/generator, safe scenario, 통합 판정·증적, 시험용 NMS
- 기술 스택: CPython 3.12 x64, AsyncSSH 2.24.0, cryptography 48.0.1, PyYAML 6.0.3, PyArrow 25.0.0, DuckDB 1.5.5, PySide6/Qt Widgets, asyncio/qasync, SQLite

## 2. 현재 작업

- 작업명: Core protocol baseline/build capability support gate, Core traceability/build capability manifest, API-backed command CLI, Safe Scenario YAML DSL·core runner·evidence manifest/API 대조, SNMP Trap/Inform, Local API, Syslog, SNMP manager, Run/Step·Project/Device service, SQLite repository, NETCONF 로컬 기능군
- 작업 브랜치: `feature/bootstrap-netconf-write`
- 시작일: 2026-07-30
- 현재 상태: worker parser/collector/protocol/CPU의 bounded serialized exchange, Windows Job 격리와 heartbeat/generation/resource supervision, typed secret redaction, AES-256-GCM durable evidence protection과 effective-SID/DPAPI CurrentUser interactive credential vault, O-02 protocol baseline, safe Scenario, SQLite schema v9, 인증 Local API/CLI, FR/CAP/AC 원장과 주요 Evidence 기능을 로컬 구현했다. 저장소·Windows preflight·장비 CLI·SNMP·Flow·NTP·TACACS·RADIUS·NMS·성능 판정·portable runtime과 UI 다섯 capability 및 POST-V1 NETCONF 두 Watchdog path를 로컬 구현했다. 실제 데스크톱 작업대에는 NETCONF, SSH/Telnet, SNMP, Syslog, FTP/FTPS/TFTP, NetFlow v5/v9·IPFIX, NTPv4, RADIUS와 TACACS+ AAA 로컬 실행·통합 결과·보호 증적 조회 및 NMS Inventory/Status/Alarm/Timeline을 연결했다. `CAP.FLOW.VENDOR.AGGREGATION`은 Nokia 7750 SR OS cflowd NetFlow v8까지, `CAP.NMS.TOPOLOGY`는 bounded discovery evidence snapshot/diff까지 로컬 구현했으며 두 POST-V1 capability는 V1에 계속 비노출이다. 2026-08-06 로컬 최종 검증에서 전체 회귀·Ruff·의존성·fixture·traceability·최신 portable build/offline smoke를 통과했다.
- 전체 기능 진행도: acceptance executable edge 99/270(36.7%), release-ready capability 0/95(0.0%), action-profile manifest 일관성 95/95. 로컬 전체 테스트 663개는 통과했지만 실제 장비·독립 oracle·O-02 승인과 171개 release executable edge가 남아 있으므로 release-ready 수치는 승격하지 않는다. 상세 근거는 `docs/FEATURE_PROGRESS.md`에 유지한다.
- 관련 파일:
  - `NETVERIFY_STUDIO_PROJECT_SPEC.md`
  - `NETVERIFY_STUDIO_DESIGN_GUIDE.md`
  - `docs/requirements/traceability.yaml`
  - `docs/protocol-baseline.yaml`
  - `docs/FEATURE_PROGRESS.md`
  - `src/netverify/radius/`
  - `tests/test_radius_server.py`
  - `tests/fixtures/netconf/`
  - `tests/cases/netconf-codec-profile.json`
  - `tests/cases/netconf-read-request-profile.json`
  - `tests/cases/netconf-yang-library-profile.json`
  - `tests/cases/netconf-notification-profile.json`
  - `tests/cases/netconf-write-executor-profile.json`
  - `tests/cases/netconf-asyncssh-profile.json`
  - `tests/cases/netconf-asyncssh-loopback-profile.json`
  - `tests/cases/storage-repository-profile.json`
  - `tests/cases/local-api-profile.json`
  - `tests/cases/syslog-udp-profile.json`
  - `tests/cases/syslog-edge-profile.json`
  - `tests/cases/syslog-tcp-profile.json`
  - `tests/cases/syslog-tls-profile.json`
  - `tests/cases/syslog-generator-profile.json`
  - `tests/cases/snmp-manager-profile.json`
  - `tests/cases/snmp-v3-profile.json`
  - `tests/cases/snmp-set-profile.json`
  - `tests/cases/snmp-mib-profile.json`
  - `tests/cases/snmp-agent-v1v2-profile.json`
  - `schemas/`
  - `src/netverify/netconf/codec.py`
  - `src/netverify/netconf/read_requests.py`
  - `src/netverify/netconf/yang_library.py`
- `src/netverify/netconf/notifications.py`
  - `src/netverify/netconf/mock_server.py`
  - `src/netverify/netconf/mock_transport.py`
  - `src/netverify/netconf/session.py`
  - `src/netverify/netconf/asyncssh_transport.py`
  - `src/netverify/netconf/write_policy.py`
  - `src/netverify/netconf/write_executor.py`
  - `src/netverify/engine/`
  - `src/netverify/storage/`
  - `src/netverify/syslog/`
  - `src/netverify/snmp/`
  - `src/netverify/flow/`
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
- V1 public write API는 `candidate.confirmed`만 노출하고 regular-commit/writable-running은 미노출
- typed secret redaction
- AES-256-GCM secret artifact envelope
- DPAPI CurrentUser data-key wrapping
- 기획서 집계 자동 검사
- 전체 FR/Capability/AC 정의와 matrix 양방향 추적성 원장
- executable case edge와 release gate 분리
- NETCONF RFC/errata exact byte/hash O-02 승인 후보
- NETCONF wire/state/fault 골든 픽스처 12종과 O-02 역할 10개 로컬 검증
- NETCONF hello EOM/base:1.0/base:1.1 chunked incremental framing codec
- fragmented/merged/pipelined message와 UTF-8-only bounded XML security 검사
- 인증·host-key 검증 context를 요구하는 SSH subsystem transport contract
- bounded concurrent RPC correlation, 구조화 rpc-error, notification queue와 fail-closed session lifecycle
- AsyncSSH 2.24.0 기반 port 830/raw `netconf` subsystem transport adapter
- 명시적 fingerprint pin/known-hosts, exact algorithm allowlist와 단일 인증 mode
- credential reference resolver 경계와 성공·실패·취소 후 adapter 소유 secret clear
- 인증 후 host-key/cipher/MAC evidence 재검사와 redaction-safe adapter error
- 실제 localhost TCP AsyncSSH client/server handshake
- fingerprint pin + password와 known-hosts + encrypted private-key 실제 인증
- raw `netconf` subsystem의 base:1.1 hello와 read RPC 실제 socket 왕복
- wrong pin/auth/subsystem fail-closed와 credential 비노출 검증
- generic session의 read/subscription operation allowlist와 write preflight 우회 차단
- exact 승인 XML fixture와 live target/capability/approval expiry를 재검사하는 전용 write RPC 경로
- lock(candidate)→edit-config→optional validate→confirmed-commit→post-check→confirm→unlock 실행
- 실패·cancel의 cancel-commit/discard-changes/unlock과 cleanup 실패 후 최종 unlock 시도
- unlock 실패 시 session 종료 및 persisted confirmed-commit timeout before-state hash 검증
- RFC 6241 get/get-config/close-session의 caller-supplied message-id 기반 결정적 요청 생성
- subtree multi-root/namespace/wildcard 보존과 DTD/entity/comment/PI/limit 선행 차단
- peer capability에 결합된 candidate/startup datastore와 XPath filter 선행 차단
- 기존 `NetconfSession`을 통한 builder get/close-session 통합 검증
- RFC 8525 module/revision/namespace/location/submodule/feature/deviation inventory
- schema/datastore/content-id 구조화와 known semantic inventory SHA-256
- exact raw reply/library XML 및 foreign/future/metadata extension fragment 보존
- duplicate/reference/identifier/revision/XML/구조·collection hard limit 선행 차단
- FR-NCF-001~006 executable trace case 6개
- RFC 5277 capability-bound create-subscription request builder
- default/explicit stream, NETCONF-qualified subtree/XPath filter와 replay/stopTime
- one-subscription, interleave, replayComplete/notificationComplete session lifecycle
- exact notification raw XML/hash와 invalid envelope/marker order fail-closed
- RFC 5277 notification management stream discovery와 per-stream replay support gate
- FR-NCF-007 notification executable edge 1개
- FR-NCF-015 stateful mock server executable edge 1개
- FR-NCF-008~012 candidate write executable edge 6개
- Netopeer2/libnetconf2/ncclient 검증 전용 소스 태그·커밋·아카이브 SHA-256 pin
- O-02 owner/fixture/oracle 미승인 capability의 `unsupported` 강제
- 기본 프로젝트·검증·UI 보존 문서

### 제외 범위

- 물리·가상 실제 장비에 대한 RPC 송신
- localhost 밖의 물리·가상 NETCONF 장비 인증 및 상호운용
- 독립 oracle binary/container build와 외부 상호운용 실행
- YANG schema `location` URL retrieval과 YANG source parser
- RFC 8639/8641 subscribed notification
- Engine/API/SQLite/Parquet 구현
- 별도 Engine process를 실제 kill한 DUT confirmed-timeout rollback acceptance
- exact YANG schema validator를 이용한 schema-only write admission
- Recovery Watchdog
- candidate regular-commit과 writable-running 자동화
- MSI, Windows Service, 코드 서명

### 미정 사항

- O-02 NETCONF owner 승인
- 독립 oracle runtime OCI digest와 양방향 상호운용 결과
- WSL oracle 환경의 pinned ncclient/Paramiko 버전 충족 또는 격리 runtime 구성
- credential-backed 다른 Windows 사용자 DPAPI 접근 거부 fixture (`NETVERIFY_TEST_OTHER_LOCAL_USER/PASSWORD`)
- AsyncSSH EPL-2.0 배포 고지와 release dependency/license 최종 검토

### 사용자 확인 사항

- 사용자가 2026-07-30에 V1 NETCONF write 포함을 명시했다.
- 암호화와 기타 세부사항은 안전한 기본값으로 Codex가 결정하도록 위임했다.
- 사용자가 2026-07-30에 AsyncSSH 2.24.0 도입 권장안을 승인했다.
- 사용자가 2026-08-03에 실제 segmented ingest backend를 위한 PyArrow·DuckDB 의존성 도입을 승인했다.
- 사용자가 2026-08-04에 Windows 데스크톱 UI를 위한 `PySide6==6.10.1` 의존성 도입을 승인했다.
- 사용자가 2026-08-05에 Windows portable build를 위한 `PyInstaller==6.21.0` 개발 의존성 도입을 승인했다.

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
| 2026-07-30 | NETCONF framing을 SSH와 분리한 incremental codec으로 구현 | arbitrary transport split/merge/pipeline을 한 상태 기계로 처리 | `src/netverify/netconf/codec.py` |
| 2026-07-30 | capability URI와 XML namespace를 별도 상수로 유지 | 두 URI 계열의 혼동으로 유효 hello를 거부하거나 잘못된 XML을 허용하지 않기 위함 | hello 협상, XML root 검사 |
| 2026-07-30 | codec 테스트를 O-02 승인과 분리 | 로컬 self-consistency를 외부 interop로 오판하지 않기 위함 | trace case는 2개 연결, O-02는 `unsupported` |
| 2026-07-30 | NETCONF session은 verified SSH channel을 주입받는 dependency-free contract로 구현 | SSH library 선정 전에도 hello/RPC lifecycle을 검증하고 credential 원문이 worker 경계를 넘지 않게 하기 위함 | `src/netverify/netconf/session.py` |
| 2026-07-30 | RPC timeout/cancel/unknown reply/EOF/queue overflow 시 session 전체를 fail-closed 종료 | 늦은 reply와 재사용된 message-id가 다른 요청으로 오상관되는 것을 방지 | pending RPC, notification, transport cleanup |
| 2026-07-30 | Generic session은 read/subscription RPC 하나만 허용 | 임의 edit-config나 복수 operation으로 write preflight를 우회하지 못하게 하기 위함 | `NetconfSession.rpc`, 향후 전용 write executor |
| 2026-07-30 | 진행률은 executable edge와 release-ready capability를 분리해 표시 | 구현 파일 수를 제품 완료율로 오인하지 않기 위함 | `docs/FEATURE_PROGRESS.md` |
| 2026-07-30 | 제품 NETCONF adapter로 AsyncSSH 2.24.0을 채택 | native asyncio, raw byte subsystem과 exact SSH 정책을 session worker에 직접 연결 | `pyproject.toml`, `uv.lock`, `src/netverify/netconf/asyncssh_transport.py` |
| 2026-07-30 | cryptography 48.0.1을 함께 고정 | AsyncSSH 2.24.0의 실제 `cryptography>=48.0.1` constraint 충족과 재현 가능한 lock 유지 | runtime dependency와 기존 AES-GCM primitive |
| 2026-07-30 | pin mode에 명시적인 empty parsed known-hosts 객체 사용 | falsy value의 `~/.ssh/known_hosts` fallback으로 pin 검증 전에 credential이 전달되는 경로 차단 | host-key trust boundary |
| 2026-07-30 | AsyncSSH connector 주입 단위 테스트만으로 FR-NCF-001을 완료 처리하지 않음 | 실제 TCP handshake 증거가 없었음 | loopback 전 진행률 3/270, capability 0/95 유지 |
| 2026-07-30 | localhost listener는 OS-assigned port를 사용하고 시험 connector가 logical port 830 요청을 검증한 뒤 전달 | 병렬 실행·권한·port 충돌 없이 제품 endpoint 계약과 실제 socket I/O를 함께 검증 | `tests/test_netconf_asyncssh_loopback.py`, localhost-only network side effect |
| 2026-07-30 | AsyncSSH credential option은 password에 `client_keys=[]`, private key에 `client_keys=[key]` 사용 | 1-element tuple은 AsyncSSH에서 key/certificate pair로 해석되어 실제 private-key 연결을 거부함 | `src/netverify/netconf/asyncssh_transport.py`, adapter unit/loopback |
| 2026-07-30 | FR-NCF-001을 localhost executable edge로 연결하되 capability는 release-ready로 승격하지 않음 | 실제 장비·독립 oracle·O-02 owner 승인 근거가 여전히 없음 | 진행률 4/270(1.5%), capability 0/95 유지 |
| 2026-07-30 | NETCONF 읽기 요청의 message-id는 호출자가 명시하고 빌더는 자동 counter를 두지 않음 | session correlation 수명주기와 ID 정책을 빌더 전역 상태에 결합하지 않고 동일 입력의 동일 출력을 보장 | `NetconfReadRequestBuilder`, 호출자 계약 |
| 2026-07-30 | candidate/startup/XPath는 peer hello의 정확한 capability URI가 있을 때만 허용 | 협상되지 않은 기능을 wire로 보내는 오류를 transport 전에 차단 | datastore/filter request gate |
| 2026-07-30 | subtree namespace를 결정적으로 canonicalize하고 unqualified element에 `xmlns=""`를 명시 | outer NETCONF default namespace가 RFC 6241 subtree wildcard 의미를 바꾸는 것을 방지 | subtree serializer와 회귀 테스트 |
| 2026-07-30 | XPath는 로컬 평가·network resolver 없이 빈 filter와 bounded select/binding만 생성 | 추가 parser 공격면과 client/server XPath 의미 불일치를 피하고 peer 평가 계약 유지 | XPath filter 보안 경계 |
| 2026-07-30 | FR-NCF-003 로컬 edge를 연결하되 capability는 release-ready로 승격하지 않음 | 실제 장비·독립 oracle interop와 FR-NCF-006이 남음 | 진행률 5/270(1.9%), capability 0/95 유지 |
| 2026-07-30 | YANG inventory hash는 known semantic data를 정렬한 canonical JSON SHA-256으로 정의 | message-id·공백·unordered element 순서가 승인 inventory를 불필요하게 바꾸지 않도록 함 | 기존 write preflight `inventory_hash` 입력 |
| 2026-07-30 | exact raw reply/library XML과 미인식 fragment hash를 의미 inventory와 함께 보존 | vendor/future extension을 삭제하지 않으면서 known data와 unknown byte 변경을 모두 추적 | `NetconfYangLibraryInventory`, evidence 계약 |
| 2026-07-30 | unknown element 또는 metadata attribute는 가장 바깥 exact subtree를 한 번만 보존 | nested extension을 중복 집계하지 않고 원문 byte 경계를 유지 | Expat byte index scanner, fragment path/hash |
| 2026-07-30 | YANG parser는 schema retrieval/resolver 없이 RFC list key, cross-module-set consistency, cyclic/dangling reference와 구조·collection limit을 fail-closed 검사 | 네트워크 공격면과 불완전 inventory publish를 방지 | stable error code와 15개 집중 테스트 |
| 2026-07-30 | deviation cycle 검사는 반복형 그래프 탐색을 사용 | 허용된 module 수가 Python recursion depth보다 클 때 정상 입력이 비결정적으로 실패하지 않도록 함 | 1,100-module acyclic/cyclic 회귀 |
| 2026-07-30 | FR-NCF-006 로컬 edge를 연결하되 capability는 release-ready로 승격하지 않음 | 로컬 필수 FR은 6/6이나 실제 장비·독립 oracle·O-02 owner 승인이 없음 | 진행률 6/270(2.2%), capability 0/95 유지 |
| 2026-07-31 | V1 public write path는 `candidate.confirmed` 하나만 노출 | regular/running placeholder도 없어야 한다는 AC-NCF-001 계약 준수 | `NetconfWritePath`, public API, policy tests |
| 2026-07-31 | 일반 `rpc()`는 계속 읽기 전용이고 전용 executor만 private exact-operation write 경로 사용 | 승인 preflight 우회를 열지 않고 기존 framing/correlation/timeout 재사용 | `NetconfSession`, `NetconfCandidateWriteExecutor` |
| 2026-07-31 | exact fixture bytes, live endpoint/capability, 승인 expiry와 immutable plan context를 wire 직전에 재검사 | 승인 이후 drift와 임의 XML 송신을 최초 application RPC 전에 차단 | write executor admission |
| 2026-07-31 | cleanup RPC 실패와 무관하게 이후 cancel/discard/unlock을 계속 시도하고 unlock 실패 시 session 종료 | candidate lock과 active confirmed commit을 가능한 범위에서 fail-closed 정리 | write failure/cancel lifecycle |
| 2026-07-31 | confirmed-commit reply 대기 중 task cancel은 outcome-unknown으로 기록하고 cleanup 뒤 session 종료 | 요청 전송 후 서버 적용 여부를 확정할 수 없는 경계에서 session 재사용과 성공 오판을 차단 | write execution result, cancellation cleanup |
| 2026-07-31 | timeout probe는 persisted confirmed commit 후 session 종료와 exact before-state hash 일치만 로컬 통과 | Engine loss 시 DUT timer rollback 계약을 protocol 경계에서 검증하되 process-kill/DUT interop로 과장하지 않음 | FR-NCF-010 local evidence |
| 2026-07-31 | write 로컬 edge 6개를 연결하되 release-ready capability는 0 유지 | scripted peer가 물리 DUT·독립 oracle·process-kill·O-02 승인을 대체하지 않음 | 진행률 12/270(4.4%), capability 0/95 |
| 2026-07-31 | V1 notification은 RFC 5277 builder/subscriber로 분리하고 RFC 8639는 POST-V1 유지 | 기획서의 capability 경계와 legacy·configured subscription 의미 혼합 방지 | `notifications.py`, public API, traceability |
| 2026-07-31 | RFC 5277 filter 검증은 read filter policy를 재사용하되 `type` 속성은 NETCONF base namespace로 한정 | 동일 subtree/XPath hard limit을 유지하고 RFC 5277 schema/example과 호환 | request wire serialization, regression tests |
| 2026-07-31 | session당 pending/active subscription 하나와 interleave/completion marker 상태를 추적 | duplicate subscription과 비-interleave RPC 오사용 차단, bounded replay 후 정상 RPC 복귀 | `NetconfSession`, subscriber lifecycle |
| 2026-07-31 | subscription reply 전에 같은 SSH read로 도착한 marker를 backlog 후 승인 시 적용 | coalesced transport read에서 replay/complete 상태 전이 유실 방지 | session routing과 coalesced wire test |
| 2026-07-31 | RFC 5277 로컬 edge 1개를 연결하되 release-ready capability는 0 유지 | scripted peer가 실제 DUT·독립 oracle·O-02 승인을 대체하지 않음 | 진행률 13/270(4.8%), capability 0/95 |
| 2026-07-31 | 로컬 사용을 우선하고 외부 interop/O-02는 출시 검증으로 유지 | 사용자 운영 방향 반영 | 후속 로컬 기능 구현은 외부 환경 없이 계속 진행 |
| 2026-07-31 | E1 메타데이터와 저속 관측은 각각 Repository와 BulkObservationStore 계약 뒤의 SQLite 구현으로 시작 | UI/worker의 직접 DB 접근을 막고 추후 Parquet/DuckDB 전환 경계를 보존 | FR-DAT-001, `src/netverify/storage/` |
| 2026-07-31 | ID는 UUIDv7, JSON은 canonical text, observation batch는 단일 트랜잭션으로 강제 | 재개·페이지 조회의 결정성과 부분 저장 방지 | SQLite schema v1 및 입력 검증 |
| 2026-07-31 | Project/Device Engine service는 Repository protocol만 사용하고 SQLite connection을 알지 못함 | UI/API/worker의 direct DB 접근을 방지하고 저장 구현 교체 가능성 유지 | `RepositoryProjectDeviceService` |
| 2026-07-31 | Project model executable edge는 인증 loopback API round-trip 전까지 연결하지 않음 | AC-SYS-001의 API 왕복 요구를 in-process service test로 과장하지 않음 | 진행률 15/270 유지 |
| 2026-07-31 | Run/Step 상태 변경은 명세 허용표와 SQLite CAS를 모두 통과해야 commit | 사전 검증과 concurrent stale write를 함께 차단 | `RepositoryRunStateService`, `RunStateStore` |
| 2026-07-31 | idempotency key와 canonical command hash를 영속 저장 | 재시작 뒤 동일 명령은 현재 상태를 반환하고 다른 명령의 key 재사용은 차단 | SQLite schema v2 `state_command` |
| 2026-07-31 | Run/Step 상태 기반만으로 scenario/evidence edge를 연결하지 않음 | runner·manifest/API 대조·감사·recovery acceptance가 남음 | 진행률 15/270 유지 |
| 2026-07-31 | Syslog E1 listener는 127.0.0.1과 OS-assigned port만 허용 | 외부 listener safety gate·firewall·lease 미구현 상태에서 네트워크 노출 방지 | `SyslogUdpCollector` |
| 2026-07-31 | raw datagram을 base64/SHA-256과 동일 event ID로 BulkObservationStore에 저장 | malformed를 삭제하지 않고 normalized row와 exact raw linkage 유지 | Syslog E1 SQLite observation |
| 2026-07-31 | FR-SYS-001/002/004만 executable edge로 연결 | reorder 전체 edge, 외부 sender, Parquet/TCP/TLS 미완료를 과장하지 않음 | 진행률 18/270, release-ready 0/95 |
| 2026-07-31 | SNMP v1/v2c E1 manager와 mock agent는 127.0.0.1만 허용 | signed weak-profile policy 없이 legacy community protocol을 외부에 노출하지 않음 | `SnmpTarget`, `SnmpMockAgent` |
| 2026-07-31 | SNMP 관측에는 community-bearing whole packet 대신 wire hash/length와 varbind raw만 저장 | community secret의 SQLite·로그 노출을 방지하면서 요청/응답 결합 근거 유지 | SNMP E1 observation |
| 2026-07-31 | SNMP v1/v2c E1 profile은 executable FR edge를 연결하지 않음 | FR-SNM-001~009에는 v3 USM·SET·weak-profile policy·독립 fixture 요구가 함께 묶여 있었음 | 진행률 18/270 유지 |
| 2026-07-31 | SNMPv3 기본 wire는 HMAC-SHA-256-192와 AES-128-CFB authPriv만 허용 | FR-SNM-004 exact profile을 따르고 MD5/SHA-1/DES 자동 fallback 방지 | `src/netverify/snmp/v3.py` |
| 2026-07-31 | localized privacy key별 salt를 별도 SQLite 예약소에서 원자적으로 증가 | manager/agent 재시작 뒤 AES IV salt 재사용 방지 | `SqliteUsmSaltStore` |
| 2026-07-31 | SNMPv3 local profile도 아직 executable FR edge를 연결하지 않음 | SET safety·signed v1/v2c policy·독립 BER fixture·외부 interop가 남음 | 진행률 18/270 유지 |
| 2026-07-31 | SNMP SET 승인은 target·OID·type·value·impact·recovery의 canonical hash에 결합 | 승인 후 plan 변조와 다른 target/OID/value 재사용 차단 | `SnmpSetPlan`, `SnmpSetApproval` |
| 2026-07-31 | v1/v2c SET은 Ed25519 서명 lab CIDR/version/secret policy를 추가로 요구 | legacy community protocol의 명시 opt-in과 자동 fallback 금지 | `SnmpLegacyPolicy` |
| 2026-07-31 | primary SET은 항상 한 번만 송신하고 timeout에도 재시도하지 않음 | 비멱등 mutation 중복 방지; after readback 후 exact before-state rollback만 별도 recovery로 허용 | `SnmpSetExecutor` |
| 2026-07-31 | interactive Local API는 IPv4 loopback literal과 process-bound expiring bootstrap token만 허용 | 인증 전에 route/resource 조회를 하지 않고 외부 bind를 구조적으로 차단 | `src/netverify/api/auth.py`, `server.py` |
| 2026-07-31 | 모든 API mutation에 request/idempotency key를 요구하고 Run/Step 전이는 If-Match를 Engine CAS에 전달 | retry의 중복 부작용과 stale state mutation을 차단 | `LocalApiApplication`, Run/Step state store |
| 2026-07-31 | Local API profile은 FR-API executable edge를 아직 연결하지 않음 | 당시 Service mTLS/ACL, durable create ledger/audit, WebSocket, import와 listener/session lifecycle이 빠진 slice를 전체 계약으로 과장하지 않음 | 진행률 27/270 유지 |
| 2026-07-31 | SNMP legacy notification listener와 originator는 서로 다른 signed safety class policy를 socket 전에 검증 | 수신은 외부 listener opt-in, 송신은 bounded test traffic opt-in이므로 목적·CIDR·secret·rate/lease·expiry를 분리 | `SnmpNotificationLegacyPolicy` |
| 2026-07-31 | receiver processing delay와 originator RTT를 별도 필드로 유지하고 Trap에는 acknowledgement/delivery claim을 금지 | 관측 지점이 다른 시간을 혼동하거나 비확인형 Trap의 전달을 보장하는 표현 방지 | `SnmpNotificationReceiver`, `SnmpNotificationOriginator` |
| 2026-07-31 | SNMP notification 로컬 edge 8개를 연결하되 release-ready capability는 0으로 유지 | 독립 구현·실제 장비 상호운용과 성능/soak는 이번 로컬 범위 밖 | 진행률 35/270, release-ready 0/95 |
| 2026-07-31 | Scenario YAML 입력은 PyYAML 6.0.3 SafeLoader와 별도 JSON Schema·semantic compiler를 함께 사용 | alias/tag/object construction과 executable expression을 action dispatch 전에 차단하고 canonical hash를 고정 | `src/netverify/scenario/`, `schemas/scenario.schema.json` |
| 2026-07-31 | Core runner는 등록 adapter만 호출하고 실제 retry 횟수·timeout owner를 durable Step에 저장 | 비멱등 중복 실행과 성공 오판을 막고 manifest/API가 같은 상태 기록을 사용 | `ScenarioRunner`, `RepositoryRunStateService` |
| 2026-07-31 | absent/unsupported capability는 preflight ABORTED 또는 zero-attempt NOT_APPLICABLE로 처리하고 PASS에 합산하지 않음 | 미구현 기능을 성공으로 보고하지 않는 FR-SCN-012 계약 보존 | Scenario capability gate |
| 2026-07-31 | Run evidence는 terminal Run/Step과 scenario version/hash/seed, parameter/inventory hash, actor/test-case를 한 번만 commit | 로컬 API와 durable manifest의 exact 비교 기반 확보 | 당시 SQLite schema v3, `RepositoryEvidenceService` |
| 2026-07-31 | Scenario 로컬 edge 6개를 연결하되 evidence FR과 release-ready capability는 추가하지 않음 | export bundle, approval hash, crash recovery와 외부 수직 범위가 남은 상태를 과장하지 않음 | 진행률 41/270, release-ready 0/95 |
| 2026-07-31 | API mutation command·audit·event를 SQLite schema v4에 영속하고 ambiguous IN_PROGRESS command는 자동 재실행하지 않음 | 재시작 retry의 중복 mutation을 막고 실패 시 fail-closed 상태를 유지 | `RepositoryApiRuntime`, `api_command`, `api_audit`, `api_event` |
| 2026-07-31 | WebSocket priority class는 sampling하지 않고 bulk만 explicit dropped count와 함께 sampling | control/error/assertion 유실 금지와 느린 소비자 메모리 상한을 동시에 유지 | `ApiEventStream`, `/v1/events/stream`, `/v1/events` |
| 2026-07-31 | 영속 API runtime에는 고정 cursor secret을 필수로 요구 | 프로세스 재시작 후 서명 cursor 복구 계약을 보장 | `LocalApiApplication` |
| 2026-08-03 | Scenario action 전에 compensation/cleanup 결정을 hash-bound SQLite journal로 commit | side effect 후 crash가 나도 다음 Engine이 실행 의도와 idempotency key를 잃지 않음 | schema v5 `recovery_journal`, `ScenarioRunner` |
| 2026-08-03 | recovery는 항상 postcondition을 먼저 검사하고 unresolved plan은 송신하지 않음 | outcome-unknown action의 blind resend와 잘못 해석된 변수 target 송신 방지 | `ScenarioRecoveryCoordinator`, `RecoveryAdapter` |
| 2026-08-03 | cancel cleanup 중 crash는 CANCEL보다 crash terminal 우선순위를 유지 | 원인 분류를 cleanup 성공 여부로 바꾸지 않는 AC-SCN-002 규칙 준수 | `run_recovery.trigger`, atomic finalizer |
| 2026-08-03 | v1/v2c agent는 exact loopback endpoint의 signed listener policy 검증 뒤에만 socket 생성 | community 기반 legacy listener를 정책·CIDR·rate·lease 없이 외부 노출하지 않음 | `SnmpV1V2Agent`, `SnmpAgentLegacyPolicy` |
| 2026-08-03 | restart fixture state는 `reset` 또는 exact fixture hash에 결합된 `persist`를 명시 | 재시작 의미를 모호하게 두거나 다른 fixture의 상태를 재사용하지 않음 | SNMP agent state/evidence |
| 2026-08-03 | Service API 인증은 mTLS clientAuth 인증서와 Ed25519-signed exact certificate/CIDR/method/path ACL을 함께 요구 | 인증 실패를 resource 조회와 mutation 전에 동일하게 차단하고 ACL 변조·재사용을 방지 | `service_auth.py`, TLS `LocalApiServer` |
| 2026-08-03 | inventory commit과 Run approval 기록·전이는 각각 preview/binding hash와 state-version CAS를 한 SQLite transaction에 결합 | stale preview·승인·동시 변경에서 부분 mutation과 승인 기록 고아화를 방지 | SQLite schema v6, inventory/control services |
| 2026-08-03 | session/listener는 owner·lease·readiness·state_version을 보존하고 활성 listener 소유 session 종료를 차단 | API lifecycle과 Run cancellation의 resource ownership 의미를 유지 | `ControlService`, `ControlStore` |
| 2026-08-03 | READ_ONLY 외 Scenario 실행 승인은 canonical scenario·parameter·inventory·policy·fixture hash와 안전등급 집합에 결합 | 승인 뒤 입력·정책·fixture 변경과 다른 immutable Scenario version 재사용을 최초 side effect 전에 차단 | `ScenarioApprovalContext`, `ScenarioRunner` |
| 2026-08-03 | Scenario regex는 group/alternation/backreference 없는 deterministic subset과 pattern/input/repeat/work/time 예산만 허용 | catastrophic backtracking과 무제한 matcher CPU를 외부 regex 의존성 없이 차단 | `bounded_regex.py`, `ScenarioLimits` |
| 2026-08-03 | Event window는 start-inclusive/end-exclusive이고 exact source·event ID dedup 후 timestamp 순서로 count/sequence/within을 판정 | 경계·중복·입력 순서·wrong source가 false match를 만들지 않게 하고 required UNKNOWN health는 INCONCLUSIVE로 보존 | `EventMatcher`, SQLite schema v7 |
| 2026-08-03 | Run 진입 시 parameter/inventory/effective-config를 caller 객체에서 분리하고 결정적 plan/oracle hash를 생성 | 실행 중 입력 변경이 기존 Run 증거를 바꾸지 않고 동일 결정 입력의 재현성을 보장 | `ScenarioExecutionSnapshot`, Run evidence manifest |
| 2026-08-03 | Engine 프로세스와 descendants를 kill-on-close Windows root Job에 결합하고 handle 기반 종료 증거를 생성 | PID 재사용 오탐 없이 crash 뒤 descendant 0과 새 Engine의 단독 복구 조건 보장 | `WindowsJobProcess`, `ProcessTerminationEvidence` |
| 2026-08-03 | Evidence export 경계는 SECRET_BEARING plaintext를 받지 않고 ciphertext envelope만 허용 | 기본 ZIP의 평문 secret 혼입 경로를 구조적으로 제거 | `EvidenceArtifact`, `create_evidence_bundle` |
| 2026-08-03 | encrypted secret 연결은 Run·목적·발급/만료 시간에 결합된 grant가 있을 때만 허용 | 단순 boolean 우회와 다른 Run·만료 grant 재사용 차단 | `SecretExportAuthorization` |
| 2026-08-03 | Artifact index는 실제 content root의 streaming SHA-256/size 대조와 segment/row catalog 검증 뒤 한 transaction으로 저장 | metadata-only 신뢰와 orphan/dangling provenance를 persistence 전에 차단 | `RepositoryArtifactIndexService`, schema v8 |
| 2026-08-03 | SECRET_BEARING artifact index는 ciphertext hash·ENCRYPTED state·encryption metadata 조합만 허용 | plaintext secret을 정상 artifact 원본으로 색인하는 상태 차단 | `ArtifactRecord`, `RegisterArtifact` |
| 2026-08-03 | Monotonic tick은 같은 epoch 안에서만 직접 비교 | 재부팅·다른 worker clock의 숫자 크기를 시간 순서로 오판하지 않음 | `RuntimeTick`, `compare_runtime_ticks` |
| 2026-08-03 | Counter profile은 stage별 requirement·chain·unit을 고정하고 status/value/reason을 판별 합으로 저장 | unknown/not_applicable을 0으로 치환하거나 transport packet을 semantic message와 직접 등식화하는 판정 오류 차단 | `CounterEvidenceProfile`, `CounterSample` |
| 2026-08-03 | Supervisor는 worker가 보고한 PID를 root PID와 같다고 가정하지 않고 현재 Job member인지 검증 | Windows venv redirector처럼 실제 worker가 launcher descendant인 경우에도 identity를 정확히 결합 | `WorkerSupervisor`, `WindowsJobProcess.process_ids` |
| 2026-08-03 | memory/handle 임계치와 증가율은 OS process sample에서 계산하고 Job handle hard-limit으로 표현하지 않음 | FR-ISO-002·003의 실제 Windows 경계와 증거 의미를 보존 | `WorkerResourceSample`, `WorkerSupervisionPolicy` |
| 2026-08-04 | writable workspace는 실제 Win32 DRIVE_FIXED·writable NTFS/ReFS만 허용하고 reparse/sync 상태가 불명확하면 거부 | 경로 문자열 추측과 symlink resolve 후 검사로 remote/cloud 경계를 우회하지 않도록 함 | workspace create/open, SegmentCatalog, SegmentedIngestWriter |
| 2026-08-04 | retention은 shared writer lock과 exact query lease를 사용하고 candidate mark 뒤 새 guard/reference/lease를 차단 | publish/query와 삭제 경쟁을 제거하고 §9.4 복구 순서를 내구성 있게 유지 | RetentionManager, QueryLeaseRegistry, DuckDB query service |
| 2026-08-04 | network share에는 Engine/writer 종료와 SQLite/segment 검증 후 finalized ZIP 한 파일만 복사 | remote workspace 직접 write를 막고 중단된 copy를 원본과 분리해 재개 | ClosedBackupManager, ClosedBackupStore, WindowsNetworkShareProbe |
| 2026-08-04 | 제품 UI는 build capability manifest의 `implemented`·`interop-verified` 항목만 노출 | 미구현·POST-V1 기능 placeholder를 UI에서 숨기고 build 상태와 화면을 일치시키기 위함 | PySide6 navigation/table/inspector |
| 2026-08-04 | portable runtime은 Windows CPython 3.12 x64·one-dir·offline·외부 data-root를 fail-closed 검증 | WSL/container/외부 endpoint 또는 프로그램 폴더 쓰기를 제품 runtime dependency로 유입하지 않기 위함 | platform runtime manifest/process/ZIP verifier |
| 2026-08-05 | PyInstaller 배포는 UI windowed EXE와 basename-dispatch console EXE를 `MERGE`·shared `COLLECT`로 한 폴더에 구성 | Qt/Python/native dependency 중복을 줄이면서 역할별 실행 파일·PID 경계를 유지하기 위함 | `packaging/pyinstaller/`, portable build finalizer |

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
| 2026-07-30 | 검증된 bootstrap 최초 커밋 생성 | Git commit `4701556` | 재현 가능한 작업 기준점 확보 |
| 2026-07-30 | NETCONF incremental codec과 UTF-8-only bounded XML 검사 추가 | `src/netverify/netconf/codec.py`, `tests/test_netconf_codec.py` | AC-NCF-003 framing/security 기반 구현 |
| 2026-07-30 | codec executable profile과 trace case 2개 연결 | `tests/cases/`, `docs/requirements/traceability.yaml`, `tools/traceability.py` | FR-NCF-002/005를 실제 case로 전환 |
| 2026-07-30 | codec 결정 기록 | `docs/architecture/adr/0004-*.md` | SSH transport와 O-02 승인 경계 보존 |
| 2026-07-30 | NETCONF session/RPC correlation worker와 scripted transport 검증 추가 | `src/netverify/netconf/session.py`, `tests/test_netconf_session.py` | FR-NCF-004와 failure lifecycle 구현 |
| 2026-07-30 | Generic session write/multi-operation 선행 차단 추가 | `src/netverify/netconf/session.py`, `tests/test_netconf_session.py` | 안전 preflight 우회 방지 |
| 2026-07-30 | session executable profile과 trace case 연결 | `tests/cases/netconf-session-profile.json`, `docs/requirements/traceability.yaml` | FR-NCF-004를 실제 case로 전환 |
| 2026-07-30 | session/SSH transport 경계와 전체 기능 진행도 기록 | `docs/architecture/adr/0005-*.md`, `docs/FEATURE_PROGRESS.md` | 실제 adapter 미완료와 완료 구성요소를 명확히 구분 |
| 2026-07-30 | strict AsyncSSH transport adapter와 public API 추가 | `src/netverify/netconf/asyncssh_transport.py`, `src/netverify/netconf/__init__.py` | 승인된 실제 SSH backend 연결과 보안 경계 구현 |
| 2026-07-30 | AsyncSSH adapter profile과 deterministic test 추가 | `tests/cases/netconf-asyncssh-profile.json`, `tests/test_netconf_asyncssh_transport.py` | trust/auth/algorithm/secret/error/raw I/O 계약 회귀 검증 |
| 2026-07-30 | AsyncSSH dependency 결정과 검증 절차 문서화 | `pyproject.toml`, `uv.lock`, `docs/architecture/adr/0006-*.md`, 프로젝트 문서 | 다른 PC·세션에서 구현·승인·미완료 경계 재현 |
| 2026-07-30 | 실제 localhost TCP AsyncSSH client/server loopback 6개 추가 | `tests/test_netconf_asyncssh_loopback.py`, `tests/cases/netconf-asyncssh-loopback-profile.json` | password/private-key 인증과 NETCONF hello/read RPC 및 실패 경로 실제 socket 검증 |
| 2026-07-30 | 실제 연결에서 발견한 AsyncSSH `client_keys` 컨테이너 형식 수정 | `src/netverify/netconf/asyncssh_transport.py`, `tests/test_netconf_asyncssh_transport.py` | tuple의 key/certificate pair 오해석 제거 |
| 2026-07-30 | FR-NCF-001 executable case와 진행률 갱신 | `docs/requirements/traceability.yaml`, `tests/test_traceability.py`, `docs/FEATURE_PROGRESS.md` | source/profile/fixture hash에 결합된 localhost 근거와 미완료 경계 보존 |
| 2026-07-30 | localhost socket 상호운용 결정과 재현 절차 문서화 | `docs/architecture/adr/0007-*.md`, `README.md`, `docs/VERIFICATION.md`, `docs/PROJECT_STATE.md` | 다음 PC·세션에서 시험 범위와 release claim 재현 |
| 2026-07-30 | capability-aware NETCONF 읽기 요청 빌더와 public API 추가 | `src/netverify/netconf/read_requests.py`, `src/netverify/netconf/__init__.py` | RFC 6241 get/get-config/close-session과 subtree/XPath를 안전하게 생성 |
| 2026-07-30 | 읽기 요청 단위·session 통합·wire 전 실패 테스트 15개와 고정 profile 추가 | `tests/test_netconf_read_requests.py`, `tests/cases/netconf-read-request-profile.json` | 결정성, capability, namespace, XML/XPath bounds와 RPC lifecycle 회귀 검증 |
| 2026-07-30 | FR-NCF-003 executable case와 진행률 갱신 | `docs/requirements/traceability.yaml`, `tests/test_traceability.py`, `docs/FEATURE_PROGRESS.md` | source/profile/fixture hash에 결합된 로컬 근거와 외부 interop 미완료 경계 보존 |
| 2026-07-30 | 읽기 요청 결정과 재현 절차 문서화 | `docs/architecture/adr/0008-*.md`, `README.md`, `docs/VERIFICATION.md`, `docs/PROJECT_STATE.md` | 다음 PC·세션에서 XML 의미·보안·capability 경계 재현 |
| 2026-07-30 | RFC 8525 YANG Library inventory parser와 public API 추가 | `src/netverify/netconf/yang_library.py`, `src/netverify/netconf/__init__.py` | module/revision/feature/deviation/schema/datastore/content-id를 구조화하고 의미 hash·exact raw 근거를 함께 보존 |
| 2026-07-30 | YANG Library 단위·session 통합 테스트 15개와 고정 profile 추가 | `tests/test_netconf_yang_library.py`, `tests/cases/netconf-yang-library-profile.json` | 정상·변경·unknown XML·보안·RFC key/일관성/순환 참조·hard limit·실제 session 경로를 결정적으로 회귀 검증 |
| 2026-07-30 | FR-NCF-006 executable case와 진행률 갱신 | `docs/requirements/traceability.yaml`, `tests/test_traceability.py`, `docs/FEATURE_PROGRESS.md` | 로컬 NETCONF read 필수 FR 6/6 근거와 외부 interop 미완료 경계를 동시에 보존 |
| 2026-07-30 | YANG inventory 결정과 재현 절차 문서화 | `docs/architecture/adr/0009-*.md`, `README.md`, `docs/VERIFICATION.md`, `docs/PROJECT_STATE.md` | 의미 hash와 exact raw/unknown 보존 계약, parser 한계와 release 비주장을 다음 세션에 인계 |
| 2026-07-31 | 전용 candidate confirmed-commit write RPC 경로와 executor 추가 | `src/netverify/netconf/session.py`, `src/netverify/netconf/write_executor.py`, `src/netverify/netconf/__init__.py` | generic RPC 차단을 보존하면서 승인된 write plan을 실제 session wire sequence로 실행 |
| 2026-07-31 | write plan에 exact 실행 hash·expiry·capability·persist binding 보강 | `src/netverify/netconf/write_policy.py`, `tests/test_netconf_write_policy.py` | 실행기에서 plan drift와 승인 만료를 재검사 |
| 2026-07-31 | write 성공·실패·cancel·cleanup·unlock·timeout rollback 테스트와 고정 profile 추가 | `tests/test_netconf_write_executor.py`, `tests/cases/netconf-write-executor-profile.json` | hash-only 증거와 로컬 scripted-peer 경계를 결정적으로 회귀 검증 |
| 2026-07-31 | confirmed-commit 응답 대기 중 task cancel의 불명확 결과·session 종료 회귀 보강 | `src/netverify/netconf/write_executor.py`, `tests/test_netconf_write_executor.py`, write profile | 서버 적용 여부를 모르는 취소를 일반 pre-confirm 실패로 잘못 분류하지 않음 |
| 2026-07-31 | write executable case 3개·edge 6개와 진행률 갱신 | `docs/requirements/traceability.yaml`, `tests/test_traceability.py`, `docs/FEATURE_PROGRESS.md` | FR-NCF-008~012의 로컬 근거와 외부 검증 미완료 경계를 함께 보존 |
| 2026-07-31 | write 실행기 결정과 검증 절차 문서화 | `docs/architecture/adr/0010-*.md`, `docs/VERIFICATION.md`, `docs/PROJECT_STATE.md` | 다음 PC·세션에서 승인/XML/cleanup/rollback 경계 재현 |
| 2026-07-31 | RFC 5277 request builder, subscriber와 session subscription 상태 추가 | `src/netverify/netconf/notifications.py`, `src/netverify/netconf/session.py`, public API | stream/filter/replay 요청과 interleave/completion 수명주기 구현 |
| 2026-07-31 | RFC 5277 정상·위험·coalesced read 테스트 18개와 고정 profile 추가 | `tests/test_netconf_notifications.py`, `tests/cases/netconf-notification-profile.json` | capability/hash/time/XML/marker/queue 경계를 결정적으로 회귀 검증 |
| 2026-07-31 | RFC 5277 executable case·edge 1개와 진행률 갱신 | `docs/requirements/traceability.yaml`, `tests/test_traceability.py`, `docs/FEATURE_PROGRESS.md` | FR-NCF-007 로컬 근거와 외부 검증 미완료 경계를 함께 보존 |
| 2026-07-31 | RFC 5277 stream discovery와 per-stream replay gate 추가 | `src/netverify/netconf/notifications.py`, public API, 집중 테스트·profile | exact discovery reply/hash를 보존하고 미발견·replay 미지원 stream을 wire 전에 차단 |
| 2026-07-31 | 상태형 in-process NETCONF mock server 추가 | `src/netverify/netconf/mock_server.py`, 집중 테스트·profile·trace case | 운영 listener 없이 hello/framing, schema datastore, lock/error, confirmed rollback, delay/drop과 notification 재현 |
| 2026-07-31 | mock server용 in-process NetconfSession transport 추가 | `src/netverify/netconf/mock_transport.py`, 통합 테스트·public API·profile | production read/subscriber/candidate writer를 로컬 mock에 직접 연결 |
| 2026-07-31 | RFC 5277 결정과 재현 절차 문서화 | `docs/architecture/adr/0011-*.md`, `README.md`, `docs/VERIFICATION.md`, `docs/PROJECT_STATE.md` | 다음 PC·세션에서 namespace/interleave/marker/evidence 경계 재현 |
| 2026-07-31 | Repository/BulkObservationStore 계약과 SQLite schema v1 구현 | `src/netverify/storage/` | project/device/endpoint 메타데이터와 저속 observation을 direct SQL 없이 저장 |
| 2026-07-31 | 저장 경계 집중 테스트·profile·FR-DAT-001 trace case 추가 | `tests/test_storage_repository.py`, `tests/cases/storage-repository-profile.json`, 추적성 원장 | reopen round-trip, atomic batch, FK·validation·pagination 경계 고정 |
| 2026-07-31 | Project/Device Engine service와 명령·aggregate 모델 추가 | `src/netverify/engine/`, `tests/test_project_device_service.py` | Project/Device/Endpoint를 저장소 경계에 연결하고 안전한 Engine 오류로 번역 |
| 2026-07-31 | Repository에 bounded project 목록 추가 및 고정 hash 갱신 | `src/netverify/storage/repository.py`, storage profile, 추적성 원장 | Engine/API의 project cursor 조회 지원 |
| 2026-07-31 | Run/Step record, state command와 schema v2 추가 | `src/netverify/storage/`, storage profile·추적성 hash | 상태·version·reason·owner와 idempotency를 재시작 후에도 보존 |
| 2026-07-31 | Run/Step 상태 관리 Engine service 추가 | `src/netverify/engine/run_state_service.py`, `tests/test_run_state_service.py` | 허용 전이, CAS, terminal, cleanup PASS gate와 owner 규칙 구현 |
| 2026-07-31 | RFC 3164/5424 raw-preserving Syslog parser와 E1 ingest 추가 | `src/netverify/syslog/parser.py`, `ingest.py` | normalized field/NILVALUE/timezone/raw issue를 SQLite observation과 연결 |
| 2026-07-31 | loopback-only UDP collector와 executable profile·trace case 추가 | `src/netverify/syslog/udp.py`, `tests/test_syslog_udp.py`, Syslog profile·추적성 원장 | 실제 UDP malformed→정상 연속 처리와 source/profile hash 고정 |
| 2026-07-31 | bounded SNMP BER codec와 v1/v2c 읽기 manager 추가 | `src/netverify/snmp/codec.py`, `manager.py` | GET/GETNEXT/GETBULK/WALK, typed varbind, request/error 구분과 관측 저장 |
| 2026-07-31 | loopback SNMP mock agent와 고정 E1 profile 추가 | `src/netverify/snmp/mock_agent.py`, `tests/test_snmp_manager.py`, SNMP profile | 실제 UDP v1/v2c 왕복·walk 경계·timeout·secret 비노출 검증 |
| 2026-07-31 | SNMPv3 USM authPriv codec와 durable salt store 추가 | `src/netverify/snmp/v3.py` | discovery, SHA-256 Ku/Kul, 24-byte HMAC, AES-128-CFB와 재시작 salt 비재사용 |
| 2026-07-31 | SNMPv3 manager·loopback agent와 고정 profile 추가 | `src/netverify/snmp/v3_manager.py`, `v3_agent.py`, `tests/test_snmp_v3.py` | 실제 UDP GET/BULK/WALK와 unknown user/auth/privacy/time report 구분 |
| 2026-07-31 | SNMP SET policy와 안전 executor 추가 | `src/netverify/snmp/set_policy.py`, `set_executor.py` | exact 승인/allowlist, before/after, timeout 무재시도, rollback/recovery 판정 |
| 2026-07-31 | v1/v2c/v3 mock agent에 atomic writable OID SET 추가 | `src/netverify/snmp/mock_agent.py`, `v3_agent.py`, `tests/test_snmp_set.py` | reversible scalar, atomic multi-varbind error와 실제 UDP 안전 경로 검증 |
| 2026-07-31 | exact-hash MIB registry와 관측 enrichment 추가 | `src/netverify/snmp/mib.py`, `manager.py`, `v3_manager.py` | numeric OID를 유지하면서 symbol/revision/type/source/license/hash와 index·counter 전이를 저장 |
| 2026-07-31 | MIB·Counter32/64·textual convention·table index fixture/profile 추가 | `tests/fixtures/snmp/netverify-test-mib.json`, `tests/test_snmp_mib.py`, MIB profile | 미승인 hash와 conflict를 거부하고 wrap/reset·복합 index·실제 UDP observation을 고정 검증 |
| 2026-07-31 | Syslog source timestamp reorder edge 추가 | `src/netverify/syslog/parser.py`, `ingest.py`, `tests/test_syslog_edge.py` | source-scoped high-watermark와 exact raw timestamp offset을 보존 |
| 2026-07-31 | RFC 6587 TCP framing과 loopback collector 추가 | `src/netverify/syslog/framing.py`, `tcp.py`, `tests/test_syslog_tcp.py` | octet/non-transparent/auto-bounded, split/multi-frame/embedded LF와 connection 격리 |
| 2026-07-31 | mutual-TLS collector profile과 negotiated evidence 추가 | `src/netverify/syslog/tls.py`, `tests/test_syslog_tls.py` | trust/SAN/EKU/기간/version/cipher hard fail과 profile·peer·negotiated hash 저장 |
| 2026-07-31 | allowlisted deterministic Syslog generator/replay 추가 | `src/netverify/syslog/generator.py`, `tests/test_syslog_generator.py` | UDP/TCP/TLS, seed ledger, malformed fixture, encrypted exact-wire와 semantic-regenerate 구분 |
| 2026-07-31 | process-bound bootstrap auth와 authenticated `/v1` application 추가 | `src/netverify/api/auth.py`, `app.py`, public API | Project/Device/Endpoint와 Run/Step route, idempotency, CAS, opaque cursor, safe error와 audit 구현 |
| 2026-07-31 | loopback-only 실제 HTTP transport와 고정 profile 추가 | `src/netverify/api/server.py`, `tests/test_local_api.py`, local API profile | 실제 `127.0.0.1` 요청에서 인증 비노출, create/retry/list/transition/stale 검증 |
| 2026-07-31 | API 서버 스레드용 SQLite handoff 허용 | `src/netverify/storage/repository.py`, storage profile | connection은 private로 유지하고 Local API application lock으로 한 연결의 요청 접근을 직렬화 |
| 2026-07-31 | SNMP v1 Trap codec와 Trap/Inform receiver·originator 추가 | `src/netverify/snmp/codec.py`, `notification.py`, `notification_policy.py`, `v3.py` | v1/v2c/v3 notification의 로컬 UDP 송수신·안전 gate·관측 의미 구현 |
| 2026-07-31 | SNMP notification loopback 테스트·고정 profile·trace case 추가 | `tests/test_snmp_notification.py`, SNMP notification profile 2개, 추적성 원장 | FR-SNM-011~016의 8개 로컬 acceptance edge를 실행 근거에 연결 |
| 2026-07-31 | PyYAML 6.0.3과 Safe Scenario YAML/JSON Schema/compiler 추가 | `pyproject.toml`, `uv.lock`, `schemas/scenario.schema.json`, `src/netverify/scenario/` | canonical source와 code-free bounded DSL 구현 |
| 2026-07-31 | Scenario core runner와 durable attempt/capability/cleanup 판정 추가 | `src/netverify/scenario/runner.py`, `src/netverify/engine/run_state_service.py` | 등록 action 실행, retry/timeout, Run/Step terminal 상태와 cleanup gate 연결 |
| 2026-07-31 | immutable scenario version·Run evidence manifest와 API 대조 추가 | `src/netverify/evidence/`, `src/netverify/storage/`, `src/netverify/api/app.py` | terminal 상태와 입력 snapshot을 canonical manifest로 저장·검증 |
| 2026-07-31 | Scenario profile 4개·trace case 4개와 evidence 보수적 profile 추가 | `tests/cases/scenario-*.json`, `evidence-run-manifest-profile.json`, 추적성 원장 | FR-SCN-001/002/003/005/007/012의 로컬 edge 6개 연결 |
| 2026-07-31 | 영속 Local API command/audit/event runtime과 실제 RFC 6455 transport 추가 | `src/netverify/api/runtime.py`, `app.py`, `server.py`, SQLite schema v4 | exact replay, hash-chain audit, durable query, slow-consumer recovery 구현 |
| 2026-07-31 | API runtime·WebSocket 집중 테스트와 local API profile 갱신 | `tests/test_api_runtime.py`, `tests/test_api_websocket.py`, `tests/test_local_api.py`, `tests/cases/local-api-profile.json` | 재시작·충돌·우선순위·drop count·cursor 복구·인증 비노출을 고정 |
| 2026-08-03 | Scenario durable recovery coordinator와 SQLite schema v5 추가 | `src/netverify/engine/recovery_service.py`, `src/netverify/storage/repository.py`, runner 연결 | cancel/crash compensation, flush 재개, residual/error와 terminal 원자 commit |
| 2026-08-03 | Scenario recovery 로컬 profile과 restart 집중 테스트 추가 | `tests/test_scenario_recovery.py`, `tests/cases/scenario-recovery-local-profile.json` | 실제 process-kill 미검증을 명시한 채 로컬 계약 고정 |
| 2026-08-03 | policy-gated SNMP v1/v2c agent와 fault/restart fixture 추가 | `src/netverify/snmp/agent.py`, `agent_policy.py`, `tests/test_snmp_agent.py` | FR-SNM-017~020의 로컬 v1/v2c mock-agent 계약 구현 |
| 2026-08-03 | SNMP agent profile·trace case 2개와 edge 5개 연결 | `tests/cases/snmp-agent-v1v2-profile.json`, 추적성 원장 | AC-SAF-001/AC-SNMP-003 로컬 근거와 외부 검증 미완료 경계 보존 |
| 2026-08-03 | PyYAML 6.0.3 dependency와 lock 확인 | `pyproject.toml`, `uv.lock`, Python 3.12 venv | Safe Scenario YAML 입력의 재현 가능한 parser 버전 고정 |
| 2026-08-03 | Local API Service mTLS/ACL, inventory import, Run decision, session/listener lifecycle과 SQLite schema v6 추가 | `src/netverify/api/`, `src/netverify/engine/`, `src/netverify/storage/` | FR-API-001~004의 누락 수직 범위 구현 |
| 2026-08-03 | Local API control 집중 테스트·profile·trace case와 edge 4개 연결 | `tests/test_local_api_control.py`, local API/storage profile, 추적성 원장 | 인증 선차단, exact replay, CAS/hash mutation zero, cursor와 lifecycle 근거 고정 |
| 2026-08-03 | Scenario hash-bound approval preflight 추가 | `src/netverify/scenario/safety.py`, parser/runner/evidence service, Scenario safety profile | immutable version과 scenario/parameter/inventory/policy/fixture hash 변경 시 Run·adapter 전에 전체 승인 무효화 |
| 2026-08-03 | Scenario execution bounds와 bounded regex 추가 | Scenario schema/model/runner, `bounded_regex.py`, bounds profile/tests | FR-SCN-006/010의 구조·timeout·표현식·regex 실행 경계 구현 |
| 2026-08-03 | Durable Scenario event matcher와 schema v7 추가 | `event_matcher.py`, storage repository, event matcher profile/tests | FR-SCN-009 source/window/health/count/sequence/within 판정·증적 구현 |
| 2026-08-03 | Immutable Scenario version과 Run 입력 snapshot·plan/oracle hash 연결 | `version_snapshot.py`, runner/evidence manifest, version snapshot profile/tests | FR-SCN-011 저장·실행 재현 계약 구현 |
| 2026-08-03 | 실제 Windows root Job process-kill recovery acceptance 추가 | `process_supervisor.py`, process recovery worker/tests/profile | FR-SCN-008 nonterminal·cleanup·flush kill, descendant 0, hash 보존 구현 |
| 2026-08-03 | 결정적 redacted Evidence ZIP과 독립 verifier 추가 | `src/netverify/evidence/bundle.py`, `tests/test_evidence_bundle.py` | manifest/verdict/redacted event·transcript/non-secret raw와 artifact disposition·hash를 생성·검증 |
| 2026-08-03 | Evidence export profile·trace case 2개 연결 | `tests/cases/evidence-export-bundle-profile.json`, 추적성 원장 | FR-EVD-008·009의 default secret exclusion과 ciphertext-only authorized export 근거 고정 |
| 2026-08-03 | Artifact provenance index와 SQLite schema v8 추가 | `artifact_index.py`, storage repository, artifact index tests/profile | FR-EVD-007 actual byte·media/schema/hash/size/provenance/redaction/linkage 구현 |
| 2026-08-03 | Artifact index executable case와 edge 1개 연결 | artifact index profile, 추적성 원장 | orphan segment·dangling row·mutation·v7 migration 근거 고정 |
| 2026-08-03 | Runtime clock evidence와 Manifest 연결 | `runtime_clock.py`, run manifest, runtime clock tests/profile | FR-EVD-004 identity·offset·epoch·tick 저장과 cross-epoch 비교 거부 구현 |
| 2026-08-03 | Counter evidence profile과 SQLite schema v9 추가 | `counter_profile.py`, storage repository, counter profile tests/profile | FR-EVD-005 typed envelope와 JSON↔SQLite↔Manifest 무손실 저장 구현 |
| 2026-08-03 | Counter profile executable case 2개 연결 | counter profile, 추적성 원장 | AC-EVD-001·AC-PERF-001의 stage requirement와 transport/semantic chain 근거 고정 |
| 2026-08-03 | Environment snapshot과 executable edge 3개 연결 | `environment_snapshot.py`, Run manifest, environment tests/profile, 추적성 원장 | FR-EVD-002·003·006의 build/host/DUT와 조건부 Watchdog 필드별 completeness mutation 근거 고정 |
| 2026-08-03 | Completeness verdict와 executable edge 1개 연결 | `completeness.py`, Run manifest, completeness tests/profile, 추적성 원장 | FR-EVD-012 required/optional/not_applicable과 counter/clock/raw/segment false-PASS 방지 근거 고정 |
| 2026-08-03 | Project model create-close-reopen-API executable edge 2개 연결 | repository, ProjectDeviceService, Local API, project model test/profile, 추적성 원장 | FR-COM-001·002 UUIDv7와 Project/Device/endpoint linkage canonical persistence 근거 고정 |
| 2026-08-03 | Endpoint profile field-isolation executable edge 1개 연결 | repository, ProjectDeviceService, Local API, endpoint profile test/profile, 추적성 원장 | FR-COM-003 protocol/role/host/port/transport/address-family/scope/timeout/trust/credential 독립 persistence 근거 고정 |
| 2026-08-03 | Inventory import atomic executable edge 1개 연결 | InventoryImportService, repository, inventory acceptance test/profile, 추적성 원장 | FR-COM-004 CSV/JSON preview·hash gate·collision/schema 거부·중간 transaction fault rollback 근거 고정 |
| 2026-08-03 | Run/Step record executable edge 3개 연결 | RunStateService, Manifest, authenticated Local API, bundle, run-record acceptance/profile, 추적성 원장 | FR-EVD-001·010·011 exact identity/state/reason/state_version와 Run 7종·Step 8종 terminal vocabulary 근거 고정 |
| 2026-08-03 | Core command CLI executable edge 1개 연결 | `src/netverify/cli/`, subprocess acceptance/profile, 추적성 원장, `pyproject.toml` | FR-API-005·AC-API-002의 API-only 명령, request/idempotency/CAS, stdout/stderr, exit code 0~6 근거 고정 |
| 2026-08-03 | Core traceability executable edge 1개 연결 | traceability/build-manifest validator, schemas, status/manifest, mutation acceptance/profile, 추적성 원장 | FR-TRC-001·AC-TRC-001의 exact matrix/edge/profile verdict/code-test-doc/UI exposure/release blocker 근거 고정 |
| 2026-08-03 | Security evidence protection executable edge 3개 연결 | AES-GCM envelope, filesystem nonce/artifact/commit/audit ledger, DPAPI CurrentUser vault, security tests/profile, 추적성 원장 | FR-SEC-005~007의 durable nonce 선예약, 변조 거부, 권한·목적·만료·감사 및 durable canary 0건 근거 고정 |
| 2026-08-03 | Security interactive vault executable edge 1개 연결 | generic DPAPI, effective SID-bound versioned vault, NETCONF resolver, Windows tests/profile, 추적성 원장 | FR-SEC-002의 same-user reopen, SID/purpose/CAS/tamper/audit fail-closed와 disk canary 0건 근거 고정; 두 번째 실제 계정은 출시 fixture |
| 2026-08-03 | Worker process isolation executable edge 4개 연결 | Windows Job supervisor, bounded worker runner, independent fixture/tests/profile, 추적성 원장 | FR-ISO-001·002·004·005의 parser/collector process boundary, CPU/memory/process/no-breakaway, blocking deadline tree kill 근거 고정 |
| 2026-08-03 | Worker health supervision executable edge 1개 연결 | heartbeat/resource supervisor, independent crash/leak fixture/tests/profile, 추적성 원장 | FR-ISO-003의 heartbeat/generation/restart/drop/incomplete와 memory/handle count·증가율 근거 고정 |
| 2026-08-03 | Segmented ingest canonical row·bounded queue·single-writer journal 기반 추가 | `segmented_ingest.py`, `segment_writer.py`, core tests | digest/PK, memory/spill 증거, writer lease, PREPARING→footer/read/hash→rename→COMMITTED와 artifact 동시 commit, partial/orphan/missing/corrupt recovery·quarantine 구현; 실제 Parquet codec은 미완료 |
| 2026-08-03 | Segment publish 다섯 commit 경계 실제 process-kill 복구 픽스처 추가 | `segment_writer_worker.py`, process recovery test | Windows Job으로 root·descendant를 강제 종료한 뒤 prepared missing은 INCONCLUSIVE, temp/footer/rename는 재개 commit, catalog commit은 멱등 COMPLETE로 수렴함을 row count·PK set·semantic digest로 검증; fixture codec은 Parquet 근거가 아님 |
| 2026-08-03 | PyArrow·DuckDB backend 승인 후 segmented ingest 실제 backend 완료 | `pyproject.toml`, `uv.lock`, `parquet_codec.py`, Parquet/process/acceptance tests | PyArrow 25.0.0·DuckDB 1.5.5 exact pin, canonical bulk v2 공통 field, date/hour ZSTD Parquet, footer/schema/statistics/readback, COMMITTED catalog hash-bound generated query와 SQLite↔PyArrow↔DuckDB parity; 실제 Parquet으로 다섯 kill 경계를 재검증 |
| 2026-08-03 | SQLite snapshot·COMMITTED Parquet DuckDB read-only analytics 경계 완료 | `duckdb_query.py`, query/acceptance tests | caller SQL 없는 typed filter, actual `read_only=True` connection, Arrow metadata snapshot/file join, exact artifact·hash·footer·canonical row-set provenance, deterministic keyset pagination, scan/result/filter/memory bound와 mutation fail-closed 구현 |
| 2026-08-04 | Win32 local workspace gate와 executable edge 2개 연결 | `workspace_policy.py`, segment writer, workspace tests/profile, 추적성 원장 | FR-DAT-011/012의 UNC/mapped/remote/sync/redirected Documents 생성·열기 차단 근거 고정 |
| 2026-08-04 | recoverable retention sweep와 executable edge 1개 연결 | `retention.py`, DuckDB query lease, retention workers/tests/profile, 추적성 원장 | FR-DAT-010의 age/quota·보호·lease drain·tombstone/delete/audit·kill recovery 근거 고정 |
| 2026-08-04 | closed network-share backup과 executable edge 1개 연결 | `backup.py`, backup worker/tests/profile, 추적성 원장 | FR-DAT-013의 shutdown/writer/checkpoint/hash/ZIP/remote-only/copy-recovery 근거 고정 |
| 2026-08-04 | secret-bearing artifact 암호화 저장 수직 경로 구현 | `secret_artifact.py`, `test_secret_artifact_storage.py`, evidence public API | 동일 UUIDv7로 AES-256-GCM 보호 저장소·content-addressed ciphertext·SQLite redacted projection을 결합하고 grant 기반 복호화만 허용 |
| 2026-08-04 | workspace portability export/dry-run/import 구현 | `portability.py`, `test_workspace_portability.py`, storage public API | 일관 SQLite snapshot과 전체 workspace file의 결정적 ZIP, manifest/file hash, schema와 identity 사전 검사 후 clean destination에 ID·artifact hash 보존 import |
| 2026-08-04 | Windows endpoint/firewall readiness preflight 구현 | `windows/preflight.py`, `test_windows_preflight.py`, Windows public API | read-only PowerShell/netstat/netsh host inspection, exclusive socket reservation, exact external-listener safety scope와 local/firewall/remote 독립 readiness 판정 |
| 2026-08-04 | 장비 CLI AsyncSSH session 구현 | `device_cli/ssh_session.py`, `test_cli_ssh_session.py`, device CLI public API | password/public-key/keyboard-interactive와 shell/exec 독립 flag, PTY·banner·echo·prompt·privilege·paging·encoding profile, 방향/timestamp raw ANSI·normalized secret-free transcript 구현 |
| 2026-08-04 | 장비 CLI SSH host trust 경계 구현 | `device_cli/trust.py`, `test_cli_ssh_trust.py`, SSH session 연계 | SHA256 pin, bounded OpenSSH known-hosts, exact principal host CA와 validity, revoked key, credential-free observation→explicit endpoint-bound expiring TOFU approval을 인증 전 fail-closed로 결합 |
| 2026-08-04 | 장비 CLI SSH hardening 경계 구현 | `device_cli/hardening.py`, `ssh_session.py`, `test_cli_ssh_hardening.py` | version/hash exact KEX/host-key/cipher/MAC allowlist와 약한 family 선거부, bounded prompt policy, prompt-not-found/read-timeout/channel-close 독립 오류를 세션 증거에 결합 |
| 2026-08-04 | 장비 CLI one-hop SSH jump 구현 | `device_cli/jump.py`, `ssh_session.py`, `test_cli_ssh_jump.py` | exact jump→target approval, 두 endpoint의 별도 auth/trust/hardening, direct-tcpip only target 연결, direct fallback·2-hop 거부와 독립 result key/provenance 구현 |
| 2026-08-04 | 정책 gated 장비 CLI Telnet client 구현 | `device_cli/telnet.py`, `test_cli_telnet.py`, device CLI public API | Ed25519-signed LEGACY_PROTOCOL/lab allowlist/opt-in 선검사, incremental IAC/NVT, echo/terminal negotiation, async banner/encoding/reconnect와 password 무기록·server echo redaction 구현 |
| 2026-08-04 | process-isolated scripted CLI mock 구현 | `device_cli/mock_server.py`, `device_cli/mock_worker.py`, `test_cli_mock_server.py`, device CLI public API | 별도 Python process에서 SSH/Telnet banner/auth/prompt/command-response/delay/close fixture를 실행하고 stdin bootstrap, ready/stop/snapshot protocol과 V1 UI 비노출을 결합 |
| 2026-08-04 | POST-V1 SNMP-over-TCP manager transport 구현 | `snmp/tcp_transport.py`, manager/v3 manager, `test_snmp_tcp_transport.py`, SNMP public API | RFC 3430 외부 BER SEQUENCE length framing, bounded connect/read/close, fragmentation·truncation·indefinite/non-minimal length 차단과 v1/v2c/v3 transport 증거 연결 |
| 2026-08-04 | 승인형 mock-agent MIB import 구현 | `snmp/agent_mib_import.py`, `agent.py`, `test_snmp_agent_mib_import.py`, SNMP public API | Ed25519 승인에 module/revision/manifest/source hash·expiry를 결합하고 symbol/type/index/access fixture를 원자 import하며 source/license/hash provenance를 agent evidence에 연결 |
| 2026-08-04 | persistent/VACM/replay-aware SNMPv3 mock 구현 | `snmp/v3_agent_state.py`, `v3_agent.py`, `test_snmp_v3_agent_state.py`, SNMP public API | SQLite engineID/boots/time generation, monotonic time, localized key evidence, context-bound VACM read/write view, bounded exact-wire replay 차단과 restart timeliness report 구현 |
| 2026-08-04 | NetFlow v5 collector 구현 | `flow/v5.py`, `flow/__init__.py`, `test_flow_v5.py` | bounded fixed header/record decode, raw/padding 보존, export/uptime timestamp, sampling/interface/IPv4와 record-count 누적 sequence reset/wrap, loopback UDP 수신 구현 |
| 2026-08-04 | NetFlow v9 collector 구현 | `flow/v9.py`, `flow/__init__.py`, `test_flow_v9.py` | complete template key와 data/options generation, packet sequence, bounded pre-template quarantine/late decode, unknown IE raw, reboot 시 이전 schema·quarantine 격리와 loopback UDP 수신 구현 |
| 2026-08-04 | IPFIX collector 구현 | `flow/ipfix.py`, `flow/__init__.py`, `test_flow_ipfix.py` | RFC 7011 template/options·PEN·reduced/variable field, Data Record sequence, domain 격리와 bounded quarantine, UDP/reliable transport별 redefinition/withdrawal policy·atomic rollback 및 loopback UDP 수신 구현 |
| 2026-08-04 | Flow generator 구현 | `flow/generator.py`, `flow/__init__.py`, `test_flow_generator.py` | 독립 deterministic v5/v9/IPFIX lifecycle wire fixture, protocol별 sequence와 단위 분리 ledger, allowlist·hard cap original/배속/fixed-rate UDP/TCP replay 구현 |
| 2026-08-04 | PCAPNG offline Flow replay 구현 | `flow/pcap_replay.py`, `flow/__init__.py`, `test_flow_pcap_replay.py` | bounded multi-section/interface/EPB·timestamp/raw 보존, Ethernet/RAW Flow 추출, 독립 v5/v9/IPFIX reference decode·normalized comparison과 malformed/link-type 선거부 구현 |
| 2026-08-04 | stateful RADIUS AAA server 구현 | `radius/codec.py`, `radius/policy.py`, `radius/server.py`, `radius/__init__.py`, `test_radius_server.py` | Access/Challenge·PAP/CHAP/EAP opaque·Accounting과 code별 authenticator, ordered policy, duplicate 1회 처리, dictionary/VSA, signed safety/O-02 gate를 bounded localhost UDP 경로로 구현 |
| 2026-08-04 | deterministic RADIUS NAS generator 구현 | `radius/generator.py`, `radius/__init__.py`, `test_radius_generator.py` | dictionary-aware Access/Accounting, seed/count/rate, duplicate/Challenge ledger, signed test-traffic/legacy gate와 RA-first→MA strict response 검증을 제품 server 경로에 연결 |
| 2026-08-04 | RADIUS CoA/Disconnect originator 구현 | `radius/coa.py`, `radius/codec.py`, `radius/__init__.py`, `test_radius_coa.py` | RFC 5176 request/ACK/NAK authenticator·Error-Cause, signed exact plan/AAA safety gate, duplicate/replay/invalid response/timeout 구분을 receiver 없는 송신 전용 경로로 구현 |
| 2026-08-04 | NMS inventory view 구현 | `nms/inventory.py`, `nms/__init__.py`, `api/app.py`, `test_nms_inventory.py`, `local-api-profile.json` | device/endpoint/profile/capability snapshot search·filter·field·source-hash cursor pagination과 manifest-driven safe bulk action 노출을 기존 Local API에 optional adapter로 연결 |
| 2026-08-04 | NMS leased KPI status 구현 | `nms/status.py`, `nms/__init__.py`, `api/app.py`, `test_nms_status.py`, `local-api-profile.json` | source/query/normalization pin, equivalence-gated fallback, source별 non-continuous series/audit, finite lease/budget/stale poller와 status query API 구현 |
| 2026-08-04 | NMS alarm normalization 구현 | `nms/alarm.py`, `nms/__init__.py`, `api/app.py`, `test_nms_alarm.py`, `local-api-profile.json` | Syslog/Trap/RFC 5277 공통 정규화, device/source/window dedup와 모든 raw hash linkage, idempotent replay, active/cleared/severity/stale 단조 state version 및 read-only alarm query API 구현 |
| 2026-08-04 | NMS run/event timeline 구현 | `nms/timeline.py`, `nms/__init__.py`, `api/app.py`, `test_nms_timeline.py`, `local-api-profile.json` | 네 event 종류의 host/Engine/epoch clock provenance, same-scope monotonic chain과 cross-scope UTC uncertainty/stable sequence merge, raw event/run drill-down 및 read-only timeline query API 구현 |
| 2026-08-04 | Performance benchmark plan/runner/oracle 구현 | `quality/performance.py`, `quality/__init__.py`, `test_performance_benchmark.py` | §18.2 17개 고정 profile과 독립 축, hash-bound 환경·generator·process·counter manifest, same/cross-host counter 비교, required unknown·loss·목표·resource 판정과 실제 안정 수치 보존 구현 |
| 2026-08-04 | PySide6와 Windows runtime 셸 구현 | `pyproject.toml`, `uv.lock`, `DESIGN.md`, `src/netverify/ui/`, `src/netverify/platform_runtime/`, `tests/test_ui_shell.py`, `tests/test_platform_*.py` | build manifest 기반 navigation, responsive model/view/inspector, native process entrypoint와 portable one-dir/ZIP 사전 검증 경계 구현 |
| 2026-08-05 | PyInstaller portable build 정의·stage/finalizer 구현 | `packaging/`, `src/netverify/platform_runtime/release.py`, `frozen_console.py`, `tools/build_portable.py`, `tests/test_platform_release.py` | shared one-dir spec, 역할별 console alias, README/schema/fixture/profile, 13개 runtime dependency/license inventory, manifest/ZIP 생성 경계를 실제 build 전 완성 |
| 2026-08-05 | PySide6 bounded bulk data table 구현 | `src/netverify/ui/data_table_state.py`, `data_table.py`, `tests/test_ui_data_table.py`, `tools/capture_ui_data_table.py` | 1천만 행을 materialize하지 않는 opaque cursor/max 200, snapshot/query revision, cache 400, sampled live update와 model/view·delegate·responsive 상태 UI 구현 |
| 2026-08-05 | PySide6 V1 safe exposure 구현 | `src/netverify/ui/exposure.py`, `capabilities.py`, `shell.py`, `tests/test_ui_safe_exposure.py`, `tools/capture_ui_safe_exposure.py` | verdict/target/NMS scope와 금지 command를 fail-closed 적용하고 실제 callback이 있는 허용 command만 action으로 생성, compact overflow에서 refresh와 함께 제공 |
| 2026-08-05 | POST-V1 Windows signed MSI package 경계 구현 | `src/netverify/windows/package.py`, Windows public API, `tests/test_windows_package.py` | verified portable bundle과 manifest/hash sidecar를 embedded CAB로 넣는 main/optional Service MSI, deterministic identity와 bundle hash, Authenticode·host matrix 재검증, offline lifecycle command, upgrade drain/backup/migration/restore와 owner-scoped cleanup 구현; V1 비노출 유지 |
| 2026-08-05 | POST-V1 unattended Engine Service 경계 구현 | `src/netverify/windows/service.py`, Windows public API, `tests/test_windows_service.py` | signed one-shot exact helper operation과 mutation-before durable compensation, crash/reboot/termination same-owner recovery, dedicated identity CurrentUser/LocalMachine service-SID DACL, LocalService remote identity 거부, signed loopback mTLS API, exclusive writer lease, delayed-auto·graceful/upgrade drain·crash-loop 상한 구현; V1 비노출 유지 |
| 2026-08-05 | POST-V1 service identity credential vault 구현 | `src/netverify/security/dpapi.py`, `service_vault.py`, security public API, `src/netverify/netconf/vault_resolver.py`, NETCONF public API, `tests/test_service_vault.py` | account/service SID와 header/context에 결합된 CurrentUser 기본·LocalMachine fallback, protected service-SID-only DACL 접근 전후 재검증, append-only credential lifecycle·purpose 선감사, LocalService SMB/SSPI 선거부와 NETCONF service resolver 구현; V1 비노출 유지 |
| 2026-08-05 | POST-V1 Worker privilege boundary 구현 | `src/netverify/engine/worker_privilege.py`, `worker_isolation.py`, `process_supervisor.py`, Engine public API, `tests/fixtures/bounded_worker.py`, `tests/test_worker_privilege_boundary.py` | unique restricted SID·low-integrity/max-privilege restricted token과 capability 0 AppContainer, 실제 SDDL protected DACL 접근 전후 gate, request/response/exact socket handle allowlist, 직접 file/network 및 generic mutation 거부, suspended Job 선할당 구현; V1 비노출 유지 |
| 2026-08-05 | POST-V1 candidate regular-commit Watchdog 구현 | `src/netverify/netconf/recovery_watchdog.py`, `regular_write.py`, NETCONF public API, `tests/test_netconf_candidate_regular_write.py` | durable ARMING 선기록·nonce replay 차단·failure-domain/OOB/before/authority 검증, Ed25519 signed audit feed, AES-256-GCM exact rollback plan, heartbeat/strict deadline/confirm CAS와 regular commit 응답 유실 후 Watchdog rollback 구현; V1 비노출 유지 |
| 2026-08-05 | POST-V1 writable-running Watchdog 구현 | `src/netverify/netconf/running_write.py`, `write_policy.py`, `write_executor.py`, NETCONF public API, `tests/test_netconf_writable_running_write.py` | candidate 부재와 writable-running capability·approval/OOB/before/exact rollback/signed ARMED 선검사, running lock/edit/postcheck/confirm/unlock 전용 실행과 edit 응답 유실 후 Watchdog rollback 구현; commit/discard-changes 호출 금지·V1 비노출 유지 |
| 2026-08-05 | vendor-private Flow aggregation 공통 framework 구현 | `src/netverify/flow/vendor_aggregation.py`, Flow public API, `tests/test_flow_vendor_aggregation.py` | format별 신규 FR/AC와 spec/fixture/interop hash·Ed25519 승인 강제, 미승인 numeric/raw 보존, IPFIX PEN/v9 allowlist adapter, bounded typed decode와 deterministic aggregation/provenance 구현; 실제 vendor decoder/O-03 전에는 capability unsupported 유지 |
| 2026-08-05 | Nokia 7750 SR OS cflowd NetFlow v8 format 구현 | `src/netverify/flow/nokia_cflowd_v8.py`, `vendor_aggregation.py`, Flow public API, `tests/test_flow_nokia_cflowd_v8.py` | Nokia가 지원하는 v8 AS matrix·protocol/port·source prefix·destination prefix·source/destination prefix fixed format의 bounded decoder와 raw/hash provenance, SR-1/비지원 ID/raw-v5 경계, scheme별 signed pack factory·aggregation adapter 구현; 실제 장비 interop/O-03 전에는 capability unsupported 유지 |
| 2026-08-05 | POST-V1 NMS discovery/topology 구현 | `src/netverify/nms/topology.py`, NMS public API, `tests/test_nms_topology.py` | inventory-bound LLDP/CDP/static evidence와 IEEE LLDP-MIB SNMP walk row를 node/link로 정규화하고 identity/port conflict, reciprocal/one-sided/stale 상태, raw provenance, hard bound, deterministic snapshot과 semantic diff 구현; active scan·assignment·V1 UI/API 노출 없음 |
| 2026-08-06 | 실제 사용 가능한 SSH/Telnet GUI 수직 slice | `security/interactive_vault.py`, `workbench/cli_service.py`, `workbench/api.py`, `workbench/runtime.py`, `ui/workbench_window.py`, `test_workbench_runtime.py` | CLI 전용 DPAPI 비밀번호, SSH shell/exec, exact-IP Telnet 단기 서명 정책·Lab 동의, 정규화 출력, 통합 기록과 보호 증적을 데스크톱 작업대에 연결 |
| 2026-08-06 | 실제 사용 가능한 SNMP v1/v2c GUI 수직 slice | `workbench/snmp_service.py`, `workbench/api.py`, `workbench/runtime.py`, `ui/workbench_window.py`, `test_workbench_runtime.py` | 루프백 Lab 대상·DPAPI community, GET/GETNEXT/GETBULK/WALK, 승인 hash·1회 SET·readback·exact rollback, 통합 기록과 보호 증적을 데스크톱 작업대에 연결 |
| 2026-08-06 | 실제 사용 가능한 Syslog GUI 수직 slice | `workbench/syslog_service.py`, `workbench/api.py`, `workbench/runtime.py`, `ui/workbench_window.py`, `ui/tokens.py`, `test_workbench_runtime.py` | 프로젝트별 루프백 UDP/TCP/TLS 수신기 lifecycle, RFC 3164/5424 이벤트 표·상세, bounded deterministic 생성·선택 이벤트 semantic replay, 통합 기록과 보호 증적을 데스크톱 작업대에 연결 |
| 2026-08-06 | 실제 사용 가능한 NetFlow v5/v9·IPFIX GUI 수직 slice | `workbench/flow_service.py`, `workbench/api.py`, `workbench/runtime.py`, `ui/workbench_window.py`, `test_workbench_runtime.py` | 프로젝트별 루프백 UDP collector lifecycle, 결정적 fixture 생성·bounded replay, sequence/template/quarantine·정규화/raw wire 관측, 통합 기록과 보호 증적을 데스크톱 작업대에 연결 |
| 2026-08-06 | 실제 사용 가능한 NTPv4 GUI 수직 slice | `workbench/ntp_service.py`, `workbench/api.py`, `workbench/runtime.py`, `ui/workbench_window.py`, `test_workbench_runtime.py` | 프로젝트별 bounded virtual-clock responder lifecycle, 다중 샘플 query, median offset/delay/root distance, 고정소수점/raw wire·responder ledger, 통합 기록과 보호 증적을 데스크톱 작업대에 연결 |
| 2026-08-06 | 실제 사용 가능한 RADIUS GUI 수직 slice | `security/interactive_vault.py`, `security/service_vault.py`, `workbench/radius_service.py`, `workbench/api.py`, `workbench/runtime.py`, `ui/workbench_window.py`, `test_workbench_runtime.py` | DPAPI 공유 비밀, bounded AAA 서버, PAP/CHAP Access·Accounting NAS 생성기, RFC 5176 ACK/NAK 피어와 CoA/Disconnect, AAA/CoA ledger, 통합 기록과 보호 증적을 데스크톱 작업대에 연결 |

## 6. 검증 이력

| 날짜 | 검증 항목 | 명령/방법 | 결과 | 비고 |
|---|---|---|---|---|
| 2026-07-30 | 기준 Python 환경 | CPython 3.12.13 임시 venv + editable install | 통과 | `cryptography==46.0.3` |
| 2026-08-05 | Nokia cflowd v8 포커스 회귀 | `.venv\Scripts\python.exe -m unittest tests.test_flow_nokia_cflowd_v8 tests.test_flow_vendor_aggregation tests.test_flow_v5`; Flow compileall; 변경 파일 `git diff --check` | 8개 통과 | 5개 scheme decode, fail-closed wire/profile gate, signed pack aggregation, 기존 vendor/v5 회귀 |
| 2026-08-05 | NMS topology 포커스·V1 비노출 회귀 | `.venv\Scripts\python.exe -m unittest tests.test_nms_topology tests.test_ui_safe_exposure`; NMS compileall; 변경 파일 `git diff --check` | 7개 통과 | LLDP-MIB adapter, reciprocal/stale/external/conflict/bound/diff와 topology/assignment UI command 0개 확인 |
| 2026-08-05 | 문서 capability 로컬 구현 최소 감사 | spec의 고유 capability ID와 `docs/FEATURE_PROGRESS.md` 구현 근거 대조, source TODO/NotImplemented 탐색 | 95/95 구현 근거 존재 | 출시 manifest의 planned/unsupported verdict·빈 binding은 마지막 profile/hash/interop 검증 전 의도적으로 유지; 실제 누락된 topology LLDP-MIB adapter를 발견해 보완 |
| 2026-08-05 | 로컬 구현 종료 최소 전역 검사 | NMS topology/safe-exposure 7 tests, `compileall -q src tests tools`, capability manifest 재생성, `python -m tools.traceability check`, `git diff --check` | 통과 | 95 action profile의 현재 code/test/doc SHA-256 재결합 후 구조 검사 통과; release gate의 미연결 executable edge 171개와 실제 interop/profile 승격은 마지막 Ultra 검증 범위 |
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
| 2026-07-30 | 최초 커밋 전 재검증 | CPython 3.12.13 unit/spec/trace/fixture/O-02 cache | 통과 | 50 tests; root commit `4701556` 생성 |
| 2026-07-30 | WSL oracle 환경 진단 | Ubuntu WSL2 package/tool version probe | 부분 충족 | Ubuntu 24.04; ncclient 0.6.15/Paramiko 2.12, CMake/pkg-config/sshd 없음 |
| 2026-07-30 | NETCONF incremental codec | `python -m unittest tests.test_netconf_codec -v` | 17개 통과 | hello EOM, base:1.0/1.1, byte-wise fragmentation/merge/pipeline, UTF-8 강제와 XML bounds |
| 2026-07-30 | Executable trace case | `python -m tools.traceability check` | 통과 | FR-NCF-002/005 case 2개 연결, pending edge 268개 |
| 2026-07-30 | 전체 회귀 최종 검증 | CPython 3.12.13 `python -m unittest discover -s tests -t . -v` | 68개 통과 | 최초 커밋 50개 + codec 17개 + trace binding 1개 |
| 2026-07-30 | 전체 정적·직렬화 검증 | Ruff 0.12.7, compileall, strict JSON 7개, JSON Schema 2020-12 instance 3개, `uv lock --check` | 통과 | Python 26개, dependency 4개 |
| 2026-07-30 | 갱신된 release gate | traceability/O-02 stricter commands | 예상 차단 | 미연결 edge 268개, pending O-02 record 2개만 차단 |
| 2026-07-30 | NETCONF session/RPC lifecycle | `python -m unittest tests.test_netconf_session -v` | 17개 통과 | trust preflight, hello, 허용 operation과 close-session, 역순 correlation, rpc-error, notification, write 우회 차단, timeout/cancel/EOF/overflow cleanup |
| 2026-07-30 | 진행률 drift 검사 | `python -m unittest tests.test_traceability -v` | 8개 통과 | 3/270 edge, 0/95 capability와 source/profile/fixture hash 결합 |
| 2026-07-30 | 전체 회귀 최종 검증 | CPython 3.12.13 `python -m unittest discover -s tests -t . -v` | 87개 통과 | 기존 68개 + session 17개 + session trace/progress 2개 |
| 2026-07-30 | 전체 정적·직렬화 검증 | Ruff 0.12.7, compileall, strict JSON 8개, JSON Schema 2020-12 instance 3개, `uv lock --check` | 통과 | Python 28개, dependency 4개 |
| 2026-07-30 | 최신 release gate | traceability/O-02 stricter commands | 예상 차단 | 미연결 edge 267개, pending O-02 record 2개만 차단 |
| 2026-07-30 | AsyncSSH dependency 설치·lock | `uv sync --frozen --python 3.12`, `uv lock --check` | 통과 | AsyncSSH 2.24.0, cryptography 48.0.1, 총 6 package resolution |
| 2026-07-30 | strict AsyncSSH adapter 집중 검증 | `python -m unittest tests.test_netconf_asyncssh_transport -v` | 18개 통과 | pin/known-hosts, exact algorithm, password/key, clear, error, raw I/O, session 연결 |
| 2026-07-30 | 전체 회귀 1차 | `python -m unittest discover -s tests -t . -v` | 104/105 통과 | `session.py` 문구 변경에 따른 source hash drift 1건을 원장이 의도대로 차단 |
| 2026-07-30 | 추적성 source hash 갱신·재검증 | session SHA-256 갱신 후 전체 suite와 `tools.traceability check` | 통과 | 105 tests, executable edge 3/270, pending 267 유지 |
| 2026-07-30 | 최종 정적·프로토콜·dependency 검증 | Ruff 0.12.7 check/format, compileall, spec, fixture, O-02, `uv lock --check` | 통과 | Python 30개 formatted, FR 257/capability 95/AC 59, fixture 12개/O-02 role 10개 |
| 2026-07-30 | 최신 release gate 재확인 | traceability release gate와 O-02 `--require-approved` | 예상 차단 | 미연결 edge 267개와 pending O-02 record 2개만 차단 |
| 2026-07-30 | localhost loopback fixture 1차 | 실제 AsyncSSH server/client 집중 테스트 | 실패 후 수정 | fixture의 `server_host_keys` tuple을 AsyncSSH가 잘못 해석해 list로 수정; 제품 코드는 미변경 |
| 2026-07-30 | encrypted private-key fixture 1차 | OpenSSH encrypted key로 실제 인증 | 부분 통과 후 수정 | optional bcrypt KDF 의존성 없이 재현하도록 합성 fixture만 encrypted PKCS#8로 변경 |
| 2026-07-30 | 실제 private-key adapter 연결 1차 | known-hosts + encrypted key loopback | 실패 후 제품 수정 | `client_keys=(key,)`가 key/certificate pair로 해석되는 제품 결함을 발견해 explicit list로 수정 |
| 2026-07-30 | AsyncSSH localhost TCP loopback 집중 검증 | `python -m unittest tests.test_netconf_asyncssh_loopback -v` | 6개 통과 | password/pin, known-hosts/encrypted key, hello/get RPC, wrong pin/password, subsystem reject |
| 2026-07-30 | adapter + 실제 socket 집중 회귀 | `python -m unittest tests.test_netconf_asyncssh_transport tests.test_netconf_asyncssh_loopback -v` | 24개 통과 | adapter 계약 18개와 실제 localhost TCP 6개 |
| 2026-07-30 | 진행률·추적성 drift 검사 | `python -m unittest tests.test_traceability -v`; `python -m tools.traceability check` | 통과 | 9 tests, executable edge 4/270, pending 266 |
| 2026-07-30 | 전체 회귀 최종 검증 | CPython 3.12.13 `python -m unittest discover -s tests -t . -v` | 112개 통과 | 기존 105개 + loopback 6개 + trace binding 1개 |
| 2026-07-30 | 전체 정적·명세·직렬화·lock 검증 | Ruff 0.12.7, compileall, spec, fixture, O-02 structure, strict JSON, `uv lock --check` | 통과 | Python 31개 formatted, FR 257/capability 95/AC 59, fixture 12개/O-02 role 10개, JSON 9개, dependency 6개 |
| 2026-07-30 | 최신 release gate 재확인 | traceability release gate와 O-02 `--require-approved` | 예상 차단 | 미연결 edge 266개와 pending O-02 record 2개만 차단 |
| 2026-07-30 | NETCONF 읽기 요청 builder 집중 검증 1차 | `python -m unittest tests.test_netconf_read_requests -v` | 14/15 통과 후 테스트 수정 | namespace count limit이 duplicate-prefix보다 먼저 차단되는 정상 우선순위를 잘못 기대한 테스트 입력을 분리; 제품 코드 결함 없음 |
| 2026-07-30 | NETCONF 읽기 요청 builder 집중 재검증 | `python -m unittest tests.test_netconf_read_requests -v` | 15개 통과 | get/get-config/close-session, subtree/XPath, datastore/capability, hard limit, session 통합과 write 전 거부 |
| 2026-07-30 | FR-NCF-003 추적성 구조·drift 검사 | `python -m unittest tests.test_traceability -v`; `python -m tools.traceability check` | 통과 | 10 tests, executable edge 5/270, pending 265 |
| 2026-07-30 | 읽기 요청 관련 집중 회귀 | `python -m unittest tests.test_netconf_read_requests tests.test_netconf_session tests.test_netconf_codec tests.test_traceability -v` | 59개 통과 | 신규 builder와 기존 codec/session/추적성 계약 보존 |
| 2026-07-30 | 전체 회귀 최종 검증 | CPython 3.12.13 `python -m unittest discover -s tests -t . -v` | 128개 통과 | 기존 112개 + 읽기 builder 15개 + trace binding 1개 |
| 2026-07-30 | 정적 검사 1차 | sandbox 내부 `uvx ... ruff`, `uv lock --check` | 환경 접근 실패 후 재실행 | 제품 오류가 아니라 사용자 uv cache 접근 거부; 승인된 외부 실행으로 동일 명령 재검증 |
| 2026-07-30 | 전체 정적·명세·직렬화·lock 검증 | Ruff 0.12.7, compileall, spec, fixture, O-02 cached source, strict JSON, `uv lock --check` | 통과 | Python 33개 formatted, FR 257/capability 95/AC 59, fixture 12개/O-02 role 10개, JSON 10개, dependency 6개 |
| 2026-07-30 | 최신 release gate 재확인 | traceability release gate와 O-02 `--require-approved` | 예상 차단 | 미연결 edge 265개와 pending O-02 record 2개만 차단 |
| 2026-07-30 | Superloopy 독립 재실행 gate | happy 5개 + risk 4개 command-backed evidence, review/checkpoint | 2/2 기준 통과 | `.superloopy/evidence/gate.json`; device/oracle/O-02 비주장 경계 포함 |
| 2026-07-30 | YANG Library 집중 검증 1차 | `python -m unittest tests.test_netconf_yang_library -v` | 12/14 통과 후 수정 | nested self-closing child 때문에 parent raw fragment가 잘리던 제품 scanner 결함과 test의 session API 호출 오류를 각각 수정 |
| 2026-07-30 | YANG Library 집중 재검증 | `python -m unittest tests.test_netconf_yang_library -v` | 14개 통과 | RFC 8525 의미 inventory/hash, exact raw/unknown XML, malformed/DTD/reference/limit, session 통합 |
| 2026-07-30 | YANG + 읽기 요청 집중 회귀 | `python -m unittest tests.test_netconf_yang_library tests.test_netconf_read_requests -v` | 29개 통과 | 신규 parser와 기존 request builder 계약 보존 |
| 2026-07-30 | FR-NCF-006 추적성 구조·drift 검사 | `python -m unittest tests.test_traceability -v`; `python -m tools.traceability check` | 통과 | 11 tests, executable edge 6/270, pending 264 |
| 2026-07-30 | 최종 검증 Python 환경 확인 | 시스템 `python` 후 `.venv\Scripts\python.exe` 재실행 | 환경 차단 후 통과 | 시스템 3.10은 3.12 문법에서 수집 전 중단; 저장소 CPython 3.12.13으로 이후 검증 고정 |
| 2026-07-30 | YANG 관련 집중 회귀 | `.venv\Scripts\python.exe -m unittest`로 YANG/read/session/codec/traceability 실행 | 74개 통과 | 신규 inventory와 기존 NETCONF framing·RPC·request 계약 보존 |
| 2026-07-30 | 전체 회귀 최종 검증 | `.venv\Scripts\python.exe -m unittest discover -s tests -t . -v` | 143개 통과 | 기존 128개 + YANG Library 14개 + trace binding 1개 |
| 2026-07-30 | 전체 정적·명세·직렬화·lock 검증 | Ruff 0.12.7, compileall, spec, traceability, fixture, cached O-02/oracle, strict JSON, `uv lock --check` | 통과 | Python 35개 formatted, FR 257/capability 95/AC 59, fixture 12개/O-02 role 10개, JSON 11개, dependency 6개 |
| 2026-07-30 | 최신 release gate 재확인 | traceability release gate와 O-02 `--require-approved` | 예상 차단 | 미연결 edge 264개와 pending O-02 record 2개만 차단 |
| 2026-07-30 | Superloopy YANG inventory gate | 정상 4개 + 위험 5개 command-backed evidence, check/review/checkpoint | 2/2 기준 통과 | `.superloopy/evidence/gate.json`; full 143-test/static 검증과 device/oracle/O-02 비주장 경계 포함 |
| 2026-07-30 | RFC 8525 자체 리뷰 보강 | 공식 cached RFC의 module/import-only list key, deviation 간접 순환, schema의 반복 module 일관성 조항 대조 | 수정 후 통과 | implemented module `name` key, cross-module-set revision/namespace/feature/deviation 일치와 direct/indirect cycle 거부 추가 |
| 2026-07-30 | 보강된 YANG Library 집중 검증 | `.venv\Scripts\python.exe -m unittest tests.test_netconf_yang_library -v` | 15개 통과 | RFC key 중복, 반복 구현 일치/불일치, 3-node cycle과 1,100-module acyclic/cyclic deviation graph 포함 |
| 2026-07-30 | 보강 후 NETCONF 집중·전체 회귀 | YANG/read/session/codec/traceability와 전체 unittest discover | 75개·144개 통과 | 기존 128개 + YANG Library 15개 + trace binding 1개 |
| 2026-07-30 | 보강 후 최종 정적·명세·직렬화·lock 검증 | Ruff 0.12.7, compileall, spec, traceability, fixture, cached O-02/oracle, strict JSON, `uv lock --check` | 통과 | Python 35개 formatted, JSON 11개, dependency 6개, pending edge 264개 |
| 2026-07-30 | 보강 후 release gate 재확인 | traceability release gate와 O-02 `--require-approved` | 예상 차단 | 미연결 edge 264개와 pending O-02 record 2개만 차단 |
| 2026-07-30 | 최신 Superloopy RFC conformance gate | 정상 3개 + 위험 5개 command-backed evidence, check/review/checkpoint | 2/2 기준 통과 | RFC key/반복 module/1,100-module graph와 hash drift 재실행; full 144-test/static 검증 비주장 경계 포함 |
| 2026-07-31 | NETCONF write 정책·실행기·추적성 집중 검증 | `.venv\Scripts\python.exe -m unittest tests.test_netconf_write_policy tests.test_netconf_write_executor tests.test_traceability -v` | 36개 통과 | policy 8개, executor 16개, traceability 12개; confirmed reply 대기 중 task cancel 포함 |
| 2026-07-31 | 전체 회귀 최종 검증 | `.venv\Scripts\python.exe -m unittest discover -s tests -t . -v` | 162개 통과 | 기존 NETCONF read/session/codec/SSH/YANG과 보안·추적성 회귀 포함 |
| 2026-07-31 | 전체 정적·명세·fixture·dependency 검증 | Ruff 0.12.7 check/format, compileall, spec inventory, traceability, NETCONF fixture, cached O-02/oracle, `uv lock --check`, `git diff --check` | 통과 | Python 37개 formatted, FR 257/capability 95/AC 59, fixture 12개/O-02 role 10개, dependency 6개 |
| 2026-07-31 | release gate 재확인 | traceability `--release-gate`, O-02 `--require-approved` | 예상 차단 | 미연결 edge 258개와 pending O-02 record 2개만 차단 |
| 2026-07-31 | Superloopy NETCONF write executor gate | 정상 3개 + 위험 4개 command-backed evidence, check/finish | 2/2 기준 통과 | `.superloopy/evidence/gate.json`; 실제 DUT/독립 oracle/process-kill/O-02 비주장 경계 포함 |
| 2026-07-31 | RFC 5277 집중 검증 실행기 확인 | 시스템 Python 3.10 후 저장소 `.venv` Python 3.12 재실행 | 환경 불일치 후 통과 | 시스템 3.10은 프로젝트의 3.12 문법에서 수집 전 중단; 제품 실패 아님 |
| 2026-07-31 | RFC 5277 subscriber 집중 검증 | `.venv\Scripts\python.exe -m unittest tests.test_netconf_notifications -v` | 18개 통과 | stream/subtree/XPath/replay, interleave/completion, exact raw/hash, coalesced reply/marker와 fail-closed 경로 |
| 2026-07-31 | RFC 5277 추적성 구조·drift 검사 | `.venv\Scripts\python.exe -m unittest tests.test_traceability -v`; `python -m tools.traceability check` | 통과 | 13 tests, executable edge 13/270, pending 257 |
| 2026-07-31 | RFC 5277 후 전체 회귀 최종 검증 | `.venv\Scripts\python.exe -m unittest discover -s tests -t . -v` | 181개 통과 | 기존 암호화·NETCONF codec/read/session/SSH/YANG/write·추적성 회귀 포함 |
| 2026-07-31 | RFC 5277 후 전체 정적·명세·fixture·dependency 검증 | Ruff 0.12.7 check/format, compileall, spec inventory, traceability, NETCONF fixture, cached O-02/oracle, strict JSON, `uv lock --check`, `git diff --check` | 통과 | Python 39개 formatted, FR 257/capability 95/AC 59, fixture 12개/O-02 role 10개, JSON 11개, dependency 6개 |
| 2026-07-31 | RFC 5277 후 release gate 재확인 | traceability `--release-gate`, O-02 `--require-approved` | 예상 차단 | 미연결 edge 257개와 pending O-02 record 2개만 차단 |
| 2026-07-31 | Superloopy RFC 5277 subscriber gate | 정상 6개 + 위험 7개 command-backed evidence, check/finish | 2/2 기준 통과 | `.superloopy/evidence/gate.json`; 실제 DUT/독립 oracle/RFC 8639/O-02 비주장 경계 포함 |
| 2026-07-31 | RFC 5277 stream discovery 집중 검증 | notification 24개 + traceability 13개, Ruff check/format, traceability check | 통과 | 전체 회귀·빌드·외부 상호운용은 사용자 요청에 따라 최종 일괄 검증으로 유보 |
| 2026-07-31 | 상태형 NETCONF mock server 집중 검증 | mock server 8개 + traceability 14개 + profile binding 4개 | 통과 | 전체 회귀·외부 oracle 검증은 최종 일괄 검증으로 유보 |
| 2026-07-31 | in-process mock transport 집중 검증 | server/transport/trace 28개 + 연쇄 profile binding 4개 | 통과 | read fragmentation, notification, candidate write와 dropped-reply timeout/cleanup |
| 2026-07-31 | SQLite repository 집중 검증 | storage repository 9개 + traceability 15개, traceability check, Ruff check/format | 통과 | reopen round-trip, FK, UUIDv7/canonical JSON, atomic batch rollback, bounded pagination; 전체 회귀는 최종 일괄 검증으로 유보 |
| 2026-07-31 | Project/Device Engine service 집중 검증 | project/device service 5개 + repository 9개 + traceability 15개, Ruff check/format, traceability check | 통과 | canonical aggregate reopen, cursor 목록, missing parent, conflict/error translation; 실제 local API 검증은 후속 |
| 2026-07-31 | Run/Step 상태 관리 집중 검증 | run/step state 8개 + repository/project/trace 관련 회귀, Ruff check/format, traceability check | 통과 | 정상·cancel·crash·stale·idempotency·terminal·SKIPPED/NOT_APPLICABLE·owner 규칙; 전체 회귀는 유보 |
| 2026-07-31 | Syslog UDP E1 집중 검증 | parser/ingest/실제 loopback UDP/profile 11개 + traceability 16개, Ruff check/format, traceability check | 통과 | 3164/5424/NILVALUE/timezone/raw/issue/malformed 연속 처리; 전체 회귀·외부 sender·성능 검증은 유보 |
| 2026-07-31 | SNMP v1/v2c 읽기 manager E1 집중 검증 | codec/manager/실제 loopback UDP agent/storage/profile 14개, Ruff check | 통과 | GET/GETNEXT/GETBULK/WALK, BER 오류, v1 bulk 차단, request ID·timeout·error-index·secret 비노출; 전체 회귀는 유보 |
| 2026-07-31 | SNMPv3 USM authPriv E1 집중 검증 | SHA-256/AES/durable salt/discovery/실제 loopback UDP/report/storage/profile 10개 + 기존 SNMP 14개 | 통과 | 24-byte auth, 8-byte salt, AES-128 key/IV, GET/BULK/WALK, unknown user·wrong digest·privacy·time-window 구분; 독립 oracle은 유보 |
| 2026-07-31 | SNMP SET 안전 경로 집중 검증 | v1/v2c/v3 loopback, approval/policy/allowlist, timeout·atomic error·rollback/profile 9개 + 기존 SNMP 24개 | 통과 | 누락/변조 gate mutation 전 차단, primary SET 1회, exact readback/rollback; 독립 wire fixture는 유보 |
| 2026-07-31 | SNMP MIB·counter·table index 집중 검증 | SNMP manager/v3/SET/MIB + storage + traceability 67개, Ruff 0.12.11, `git diff --check` | 통과 | exact hash/conflict, Counter32/64 wrap/reset, textual convention, 복합 index, 실제 UDP 관측 저장; 전체 회귀·독립 oracle은 유보 |
| 2026-07-31 | Syslog 전체 로컬 기능 집중 검증 | UDP/edge/TCP/TLS/generator 38개 + traceability 17개, Ruff 0.12.11, traceability check | 통과 | 필수 edge 12/12; 외부 sender·조직 PKI·Parquet·성능/soak는 최종 검증으로 유보 |
| 2026-07-31 | 인증 loopback Local API 집중 검증 | Local API 5개 + repository/project/run 회귀 22개, Ruff 0.12.11, compileall | 통과 | 실제 HTTP bind/auth/idempotency/cursor/CAS/safe error/audit; 전체 회귀와 미구현 API 수직 범위는 유보 |
| 2026-07-31 | SNMP Trap/Inform 집중 검증 | SNMP 전체 52개 + storage/traceability 27개 = 79개, Ruff check, compileall, traceability check | 통과 | v1/v2c/v3 Trap·Inform, 기존 manager/v3/SET/MIB, signed policy, duplicate/auth/engine/raw PDU, response failure, processing delay와 sender RTT/timeout; 전체 회귀·외부 interop는 유보 |
| 2026-07-31 | Scenario runner·evidence/API 집중 검증 | Scenario/Run/Evidence/API/Storage/Traceability 68개, Ruff check, traceability check | 통과 | safe YAML, JSON Schema, retry/timeout/cleanup/capability gate, immutable manifest/API exact 대조; 전체 회귀는 최종 일괄 검증으로 유보 |
| 2026-07-31 | Local API durable runtime·WebSocket 집중 검증 | API runtime/WebSocket/local API/storage/project/run/evidence/profile/traceability 66개, Ruff 0.12.11, compileall, lock·traceability·diff check | 통과 | 재시작 exact replay, ambiguous command 차단, audit hash chain, 실제 RFC 6455, priority 보존, bulk drop count, durable cursor 복구; 전체 회귀는 최종 일괄 검증으로 유보 |
| 2026-08-03 | Scenario durable compensation/cancel/crash recovery 집중 검증 | Scenario recovery/runner/model/parser, Run/Storage/Project/Evidence, API runtime/WebSocket/local API, profile/traceability 96개 + Ruff 0.12.11, compileall, lock·traceability·diff check | 통과 | 사전 journal, reopen, compensation·flush 중단 재개, postcondition no-resend, cancel 분기·crash 우선순위·atomic terminal; 실제 process-kill은 유보 |
| 2026-08-03 | SNMP v1/v2c agent 집중·회귀 검증 | agent/manager/v3/SET/MIB/notification/traceability 77개 + Ruff 0.12.7, compileall, lock·traceability·diff check | 통과 | 실제 loopback protocol/fault/restart/policy 검증; 독립 구현·실제 장비 interop는 유보 |
| 2026-08-03 | Local API Service/control 수직 범위 집중 검증 | Local API/control/runtime/WebSocket/storage/project/run/evidence/profile/traceability 71개 + Ruff, compileall, lock·traceability·diff check | 통과 | mTLS·signed ACL, inventory dry-run/atomic commit, approval decision, session/listener lifecycle, exact replay와 schema v6 회귀; 전체 회귀는 최종 일괄 검증으로 유보 |
| 2026-08-03 | Scenario hash-bound approval 집중 검증 | Scenario parser/model/safety/runner/profile, Run/evidence/API/storage/traceability 77개 + Ruff, compileall, lock·traceability·diff/profile hash check | 통과 | 5개 approval 입력 각각의 변경·누락·만료와 source/version mismatch를 Run·adapter 전에 차단; 전체 회귀는 최종 일괄 검증으로 유보 |
| 2026-08-03 | Scenario execution bounds 집중 검증 | Scenario parser/model/safety/bounds/runner/profile, Run/evidence/API/storage/traceability 80개 + Ruff, compileall, lock·traceability·diff/profile hash check | 통과 | 구조·timeout·표현식 제한과 safe regex subset의 pattern/input/repeat/work/time budget, runtime ERROR·cleanup 검증; 전체 회귀는 최종 일괄 검증으로 유보 |
| 2026-08-03 | Scenario event matcher 집중 검증 | Scenario parser/model/safety/bounds/event-matcher/runner/profile, Run/evidence/API/storage/traceability 83개 + Ruff, compileall, lock·traceability·diff/profile hash check | 통과 | exact source/window/health/count/sequence/within, 오염 이벤트 배제, adapter evidence와 schema v7 reopen 검증; 전체 회귀는 최종 일괄 검증으로 유보 |
| 2026-08-03 | Scenario version snapshot 집중 검증 | Scenario parser/model/safety/bounds/event-matcher/version-snapshot/runner/profile, Run/evidence/API/storage/traceability 85개 + Ruff, compileall, lock·traceability·diff check | 통과 | immutable save/reopen, 실행 중 caller 입력 변경 격리, 동일 action-plan/oracle hash와 별도 timestamp/response evidence 검증; 전체 회귀는 최종 일괄 검증으로 유보 |
| 2026-08-03 | Scenario 실제 process-kill recovery 집중 검증 | process-recovery/recovery/runner/Run/storage/profile/traceability 64개 + Ruff, targeted format, compileall, lock·traceability·diff check | 통과 | suspended launch 뒤 Windows root Job 원자 할당, 5개 nonterminal·cleanup·flush kill, descendant 0, postcondition 무재송신, 완성 hash 보존; 전체 회귀는 최종 일괄 검증으로 유보 |
| 2026-08-03 | Evidence export bundle 집중 검증 | Evidence bundle/crypto/manifest/profile/traceability 42개 + Ruff, targeted format, compileall, lock·traceability·diff check | 통과 | deterministic ZIP, redaction, default secret 제외, scoped encrypted export, 누락·변조·plaintext·key/grant mutation 차단; 전체 회귀는 최종 일괄 검증으로 유보 |
| 2026-08-03 | Evidence artifact index 집중 검증 | artifact index/bundle/crypto/manifest/storage/Run/event/profile/traceability 70개 + Ruff, targeted format, compileall, lock·traceability·diff check | 통과 | schema v7→v8, plaintext/ciphertext actual byte, reopen, missing·hash·size mutation, owner·segment·row orphan/dangling, traversal·metadata 조합 차단; 전체 회귀는 최종 일괄 검증으로 유보 |
| 2026-08-03 | Evidence runtime clock 집중 검증 | runtime clock/manifest/API/Scenario/profile/traceability 47개 + Ruff, targeted format, traceability check | 통과 | deterministic capture, Manifest reopen, 필수 필드 mutation과 cross-epoch 비교 차단; 전체 회귀는 최종 일괄 검증으로 유보 |
| 2026-08-03 | Evidence counter profile 집중·인접 회귀 검증 | counter/runtime/artifact/bundle/manifest/storage/Run/Scenario/recovery/API/profile/traceability 117개 + Ruff, targeted format | 통과 | schema v8→v9, JSON↔SQLite↔Manifest 무손실, status/interface/profile/projection/reference mutation과 transport/semantic transform gate 검증; 전체 회귀는 최종 일괄 검증으로 유보 |
| 2026-08-03 | Evidence environment snapshot 집중·인접 회귀 검증 | environment/counter/runtime/artifact/bundle/manifest/storage/Run/Scenario/API/profile/traceability 123개 + Ruff, targeted format, compileall, traceability·diff check | 통과 | exact payload/Manifest reopen, 80개 초과 nested field removal, 조건부 Watchdog, role/hash/required collection mutation 차단; 전체 회귀는 최종 일괄 검증으로 유보 |
| 2026-08-03 | Evidence completeness verdict 집중·인접 회귀 검증 | completeness/environment/counter/runtime/artifact/bundle/manifest/storage/Run/Scenario/API/profile/traceability 130개 + Ruff, targeted format, compileall, traceability·diff check | 통과 | required counter/clock/raw linkage/segment hash 누락·unknown 강등, optional warning, not-applicable 분모 제외, terminal 비승격과 Manifest state mismatch 차단; 전체 회귀는 최종 일괄 검증으로 유보 |
| 2026-08-03 | Core Project model 집중·인접 회귀 검증 | Project model/service/API/storage와 Evidence/Scenario/profile/traceability 137개 + Ruff, targeted format, compileall, traceability·diff check | 통과 | 실제 인증 IPv4 loopback에서 전체 Project/Device/Endpoint create, close/reopen, canonical inventory와 개별 API byte-equivalent round-trip 및 UUIDv7 검증; 전체 회귀는 최종 일괄 검증으로 유보 |
| 2026-08-03 | Core Endpoint profile 집중·인접 회귀 검증 | Endpoint/Project model/service/API/storage와 Evidence/Scenario/profile/traceability 139개 + Ruff, targeted format, compileall, traceability·diff check | 통과 | 10개 field one-at-a-time 변형, 11개 endpoint reopen, 인증 list/get canonical equality와 교차 값 비누출 검증; 전체 회귀는 최종 일괄 검증으로 유보 |
| 2026-08-03 | Core Inventory import 집중·인접 회귀 검증 | inventory import/local API/ProjectDeviceService/storage/profile/traceability 50개 + Ruff, targeted format, compileall, traceability·diff check | 통과 | CSV/JSON create·update·unchanged mutation-zero preview, hash/version gate, duplicate·existing collision·schema 거부, 중간 transaction fault 전체 rollback과 reopen 검증; 전체 회귀는 최종 일괄 검증으로 유보 |
| 2026-08-03 | Evidence Run/Step record 집중·인접 회귀 검증 | run-record/bundle/manifest/environment/completeness/API/RunState/profile/traceability 74개 + Ruff, targeted format, traceability check | 통과 | full Manifest→실제 인증 IPv4 loopback API→독립 bundle exact 대조, verdict-state 불일치 차단, Run terminal 7종·Step terminal 8종과 SQLite reopen 검증; 전체 회귀는 최종 일괄 검증으로 유보 |
| 2026-08-03 | Core command CLI 집중·인접 회귀 검증 | command CLI/Local API/control/runtime/WebSocket/profile/traceability 58개 + 실제 `nvs --help` build, Ruff check/format, compileall, offline lock·traceability check | 통과 | 문서 명령 12개 변형의 실제 subprocess→IPv4 loopback API parity, request/idempotency/CAS, stdout/stderr, exit code 0~6, direct repository/vault/protocol 접근 부재 검증; 전체 회귀는 최종 일괄 검증으로 유보 |
| 2026-08-03 | Core traceability/build manifest 집중 검증 | traceability acceptance/ledger/profile 43개 + spec counts, manifest·traceability integrated check, deterministic generation, Ruff check/format, compileall, diff check | 통과 | 257 FR·95 capability·59 AC, 75/270 edge, 95개 독립 profile verdict, exact role/target/result key/code-test-doc/UI gate와 10종 mutation fail-closed 검증; 전체 회귀는 최종 일괄 검증으로 유보 |
| 2026-08-03 | Core protocol baseline 집중 검증 | O-02 unit/acceptance, build manifest, profile, traceability 집중 60개 + spec·JSON Schema 2020-12·Ruff·compileall·diff check | 통과 | required nested field 제거·approval chain/hash 변이 차단과 미승인 연결 capability `unsupported` 전파 검증; release gate는 O-02 2건·edge 194건을 예상 차단, 전체 회귀는 최종 일괄 검증으로 유보 |
| 2026-08-03 | Security typed redaction 집중·인접 회귀 검증 | redaction/traceability/profile 56개 + NETCONF/SNMP/evidence consumer 50개, spec·manifest·Ruff·compileall·diff check | 통과 | 실제 logging·deterministic JSON·in-memory ZIP에서 typed canary 0건, type 제거 canary 탐지와 cycle/key collision/unsupported value fail-closed 검증; release gate는 edge 193건을 예상 차단, 전체 회귀는 최종 일괄 검증으로 유보 |
| 2026-08-03 | Security evidence protection 집중·추적성 검증 | artifact crypto/evidence protection/DPAPI/evidence bundle/index와 profile/traceability 76개 + Ruff·format·compileall·diff check | 통과 | Windows DPAPI CurrentUser 재시작, durable nonce 선예약·ciphertext commit, scope/purpose/expiry/audit, 변조·audit-failure 차단과 durable canary 0건 검증; release gate는 edge 190건을 예상 차단, 전체 회귀는 최종 일괄 검증으로 유보 |
| 2026-08-03 | Security interactive vault 집중·인접 회귀 검증 | DPAPI/vault/NETCONF resolver와 redaction/evidence/profile/traceability 98개 + Ruff | 통과(1 skip) | 실제 same-user DPAPI reopen, effective SID mutation, create/rotate/tombstone, purpose/audit/tamper/canary 검증; credential-backed 다른 local user는 환경 미제공으로 skip, 전체 회귀는 최종 일괄 검증으로 유보 |
| 2026-08-03 | Worker process isolation 집중·Scenario 회귀·추적성 검증 | worker isolation/process recovery/recovery/runner/profile/traceability 76개 + Ruff check/format, compileall, traceability·diff check | 통과 | queried CPU/memory/active-process/kill/no-breakaway, strict IPC mutation, active limit, blocking descendant deadline kill과 기존 recovery 보존; release gate는 edge 185건을 예상 차단, 전체 회귀는 최종 일괄 검증으로 유보 |
| 2026-08-03 | Worker health supervision 집중·인접 회귀·추적성 검증 | worker supervision/isolation, Scenario process recovery/recovery/runner, profile/traceability 82개 + Ruff check/format, compileall, traceability·diff check | 통과 | exact heartbeat/Job-member PID, memory/handle count·증가율, crash/stale/malformed/threshold DEGRADED·drop·incomplete, descendant-zero bounded restart와 healthy peer 보존; release gate는 edge 184건을 예상 차단, 전체 회귀는 최종 일괄 검증으로 유보 |
| 2026-08-03 | Segmented ingest backend-independent core 부분 검증 | canonical/queue/writer/recovery/process-kill core 14개 + 기존 storage repository 9개, Ruff check/format | 통과 | canonical/digest/PK, bounded spill, writer lease, invalid partial/orphan quarantine, committed file/artifact 누락 INCONCLUSIVE, M1 3-way parity gate, prepare/temp/footer/rename/catalog commit 다섯 경계 Windows Job kill·descendant 0·row 무손실 재개; 실제 Parquet footer·DuckDB query는 의존성 승인 전이라 미검증 |
| 2026-08-03 | Segmented ingest 실제 backend·추적성 집중 검증 | canonical/queue/writer/PyArrow/DuckDB/process-kill/acceptance/storage 30개 + Ruff·compileall·lock·traceability·manifest·diff check | 통과 | ZSTD Parquet header/footer/schema/statistics, metadata index/hash, SQLite↔PyArrow↔DuckDB exact parity, uncommitted/hash mutation 차단, invalid partial quarantine, 다섯 경계 actual Job kill·descendant 0·duplicate/lost 0; 전체 회귀는 최종 일괄 검증으로 유보 |
| 2026-08-03 | DuckDB read-only query 집중·인접 회귀 검증 | query/acceptance/Parquet/writer 19개 + Ruff·compileall·traceability·manifest·diff check | 통과 | 복수 segment snapshot join, filter/time/keyset page, actual read-only mode, query/snapshot evidence, scratch cleanup·product file 불변, uncommitted/format/artifact/file/hash/catalog mismatch와 5종 hard limit 차단; 전체 회귀는 최종 일괄 검증으로 유보 |
| 2026-08-04 | Windows local workspace gate 집중·인접 회귀 검증 | workspace/writer/Parquet/process-kill/DuckDB 34개 + traceability 47개, Ruff·format·compileall·manifest·diff check | 통과 | actual local create/open, Win32 mutation fail-closed, catalog/writer 선차단과 기존 storage recovery/query 보존; 전체 회귀는 최종 일괄 검증으로 유보 |
| 2026-08-04 | Recoverable retention 집중·인접 회귀 검증 | retention/process-kill/acceptance, DuckDB lease, segment writer/Parquet/workspace, traceability 98개 + compileall·manifest·traceability·diff check | 통과 | age/quota와 보호 조건, actual query lease drain, 다섯 경계 Job kill과 죽은 query worker lease 회수, audit 1건·orphan 0 검증; 전체 회귀는 최종 일괄 검증으로 유보 |
| 2026-08-04 | Closed backup 집중·인접 회귀 검증 | backup/process-kill/acceptance, workspace/segment/Parquet/retention/repository/traceability 102개 + compileall·manifest·traceability·diff check | 통과 | closed SQLite snapshot, exact ZIP, local-target 거부, 동일/변경 snapshot, 다섯 경계 Job kill과 audit 1건·stale path 0 검증; physical external SMB와 전체 회귀는 유보 |
| 2026-08-04 | Secret artifact 최소 수직 검증 | `.venv\Scripts\python.exe -m unittest tests.test_secret_artifact_storage -v`, 대상 compileall | 통과 | 암호문 저장·redacted SQLite query·전체 임시 workspace 평문 canary 0건·정상 grant 복호화·목적 불일치 거부 1개 시나리오만 확인; 전체 회귀·profile/traceability 검증은 마지막 Ultra 단계로 유보 |
| 2026-08-04 | Workspace portability 최소 수직 검증 | `.venv\Scripts\python.exe -m unittest tests.test_workspace_portability -v`, 대상 compileall | 통과 | export→dry-run→clean import의 Project/Run/artifact ID·hash 보존과 incompatible package schema·artifact 변조·destination duplicate ID의 mutation 전 거부를 한 통합 시나리오로 확인; 전체 회귀·profile/traceability는 마지막 Ultra 단계로 유보 |
| 2026-08-04 | Windows preflight 최소 수직 검증 | `.venv\Scripts\python.exe -m unittest tests.test_windows_preflight -v`, 대상 compileall, 실제 read-only inspector smoke | 통과 | 실제 loopback exclusive bind와 LOCAL/FIREWALL/REMOTE 3축, W32Time UDP/123 owner, excluded port, 무승인 IPv6 wildcard, Public/GPO merge 차단을 한 통합 테스트로 확인. 실제 smoke는 netstat owner 216개·port range 12개를 수집했고 현재 권한에서 firewall CIM 접근 거부를 `FIREWALL_UNVERIFIED`로 보존; 전체 회귀·elevated firewall profile은 마지막 Ultra 단계로 유보 |
| 2026-08-04 | CLI SSH session 최소 수직 검증 | `.venv\Scripts\python.exe -m unittest tests.test_cli_ssh_session` | 통과 | 실제 localhost AsyncSSH password 인증에서 CP949/ANSI banner, custom PTY, shell command echo·paging, secret 미기록 privilege 전환, exec exit status와 방향/timestamp transcript를 한 통합 시나리오로 확인; 두 번째 독립 fixture·public-key/keyboard-interactive 실제 상호운용·전체 회귀·traceability는 마지막 Ultra 단계로 유보 |
| 2026-08-04 | CLI SSH trust 최소 수직 검증 | `.venv\Scripts\python.exe -m unittest tests.test_cli_ssh_session tests.test_cli_ssh_trust` | 통과 | 실제 localhost에서 무자격증명 TOFU 관찰의 auth 0, explicit approval 후 인증, pin 성공 후 같은 port의 key 교체 선차단, host certificate CA 성공과 untrusted CA 선차단, expired approval 거부를 2개 집중 테스트로 확인; 전체 trust matrix·회귀·traceability는 마지막 Ultra 단계로 유보 |
| 2026-08-04 | CLI SSH hardening 최소 수직 검증 | `.venv\Scripts\python.exe -m unittest tests.test_cli_ssh_session tests.test_cli_ssh_trust tests.test_cli_ssh_hardening` | 통과 | 실제 localhost weak-KEX-only 서버의 auth 0과 algorithm 오류, version/hash evidence, 실제 shell의 idle read timeout·지속 출력 후 prompt deadline·즉시 channel close를 세 독립 코드로 확인; 전체 algorithm/prompt matrix·회귀·traceability는 마지막 Ultra 단계로 유보 |
| 2026-08-04 | CLI SSH jump 최소 수직 검증 | `.venv\Scripts\python.exe -m unittest tests.test_cli_ssh_session tests.test_cli_ssh_trust tests.test_cli_ssh_hardening tests.test_cli_ssh_jump` | 통과 | 실제 localhost jump direct-tcpip를 통한 target exec, jump/target 별도 fingerprint·policy·result key, wrong target pin의 target auth 0, jump 중단 시 direct fallback 0과 hop_count 2·fallback=true 생성 거부를 확인; 전체 jump matrix·회귀·traceability는 마지막 Ultra 단계로 유보 |
| 2026-08-04 | CLI Telnet 최소 수직 검증 | `.venv\Scripts\python.exe -m unittest tests.test_cli_ssh_session tests.test_cli_ssh_trust tests.test_cli_ssh_hardening tests.test_cli_ssh_jump tests.test_cli_telnet` | 통과 | policy 없는 socket 0, byte-split IAC ECHO/TTYPE, escaped FF, split CR-NUL/CR-LF, CP949 async banner, password omitted 및 server echo redaction, explicit reconnect 1회를 실제 localhost TCP에서 확인; 전체 option/error matrix·회귀·traceability는 마지막 Ultra 단계로 유보 |
| 2026-08-04 | CLI scripted mock 최소 수직 검증 | `.venv\Scripts\python.exe -m unittest tests.test_cli_ssh_session tests.test_cli_ssh_trust tests.test_cli_ssh_hardening tests.test_cli_ssh_jump tests.test_cli_telnet tests.test_cli_mock_server` | 통과 | 실제 별도 process의 SSH/Telnet listener에 기존 클라이언트로 접속해 banner/auth/prompt, shell·exec response, delay, close, PID 분리와 종료 snapshot을 1개 통합 시나리오로 확인. V1 API/CLI 노출 0건 확인; 전체 matrix·회귀·profile/traceability는 마지막 Ultra 단계로 유보 |
| 2026-08-04 | SNMP-over-TCP 최소 수직·인접 검증 | `.venv\Scripts\python.exe -m unittest tests.test_snmp_manager tests.test_snmp_v3 tests.test_snmp_tcp_transport` | 통과 | 25개 테스트에서 기존 UDP/v3 동작을 보존하고 실제 localhost TCP의 분할 long-form BER 응답, truncation과 indefinite length 거부를 확인; 독립 target/interop matrix와 capability profile/traceability는 마지막 Ultra 단계로 유보 |
| 2026-08-04 | SNMP agent MIB import 최소 수직·인접 검증 | `.venv\Scripts\python.exe -m unittest tests.test_snmp_agent tests.test_snmp_mib tests.test_snmp_agent_mib_import tests.test_snmp_manager tests.test_snmp_v3 tests.test_snmp_tcp_transport` | 통과 | 40개 테스트에서 승인 exact source/manifest, scalar·table index OID, type/access, cross-module symbol conflict 원자 거부, 실제 policy-gated loopback agent GET·writable SET·read-only 거부와 provenance evidence를 확인; 전체 conflict matrix·profile/traceability는 마지막 Ultra 단계로 유보 |
| 2026-08-04 | SNMPv3 persistent agent 최소 수직·인접 검증 | `.venv\Scripts\python.exe -m unittest tests.test_snmp_v3 tests.test_snmp_set tests.test_snmp_v3_agent_state` | 통과 | 20개 테스트에서 실제 authPriv UDP의 durable engine boots/time reopen, monotonic time, localized key identity, VACM direct/GETNEXT/write view, exact replay와 stale pre-restart request의 notInTimeWindow report를 확인; 전체 USM/VACM/replay matrix·profile/traceability는 마지막 Ultra 단계로 유보 |
| 2026-08-04 | NetFlow v5 collector 최소 수직 검증 | `.venv\Scripts\python.exe -m unittest tests.test_flow_v5` | 통과 | 1개 통합 테스트에서 exact raw/reserved byte, sampling·interface·IPv4, export/uptime start/end, 1/7/30 records/datagram의 누적 sequence와 uint32 wrap/reset, 실제 localhost UDP 수신을 확인; 독립 oracle·전체 malformed matrix·profile/traceability는 마지막 Ultra 단계로 유보 |
| 2026-08-04 | NetFlow v9 collector 최소 수직 검증 | `.venv\Scripts\python.exe -m unittest tests.test_flow_v9` | 통과 | 1개 통합 테스트에서 data-before-template 격리·late decode order violation, data/options refresh·cross-kind generation, unknown IE raw, 두 UDP exporter cache 격리, reboot 시 template/quarantine 폐기, packet sequence wrap을 확인; 독립 oracle·전체 TTL/limit/malformed matrix·profile/traceability는 마지막 Ultra 단계로 유보 |
| 2026-08-04 | IPFIX collector 최소 수직 검증 | `.venv\Scripts\python.exe -m unittest tests.test_flow_ipfix` | 통과 | 1개 통합 테스트에서 localhost UDP pre-template quarantine·late order violation, observation-domain 격리, options/sampling, PEN·unknown raw, reduced-size, short/extended variable length와 Data Record sequence를 확인하고 direct UDP withdrawal 거부 및 approved TCP withdrawal·redefinition rollback을 확인; 독립 oracle·전체 TTL/limit/malformed/transport matrix·profile/traceability는 마지막 Ultra 단계로 유보 |
| 2026-08-04 | Flow generator 최소 수직 검증 | `.venv\Scripts\python.exe -m unittest tests.test_flow_generator` | 통과 | 1개 통합 테스트에서 동일 seed exact bytes/ledger, v5 1/7/30 localhost replay, v9 packet sequence와 IPFIX record sequence·wrap/reboot·options/redefinition, approved reliable withdrawal 생성과 destination 선거부를 확인; 별도 generator process·전체 timing/transport/failure matrix·profile/traceability는 마지막 Ultra 단계로 유보 |
| 2026-08-04 | PCAPNG offline Flow replay 최소 검증 | `.venv\Scripts\python.exe -m unittest tests.test_flow_pcap_replay` | 통과 | 1개 통합 테스트에서 little-endian SHB/IDB/EPB, interface name·microsecond timestamp·raw hash, v5 제품 parser와 독립 reference 1/7 record exact comparison, v9/IPFIX template/options mixed decode, unsupported link와 trailing-length 변조 선거부 및 transmission 0을 확인; 외부 corpus·전체 mutation/profile/traceability는 마지막 Ultra 단계로 유보 |
| 2026-08-04 | RADIUS server 최소 수직 검증 | `.venv\Scripts\python.exe -m unittest tests.test_radius_server` | 통과 | 독립 localhost NAS 계산으로 reordered valid·missing·invalid Access MA, Challenge/State, PAP/CHAP/EAP opaque, Accounting RA/MA와 start/interim/stop, Access·Accounting duplicate 1회 처리, unknown AVP/VSA raw/order, secret canary와 O-02 미승인 strict profile 거부를 1개 통합 시나리오로 확인; 전체 matrix·profile/traceability는 마지막 Ultra 단계로 유보 |
| 2026-08-04 | RADIUS generator 최소 수직 검증 | `.venv\Scripts\python.exe -m unittest tests.test_radius_generator` | 통과 | 제품 RADIUS server 앞 localhost relay가 매 요청마다 invalid RA 응답 뒤 valid 응답을 보내도록 해 동일 attempt/identifier/absolute deadline silent discard, PAP Challenge/State·CHAP·EAP, dictionary VSA, duplicate, Accounting start/interim/stop, RA-first와 reordered/missing/invalid MA, legacy missing-MA 선거부·secret canary를 1개 통합 시나리오로 확인; 전체 matrix·profile/traceability는 마지막 Ultra 단계로 유보 |
| 2026-08-04 | RADIUS CoA originator 최소 수직 검증 | `.venv\Scripts\python.exe -m unittest tests.test_radius_server tests.test_radius_generator tests.test_radius_coa` | 통과 | 3개 RADIUS 통합 테스트만 실행했다. 독립 localhost peer로 CoA-ACK·Disconnect-NAK/Error-Cause, request RA/MA, reordered response MA, invalid RA silent discard의 동일 deadline, 이전 valid response replay 식별, exact duplicate/replay 응답, timeout uncertainty, signed plan 변경의 wire 전 차단을 확인; 외부 NAS·전체 matrix·profile/traceability는 마지막 Ultra 단계로 유보 |
| 2026-08-04 | NMS inventory 최소 수직 검증 | `.venv\Scripts\python.exe -m unittest tests.test_project_device_service tests.test_local_api tests.test_nms_inventory` | 통과 | 15개 기존 Project/Device·Local API와 신규 NMS 테스트만 실행했다. 실제 loopback HTTP로 field/search/vendor/protocol/capability/verdict/2-page cursor, source/manifest hash, endpoint profile, unsupported bulk action 미노출, page 간 source mutation 409, Topology/assign 비노출을 확인; 전체 query/concurrency/profile/traceability는 마지막 Ultra 단계로 유보 |
| 2026-08-04 | NMS status 최소 수직 검증 | `.venv\Scripts\python.exe -m unittest tests.test_local_api tests.test_nms_inventory tests.test_nms_status` | 통과 | 11개 기존 API·NMS inventory·status 테스트만 실행했다. 가상 clock에서 SNMP kilobytes→bytes normalization, equivalence-mapped NETCONF fallback과 새 series/audit·비연속, mapping 없는 SSH 호출 0, 2-cycle 후 lease 만료·poll 중지·전 KPI stale, 24x7 선거부·hash-only sample linkage·loopback status API를 확인; 실제 protocol adapter·장기/budget/concurrency/profile/traceability는 마지막 Ultra 단계로 유보 |
| 2026-08-04 | NMS alarm 최소 수직·인접 검증 | `.venv\Scripts\python.exe -m unittest tests.test_nms_alarm tests.test_local_api tests.test_nms_inventory tests.test_nms_status` | 통과 | 12개 신규 alarm·인접 API/NMS 테스트만 실행했다. Syslog 반복/clear·동일 event replay, 다른 device/source/window 분리, SNMP Trap·RFC 5277 정규화, 모든 raw hash linkage, active-only stale와 단조 state version, assign/raw 원문 없는 loopback query API를 확인; 영속성·전체 matrix·profile/traceability는 마지막 Ultra 단계로 유보 |
| 2026-08-04 | NMS timeline 최소 수직·인접 검증 | `.venv\Scripts\python.exe -m unittest tests.test_nms_timeline tests.test_nms_alarm tests.test_local_api tests.test_nms_inventory tests.test_nms_status` | 통과 | 13개 신규 timeline·인접 API/NMS 테스트만 실행했다. 동일 host/Engine/epoch의 source wall time 역행 무시와 receive monotonic 순서, 다른 host/epoch monotonic 비비교, UTC uncertainty overlap·stable tie·certain gap, device/alarm/collector/run raw/run drill-down, 2-page loopback API와 snapshot mutation 409를 확인; 영속성·전체 matrix·profile/traceability는 마지막 Ultra 단계로 유보 |
| 2026-08-04 | Performance oracle 최소 집중 검증 | `.venv\Scripts\python.exe -m unittest tests.test_performance_benchmark tests.test_evidence_counter_profile` | 통과 | 10개 테스트로 17-profile/axis/vector 고정, optional unknown 경고·required unknown INCONCLUSIVE, stable target 미달 UNSUPPORTED와 실제 수치 보존, generator codec 재사용·이종 unit 직접 등식·불완전 V1 suite 거부를 확인; 실제 30분/2시간 부하·Windows telemetry·전체 회귀/profile/traceability는 마지막 Ultra 단계로 유보 |
| 2026-08-04 | PySide6 UI 셸·platform runtime 최소 집중 검증 | `.venv\Scripts\python.exe -m unittest tests.test_platform_runtime tests.test_platform_processes tests.test_ui_shell`, 대상 compileall, `nvs-bundle probe`, `uv lock --check`, native Qt 캡처 | 통과 | 6개 테스트로 Windows/cp312/x64 preflight, five-role 독립 PID, manifest/ZIP/offline receipt, build-manifest UI 필터·empty state·responsive 열을 확인. 390/768/1280 native 캡처에서 한글·overflow를 확인했으며 실제 PyInstaller bundle·전체 회귀·NVDA/DPI/theme/profile/traceability는 유보 |
| 2026-08-05 | Portable release build 경계 최소 검증 | `.venv\Scripts\python.exe -m unittest tests.test_platform_release tests.test_platform_runtime tests.test_platform_processes`, 대상 compileall, 설치 metadata license 수집 smoke | 통과 | 7개 테스트로 basename role dispatch, pinned build command, safe output, fake one-dir의 alias/asset/license/manifest 검증을 확인하고 CPython·직접/전이 runtime 13개 license metadata를 수집. 실제 PyInstaller build는 의존성 승인 전이라 실행하지 않음 |
| 2026-08-05 | 실제 portable build·clean-folder offline smoke | 집중 테스트 9개, 대상 compileall, `tools/build_portable.py --version 0.0.1 --build-id local-20260805-platform-runtime`, `tools/smoke_portable.py ... --receipt ...` | 통과 | PyInstaller 6.21 one-dir/ZIP 1,064파일(133,322,693 bytes), manifest `685700623303a92b8b4c092a40fe3b4f9f5b25fd6e4113619b6295e9a7751e4e`, ZIP `14747c48fdaf6a8c509e13a2599412e5afd0a6a1da2792cad1337a001a253e5f`; clean extract에서 UI/CLI/Engine/Storage/Worker 별도 PID, Windows 11 build 26200·CPython 3.12 x64, ping/stop, loopback Syslog, 외부/Linux 요청·program write 0건 확인. 최초 실행기의 PyInstaller console bootloader PID 비교 오류는 child payload PID 기준으로 수정 후 재검증 통과; 전체 회귀·traceability는 마지막 Ultra 단계로 유보 |
| 2026-08-05 | UI viewer state 최소 수직·시각 검증 | `.venv\Scripts\python.exe -m unittest tests.test_ui_viewer_state tests.test_ui_shell`, 대상 compileall, design-system compliance, Windows native Qt 390/768/1280 캡처 | 통과 | 6개 테스트로 실제 localhost Syslog UDP collector와 SQLite가 표시 일시정지 중 1→6건 증가하고 table/render cursor만 정지함을 확인. 재개 시 catch-up 2건·Sampled 3건, source Live/수집 중지/Stale, Dropped, manual follow/new-count, empty/loading/error와 기존 셸 회귀를 확인; profile/traceability와 NVDA/DPI/theme 전체 gate는 마지막 Ultra 단계로 유보 |
| 2026-08-05 | UI bounded data table 최소 기능·시각 검증 | `.venv\Scripts\python.exe -m unittest tests.test_ui_data_table`, 대상 compileall·diff check, design-system compliance, Windows native Qt 390/768/1280 캡처 | 통과 | 5개 테스트로 1천만 행 fixture에서 max 200 cursor page 4회·cache 400, stale snapshot/oversize/repeated cursor 거부, live 1,000건 중 10건 tail sample, cell QWidget 0와 UI I/O import 0을 확인; 실제 Engine API 부하/backpressure·전체 접근성/traceability는 마지막 Ultra 단계로 유보 |
| 2026-08-05 | UI safe exposure 최소 mutation·시각 검증 | `.venv\Scripts\python.exe -m unittest tests.test_ui_safe_exposure tests.test_ui_shell`, 대상 compileall·diff check, design-system compliance, Windows native Qt 390/768/1280 캡처 | 통과 | 4개 테스트로 NMS 네 화면 exact set, POST-V1 profile·금지 command 0, 허용 command 8개, 실제 callback 없는 placeholder 0과 compact action overflow를 확인; 전체 route inventory·NVDA/DPI/theme·traceability는 마지막 Ultra 단계로 유보 |
| 2026-08-05 | UI accessibility gate 최소 keyboard/theme·시각 검증 | `.venv\Scripts\python.exe -m unittest tests.test_ui_accessibility tests.test_ui_shell tests.test_ui_data_table tests.test_ui_viewer_state tests.test_ui_safe_exposure -v`, 대상 compileall·diff check, design-system compliance, Windows native Qt light/dark/high-contrast 390/768/1280 캡처 | 통과 | 17개 테스트로 stable identifier/name, keyboard tab order·refresh focus return, assertive error summary focus, table header/sort state, light/dark contrast와 high-contrast system palette/focus를 확인; 실제 NVDA·100/125/150/200% DPI 전체 matrix와 profile/hash/traceability는 마지막 Ultra 단계로 유보 |
| 2026-08-05 | Enterprise SBOM 최소 기능·인접 검증 | `.venv\Scripts\python.exe -m unittest tests.test_supply_sbom tests.test_platform_runtime tests.test_platform_release -v`, 대상 compileall·diff check | 통과 | 8개 테스트로 portable manifest와 actual file hash 재검증, binary/runtime/config/schema/data/driver 분류, package/bundle/SBOM/NOTICE binding, dependency license ownership, Ed25519 승인, MIB/YANG/dictionary/packet-driver 4종 재배포 승인, CVE exception과 package mutation 선거부를 확인; 실제 signed MSI·조직 승인·traceability는 후속 범위 |
| 2026-08-05 | Windows signed MSI package 최소 검증 | `.venv\Scripts\python.exe -m unittest tests.test_windows_package -v`, 대상 compileall·diff check | 통과 | 3개 테스트로 실제 main/optional Service MSI 생성·DB 재개봉·embedded CAB 31파일·bundle hash와 package identity, exact host matrix, upgrade drain→backup→migration→msiexec 순서와 1603 실패 복원, uninstall exact service/rule/temp cleanup 및 project 보호를 확인; 실제 조직 Authenticode 서명·clean-machine msiexec 실행·profile/traceability는 마지막 Ultra 범위 |
| 2026-08-05 | Windows unattended Engine Service 최소 검증 | `.venv\Scripts\python.exe -m unittest tests.test_windows_service -v`, 대상 compileall·diff check | 통과 | 3개 테스트로 helper Authenticode+Ed25519 exact approval, journal PREPARED 선commit, helper 응답 유실 후 reboot compensation, persistent install 보존, CurrentUser/LocalMachine DACL과 LocalService SMB 거부, signed loopback API, 단일 writer, delayed-auto, crash restart 상한과 중단된 upgrade drain 재개를 확인; 실제 elevated helper/SCM/service account/reboot는 마지막 Ultra 범위 |
| 2026-08-05 | Service identity credential vault 최소·인접 검증 | `.venv\Scripts\python.exe -m unittest tests.test_service_vault tests.test_interactive_vault -v`, 대상 compileall·정적 whitespace/diff check | 통과 | 9개 테스트로 CurrentUser/LocalMachine DPAPI round-trip·context mismatch, account/service SID와 DACL 접근 전후 gate, credential rotate/reopen/resolve/audit, plaintext canary 0건, LocalService SMB 차단, NETCONF service resolver와 interactive vault 회귀를 확인; 실제 두 번째 service account·elevated DACL·SMB/SSPI matrix와 profile/traceability는 마지막 Ultra 범위 |
| 2026-08-05 | Worker privilege boundary 최소·인접 검증 | `.venv\Scripts\python.exe -m unittest tests.test_worker_privilege_boundary -v`, 인접 `tests.test_worker_process_isolation`, 대상 compileall·정적 whitespace/diff check | 통과 | 집중 5개 테스트를 연속 2회 통과해 actual AppContainer/restricted SID/integrity/privilege, protected file·직접 localhost 거부, brokered socket 통과, exact handle 2/3개, DACL 누락 선차단과 mutation 0을 확인. 기존 Job 인접 5개 중 timing-sensitive child snapshot 1건은 최초 단독 실패 후 즉시 단독 재실행 통과했으며 나머지 4개 통과; 전체 mixed-load/profile/traceability는 마지막 Ultra 범위 |
| 2026-08-05 | candidate regular-commit Watchdog 최소·인접 검증 | `.venv\Scripts\python.exe -m unittest tests.test_netconf_candidate_regular_write tests.test_netconf_write_executor.NetconfWriteExecutorTests.test_happy_path_uses_exact_candidate_confirmed_sequence -v`, 대상 compileall | 통과 | 4개 테스트로 signed ARMED 없는 첫 write 0건, lock/edit/validate/regular commit/confirm/unlock, commit 응답 유실 시 Watchdog 유지와 exact encrypted rollback, 기존 confirmed-commit happy path 보존을 확인; 실제 별도 host/OOB DUT·kill/reboot/partition/profile/traceability는 마지막 Ultra 범위 |
| 2026-08-05 | writable-running Watchdog 최소·인접 검증 | `.venv\Scripts\python.exe -m unittest tests.test_netconf_writable_running_write tests.test_netconf_candidate_regular_write tests.test_netconf_write_executor.NetconfWriteExecutorTests.test_happy_path_uses_exact_candidate_confirmed_sequence -v`, 대상 compileall | 통과 | 신규 4개와 인접 4개로 candidate 존재 선거부, signed ARMED 없는 first RPC 0건, running lock/edit/unlock 및 commit/discard 0건, edit 응답 유실 후 exact rollback, regular/confirmed 경로 보존을 확인; 실제 별도 host/OOB DUT·kill/reboot/partition/profile/traceability는 마지막 Ultra 범위 |
| 2026-08-05 | vendor Flow aggregation framework 최소·인접 검증 | `.venv\Scripts\python.exe -m unittest tests.test_flow_vendor_aggregation tests.test_flow_ipfix tests.test_flow_v9 -v`, 대상 compileall | 통과 | 5개 테스트로 signed synthetic pack, deterministic 2-group aggregation, missing metric 0 미집계, raw/numeric unsupported 보존, pack tamper/base FR 재사용 거부와 기존 IPFIX/v9 처리 보존을 확인; 실제 vendor fixture/interop는 승인 대기 |
| 2026-08-06 | 전체 로컬 회귀 최종 검증 | `.venv\Scripts\python.exe -m unittest discover -s tests -t . -v` | 통과 | 663개 통과, 1개 환경조건부 skip, 152.380초. 초기 evidence hash drift 34건과 간헐 UDP replay timeout을 수정한 뒤 단독 순차 실행으로 재검증 |
| 2026-08-06 | 고위험 안전 경계 집중 재검증 | NETCONF write/regular/running Watchdog, Nokia cflowd v8, Flow replay, Worker privilege, typed redaction, evidence protection 45개 테스트 | 통과 | candidate confirmed/regular/writable-running의 선차단·rollback, SR-1 변형 거부, UDP send 완료/소켓 종료, AppContainer·암호화·canary 비노출 확인 |
| 2026-08-06 | 정적·형식·의존성 최종 검증 | Ruff 0.12.7 check/format, compileall, `uv lock --check --offline`, `uv pip check` | 통과 | Ruff 오류 0, Python 파일 327개 formatted, lock 21 package 해석, 설치 20 package 호환 |
| 2026-08-06 | 명세·fixture·추적성 최종 검증 | spec count, NETCONF fixture, protocol baseline, traceability, capability manifest | 통과 | 257 FR, 95 capability, 59 AC, NETCONF artifact 12/O-02 role 10, action-profile 95/95. release edge 171개와 O-02 승인 2건은 의도된 외부 검증 대기 상태 |
| 2026-08-06 | 최신 portable build·offline smoke | `tools/build_portable.py`의 PyInstaller one-dir/finalize 후 공식 deterministic ZIP 생성 및 `tools/smoke_portable.py` | 통과 | ZIP 1,065파일, ZIP SHA-256 `a4d813bc2f040e043bea0a79ad170b5254a58c6e0132e1e5398a071d3c94bc24`, manifest SHA-256 `483ab314974baf4eba1c447e9d02c0a35af13ac149ade6410251870121d4808e`; UI/CLI/Engine/Storage/Worker 별도 PID, health·loopback Syslog OK, 외부/Linux 요청과 program-directory write 0건 |
| 2026-08-06 | SSH/Telnet GUI 수직 slice 최소 검증 | `.venv\Scripts\python.exe -m unittest tests.test_cli_ssh_session tests.test_cli_telnet tests.test_workbench_runtime`; 대상 `py_compile`; UI 초기화 smoke; Windows native 1280/768/390 캡처; `git diff --check` | 통과 | 실제 localhost SSH/Telnet 클라이언트와 workbench runtime/API 5개를 통과했고, 그중 1개는 별도 process SSH/Telnet mock에 API부터 실제 client까지 연결해 보호 증적까지 재조회했다. 5개 화면 navigation·CLI page 초기화와 compact split 전환도 확인. 실제 장비 interop와 전체 회귀는 최종 Ultra 검증으로 유보 |
| 2026-08-06 | SNMP GUI 수직 slice 최소 검증 | `.venv\Scripts\python.exe -m unittest tests.test_snmp_manager tests.test_snmp_set tests.test_workbench_runtime`; Ruff 0.12.7; UI 초기화 smoke; Windows native 1280/768/390 캡처 | 통과 | 관련 27개 테스트에서 실제 UDP loopback agent GET과 승인된 SET/readback/증적 재열기를 통과했다. 조회·SET 사전 확인 화면과 compact split을 확인했으며 실제 장비·독립 oracle·전체 회귀는 최종 Ultra 검증으로 유보 |
| 2026-08-06 | Syslog GUI 수직 slice 최소 검증 | `.venv\Scripts\python.exe -m unittest tests.test_syslog_udp tests.test_syslog_tcp tests.test_syslog_tls tests.test_syslog_generator tests.test_syslog_edge tests.test_workbench_runtime.WorkbenchSyslogLoopbackTests`; 대상 `py_compile`; Windows native 1280/768/390 캡처 | 통과 | 관련 39개 테스트에서 UDP/TCP/TLS·framing·parser·generator 경계를 보존했고, 실제 Local API UDP 생성 3건→수신/SQLite 정규화→선택 event semantic replay→AES-256-GCM 증적 조회→listener stop 수직 흐름을 통과했다. exact-wire 승인 UI·외부 sender/PKI·전체 회귀는 최종 Ultra 검증으로 유보 |
| 2026-08-06 | FTP/명시적 FTPS/TFTP GUI 수직 slice 최소 검증 | `.venv\Scripts\python.exe -m unittest tests.test_ftp_client tests.test_ftp_server tests.test_ftps_client tests.test_tftp_client tests.test_tftp_server tests.test_interactive_vault tests.test_workbench_runtime.WorkbenchRuntimeTests.test_file_transfer_api_runs_ftp_and_tftp_loopback_workflows`; `tests.test_workbench_runtime`; Ruff 0.12.7; UI smoke; Windows native 1280/768/390 캡처 | 통과 | 프로토콜·vault 12개와 Workbench 전체 6개가 통과했다. 실제 API에서 FTP 검증 업로드/목록과 TFTP WRQ 재다운로드 검증/RRQ, 증적 복호화, 서버 종료까지 확인했다. 외부 서버·독립 oracle·전체 회귀는 최종 Ultra 검증으로 유보 |
| 2026-08-06 | NetFlow v5/v9·IPFIX GUI 수직 slice 최소 검증 | `.venv\Scripts\python.exe -m unittest tests.test_workbench_runtime.WorkbenchRuntimeTests.test_flow_api_collects_v5_v9_and_ipfix_observations tests.test_flow_v5 tests.test_flow_v9 tests.test_flow_ipfix tests.test_flow_generator`; Ruff 0.12.7; UI smoke; Windows native 1280/768/390 캡처 | 통과 | 관련 5개 통합 테스트에서 실제 UDP 루프백 v5/v9/IPFIX 생성→수집→SQLite 관측→보호 증적 조회→collector 종료를 확인했다. 세 프로토콜 20개 관측을 표시한 수집기·생성기·compact 화면을 검수했으며 외부 exporter·독립 oracle·전체 회귀는 최종 Ultra 검증으로 유보 |
| 2026-08-06 | NTPv4 GUI 수직 slice 최소 검증 | `.venv\Scripts\python.exe -m unittest tests.test_ntp_client tests.test_ntp_responder tests.test_workbench_runtime`; Ruff 0.12.7; UI smoke; Windows native 1280/768/390 캡처 | 통과 | 관련 10개 테스트에서 실제 UDP 루프백 responder의 3개 query sample, 약 250ms offset, raw 48-byte request/response, ledger·보호 증적 조회와 정상 종료를 확인했다. 외부 서버·독립 oracle·전체 회귀는 최종 Ultra 검증으로 유보 |
| 2026-08-06 | RADIUS GUI 수직 slice 최소 검증 | `.venv\Scripts\python.exe -m unittest tests.test_radius_server tests.test_radius_generator tests.test_radius_coa tests.test_workbench_runtime`; Ruff 0.12.7; UI 초기화 smoke; Windows native 1280/768/390 캡처 | 통과 | 관련 12개 테스트에서 실제 인증 Local API의 Access-Accept·exact duplicate, Accounting-Response, CoA-ACK·duplicate ACK, DPAPI 공유 비밀, AAA/CoA ledger, AES-256-GCM 증적 재조회와 secret/password canary 비노출을 확인했다. 외부 NAS/server·독립 oracle·O-02 strict 승인·전체 회귀는 최종 Ultra 검증으로 유보 |

## 7. UI 검증 자료

| 날짜 | 화면 | 변경 전 캡처 | 변경 후 캡처 | 비고 |
|---|---|---|---|---|
| 2026-08-06 | SSH/Telnet 명령 세션 | 해당 없음(신규 사용자 흐름) | `docs/verification/screenshots/2026-08-06/cli-workbench/desktop-native.png`, `tablet-native.png`, `compact-native.png` | Windows native Qt renderer, 1280/768/390에서 명령·대상 선택·정규화 출력·compact navigation과 split 전환 확인 |
| 2026-08-06 | SNMP 조회·안전한 SET | 해당 없음(신규 사용자 흐름) | `docs/verification/screenshots/2026-08-06/snmp-workbench/desktop-native.png`, `tablet-native.png`, `compact-native.png`, `desktop-set-preflight-native.png` | Windows native Qt renderer, 1280/768/390 조회·VarBind·compact split과 데스크톱 SET 사전 승인/readback/rollback 문구·실행 버튼 확인 |
| 2026-08-06 | Syslog 수신·생성·이벤트 조회 | 해당 없음(신규 사용자 흐름) | `docs/verification/screenshots/2026-08-06/syslog-workbench/desktop-native.png`, `tablet-native.png`, `compact-native.png`, `desktop-semantic-replay-native.png` | Windows native Qt renderer, 1280/768/390 수신기 lifecycle·8건 이벤트 표·원문/정규화 상세·compact split과 데스크톱 의미 재생 설정 확인 |
| 2026-08-06 | NetFlow v5/v9·IPFIX 수집·생성·관측 | 해당 없음(신규 사용자 흐름) | `docs/verification/screenshots/2026-08-06/flow-workbench/desktop-native.png`, `tablet-native.png`, `compact-native.png`, `generator-desktop-native.png` | Windows native Qt renderer, 실제 UDP 루프백 수집기 3개·관측 20건·sequence/template/quarantine 표·정규화/raw 증적과 compact split 확인 |
| 2026-08-06 | NTPv4 responder·다중 샘플 질의 | 해당 없음(신규 사용자 흐름) | `docs/verification/screenshots/2026-08-06/ntp-workbench/desktop-native.png`, `tablet-native.png`, `compact-native.png`, `responder-ledger-desktop-native.png` | Windows native Qt renderer, 실제 250ms virtual offset responder·3/3 유효 sample·median 측정값·raw wire·ledger와 compact split 확인 |
| 2026-08-06 | RADIUS AAA·NAS·CoA/Disconnect | 해당 없음(신규 사용자 흐름) | `docs/verification/screenshots/2026-08-06/radius-workbench/desktop-native.png`, `tablet-native.png`, `compact-native.png`, `aaa-ledger-desktop-native.png`, `coa-ledger-desktop-native.png` | Windows native Qt renderer, 실제 Access·Accounting·CoA UDP 왕복 3건, AAA duplicate/accounting ledger, CoA ACK/duplicate ledger와 compact split 확인 |
| 2026-08-05 | live viewer 상태 | 해당 없음(신규 component) | `docs/verification/screenshots/2026-08-05/ui-viewer-state/viewer-state-390.png`, `viewer-state-768.png`, `viewer-state-1280.png` | Windows native Qt renderer, 표시 일시정지/Stale/Dropped/Sampled 분리, compact 열 숨김, 가로 overflow 없음 확인 |
| 2026-08-05 | bounded bulk data table | 해당 없음(신규 component) | `docs/verification/screenshots/2026-08-05/ui-data-table/data-table-390.png`, `data-table-768.png`, `data-table-1280.png` | Windows native Qt renderer, 1천만 전체 건수·cache/live/sampled 상태, compact 핵심 열과 page action 유지, overlap 없음 확인 |
| 2026-08-05 | V1 safe exposure | 기존 shell은 별도 이전 캡처 참조 | `docs/verification/screenshots/2026-08-05/ui-safe-exposure/safe-exposure-390.png`, `safe-exposure-768.png`, `safe-exposure-1280.png` | 금지 항목을 주입한 fixture에서도 NMS 네 행과 handler가 있는 허용 명령만 표시, compact `명령` overflow와 가로 overflow 없음 확인 |
| 2026-08-05 | accessibility error summary와 theme | 기존 shell은 별도 이전 캡처 참조 | `docs/verification/screenshots/2026-08-05/ui-accessibility-gate/accessibility-390-light.png`, `accessibility-768-dark.png`, `accessibility-1280-high-contrast.png` | Windows native Qt renderer, 오류 요약 visible focus, 한글 줄바꿈, light/dark/high-contrast palette와 390/768/1280 overlap 없음 확인 |
| 2026-08-04 | capability navigation 셸 | 해당 없음(신규) | `docs/verification/screenshots/2026-08-04/platform-runtime-shell/shell-390.png`, `shell-768.png`, `shell-1280.png` | Windows native Qt renderer, 한글·compact navigation·inspector breakpoint·가로 overflow 없음 확인 |
| 2026-07-30 | 해당 없음 | 해당 없음 | 해당 없음 | 이번 slice는 UI를 변경하지 않음 |
| 2026-07-31 | 해당 없음 | 해당 없음 | 해당 없음 | NETCONF backend·문서 작업이며 UI 변경 없음 |

## 8. 남은 작업

- [x] O-02 NETCONF RFC/errata exact snapshot 승인 후보 생성
- [x] NETCONF golden fixture 12종 로컬 생성·검증
- [x] 독립 oracle 공식 source tag·commit·archive hash 선정
- [x] NETCONF base:1.0/1.1 incremental framing codec
- [x] NETCONF session worker와 RPC correlation/rpc-error 구조화
- [x] NETCONF get/get-config/close-session 및 subtree/XPath 읽기 요청 빌더
- [x] strict AsyncSSH transport adapter와 deterministic local contract test
- [x] 실제 localhost TCP AsyncSSH handshake와 NETCONF hello/read RPC
- [x] RFC 8525 YANG Library inventory와 unknown namespace/raw XML 보존
- [x] FR-NCF-001~006 executable acceptance edge 6개 연결
- [x] exact-fixture candidate confirmed-commit write executor와 hash-only 실행 증거
- [x] 실패·cancel cleanup, unlock 실패 session 종료와 timeout before-state hash 로컬 검증
- [x] FR-NCF-008~012 executable acceptance edge 6개 연결
- [x] RFC 5277 create-subscription stream/subtree/XPath/replay 요청 빌더
- [x] RFC 5277 interleave·replayComplete·notificationComplete 수명주기와 exact raw/hash
- [x] FR-NCF-007 executable acceptance edge 1개 연결
- [x] 상태형 in-process NETCONF mock server·NetconfSession transport와 FR-NCF-015 executable edge 1개 연결
- [x] FR-DAT-001 Repository/BulkObservationStore 계약과 SQLite E1 구현·executable edge 1개 연결
- [x] Project/Device Engine service와 Repository 연결
- [x] Project/Device 인증 API create→close→reopen canonical acceptance
- [x] Endpoint profile 10개 필드 one-at-a-time 격리·reopen·API acceptance
- [x] CSV/JSON inventory import preview·hash gate·collision/schema·transaction rollback acceptance
- [x] Run/Step immutable Manifest·인증 API·bundle exact 대조와 terminal state matrix acceptance
- [x] 인증 Local API 전용 command CLI와 전체 문서 명령·exit-code parity acceptance
- [x] FR/CAP/AC 원장·build capability manifest와 drift/release-gate mutation acceptance
- [x] O-02 required field·approval hash·unsupported build manifest 전파 mutation acceptance
- [x] Typed secret structured log·serialization·ZIP export canary mutation acceptance
- [x] Run/Step 상태 관리 Engine service와 SQLite schema v7 연결
- [x] Syslog RFC 3164/5424 raw-preserving parser·loopback UDP collector와 FR-SYS-001/002/004 executable edge 연결
- [x] Syslog FR-SYS-003 reorder edge와 RFC 6587 TCP, mTLS, UDP/TCP/TLS generator·replay edge 연결
- [x] SNMP v1 GET/GETNEXT/WALK와 v2c GET/GETNEXT/GETBULK/WALK 로컬 E1 manager 구현
- [x] SNMPv3 discovery·USM HMAC-SHA-256-192/AES-128-CFB GET/GETBULK/WALK 로컬 E1 구현
- [x] SNMP v1/v2c/v3 SET allowlist·before/after·rollback·no-auto-retry 안전 경로 구현
- [x] SNMP exact-hash MIB symbol/revision/provenance, Counter32/64 wrap/reset, textual convention·table index 구현
- [x] SNMP v1/v2c/v3 Trap/Inform receiver·originator와 FR-SNM-011~016 로컬 edge 8개 연결
- [x] policy-gated SNMP v1/v2c agent와 FR-SNM-017~020 로컬 edge 5개 연결
- [x] RFC 3430 outer-BER-length 기반 bounded SNMP-over-TCP manager transport
- [x] 승인 exact module/revision/manifest/source 기반 mock-agent MIB symbol·type·index·access import와 provenance
- [x] SNMPv3 persistent engineID/boots/time·localized USM·VACM·restart/timeliness/replay negative mock 경로
- [x] Safe Scenario YAML/JSON Schema와 FR-SCN-001/002 로컬 edge 연결
- [x] Scenario core runner·allowlisted retry·cleanup과 FR-SCN-005/007 로컬 edge 연결
- [x] Scenario safety composition·hash-bound approval·capability gate와 FR-SCN-003/004/012 로컬 edge 연결
- [x] Immutable scenario version·Run evidence manifest와 인증 API exact 대조
- [x] Scenario durable compensation journal과 cancel/crash restart coordinator 로컬 구현
- [x] Scenario approval context hash 무효화
- [x] Scenario execution bounds와 bounded regex budget
- [x] Scenario event matcher source/window/health/count/sequence/within 증적
- [x] Scenario immutable version과 Run inventory/effective-config snapshot·plan/oracle hash
- [x] 실제 Engine/root Job process-kill·descendant 0·완성 artifact hash 보존 acceptance
- [x] Evidence redacted export bundle과 ciphertext-only authorized secret 연결
- [x] Evidence artifact provenance index와 segment/row linkage 검증
- [x] Evidence runtime clock identity·offset·epoch·tick과 cross-epoch 비교 거부
- [x] Evidence counter envelope·stage requirement·transport/semantic chain과 무손실 저장
- [x] Evidence build/host/DUT environment snapshot과 조건부 Watchdog completeness mutation
- [x] Evidence completeness required/optional/not_applicable verdict와 Run terminal state 일치 gate
- [ ] pinned oracle runtime build와 양방향 상호운용 검증
- [ ] O-02 NETCONF owner·golden fixture·독립 oracle 최종 승인
- [x] Traceability YAML 전체 정의 원장 생성
- [ ] Traceability executable acceptance edge 171개 연결
- [x] 인증 loopback local API E1 골격과 Project/Device/Endpoint·Run/Step service 노출
- [x] Local API 재시작 내구 command ledger·hash-chain audit
- [x] Local API RFC 6455 stream·priority 보존·bulk sampling·durable cursor recovery
- [x] Local API Service mTLS/client ACL, CSV/JSON inventory import, Run approve/reject/cancel, listener/session lifecycle
- [x] 인증 Local API 전용 command CLI와 문서 명령·exit-code parity
- [ ] 실제 NETCONF 장비/독립 oracle AsyncSSH 상호운용
- [x] RFC 5277 notification management stream discovery와 per-stream replay support
- [ ] 별도 Engine process-kill 후 실제 DUT confirmed-timeout before-state 복구 검증
- [ ] exact YANG schema validator 기반 schema-only write admission
- [ ] credential-backed DPAPI 다른 Windows 사용자 접근 거부 fixture 실행
- [x] Interactive DPAPI vault create/CAS rotate/tombstone·purpose/audit·NETCONF resolver
- [x] Worker parser/collector process isolation과 Windows Job CPU/memory/process/no-breakaway/deadline 경계
- [x] Worker heartbeat/generation/restart/incomplete event와 memory/handle threshold supervisor
- [x] Segmented ingest canonical row/digest와 bounded memory·durable spill queue
- [x] Segmented ingest single-writer publish journal과 partial/orphan/missing/corrupt recovery 상태기계
- [x] PyArrow Parquet atomic publish·recovery와 DuckDB semantic parity
- [x] SQLite COMMITTED snapshot·복수 Parquet DuckDB read-only analytics query
- [x] Win32 local fixed NTFS/ReFS workspace 생성·열기 gate와 UNC/mapped/remote/sync/redirected Documents 거부
- [x] Age/byte quota retention과 lock/open/legal-hold/reference/query-lease 보호·다섯 경계 process-kill 재개
- [x] Engine/writer 종료 후 checkpoint/hash 검증된 closed ZIP의 remote-only 증분 복사·다섯 경계 재개
- [x] Secret-bearing artifact의 AES-256-GCM 원본 저장·redacted query/index projection·grant 기반 복호화
- [x] Workspace package 결정적 export·mutation-free dry-run·schema/hash/duplicate-ID 선검사·clean import
- [x] Windows endpoint owner/service·port/NIC/route/firewall/GPO와 LOCAL/FIREWALL/REMOTE 3축 preflight
- [x] 장비 CLI AsyncSSH auth flag·shell/exec·PTY/prompt/paging/banner/encoding·secret-free transcript
- [x] 장비 CLI SHA256 pin·known-hosts·host CA·revocation·승인형 TOFU pre-auth trust
- [x] 장비 CLI version/hash exact algorithm allowlist·weak downgrade 차단·bounded prompt/failure 분류
- [x] 장비 CLI 승인형 exact one-hop SSH jump·target identity 분리·direct fallback/2-hop 거부
- [x] 장비 CLI signed legacy gate·incremental Telnet NVT/IAC·secret-free auth·reconnect
- [x] 장비 CLI SSH/Telnet 대상 등록·명령 실행·통합 결과·보호 증적 GUI 수직 slice
- [x] Syslog UDP/TCP/TLS 루프백 수신기·RFC 3164/5424 이벤트·생성/의미 재생·통합 결과·보호 증적 GUI 수직 slice
- [x] FTP/명시적 FTPS/TFTP 클라이언트·FTP/TFTP 루프백 서버·전송 기록·보호 증적 GUI 수직 slice
- [x] NetFlow v5/v9·IPFIX 루프백 수집기·결정적 생성/재생·관측·보호 증적 GUI 수직 slice
- [x] NTPv4 bounded virtual-clock responder·다중 샘플 질의·raw wire·보호 증적 GUI 수직 slice
- [x] RADIUS DPAPI 공유 비밀·AAA 서버·NAS Access/Accounting·CoA/Disconnect·ledger·보호 증적 GUI 수직 slice
- [x] TACACS+ DPAPI 공유 비밀·stateful AAA 서버·Authentication/Authorization/Accounting·ledger·보호 증적 GUI 수직 slice
- [x] NMS Inventory·pinned Status·Syslog Alarm·clock-aware Timeline GUI 수직 slice(Topology/assignment 비노출)
- [x] JSON/CSV Inventory dry-run·변경 상세·hash/version 결합 원자적 commit GUI 수직 slice
- [x] 별도 process scripted SSH/Telnet mock banner·auth·prompt·response·delay·close와 V1 UI 비노출
- [x] Durable nonce reservation repository와 재사용 방지
- [x] 권한·목적·만료·감사에 결합된 secure viewer/export 서비스 경계
- [x] `CAP.RADIUS.SERVER` 로컬 bounded Access/Challenge/Accounting·authenticator·ordered policy·duplicate·signed safety 경계
- [x] `CAP.RADIUS.GENERATOR` 로컬 deterministic dictionary-aware Access/Challenge/Accounting·strict response validation 경계
- [x] `CAP.RADIUS.COA.ORIGINATOR` 로컬 signed CoA/Disconnect·ACK/NAK·duplicate/replay/timeout 송신 전용 경계
- [x] `CAP.NMS.INVENTORY` 로컬 read-only device/endpoint/profile/capability snapshot·query·manifest-safe bulk action 경계
- [x] `CAP.NMS.STATUS` 로컬 source/normalization pin·equivalence fallback·new series/audit·leased poller/stale 경계
- [x] `CAP.NMS.ALARM` 로컬 Syslog/Trap/NETCONF normalization·dedup/raw linkage·active/cleared/severity/stale 경계
- [x] `CAP.NMS.TIMELINE` 로컬 same-epoch monotonic·cross-epoch uncertainty·stable sequence·raw/run drill-down 경계
- [x] `CAP.QUALITY.PERFORMANCE` 로컬 17-profile plan·bounded runner·counter/loss/resource verdict 경계
- [x] `CAP.UI.SHELL.NAVIGATION` 로컬 build-manifest navigation·model/view·inspector·390/768/1280 반응형 셸
- [x] `CAP.UI.VIEWER.STATE` viewer-only 표시 일시정지·source/render cursor 분리·bounded catch-up/sampling·manual follow
- [x] `CAP.UI.DATA.TABLE` opaque server cursor/max 200·bounded cache·sampled live update·model/view/delegate 대량 표
- [x] `CAP.UI.SAFE.EXPOSURE` POST-V1·NMS scope·금지 command 차단과 실제 callback 기반 action/compact overflow
- [x] `CAP.UI.ACCESSIBILITY.GATE` stable semantics·keyboard focus·error summary·table sort·theme/contrast 경계
- [x] `CAP.SUPPLY.SBOM` POST-V1 actual file/dependency/license SBOM·vendor redistribution·CVE exception gate(V1 비노출)
- [x] `CAP.WIN.PACKAGE` POST-V1 embedded offline main/Service MSI·signed lifecycle·safe upgrade/uninstall gate(V1 비노출)
- [x] `CAP.WIN.SERVICE` POST-V1 signed helper·durable compensation·identity/vault/API·bounded unattended runtime(V1 비노출)
- [x] `CAP.SECURITY.VAULT.SERVICE` POST-V1 CurrentUser/LocalMachine DPAPI·service-SID DACL·remote identity gate·NETCONF resolver(V1 비노출)
- [x] `CAP.WORKER.PRIVILEGE.BOUNDARY` POST-V1 restricted token·capability-free AppContainer·DACL·exact broker handle 경계(V1 비노출)
- [x] `CAP.NETCONF.WRITE.CANDIDATE.REGULAR` POST-V1 durable independent Watchdog·candidate regular commit·exact rollback 경계(V1 비노출)
- [x] `CAP.NETCONF.WRITE.RUNNING` POST-V1 candidate 부재·writable-running Watchdog·direct running rollback 경계(V1 비노출)
- [x] `CAP.FLOW.VENDOR.AGGREGATION` Nokia 7750 SR OS cflowd v8 다섯 scheme 로컬 decoder/pack 경계(V1 비노출)
- [x] `CAP.NMS.TOPOLOGY` POST-V1 bounded discovery evidence snapshot/diff(V1 비노출, assignment 제외)
- [x] `CAP.PLATFORM.RUNTIME` 실제 PyInstaller one-dir/ZIP·five-role clean-folder offline smoke

## 9. 다음 세션 인계 메모

- 현재 브랜치: `feature/bootstrap-netconf-write`
- 마지막으로 완료한 작업: 데스크톱 runtime에 `InventoryImportService`를 조립하고 장비 화면에 JSON/CSV 파일 선택·붙여넣기, 저장 없는 dry-run, CREATE/UPDATE/UNCHANGED와 before/after 상세, preview hash·project version 재검증, 원자적 commit을 연결했다. 실제 인증 Local API commit과 장비 재조회, Windows native preview/완료 화면을 통과했다.
- 다음에 해야 할 작업: GUI 감사에서 가장 큰 V1 누락으로 확인된 Scenario 작성·Safety 승인·Run/Step 실행·상태/결과 흐름을 기존 안전 DSL과 RunStateService에 연결한다. Syslog exact-wire replay는 encrypted source approval UX가 마련될 때까지 비노출한다. 실제 장비/독립 oracle·O-02 승인, 171개 release executable edge, 장시간 부하와 실제 NVDA/DPI matrix는 최종 검증 단계에 유지한다. Nokia 7750은 정확한 chassis/SR OS capture와 독립 interop receipt·O-03 서명이 별도로 필요하다.
- 주의해야 할 점:
  - 시스템 기본 Python은 3.10.11이며 프로젝트 검증은 `.venv\Scripts\python.exe`의 Python 3.12.13을 사용한다.
  - RADIUS strict draft -10 profile은 O-02 exact snapshot/content hash/applicable clauses 서명 receipt 없이는 생성할 수 없으며 현재 상태는 `unsupported_without_o02_approval`이다.
  - RFC 3579는 Accounting-Request의 Message-Authenticator를 금지하지만 프로젝트 FR-RAD-005/AC-RAD-002는 Accounting RA와 MA를 모두 요구한다. 현재 구현은 Request Authenticator와 MA를 0으로 둔 request-code HMAC 후 최종 RA를 계산하는 프로젝트 strict 계약을 따르며, 외부 NAS 상호운용 시 이 차이를 반드시 검증해야 한다.
  - 실제 localhost TCP에서 AsyncSSH/NETCONF 왕복은 검증했지만 장비·독립 oracle 상호운용은 없으므로 capability를 implemented 또는 release-ready로 표시하면 안 된다.
  - 현재 일반 `python -m tools.traceability check`는 통과한다. release gate에는 executable edge 171개와 실제 interop/evidence profile이 남아 있으므로 마지막 Ultra 단계 전에는 planned/unsupported verdict를 임의 승격하지 않는다.
  - loopback의 test connector는 adapter의 logical port 830 요청을 검증한 뒤 OS-assigned localhost listener port로만 전달한다. 이를 실제 장비 port 830 연결 증거로 표현하면 안 된다.
  - AsyncSSH의 `client_keys`에는 list를 유지한다. 1-element tuple은 key/certificate pair로 해석될 수 있다.
  - AsyncSSH에서 falsy `known_hosts`는 사용자 홈의 기본 known-hosts로 fallback한다. pin mode의 explicit parsed empty trust 객체를 `b""`/`""`로 바꾸면 안 된다.
  - AsyncSSH가 내부에 복사한 immutable password/key material은 zeroize할 수 없다. adapter 소유 `SecretValue` clear와 로그/예외/직렬화 비노출을 함께 유지한다.
  - O-02 두 record는 fixture가 로컬 검증되고 oracle source가 선정되었지만 외부 interop·owner 미승인이므로 `unsupported`를 유지한다.
  - oracle source를 제품 NETCONF 구현으로 채택하면 같은 lineage를 sole oracle로 사용하지 말고 독립 oracle을 추가한다.
  - `*.wire`는 exact byte hash에 결합되므로 줄바꿈을 정규화하지 않는다.
  - Traceability와 build capability manifest 구조 검사는 통과하지만 release gate는 executable edge 171개와 미구현 V1 MUST capability가 남아 의도적으로 실패한다.
  - Job Object는 lifecycle/resource 경계이며 security boundary가 아니다. POST-V1 권한 경계는 restricted token·capability-free AppContainer·DACL과 exact broker handle 증거로 별도 표현한다.
  - `CAP.STORE.INGEST.SEGMENT`는 실제 PyArrow ZSTD Parquet과 catalog-COMMITTED DuckDB generated query로 로컬 implemented다. fixture codec는 상태기계 단위 검증에만 사용하며 출시 Parquet 근거로 쓰지 않는다.
  - `CAP.STORE.QUERY.DUCKDB`는 임의 SQL을 받지 않고 actual read-only connection으로 SQLite snapshot과 COMMITTED Parquet만 조인한다. scratch DuckDB는 product workspace 밖에서 빈 DB로 bootstrap한 뒤 조회 즉시 제거하며 exact segment query lease는 actual query가 끝날 때까지 유지한다.
  - `CAP.STORE.WORKSPACE.LOCAL`은 UNC/device namespace와 DRIVE_REMOTE/nonfixed, NTFS/ReFS 외 filesystem, read-only volume, ancestor reparse/cloud attribute, OneDrive root, redirected/불명확 Documents를 catalog/lease 전에 거부한다. network share backup 복사는 별도 capability다.
  - `CAP.STORE.RETENTION.SWEEP`은 marked candidate에 새 run guard/reference/query lease를 허용하지 않는다. 이미 열린 lease는 drain하고 죽은 PID의 lease만 liveness/TTL로 회수하며 audit 완료 전 파일·index 상태는 재시작 시 journal로 복구한다.
  - `CAP.STORE.BACKUP.CLOSED`는 physical external SMB 상호운용을 아직 주장하지 않는다. 로컬 evidence는 actual ZIP/file copy와 Win32 actual local-target 거부, immutable remote inspection 주입, 실제 Job kill 복구를 검증한다.
  - NMS timeline에서 monotonic 수치는 동일 host·Engine instance·epoch chain 안에서만 비교한다. 다른 chain은 UTC uncertainty interval과 stable sequence로 표시하며 `order_uncertain=true`를 임의로 확정 순서로 해석하면 안 된다.
  - Interactive vault의 실제 두 번째 local account case는 계정 생성/삭제를 자동 수행하지 않는다. 기존 fixture 자격 증명을 환경변수로 주입한 경우에만 LogonUserW impersonation을 실행한다.
  - CLI bootstrap token은 명령 인수나 평문 token 환경변수로 넘기지 않고 `NVS_BOOTSTRAP_TOKEN_STDIN=1`의 stdin pipe 또는 상속 FD로 전달한다.
  - 별도 SNMP proxy/relay capability나 FR은 기획서에 없으므로 임의 구현하지 않는다. `SnmpMockAgent`는 manager 테스트 peer로 유지하고, 안전 기능 판정에는 signed-policy `SnmpV1V2Agent`를 사용한다.
  - SQLite connection은 `SqliteRepository` 내부에만 두고 UI/worker에 직접 노출하지 않는다.
  - 현재 `BulkObservationStore` SQLite 구현은 E1 저속 관측과 M1 parity source로만 유지한다. 신규 bulk 경로는 Parquet segment이지만 retention·full analytics는 아직 별도 capability다.
  - Syslog UDP/TCP/TLS listener와 generator는 안전 경계가 없는 외부 노출·송신을 막기 위해 IPv4 `127.0.0.1`만 허용한다. inventory/CIDR·firewall·lease 정책 없이 제한을 제거하지 않는다.
  - 현재 Syslog FR-SYS-001~012의 로컬 edge는 연결됐지만 외부 sender·조직 PKI·Parquet segment·성능/soak가 없으므로 release-ready로 표시하지 않는다.
  - Syslog exact-wire replay는 현재 승인과 AES-256-GCM encrypted source binding을 거치고 wire에 승인된 forwarding marker가 이미 있어야 한다. semantic replay를 exact로 표시하지 않는다.
  - SNMP v1/v2c community profile은 `127.0.0.1`에서만 허용한다. signed lab policy·target CIDR·secret policy·expiry 없이 외부 target 제한을 제거하지 않는다.
  - 현재 SNMP 완료 범위는 v1/v2c/v3 읽기, reversible SET, exact-hash MIB metadata와 Counter/table fixture의 로컬 기반이다. v1/v2c read 전체 signed-policy 적용, 독립 wire/MIB oracle와 외부 interop가 없어 `CAP.SNMP.MANAGER.UDP` 또는 FR-SNM-001~009 완료로 표시하지 않는다.
  - SNMP notification receiver/originator의 FR-SNM-011~016 로컬 edge 8개는 연결됐다. 독립 sender/receiver·실제 장비 interop와 성능/soak가 없으므로 release-ready로 표시하지 않는다.
  - receiver의 `processing_delay_ns`는 수신부터 Response-PDU 송신까지의 로컬 처리 시간이며 RTT가 아니다. sender `rtt_ns`는 Inform에만 존재하고 Trap에는 acknowledgement·delivery guarantee를 추가하지 않는다.
  - MIB import는 승인된 manifest의 exact SHA-256만 허용하고 module/OID/symbol conflict를 묵시적으로 덮어쓰지 않는다. MIB가 없으면 numeric OID/type/raw/display를 유지한다.
  - SNMPv3 `SqliteUsmSaltStore`를 in-memory counter로 바꾸지 않는다. localized key별 salt는 프로세스 재시작을 넘어 비재사용이어야 한다.
  - SNMP primary SET timeout에는 같은 desired value를 다시 송신하지 않는다. GET readback과 승인된 exact before-state rollback은 retry가 아니라 별도 recovery 단계다.
  - `CAP.CORE.LOCAL.API` FR-API-001~004는 로컬 edge가 연결됐다. Service 모드는 mTLS와 exact certificate fingerprint·signed CIDR/method/path ACL을 모두 요구하며, 외부 Service 배포 상호운용 전에는 release-ready로 과장하지 않는다.
  - `api_command`가 IN_PROGRESS인 채 재시작된 경우 mutation을 자동 재실행하지 않고 retryable 409를 반환한다. 운영자 조정 없이 ambiguous command를 완료 또는 삭제하지 않는다.
  - 영속 API runtime의 `cursor_secret`은 재시작 간 동일하게 주입해야 한다. priority event(control/error/assertion)는 sampling하지 않으며 bulk drop은 응답의 `dropped_bulk_count`로만 해석한다.
  - Scenario compensation/cancel/crash recovery는 SQLite reopen과 주입된 crash로 검증했지만 실제 Engine/root Job process-kill, descendant 0, 완성 segment/artifact hash 보존을 검증하지 않았다. 따라서 FR-SCN-008 executable edge나 release-ready 완료로 표시하지 않는다.
  - recovery adapter는 같은 durable idempotency key와 postcondition probe를 구현해야 한다. `EXECUTING` journal을 blind resend하거나 unresolved cleanup plan을 wire에 전달하지 않는다.
  - `PAUSED`와 `RECOVERING`을 persisted Run enum 또는 DB 상태에 추가하지 않는다.
  - 동일 idempotency key는 canonical command hash가 같을 때만 replay하며 다른 command에 재사용하지 않는다.
  - 읽기 요청 빌더는 로컬 executable 근거이며 실제 장비·독립 oracle 상호운용 근거가 아니다.
  - YANG Library parser는 RFC 8525 구조를 대상으로 하며 legacy RFC 7895 또는 실제 vendor augmentation 상호운용 근거는 아직 없다.
  - YANG inventory hash는 known semantic data를 정렬하고 unknown exact fragment의 위치·namespace·local name·raw hash를 포함한다. exact raw reply/library/fragment는 변환하거나 줄바꿈을 정규화하지 않는다.
  - XPath filter는 peer가 정확한 XPath capability URI를 광고할 때만 사용하고, client에서 XPath를 평가하거나 network resolver를 추가하지 않는다.
  - subtree의 namespace가 없는 element에는 `xmlns=""`가 필요하다. 제거하면 outer NETCONF namespace가 RFC 6241 wildcard 의미를 바꾼다.
  - WSL2 Ubuntu 24.04의 기존 `ncclient==0.6.15`, `paramiko==2.12.0`은 pinned ncclient 0.7.1의 `paramiko>=3.2.0` 요구와 불일치한다.
  - WSL에는 CMake/pkg-config/sshd가 없어 Netopeer2/libnetconf2 runtime은 아직 build하지 않았다.
  - 외부 패키지 설치 없이 진단했으며 oracle 환경 변경 전 사용자 확인이 필요하다.
  - V1 public write path enum에는 `candidate.confirmed`만 있어야 하며 regular-commit/writable-running placeholder도 추가하면 안 된다.
  - generic `NetconfSession.rpc()`에 write operation을 추가하지 않는다. 전용 executor의 private exact-operation 경로만 승인 plan을 소비한다.
  - write executor의 로컬 scripted-peer timeout probe는 실제 Engine process-kill이나 DUT rollback 증거가 아니다.
  - confirmed-commit 요청 후 reply 전 task cancel은 서버 적용 여부가 불명확하므로 `confirmed_commit_outcome_unknown` 기록과 session 종료를 제거하면 안 된다.
  - write 결과에는 request/reply/config plaintext 대신 SHA-256과 stable error code만 유지한다.
  - RFC 5277 filter의 `type` 속성은 unqualified가 아니라 NETCONF base namespace여야 한다. read filter serializer를 그대로 wire에 재사용하면 안 된다.
  - subscription `<ok>` reply와 replay/notification completion marker가 한 SSH read에 병합될 수 있다. pending marker backlog와 승인 후 상태 적용을 제거하면 안 된다.
  - non-interleave active subscription은 `close-session`만 허용한다. bounded replay의 `replayComplete` 이후에만 일반 RPC window를 열고 `notificationComplete`에서 active 상태를 끝낸다.
  - notification 결과는 exact raw XML/SHA-256을 보존하며 malformed envelope 또는 marker 순서는 session을 fail-closed로 종료한다.
  - RFC 5277 로컬 edge 1/1은 실제 장비·독립 oracle interop, RFC 8639 또는 O-02 owner 승인을 의미하지 않는다.
  - durable nonce reservation은 security 전용 append-only 파일 ledger다. SQLite connection은 계속 `SqliteRepository` 내부에만 두며 이 ledger를 임의의 SQLite connection으로 바꾸지 않는다.
- 실행 명령: `.venv\Scripts\nvs-ui.exe` 또는 `.venv\Scripts\python.exe -m netverify.ui`
- 검증 명령:
  - `python -m unittest discover -s tests -t . -v`
  - `python tools/check_spec_counts.py`
  - `python -m tools.traceability check`
  - `python -m unittest tests.test_netconf_codec -v`
  - `python -m unittest tests.test_netconf_read_requests -v`
  - `python -m unittest tests.test_netconf_yang_library -v`
  - `python -m unittest tests.test_netconf_notifications -v`
  - `python -m unittest tests.test_netconf_write_policy tests.test_netconf_write_executor tests.test_netconf_session -v`
  - `python -m unittest tests.test_netconf_asyncssh_transport -v`
  - `python -m unittest tests.test_netconf_asyncssh_loopback -v`
  - `python -m unittest tests.test_syslog_udp -v`
  - `python -m unittest tests.test_syslog_edge tests.test_syslog_tcp tests.test_syslog_tls tests.test_syslog_generator -v`
  - `python -m unittest tests.test_snmp_manager -v`
  - `python -m unittest tests.test_snmp_v3 -v`
  - `python -m unittest tests.test_snmp_set -v`
  - `python -m unittest tests.test_snmp_mib -v`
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

- `.venv\Scripts\python.exe tools\build_portable.py --version <version> --build-id <build-id>`
- `.venv\Scripts\python.exe tools\smoke_portable.py <portable-zip> --receipt <receipt-json>`

### Preview

- `.venv\Scripts\nvs-ui.exe`
- `.venv\Scripts\python.exe -m netverify.ui`

## 2026-08-06 실제 사용 가능 NETCONF 수직 slice

- 현재 브랜치: `feature/bootstrap-netconf-write`
- 완료 범위: 로컬 프로젝트·Device·NETCONF endpoint 등록, Windows DPAPI CurrentUser 비밀번호
  자격증명 저장, 인증 루프백 API, `get`/`get-config`, subtree filter, candidate
  confirmed-commit 사전 확인·Lab 승인·쓰기, 실행 기록·AES-256-GCM 증적 복호화 UI.
- 보안 결정: NETCONF over SSH 830, canonical SHA-256 host-key pin, strict algorithm policy,
  서버 capability·before snapshot·config·inventory·policy·timeout이 결속된 승인 hash만 실행.
- 변경 파일: `src/netverify/workbench/`, `src/netverify/ui/workbench_window.py`, `ui/app.py`,
  `ui/tokens.py`, `tests/test_workbench_runtime.py`, README와 진행 문서.
- 최소 검증: 새 runtime 통합 1개, 기존 UI 17개, Local API 9개, NETCONF write executor
  16개 통과; `compileall`, `git diff --check` 통과.
- UI 검증: Windows native Qt에서 390/768/1280 한글·compact navigation·NETCONF 대상 표시를
  `docs/verification/screenshots/2026-08-06/netconf-workbench/`에 저장.
- 남은 이슈: 물리/가상 DUT에서 실제 읽기·쓰기를 아직 수행하지 않았다. SNMP, Syslog와
  FTP/FTPS/TFTP, Flow/IPFIX와 NTP는 아래 후속 작업에서 GUI에 연결했으며 RADIUS,
  TACACS+, NMS는 핵심 로컬 모듈과 테스트가 존재하지만 실제 사용 흐름은 아직 미연결이다.
- 다음 권장 작업: 사용자가 제공하는 Lab NETCONF 장비로 읽기·candidate
  confirmed-commit 수직 검증 후, 다음 프로토콜 수직 slice를 연결한다.

## 2026-08-06 실제 사용 가능 SSH/Telnet CLI 수직 slice

- 완료 범위: 프로젝트·Device·SSH/Telnet endpoint 등록, DPAPI CurrentUser CLI 비밀번호,
  SSH shell/exec, Telnet 명령, 정규화 출력, NETCONF와 통합된 실행 기록, AES-256-GCM
  보호 증적 복호화 UI.
- 보안 결정: SSH canonical SHA-256 host-key pin과 strict algorithm policy를 유지한다.
  Telnet은 exact IP 한 개·port·endpoint에 5분간 결합된 Ed25519 단기 정책을 실행마다
  생성하며 GUI의 명시적 Lab opt-in 없이는 연결하지 않는다.
- 최소 검증: 기존 실제 localhost SSH session/Telnet 테스트 2개, workbench runtime/API
  3개(별도 process SSH/Telnet 실제 연결 포함), UI 초기화 smoke, 대상 `py_compile`,
  `git diff --check` 통과.
- UI 검증: Windows native Qt 1280/768/390 캡처를
  `docs/verification/screenshots/2026-08-06/cli-workbench/`에 저장했다.
- 남은 이슈: 실제 Nokia 7750 등 물리/가상 장비의 prompt·paging·권한 상승 상호운용은
  아직 수행하지 않았으며 CLI capability release-ready 판정은 승격하지 않았다.
- 다음 권장 작업: SNMP 대상/자격 증명/GET·WALK·안전 SET·Trap/Inform 결과를 같은
  작업대에 연결한다.

## 2026-08-06 실제 사용 가능 SNMP v1/v2c 수직 slice

- 완료 범위: 프로젝트·Device·127.0.0.1 SNMP endpoint 등록, DPAPI CurrentUser community,
  GET/GETNEXT/GETBULK/WALK, 단일 VarBind SET 사전 확인·승인·실행, 통합 실행 기록과
  AES-256-GCM 보호 증적 복호화 UI.
- 보안 결정: 기존 E1 경계인 `127.0.0.1` 제한을 유지한다. SET은 exact plan hash에
  결합된 5분 승인, Ed25519 서명 legacy policy, primary SET 1회, GET readback과 승인된
  exact before-state rollback을 거치며 GUI의 명시적 Lab 동의 없이는 실행하지 않는다.
- 최소 검증: SNMP manager/SET/workbench 관련 27개 테스트, 실제 UDP loopback agent의
  API GET·SET·readback·보호 증적 재열기, Ruff check/format, UI 초기화 smoke를 통과했다.
- UI 검증: Windows native Qt 1280/768/390 조회 화면과 데스크톱 SET 사전 확인 캡처를
  `docs/verification/screenshots/2026-08-06/snmp-workbench/`에 저장했다.
- 남은 이슈: 현재 사용자 흐름은 기존 안전 계약대로 v1/v2c 루프백 Lab만 지원한다.
  SNMPv3 자격 증명 UI, Trap/Inform 수신·송신 GUI, 실제 장비·독립 oracle 상호운용은
  아직 연결하지 않았으며 capability release-ready 판정은 승격하지 않았다.
- 다음 권장 작업: Syslog 수신기/생성기와 실행 결과·보호 증적을 같은 작업대에 연결한다.

## 2026-08-06 실제 사용 가능 Syslog 수직 slice

- 완료 범위: 프로젝트별 `127.0.0.1` UDP/TCP/TLS 수신기 시작·조회·중지, RFC 6587
  framing 선택, RFC 3164/5424 이벤트 표와 raw/정규화 상세, seed 기반 bounded 생성,
  선택 이벤트 semantic replay, 통합 실행 기록과 AES-256-GCM 보호 증적 복호화 UI.
- 보안 결정: listener와 generator 목적지는 IPv4 loopback만 허용한다. 생성은 명시적
  Lab 동의, 최대 1,000건·1,000 msg/s·30초 제한을 적용한다. TLS는 기존 상호 인증,
  SAN/EKU/유효기간/cipher 검증을 그대로 사용한다.
- 최소 검증: Syslog UDP/TCP/TLS/parser/generator와 workbench loopback 관련 39개 테스트,
  대상 `py_compile`, 실제 Local API 생성→수신→SQLite 정규화→semantic replay→증적 조회→
  listener 종료를 통과했다.
- UI 검증: Windows native Qt 1280/768/390 수신기·8건 이벤트 화면과 데스크톱 semantic
  replay 설정 캡처를 `docs/verification/screenshots/2026-08-06/syslog-workbench/`에 저장했다.
- 남은 이슈: exact-wire replay는 encrypted source approval workflow가 없어 UI에 노출하지
  않았다. 외부 sender, 조직 PKI, 성능/soak, 독립 oracle은 마지막 Ultra 검증 범위다.
- 다음 권장 작업: FTP/explicit FTPS/TFTP 클라이언트·로컬 서버 기능을 같은 작업대에 연결한다.

## 2026-08-06 실제 사용 가능 FTP/명시적 FTPS/TFTP 수직 slice

- 완료 범위: 프로젝트별 파일 전송 화면, DPAPI CurrentUser 파일 전송 비밀번호,
  FTP 목록·다운로드·REST 이어받기·재다운로드 SHA-256 검증 업로드·rename/delete,
  명시적 FTPS AUTH TLS/PROT P와 CA/SAN/유효기간/EKU/cipher/pin 증적, TFTP RRQ/WRQ,
  FTP/TFTP 루프백 서버 시작·조회·중지, 통합 실행 기록과 AES-256-GCM 증적 조회 UI.
- 보안 결정: 현재 GUI 대상과 로컬 서버는 IP 리터럴 `127.0.0.1`로 제한하며 명시적
  Lab 동의가 필요하다. FTP 서버 평문 승인 lease는 최대 1시간이고 FTPS implicit 990과
  `PROT C`는 기존 경계대로 노출하지 않는다. 비밀번호와 개인키 비밀번호는 영수증·로그에
  기록하지 않는다.
- 최소 검증: FTP/FTPS/TFTP 기존 프로토콜 테스트와 DPAPI vault, 실제 인증 Local API의
  FTP 서버→검증 업로드→목록 및 TFTP 서버→WRQ 검증→RRQ→보호 증적 조회 12개 테스트,
  Ruff check/format, GUI 초기화 smoke를 통과했다.
- UI 검증: 실제 FTP 루프백 서버와 업로드 기록을 표시한 Windows native Qt 1280/768/390
  캡처를 `docs/verification/screenshots/2026-08-06/file-transfer-workbench/`에 저장했다.
- 남은 이슈: 명시적 FTPS 서버는 기존 backend에 없어 클라이언트만 제공한다. 외부 대상
  firewall/inventory 승인, implicit FTPS, 성능/soak와 독립 oracle은 마지막 Ultra 검증 범위다.
- 다음 권장 작업: Flow/IPFIX 수집·관측 조회 기능을 같은 작업대에 연결한다.

## 2026-08-06 실제 사용 가능 NetFlow v5/v9·IPFIX 수직 slice

- 완료 범위: 프로젝트별 `127.0.0.1` UDP collector 시작·조회·중지, NetFlow v5/v9와
  IPFIX 결정적 fixture 생성·bounded fixed-rate replay, sequence/template/quarantine 표,
  정규화 레코드·raw SHA-256/hex 상세, 통합 실행 기록과 AES-256-GCM 증적 조회 UI.
- 안전 결정: collector와 replay 목적지는 IPv4 loopback만 사용하며 시작·전송에 명시적
  Lab 동의가 필요하다. v5에는 options/redefinition을, IPFIX/UDP에는 모호한 template
  redefinition을 노출하지 않는다. Nokia cflowd v8은 POST-V1 내부 기능으로 계속 비노출한다.
- 최소 검증: Flow v5/v9/IPFIX/generator와 실제 Workbench API의 세 UDP collector 수직
  흐름 5개 테스트, Ruff check/format, GUI 초기화 smoke를 통과했다.
- UI 검증: 실제 collector 3개와 20개 관측을 표시한 Windows native Qt 1280/768/390
  수집기 화면 및 데스크톱 생성기 화면을
  `docs/verification/screenshots/2026-08-06/flow-workbench/`에 저장했다.
- 남은 이슈: 외부 exporter·독립 oracle·PCAPNG replay GUI·성능/soak와 전체 acceptance는
  마지막 Ultra 검증 범위이며 Flow capability release-ready 판정은 승격하지 않았다.
- 다음 권장 작업: NTPv4 client와 bounded virtual-clock responder를 같은 작업대에 연결한다.

## 2026-08-06 실제 사용 가능 NTPv4 수직 slice

- 완료 범위: 프로젝트별 `127.0.0.1` bounded virtual-clock responder 시작·조회·중지,
  offset/drift/jitter/delay/drop/malformed/stratum/leap/KoD profile, NTPv4 다중 샘플
  질의, median offset/delay/root distance, 고정소수점 시각·raw hash/hex, responder
  ledger, 통합 실행 기록과 AES-256-GCM 증적 조회 UI.
- 안전 결정: responder와 query 대상은 IPv4 loopback만 허용한다. responder 시작에는
  명시적 Lab 동의가 필요하고, UDP/123은 Windows preflight 없이 열지 않는다. 호스트
  시계 discipline과 Windows Time 설정 변경은 금지하며 NTS는 기존 계약대로 미지원이다.
- 최소 검증: NTP client/responder와 전체 Workbench runtime 관련 10개 테스트, Ruff
  check/format, GUI 초기화 smoke를 통과했다.
- UI 검증: 실제 250ms virtual offset responder와 3/3 유효 sample·ledger를 표시한
  Windows native Qt 1280/768/390 query 화면 및 데스크톱 responder/ledger 화면을
  `docs/verification/screenshots/2026-08-06/ntp-workbench/`에 저장했다.
- 남은 이슈: 외부 서버·독립 oracle·UDP/123 Windows preflight·NTS·성능/soak와 전체
  acceptance는 마지막 Ultra 검증 범위이며 NTP capability release-ready 판정은 승격하지 않았다.
- 다음 권장 작업: RADIUS server·NAS generator·CoA/Disconnect 기능을 같은 작업대에 연결한다.

## 2026-08-06 실제 사용 가능 RADIUS 수직 slice

- 완료 범위: 프로젝트별 DPAPI 공유 비밀, `127.0.0.1` bounded AAA 서버 시작·조회·중지,
  PAP/CHAP Access와 Accounting start/interim/stop NAS 생성기, RFC 5176 ACK/NAK 피어,
  CoA/Disconnect·duplicate/replay, AAA/CoA ledger, 통합 실행 기록과 AES-256-GCM 증적 조회 UI.
- 안전 결정: listener와 sender는 IPv4 loopback만 허용하고 서버·NAS·CoA 피어·originator는
  각각 명시적 Lab 동의를 요구한다. 공유 비밀은 DPAPI CurrentUser vault에 저장하고 사용자
  암호와 selector 원문은 receipt/evidence에 포함하지 않는다. well-known 포트 1812/1813/3799는
  Windows preflight 없는 로컬 작업대에서 열지 않는다.
- 최소 검증: RADIUS server/generator/CoA와 Workbench runtime 관련 12개 테스트에서 실제
  인증 Local API의 Access-Accept·duplicate, Accounting-Response, CoA-ACK·duplicate ACK,
  보호 증적 재조회와 secret/password canary 비노출을 확인했고 Ruff·GUI 초기화 smoke도
  통과했다.
- UI 검증: 실제 UDP 왕복 3개 실행 기록과 AAA/CoA ledger를 표시한 Windows native Qt
  1280/768/390 화면을 `docs/verification/screenshots/2026-08-06/radius-workbench/`에 저장했다.
- 남은 이슈: 외부 NAS/server·독립 oracle·O-02 strict draft -10 승인·성능/soak와 전체
  acceptance는 마지막 Ultra 검증 범위이며 RADIUS capability release-ready 판정은 승격하지 않았다.
- 다음 권장 작업: TACACS+ AAA server와 deterministic generator를 같은 작업대에 연결한다.

## 2026-08-06 실제 사용 가능 TACACS+ 수직 slice

- 완료 범위: 프로젝트별 DPAPI 공유 비밀, `127.0.0.1` bounded stateful AAA 서버
  시작·조회·중지, ASCII/PAP Authentication, 명령과 인자 기반 Authorization,
  Accounting start/watchdog/stop deterministic generator, single-connection과 지연/drop/연결 종료
  fault controls, 서버 ledger, 통합 실행 기록과 AES-256-GCM 보호 증적 조회 UI.
- 안전 결정: listener와 generator는 IPv4 loopback만 허용하고 서버 시작과 세션 전송에 각각
  명시적 Lab 동의를 요구한다. 공유 비밀은 DPAPI CurrentUser vault에 저장하며 사용자 암호와
  OTP는 receipt/evidence에 포함하지 않는다. TCP/49는 Windows preflight 없는 로컬 작업대에서
  열지 않는다. CHAP 등 미지원 인증 유형은 GUI에 노출하지 않는다.
- 최소 검증: TACACS+ server/generator와 Workbench runtime 관련 12개 테스트에서 실제 TCP
  루프백 ASCII Authentication `pass`, Authorization `pass_add`, Accounting `success`, 서버
  ledger 6건, 보호 증적 재조회와 secret/password/OTP canary 비노출을 확인했고 Ruff와
  `py_compile`을 통과했다.
- UI 검증: 실제 TCP 왕복 3개 실행 기록과 서버 ledger를 표시한 Windows native Qt
  1280/768/390 화면을 `docs/verification/screenshots/2026-08-06/tacacs-workbench/`에 저장했다.
- 남은 이슈: 외부 NAS/server·독립 oracle·O-02 승인·성능/soak와 전체 acceptance는 마지막
  Ultra 검증 범위이며 TACACS+ capability release-ready 판정은 승격하지 않았다.
- 다음 권장 작업: V1 NMS Inventory/Status/Alarm/Timeline 기능을 같은 작업대에 연결한다.

## 2026-08-06 실제 사용 가능 NMS 수직 slice

- 완료 범위: 실제 Project/Device 기반 Inventory 검색·상세 필드·source hash·opaque cursor,
  최근 SNMP/NETCONF/SSH 검증 영수증 기반 source/normalization pin과 bounded lease Status,
  저장된 Syslog 원본 기반 Alarm dedup/count/raw linkage·state/severity/stale 필터,
  same-epoch monotonic 및 cross-epoch UTC uncertainty를 보존하는 Timeline과 raw/run drill-down UI.
- 안전 결정: V1은 24x7 polling을 시작하지 않고 한정된 상태 snapshot만 만든다. 의미가 매핑되지
  않은 source fallback은 만들지 않으며 Topology·alarm assignment·acknowledge action은 화면과
  Workbench action route에 노출하지 않는다. 상태·알람·Timeline 파생 store는 현재 세션 로컬이다.
- 최소 검증: NMS 도메인과 Workbench runtime 관련 14개 테스트에서 실제 UDP SNMP 영수증의
  Inventory/Status 반영, 실제 UDP Syslog 원본의 dedup Alarm·raw hash, Timeline event를 인증
  Local API로 확인했다. 변경 파일 `py_compile`과 Windows native GUI 캡처를 통과했다. Ruff는
  제품 오류가 아니라 외부 uv cache 승인 사용량 제한으로 이번 slice 재실행이 차단됐다.
- UI 검증: 실제 로컬 데이터가 표시된 Inventory/Status/Alarm/Timeline 1280 화면과
  Inventory 900 화면, Alarm compact 화면을
  `docs/verification/screenshots/2026-08-06/nms-workbench/`에 저장했다.
- 남은 이슈: Trap/NETCONF notification source adapter, 파생 store 영속화, 실제 장비·독립
  oracle·장시간/동시성·전체 acceptance는 마지막 Ultra 검증 범위이며 NMS capability
  release-ready 판정은 승격하지 않았다.
- 다음 권장 작업: 전체 백엔드 기능의 GUI 노출 누락 감사 결과에서 다음 V1 수직 slice를 선택한다.

## 2026-08-06 실제 사용 가능 Inventory import 수직 slice

- 완료 범위: 장비 화면에서 프로젝트·JSON/CSV 형식 선택, 최대 2 MiB UTF-8 파일 선택 또는
  직접 붙여넣기, 저장 없는 dry-run, CREATE/UPDATE/UNCHANGED 표와 선택 작업의 before/after
  상세, preview hash와 base project version에 결합된 원자적 commit.
- 안전 결정: 파일 선택만으로는 Inventory를 변경하지 않는다. commit은 현재 dry-run의 import ID,
  preview hash, body/If-Match project version이 모두 일치할 때만 실행되며 입력·프로젝트·형식이
  바뀌면 적용 버튼과 미리보기를 즉시 무효화한다.
- 최소 검증: 실제 Workbench runtime 인증 API로 CSV dry-run 시 저장 장비 0개를 확인한 뒤
  commit하고 project version 1과 장비 필드·태그를 재조회했다. 변경 파일 `py_compile`과 실제
  GUI JSON preview→commit 수직 흐름을 통과했다.
- UI 검증: 실제 CREATE 작업과 before/after JSON, 적용 완료 상태를 표시한 Windows native Qt
  화면을 `docs/verification/screenshots/2026-08-06/inventory-import-workbench/`에 저장했다.
- 남은 이슈: 대용량·동시 project mutation·CSV/JSON 오류 전체 matrix와 전체 acceptance는 마지막
  Ultra 검증 범위이며 capability release-ready 판정은 승격하지 않았다.
- 다음 권장 작업: Scenario 작성·Safety 승인·Run/Step 실행 GUI 수직 slice.

## 2026-08-07 Scenario 작성·Safety·Run/Step GUI 통합

- 작업 브랜치: `feature/bootstrap-netconf-write`
- 현재 상태: Scenario GUI 수직 slice 완료, 전체 GUI 통합 목표는 계속 진행 중
- 변경 파일: `src/netverify/workbench/scenario_service.py`, `workbench/api.py`,
  `workbench/runtime.py`, `workbench/__init__.py`, `src/netverify/ui/workbench_window.py`,
  `tests/test_workbench_runtime.py` 및 직접 관련 진행/검증 문서.
- 완료 기능: safe YAML 검증, 단계 트리, immutable version, hash-bound preflight/approval,
  32개 core·CLI·SNMP·NETCONF·Syslog·File·Flow·NTP·RADIUS·TACACS+ action 실행, 즉시 Run ID를
  반환하는 비동기 시작, 정확한 Run/Step 상태와 reason, manifest 조회, 자동 갱신과 협력적 취소 UI.
- 검증: `.venv\Scripts\python.exe -m unittest`로 관련 17개 테스트 통과, 대상 모듈
  `py_compile`, `git diff --check`, 실제 인증 API 기반 native Qt 1280/768/390 캡처 통과.
- UI 증거: `docs/verification/screenshots/2026-08-07/scenario-workbench/` 및
  `.superloopy/evidence/frontend/2026-08-07-scenario-workbench/`.
- 후속 완료: Syslog/File/Flow/NTP/RADIUS/TACACS+의 resource start/execute/cleanup stop을
  포함해 Scenario Action 32개를 등록했고 Action별 입력 계약을 GUI에 표시한다. 실제 Flow
  start→generate→stop 수직 실행도 통과했다.
- 추가 완료: Run Monitor가 RUNNING→CANCELLING→CANCELLED를 1초 간격으로 추적하며 남은 본 실행
  Step을 CANCELLED로 종료하고 cleanup PASSED, `cleanup_status=SUCCEEDED`, manifest commit까지
  확인한다. SQLite background/API write 직렬화와 runtime job 종료 대기도 연결했다.
- 검증 갱신: 신규 start/cancel 수직 테스트와 기존 Scenario API·Flow Action·Runner 회귀 12개,
  관련 `py_compile`, 실제 GUI 1280/768/390 실행·취소 흐름을 통과했다.
- 추가 완료: terminal Run의 manifest 검증, `/v1/exports` job, 별도 ZIP binary download,
  default secret-excluding bundle, SHA-256·크기 검증과 원자적 사용자 파일 저장을 Run Monitor에
  연결했다. nonterminal Run은 버튼과 API 양쪽에서 차단한다.
- 검증 갱신: 실제 PASSED/CANCELLED bundle을 독립 verifier로 재검증했고 저장 receipt가 표시된
  native Qt 1280/768/390 화면을 캡처했다.
- 다음 작업: 전체 백엔드 capability와 현재 GUI 노출을 대조해 남은 실제 사용 경로 누락을 감사한다.
- 주의: 전체 회귀·실제 장비·독립 oracle·장시간/성능 matrix는 사용자 요청대로 마지막 Ultra
  검증에서 일괄 수행한다. 현재 변경은 아직 커밋하지 않았다.

## 2026-08-07 SNMP Trap/Inform GUI 통합

- 작업 브랜치: `feature/bootstrap-netconf-write`
- 현재 상태: SNMP notification 로컬 GUI 수직 slice 완료, 전체 GUI 통합 목표는 계속 진행 중.
- 완료 기능: 기존 SNMP endpoint의 DPAPI Community를 재사용하는 시간 제한 루프백 수신기
  시작·조회·중지, Ed25519 서명 receiver/originator 정책, v1/v2c Trap과 v2c Inform 생성,
  Inform ACK/RTT/timeout, 전송·수신·중복·오류 관측 표와 선택 상세, 통합 SNMP 영수증 및
  AES-256-GCM 보호 증적.
- 안전 결정: listener와 sender는 `127.0.0.1`만 허용하고 시작·전송 모두 명시적 Lab 동의를
  요구한다. receiver lease는 10~3600초, 전송은 최대 100개·100/s·30초, Inform 재시도는
  최대 3회로 제한한다. Workbench notification GUI는 현재 v1/v2c만 노출한다.
- 최소 검증: 실제 인증 Local API로 수신기 시작 → v2c Inform 전송 → Response-PDU ACK →
  전송/수신 SQLite 관측 조회 → 수신기 중지를 수행한 신규 테스트 1개가 통과했다. 대상 모듈
  `py_compile`, `git diff --check`, 디자인 토큰 검사도 통과했다.
- UI 검증: 실제 ACK 완료·관측 2건·보호 증적을 표시한 native Qt 1280/768/390 화면을
  `docs/verification/screenshots/2026-08-07/snmp-notification-gui/`와
  `.superloopy/evidence/frontend/2026-08-07-snmp-notification-gui/`에 저장했다.
- 남은 이슈: SNMPv3 자격증명/USM GUI, 외부 장비·독립 oracle, notification을 NMS Alarm
  source adapter에 연결하는 작업, 전체 성능·장시간·acceptance는 마지막 Ultra 검증 범위다.
- 다음 작업: capability–Workbench API–GUI 노출 감사를 이어서 다음 미노출 실행 기능을
  하나 선택해 수직으로 완료한다. 현재 변경은 아직 커밋하지 않았다.

## 2026-08-07 Flow PCAPNG offline replay GUI 통합

- 작업 브랜치: `feature/bootstrap-netconf-write`
- 현재 상태: PCAPNG offline replay 사용자 수직 slice 완료, 전체 GUI 통합 목표는 계속 진행 중.
- 완료 기능: 프로젝트와 로컬 PCAPNG 파일 선택, 기존 `PcapNgOfflineReplay` 독립 decoder 실행,
  interface·PCAP SHA-256·result key·Packet disposition·프로토콜별 record 집계, Packet 판정과
  정규화 레코드의 페이지 조회·선택 상세, Flow 통합 영수증과 AES-256-GCM 보호 증적.
- 전체 결과 접근: 엔진의 64 MiB·100,000 Packet·1,000,000 normalized record 한도를 유지하며
  Workbench 세션에 최근 분석 2건을 보관한다. GUI는 200건 단위 이전/다음 탐색을 제공하고
  API는 페이지당 최대 500건을 반환하므로 결과를 임의 절단하지 않는다.
- 안전 결정: 분석기에는 network send 경로가 없고 결과의 `transmitted_packet_count`가 항상
  0임을 요약·영수증·GUI에 표시한다. 프로젝트 변경 시 다른 프로젝트의 세션 분석 결과를
  화면에서 제거한다.
- 최소 검증: mixed-capable PCAPNG 엔진 테스트와 실제 인증 Workbench API 분석 테스트 2개가
  통과했다. 신규 API 테스트는 2 Packet·3 record 전체 페이지 조회, 보호 증적 result key,
  전송 0건을 확인했다. 대상 모듈 `py_compile`, `git diff --check`, 디자인 토큰 검사도 통과했다.
- UI 검증: 7 Packet·210 NetFlow v5 record 파일로 첫 200건, 마지막 10건, Packet 판정 7건을
  실제 GUI에서 조회했다. native Qt 1280/768/390 화면은
  `docs/verification/screenshots/2026-08-07/flow-pcapng-gui/`와
  `.superloopy/evidence/frontend/2026-08-07-flow-pcapng-gui/`에 저장했다.
- 남은 이슈: 분석 원문과 전체 result의 재시작 후 복원, 외부 PCAPNG corpus·독립 decoder
  provenance·전체 malformed matrix·성능/soak는 마지막 Ultra 검증 범위다.
- 다음 작업: NETCONF RFC 5277 stream discovery·subscription·notification lifecycle을 실제
  장기 세션 GUI로 연결한다. 현재 변경은 아직 커밋하지 않았다.

## 2026-08-07 NETCONF RFC 5277 알림 GUI 통합

- 작업 브랜치: `feature/bootstrap-netconf-write`
- 현재 상태: RFC 5277 notification 사용자 수직 slice 완료, 전체 GUI 통합 목표는 계속 진행 중.
- 완료 기능: 기존 NETCONF target의 실제 SSH session에서 notification capability를 재검증하고,
  RFC 5277 stream discovery 후 none/subtree/XPath 필터와 선택 replay 시간으로 장기 구독을 시작한다.
  구독 phase·알림 수·오류를 자동 갱신하며 선택 구독을 명시적으로 종료한다.
- 증적: event/replayComplete/notificationComplete의 eventTime, QName, phase, payload SHA-256을
  목록에 표시한다. exact raw XML은 건별 AES-256-GCM 보호 증적으로 저장하고 사용자가 선택해
  복호화할 때만 응답 inspector에 표시한다.
- 수명주기/한도: 전용 asyncio loop가 최대 활성 구독 4개를 소유하고 이력 20개, 구독당 최근
  알림 200개를 유지한다. runtime 종료 시 drain task와 NETCONF session을 모두 닫는다.
- 직접 관련 수정: 기존 Workbench read/write가 `NetconfSession.peer_hello` property를 함수처럼
  호출하던 실제 실행 오류도 함께 바로잡았다.
- 최소 검증: in-process stateful NETCONF mock 장비로 stream 검색 → create-subscription 승인 →
  실제 notification 수신 → 보호 원문 복호화 → close-session을 통과했고, RFC 5277 코어 포함
  25개 테스트와 대상 `py_compile`, 디자인 토큰 검사를 통과했다.
- UI 검증: native Qt 1280/768/390 화면을
  `docs/verification/screenshots/2026-08-07/netconf-notification-gui/`와
  `.superloopy/evidence/frontend/2026-08-07-netconf-notification-gui/`에 저장했다.
- 남은 이슈: 실제 Nokia 7750 등 장비·독립 oracle, SSH 단절 자동 재연결, replay marker 외부
  상호운용, 장시간/동시성/전체 acceptance는 마지막 Ultra 검증 범위다.
- 다음 작업: capability–Workbench API–GUI 노출 감사를 계속해 다음 미노출 사용자 기능을
  하나 선택한다. 현재 변경은 아직 커밋하지 않았다.

## 2026-08-07 RFC 8525 YANG Library GUI 통합

- 작업 브랜치: `feature/bootstrap-netconf-write`
- 현재 상태: YANG Library 사용자 수직 slice 완료, 전체 GUI 통합 목표는 계속 진행 중.
- 누락 감사: V1 MUST `FR-NCF-006`은 bounded parser와 session 통합은 있었지만 Workbench
  서비스/API/GUI 경로가 없어 사용자가 실행할 수 없었다. 현재 NETCONF 읽기·쓰기·RFC 5277은
  이미 사용자 경로가 있으므로 YANG Library를 다음 누락으로 선정했다.
- 완료 기능: 선택한 실제 NETCONF target에서 RFC 6241 subtree `get`으로 RFC 8525
  `yang-library`를 조회하고, module-set/module/revision/conformance/namespace/location,
  submodule/feature/deviation, schema/datastore/content-id를 정규화해 표시한다.
- 사용성: 모듈 이름·namespace·module-set 필터, 전체/필터 모듈 수, content-id와 inventory
  SHA-256, 모듈 상세, schema/datastore/unknown XML 메타데이터 표를 제공한다.
- 증적: inventory/raw reply/raw library SHA-256과 unknown fragment SHA-256을 유지하며 exact
  request/reply XML과 정규화 inventory는 기존 AES-256-GCM NETCONF 영수증 증적에 저장한다.
- 최소 검증: 실제 golden wire fixture를 correlated NETCONF session으로 반환한 인증 Local API
  수직 테스트와 기존 RFC 8525 parser/session 테스트 총 16개가 통과했다. 대상 `py_compile`,
  `git diff --check`, 디자인 토큰 검사도 통과했다.
- UI 검증: 실제 fixture inventory를 표시한 native Qt 1280/768/390 화면을
  `docs/verification/screenshots/2026-08-07/netconf-yang-library-gui/`와
  `.superloopy/evidence/frontend/2026-08-07-netconf-yang-library-gui/`에 저장했다.
- 남은 이슈: RFC 7895 구형 fallback, 실제 Nokia 7750 등 장비·독립 oracle, 대형 vendor
  inventory/성능 matrix와 전체 acceptance는 마지막 Ultra 검증 범위다.
- 다음 작업: 누락 감사에서 확인된 SNMPv3 USM 자격증명·manager 사용자 경로를 GUI로 연결한다.
  현재 변경은 아직 커밋하지 않았다.

## 2026-08-07 SNMPv3 USM manager GUI 통합

- 작업 브랜치: `feature/bootstrap-netconf-write`
- 현재 상태: USM 등록부터 실제 authPriv read·안전 SET·보호 증적까지 완료했으며 전체 GUI
  통합 목표는 계속 진행 중이다.
- 변경 파일: `src/netverify/security/interactive_vault.py`, `service_vault.py`,
  `src/netverify/workbench/snmp_service.py`, `workbench/api.py`,
  `src/netverify/ui/workbench_window.py`, `tests/test_workbench_runtime.py`와 직접 관련 증거 문서.
- 결정 사항: v3 GUI는 코어가 검증한 `authPriv + HMAC-SHA-256-192 + AES-128-CFB`만 제공한다.
  USM user는 public metadata, 두 passphrase는 DPAPI CurrentUser Vault secret으로 분리한다.
  endpoint에는 context와 알고리즘 식별자만 저장하며 대상은 `127.0.0.1`로 제한한다.
- 실제 기능 검증: Local API로 SNMP_USM credential과 v3 endpoint를 만든 뒤 실제 UDP
  `SnmpV3MockAgent`에 GET을 보내 값 1을 확인하고 hash-bound preflight와 승인된 SET으로 값
  2를 확인했다. 결과에는 v3/authPriv, engine hash, boots/time이 있고 passphrase canary는 없다.
- 검증 이력: 신규 v3 Workbench 1개, 기존 v1/v2c Workbench 1개, vault·SNMPv3·SET 28개,
  대상 `py_compile`, `git diff --check` 통과. Ruff module은 현재 venv에 없어 실행하지 않았다.
  전체 suite/성능/외부 장비 검증은 사용자 요청대로 마지막 Ultra에 유지한다.
- UI 검증: v3 선택 시 Community 대신 USM 사용자·인증 암호·암호화 암호·context를 표시한다.
  작업대는 v3 authPriv 수준을 표시하고 read/SET을 유지하며 v1/v2c 전용 Trap/Inform을
  비활성화한다. native Qt 캡처는
  `docs/verification/screenshots/2026-08-07/snmp-v3-usm-gui/`에 있다.
- 다음 작업: capability–Workbench API–GUI 감사를 계속해 SNMP TCP transport와 로컬
  v1/v2c/v3 agent·MIB import 사용자 경로의 실제 누락 범위를 대조한다. 현재 변경은 아직
  커밋하지 않았다.

## 2026-08-07 SNMP-over-TCP Manager GUI 통합

- 작업 브랜치: `feature/bootstrap-netconf-write`
- 현재 상태: RFC 3430 TCP 대상 등록부터 v1/v2c/v3 read·v3 안전 SET·보호 증적까지 완료했다.
  전체 백엔드 기능 GUI 통합 목표는 계속 진행 중이다.
- 변경 파일: `src/netverify/workbench/snmp_service.py`,
  `src/netverify/ui/workbench_window.py`, `tests/test_workbench_runtime.py`와 직접 관련 증거 문서.
- 결정 사항: endpoint의 `transport`가 UDP/TCP 선택의 authoritative source다. TCP는 기존
  `TcpSnmpTransport`를 사용하고 UDP 기본값·자격증명·안전 SET 승인 계약은 변경하지 않는다.
  target 목록과 protocol evidence에 transport를 명시해 UI 표시와 실제 wire 경로를 대조한다.
- 실제 기능 검증: loopback asyncio TCP peer가 v2c BER request를 받아 값 22를 반환했다.
  실제 `SnmpV3MockAgent` wire processor를 TCP adapter 뒤에 배치해 discovery, authPriv GET 값
  33, hash-bound 안전 SET 후 값 34를 확인했다. 각 요청은 별도 TCP connection이며 v3 엔진,
  인증, 암호화와 영속 privacy salt 검증은 그대로 적용됐다.
- 안전/회귀: TCP endpoint의 Trap/Inform 시작은 API에서 거부하고 GUI 탭도 비활성화한다.
  기존 UDP v1/v2c/v3 manager와 notification 경로는 유지한다. secret canary는 TCP read/SET
  응답에 포함되지 않았다.
- 검증 이력: 관련 14개 테스트와 대상 `py_compile`, `git diff --check` 통과. Ruff module은
  현재 venv에 없어 실행하지 않았고 전체 suite와 외부 interop는 마지막 Ultra에 유지한다.
- UI 검증: 대상 등록에 전송 선택을 추가하고 manager 대상/보안 표시에 `V2C/TCP` 또는
  `V3 authPriv / TCP / SHA-256 / AES-128`을 표시한다. native Qt 캡처는
  `docs/verification/screenshots/2026-08-07/snmp-tcp-manager-gui/`에 있다.
- 다음 작업: 로컬 v1/v2c/v3 SNMP agent 시작·상태·중지와 승인형 MIB import를 사용 가능한
  GUI 수직 기능으로 연결한다. 현재 변경은 아직 커밋하지 않았다.

## 2026-08-07 로컬 SNMP Lab Agent GUI 통합

- 작업 브랜치: `feature/bootstrap-netconf-write`
- 현재 상태: 로컬 SNMP Agent lifecycle GUI 수직 기능 완료. 전체 백엔드 기능 GUI 통합 목표는 계속
  진행 중이다.
- 변경 파일: `src/netverify/workbench/snmp_service.py`, `src/netverify/workbench/api.py`,
  `src/netverify/ui/workbench_window.py`, `tests/test_workbench_runtime.py` 및 직접 관련 검증 자료.
- 결정 사항: Agent는 등록된 IPv4 loopback UDP endpoint의 정확한 host/port에만 bind한다. 실행 중
  Agent는 최대 4개, fixture는 64 KiB/500 entry, 이력은 20개, lease는 10~3600초로 제한한다.
  v1/v2c는 서명 정책과 reset/persist/fault fixture를, v3는 기존 authPriv USM credential과 영속
  engine state/VACM/replay 차단을 사용한다. 비밀값은 vault에서 실행 수명 동안만 해제하고 중지 시
  지운다.
- 실제 기능 검증: Local API와 동일한 GUI backend로 v2c 및 v3 Agent를 실제 UDP socket에 시작하고
  기존 Manager GET, hash-bound preflight, 단일 SET/readback, 상태 통계 조회, 중지를 수행했다.
  두 경로 모두 통과했고 Community/auth/privacy passphrase canary는 응답에 없었다.
- GUI 검증: GUI 시작·목록 갱신·상세 선택·중지 경로를 자동 실행했고 1280/768/390 native Qt 캡처를
  `docs/verification/screenshots/2026-08-07/snmp-local-agent-gui/`와
  `.superloopy/evidence/frontend/2026-08-07-snmp-local-agent-gui/`에 저장했다.
- 검증 명령: `.venv\\Scripts\\python.exe -m unittest
  tests.test_workbench_runtime.WorkbenchSnmpLoopbackTests.test_runtime_manages_local_v2c_and_v3_agents -v`,
  관련 `py_compile`, `git diff --check`, `.venv\\Scripts\\python.exe
  .codex-tmp\\capture_snmp_agent_gui.py` 통과.
- 남은 작업: 승인된 MIB import 결과를 Agent fixture로 선택·적용하는 GUI 경로와 전체 기능 GUI 노출
  감사를 이어간다. 전체 suite, 실제 장비, 독립 oracle, 성능/장시간 검증은 사용자 지시대로 마지막
  Ultra 검증에서 한 번에 수행한다. 현재 변경은 아직 커밋하지 않았다.

## 2026-08-07 승인형 SNMP MIB import Agent GUI 통합

- 작업 브랜치: `feature/bootstrap-netconf-write`
- 현재 상태: 승인형 MIB import부터 v1/v2c/v3 Agent 적용까지 완료. 전체 백엔드 기능 GUI 통합 목표는
  계속 진행 중이다.
- 변경 파일: `src/netverify/workbench/snmp_service.py`, `src/netverify/workbench/api.py`,
  `src/netverify/ui/workbench_window.py`, `tests/test_workbench_runtime.py` 및 직접 관련 검증 자료.
- 결정 사항: import는 현재 로컬 Workbench 세션과 프로젝트에 한정한다. Manifest, source, instances는
  각각 최대 4 MiB, instance는 10,000개, 프로젝트 import 결과는 20개로 제한한다. Local API
  preflight가 exact input hash와 endpoint를 결합하고, unexpired binding 및 명시적 사용자 확인 후
  Workbench Ed25519 signer가 코어 승인을 생성한다.
- 입력/출력: GUI는 직접 편집과 UTF-8 파일 불러오기를 모두 지원한다. 목록/Agent 응답에는 MIB source
  원문을 노출하지 않고 module, revision, source label, license, instance/writable 수, normalized
  instance와 manifest/source/fixture/import SHA-256을 표시한다.
- Agent 적용: JSON fixture와 MIB import는 상호 배타적이다. v1/v2c는 코어 import result를 직접
  사용해 entry/writable 일치와 provenance를 검증한다. v3는 동일 entry와 writable view를 VACM에
  적용하고 Agent lifecycle 증적에 import provenance를 포함한다.
- 실제 검증: 승인 후 instance 값을 7에서 9로 변경한 요청은
  `SNMP_MIB_IMPORT_APPROVAL_MISMATCH`로 차단됐다. 원본 import는 scalar와 table instance를 생성했고,
  실제 UDP v2c 및 authPriv v3 Agent가 imported scalar GET과 7→8 안전 SET/readback을 통과했다.
  v1/v2c core evidence와 v3 Workbench evidence에서 module과 import hash를 확인했다.
- GUI 검증: 사전 확인, checkbox 승인, import, 결과 자동 선택, MIB 기반 v3 Agent 시작, 실제 GET,
  요청/응답 갱신과 중지를 실행했다. 1280/768/390 캡처는
  `docs/verification/screenshots/2026-08-07/snmp-mib-import-gui/`와
  `.superloopy/evidence/frontend/2026-08-07-snmp-mib-import-gui/`에 저장했다.
- 검증 명령: `.venv\\Scripts\\python.exe -m unittest
  tests.test_workbench_runtime.WorkbenchSnmpLoopbackTests.test_runtime_manages_local_v2c_and_v3_agents -v`,
  관련 `py_compile`, `git diff --check`, `.venv\\Scripts\\python.exe
  .codex-tmp\\capture_snmp_mib_import_gui.py` 통과.
- 남은 작업: capability와 Workbench/GUI 노출 감사를 갱신해 다음 미노출 기능을 선정한다. 전체 suite,
  외부 MIB corpus, 실제 장비, 독립 oracle, 성능/장시간 검증은 마지막 Ultra에 유지한다. 현재 변경은
  아직 커밋하지 않았다.

## 2026-08-07 SSH 1홉 Jump GUI 통합

- 작업 브랜치: `feature/bootstrap-netconf-write`
- 현재 상태: 실제 SSH Jump 사전 승인·실행·증적 GUI 수직 기능 완료. 전체 백엔드 기능 GUI 통합 목표는
  계속 진행 중이다.
- 변경 파일: `src/netverify/workbench/cli_service.py`, `src/netverify/workbench/api.py`,
  `src/netverify/ui/workbench_window.py`, `tests/test_workbench_cli_jump.py` 및 직접 관련 검증 자료.
- 결정 사항: 별도 Jump 등록 모델을 추가하지 않고 같은 프로젝트의 기존 SSH endpoint를 재사용한다.
  API가 5분짜리 exact-route approval을 발급하고 실행 시 현재 endpoint 내용으로 승인 hash를 다시
  검증한다. 정확히 1홉, 직접 연결 폴백 금지, Jump/대상 별도 자격증명과 pinned host key를 유지한다.
- 실제 기능 검증: localhost Jump/Target AsyncSSH 서버에서 GUI API가 사전 확인된 경로만 전달해
  `show route` 결과를 반환했다. Jump forwarding 요청은 정확히 최종 host/port 1건이었으며 protected
  evidence의 `jump_evidence`와 transcript에 두 홉 provenance, approval ID, jump event count 0이 남았다.
- 검증 명령: `.venv\Scripts\python.exe -m unittest tests.test_workbench_cli_jump
  tests.test_workbench_runtime.WorkbenchCliLoopbackTests`, `.venv\Scripts\python.exe
  .codex-tmp\capture_cli_ssh_jump_gui.py` 통과. GUI 캡처는
  `docs/verification/screenshots/2026-08-07/cli-ssh-jump-gui/`와
  `.superloopy/evidence/frontend/2026-08-07-cli-ssh-jump-gui/`에 저장했다.
- 남은 작업: 다음 독립 GUI 누락 후보인 저장 결과 DuckDB 조회·내보내기 경로를 검토한다. 전체 suite,
  외부 장비/독립 oracle, 성능/장시간 검증은 사용자 지시대로 마지막 Ultra에서 한 번에 수행한다.
  현재 변경은 아직 커밋하지 않았다.

## 2026-08-07 Parquet/DuckDB 저장 분석 GUI 통합

- 작업 브랜치: `feature/bootstrap-netconf-write`
- 현재 상태: canonical JSONL import, Parquet commit, read-only DuckDB filter/page, JSON/CSV export GUI
  수직 기능 완료. 전체 백엔드 기능 GUI 통합 목표는 계속 진행 중이다.
- 변경 파일: `src/netverify/workbench/analytics_service.py`, `workbench/runtime.py`,
  `workbench/api.py`, `workbench/__init__.py`, `src/netverify/ui/workbench_window.py`,
  `tests/test_workbench_analytics.py` 및 직접 관련 검증 자료.
- 결정 사항: runtime은 API worker thread마다 Segment Catalog를 열고 닫아 SQLite thread affinity를
  지킨다. import만 single-writer lease를 획득하고 query는 exact committed catalog snapshot과
  read-only temporary DuckDB connection을 사용한다. caller SQL surface는 추가하지 않았다.
- 실제 기능 검증: GUI에서 3개 canonical FLOW observation을 1개 ZSTD Parquet segment로 적재하고,
  exact project/Run/Device/protocol filter와 page size 2로 2+1 keyset page를 조회했다. segment hash,
  snapshot/query hash, scan bounds와 lease provenance를 inspector에서 확인하고 첫 page JSON을 저장했다.
- 검증 명령: `.venv\Scripts\python.exe -m unittest tests.test_workbench_analytics
  tests.test_duckdb_query.DuckDbObservationQueryTests.test_multiple_committed_segments_join_snapshot_and_keyset_paginate
  tests.test_workbench_runtime.WorkbenchCliLoopbackTests`, `.venv\Scripts\python.exe
  .codex-tmp\capture_analytics_gui.py` 통과. GUI 캡처와 `VISUAL_QA.md`는 각각
  `docs/verification/screenshots/2026-08-07/analytics-duckdb-gui/`,
  `.superloopy/evidence/frontend/2026-08-07-analytics-duckdb-gui/`에 저장했다.
- 남은 작업: 기존 프로토콜 observation의 자동 segment 생산자 연결 여부를 다음 감사에서 판단하고,
  retention/closed backup/portability 사용자 GUI 경로를 계속 통합한다. 전체 suite, 외부 reader,
  대용량/장시간 성능은 사용자 지시대로 마지막 Ultra에서 수행한다. 현재 변경은 아직 커밋하지 않았다.

## 2026-08-07 SQLite observation 증분 동기화 GUI 통합

- 작업 브랜치: `feature/bootstrap-netconf-write`
- 현재 상태: 실제 Syslog/Flow SQLite observation을 Parquet/DuckDB 분석 저장소에 증분 동기화하는 GUI
  수직 기능 완료. 전체 백엔드 기능 GUI 통합 목표는 계속 진행 중이다.
- 변경 파일: `src/netverify/workbench/analytics_service.py`, `workbench/runtime.py`,
  `workbench/api.py`, `src/netverify/ui/workbench_window.py`, `tests/test_workbench_analytics.py` 및 직접
  관련 검증 자료.
- 결정 사항: collector write path와 main repository schema는 변경하지 않는다. 동기화 서비스가 기존
  `BulkObservationStore`의 UUIDv7 page를 읽고 project/protocol cursor를 별도 canonical JSON state로
  원자 저장한다. 첫 observation ID 기반 segment ID가 commit/cursor crash window의 replay를 안전하게
  resume한다. GUI sync-status는 요청 세대가 같은 응답만 반영한다.
- 실제 기능 검증: loopback UDP Syslog와 NetFlow v5 generator가 각각 1건을 SQLite에 저장한 뒤 Local
  API와 GUI 동기화가 2행/2 segment를 commit했다. read-only DuckDB 조회는 SYSLOG와 FLOW를 모두
  반환했고, runtime reopen 뒤 cursor가 복원되어 반복 sync는 0행이었다.
- 검증 명령: `.venv\Scripts\python.exe -m unittest tests.test_workbench_analytics`,
  `.venv\Scripts\python.exe .codex-tmp\capture_analytics_sync_gui.py` 통과. GUI 캡처와
  `VISUAL_QA.md`는 각각 `docs/verification/screenshots/2026-08-07/analytics-sync-gui/`,
  `.superloopy/evidence/frontend/2026-08-07-analytics-sync-gui/`에 저장했다.
- 남은 작업: 다음 독립 저장 기능인 retention sweep, closed backup, workspace portability의 사용자 GUI
  경로를 순서대로 검토한다. background 자동 sync와 다른 protocol canonical producer, 전체 suite,
  대용량/장시간 검증은 마지막 Ultra 또는 별도 기능으로 유지한다. 현재 변경은 아직 커밋하지 않았다.

## 2026-08-07 승인형 Retention sweep 관리 GUI 통합

- 작업 브랜치: `feature/bootstrap-netconf-write`
- 현재 상태: 비파괴 retention preview, 5분 승인 바인딩, 명시적 GUI 동의와 감사 검증 실행까지
  완료했다. 전체 백엔드 기능 GUI 통합 목표는 계속 진행 중이다.
- 변경 파일: `src/netverify/storage/retention.py`,
  `src/netverify/workbench/analytics_service.py`, `workbench/api.py`,
  `src/netverify/ui/workbench_window.py`, `tests/test_workbench_analytics.py` 및 직접 관련 검증 자료.
- 결정 사항: retention 범위는 선택 프로젝트가 아니라 이 PC의 전체 analytics workspace다.
  preview에는 새 정책 후보뿐 아니라 process 중단 뒤 복구 대기 중인 MARKED/TOMBSTONED/FILES_DELETED
  대상도 포함한다. 실행은 동일 계산 시각의 core preview hash가 일치할 때만 기존 recover/sweep를
  수행하며, preview 이후 후보·guard·reference 변경은 `RETENTION_PREVIEW_CHANGED`로 차단한다.
- 검증 이력: `.venv\Scripts\python.exe -m unittest tests.test_workbench_analytics` 2개,
  `.venv\Scripts\python.exe -m unittest tests.test_retention_sweep` 6개, 대상 `py_compile`,
  `git diff --check`, `.venv\Scripts\python.exe .codex-tmp\capture_retention_gui.py` 통과.
- UI 검증: 1280 분석 진입 화면과 920/720/360 retention dialog에서 후보, 보호 수, 예상 용량,
  승인 만료, 비활성/활성 실행 경계를 확인했다. 자료는
  `docs/verification/screenshots/2026-08-07/retention-gui/`와
  `.superloopy/evidence/frontend/2026-08-07-retention-gui/`에 있다.
- 남은 작업: closed backup과 workspace portability의 GUI 노출을 다음 독립 기능 후보로 감사한다.
  전체 suite, 실제 대용량 저장소, process-kill matrix와 성능/장시간 검증은 마지막 Ultra에서
  수행한다. 현재 변경은 아직 커밋하지 않았다.

## 2026-08-07 Closed backup GUI 통합

- 작업 브랜치: `feature/bootstrap-netconf-write`
- 현재 상태: 분석 작업 직렬화, background job 생성·polling, 닫힌 ZIP 검증과 네트워크 공유 복사
  결과 표시까지 완료했다. 전체 백엔드 기능 GUI 통합 목표는 계속 진행 중이다.
- 변경 파일: `src/netverify/workbench/analytics_service.py`, `workbench/api.py`,
  `src/netverify/ui/workbench_window.py`, `tests/test_workbench_analytics.py` 및 직접 관련 검증 자료.
- 결정 사항: Workbench analytics service가 import, sync, query, retention, backup을 하나의
  operation lock으로 직렬화한다. backup worker가 이 lock을 보유한 동안에만 analytics engine
  quiesce가 성립하므로 코어의 `engine_shutdown_confirmed` 조건을 충족한다. API는 장시간 HTTP
  요청 대신 QUEUED/RUNNING/SUCCEEDED/FAILED job을 반환하며 GUI는 완료까지 종료를 차단한다.
- 실제 기능 검증: 실제 Parquet segment가 있는 임시 workspace에서 background job을 시작하고
  verified manifest ZIP을 목적지에 복사했다. 목적지 byte hash와 report SHA-256, 감사 체인 head,
  file count를 확인했고 완료 뒤 기존 DuckDB query가 같은 observation을 반환했다.
- 검증 명령: `.venv\Scripts\python.exe -m unittest tests.test_workbench_analytics` 3개,
  `.venv\Scripts\python.exe -m unittest tests.test_closed_backup` 7개,
  대상 `py_compile`, `git diff --check`,
  `.venv\Scripts\python.exe .codex-tmp\capture_closed_backup_gui.py` 통과.
- UI 검증: 1280/768/390 분석 진입 화면과 840/768/390 backup dialog의 ready 및 completed 상태를
  `docs/verification/screenshots/2026-08-07/closed-backup-gui/`와
  `.superloopy/evidence/frontend/2026-08-07-closed-backup-gui/`에 저장했다.
- 남은 작업: workspace export/import dry-run과 충돌 정책을 GUI로 연결한다. 실제 UNC 장애 복구,
  process-kill matrix, 대용량/장시간 및 전체 suite 검증은 마지막 Ultra에서 수행한다. 현재 변경은
  아직 커밋하지 않았다.

## 2026-08-07 Workspace portability GUI 통합

- 작업 브랜치: `feature/bootstrap-netconf-write`
- 현재 상태: 닫힌 전체 Workspace export, background import dry-run, 5분 승인 binding, clean
  destination import와 GUI 결과 표시까지 완료했다. 저장 생명주기 GUI 3개는 완료했지만 전체 기능
  GUI 통합 목표는 capability 감사를 다시 거쳐야 한다.
- 변경 파일: `src/netverify/workbench/analytics_service.py`, `workbench/api.py`,
  `workbench/runtime.py`, `src/netverify/ui/workbench_window.py`,
  `tests/test_workbench_analytics.py` 및 직접 관련 검증 자료.
- 결정 사항: 일반 import job은 인증 Local API를 사용한다. 현재 runtime export는 API와 모든
  protocol writer를 먼저 닫아야 하므로 Workbench lifecycle 예외로 `runtime.close()` 뒤
  `export_closed_workspace()`를 Qt worker에서 실행한다. export 성공·실패 후에는 현재 GUI 기능을
  다시 활성화하지 않고 프로그램 재시작을 요구한다.
- 승인/충돌: import preflight 결과는 exact package path, destination, package SHA-256/size,
  expiry와 결합된다. 실행 worker가 dry-run을 다시 수행하고 binding을 비교한 뒤 core import의
  extraction 전·후 destination clean check를 그대로 사용한다.
- 실제 기능 검증: source runtime 프로젝트를 포함한 패키지를 내보내고 별도 runtime에서
  dry-run을 수행했을 때 destination이 생성되지 않았다. 미승인 요청은 거부됐고 승인 import 후
  `netverify.sqlite3`의 원래 Project ID와 이름이 보존됐다. GUI export는 runtime 종료 뒤 실제
  `.nvspkg`와 package/manifest hash를 표시했다.
- 검증 명령: `.venv\Scripts\python.exe -m unittest tests.test_workbench_analytics
  tests.test_workspace_portability` 5개, 대상 `py_compile`, `git diff --check`, 디자인 토큰 검사,
  `.venv\Scripts\python.exe .codex-tmp\capture_portability_gui.py` 통과.
- UI 검증: 1280/768/390 entry와 900/768/390 dry-run dialog, import/export 완료 화면을
  `docs/verification/screenshots/2026-08-07/portability-gui/`와
  `.superloopy/evidence/frontend/2026-08-07-portability-gui/`에 저장했다.
- 남은 작업: capability manifest, Workbench API route와 GUI action의 전체 대조를 수행해 실제
  미노출 기능을 선정한다. 다른 Windows 사용자/PC의 승인된 key export/import는 별도 미구현
  계약이며 마지막 Ultra 검증 전 범위를 확정해야 한다. 현재 변경은 아직 커밋하지 않았다.

## 2026-08-07 Syslog Live Viewer Workbench 통합

- 작업 브랜치: `feature/bootstrap-netconf-write`
- 현재 상태: 기존 Live Viewer가 구 capability 목록 화면에는 있었지만 실제 Workbench 실행 경로에는
  없던 누락을 수정했다. Syslog 수집 화면에서 표시 일시정지, 수집/저장 지속, bounded 재개와 상세
  이벤트 조회를 모두 사용할 수 있다. 전체 기능 GUI 통합 목표는 계속 진행 중이다.
- 변경 파일: `src/netverify/ui/viewer.py`, `src/netverify/ui/workbench_window.py`,
  `tests/test_workbench_syslog_viewer.py`, `tests/test_ui_viewer_state.py` 및 직접 관련 검증 자료.
- 결정 사항: UI는 SQLite를 직접 읽지 않고 인증 Local API의 `/v1/syslog/events` cursor와
  `/v1/syslog/listeners` 통계만 사용한다. 표시 pause는 polling이나 collector를 중지하지 않는다.
  프로젝트 epoch가 다른 성공/실패 응답은 현재 viewer 상태를 바꾸지 않는다.
- 실제 기능 검증: loopback UDP listener에서 표시 정지 중 생성한 이벤트가 API와 SQLite에 저장되고
  viewer의 source cursor/수신/저장/pending만 진행하는 동안 table/render cursor가 멈추는 것을
  확인했다. 표시 재개 후 bounded catch-up과 수신기 중지 상태 전환을 확인했다.
- 검증 명령: `.venv\Scripts\python.exe -m unittest tests.test_workbench_syslog_viewer
  tests.test_ui_viewer_state` 5개, 대상 `py_compile`,
  `.venv\Scripts\python.exe .codex-tmp\capture_syslog_live_viewer.py`, 디자인 토큰 compliance와
  `git diff --check` 통과.
- UI 검증: paused/resumed 상태의 1280/768/390 실제 Qt 화면을
  `docs/verification/screenshots/2026-08-07/syslog-live-viewer-gui/`와
  `.superloopy/evidence/frontend/2026-08-07-syslog-live-viewer-gui/`에 저장했다.
- 남은 작업: capability manifest와 Workbench action 대조를 계속해 다음 실제 미노출 사용자 기능을
  선정한다. 전체 suite, 고부하/장시간, NVDA와 전체 DPI/theme 조합은 마지막 Ultra 검증으로
  유지한다. 현재 변경은 아직 커밋하지 않았다.

## 2026-08-10 Windows 환경 사전점검 GUI 통합

- 작업 브랜치: `feature/bootstrap-netconf-write`
- 현재 상태: 기존 read-only Windows preflight 코어를 Workbench service, 인증 Local API와 새
  `환경 점검` 페이지에 연결했다. endpoint 계획 작성·갱신·삭제, 전체 검사, 세 readiness 축과 issue
  확인이 가능하다. 전체 기능 GUI 통합 목표는 계속 진행 중이다.
- 변경 파일: `src/netverify/workbench/windows_preflight_service.py`, `workbench/api.py`,
  `workbench/runtime.py`, `workbench/__init__.py`, `src/netverify/ui/workbench_window.py`,
  `tests/test_workbench_windows_preflight.py` 및 직접 관련 검증 자료.
- 결정 사항: 독립 진단 API는 core `WindowsPreflightLease`를 외부로 전달하지 않는다. report를 만든 뒤
  `finally`에서 diagnostic socket을 닫고 `diagnostic_socket_released=true`, `host_mutated=false`, 빈
  service/firewall action 목록을 반환한다. 실제 listener 시작은 각 protocol이 자체 preflight를 다시
  수행한다.
- 노출 정책: loopback과 exact LAB NIC만 노출한다. LAB NIC는 외부 listener 안전등급과 사용자 확인을
  API에서 다시 강제한다. 검증된 서명 정책을 발급·검증하는 제품 경로가 없는 Wildcard는 현재
  비노출하며 raw `signature_verified` 값을 GUI에서 신뢰하지 않는다.
- 실제 기능 검증: 실제 Windows inspector로 free loopback TCP endpoint를 READY 처리하고 응답 직후
  동일 포트를 재bind했다. 별도 listening socket은 owner issue와 NOT READY가 됐다. LAB NIC 미동의
  요청은 host inspection 전에 거부됐다.
- 검증 명령: `.venv\Scripts\python.exe -m unittest tests.test_workbench_windows_preflight
  tests.test_windows_preflight tests.test_workbench_runtime` 22개, 대상 `py_compile`,
  `.venv\Scripts\python.exe .codex-tmp\capture_windows_preflight_gui.py`, 디자인 compliance와
  `git diff --check` 통과.
- UI 검증: READY 1280/768/390과 실제 점유 포트 NOT READY 화면을
  `docs/verification/screenshots/2026-08-10/windows-preflight-gui/`와
  `.superloopy/evidence/frontend/2026-08-10-windows-preflight-gui/`에 저장했다.
- 남은 작업: capability 대 Workbench action 감사를 계속해 다음 실제 미노출 사용자 기능을 선정한다.
  실제 elevated firewall/GPO와 remote DUT, Wildcard 서명 정책 인프라, 전체 성능/접근성 matrix는
  마지막 Ultra 또는 별도 승인 범위로 유지한다. 현재 변경은 아직 커밋하지 않았다.

## 2026-08-10 성능 증거 판정 GUI 통합

- 작업 브랜치: `feature/bootstrap-netconf-write`
- 현재 상태: 코어에만 있던 고정 V1 성능 프로필과 evidence oracle을 Workbench service, 인증 Local API,
  `성능 판정` 페이지에 연결했다. 프로필 선택부터 template, JSON 입력, 판정, 결과 상세와 저장까지
  사용할 수 있다. 전체 기능 GUI 통합 목표는 계속 진행 중이다.
- 변경 파일: `src/netverify/workbench/performance_service.py`, `workbench/api.py`,
  `workbench/runtime.py`, `workbench/__init__.py`, `src/netverify/ui/workbench_window.py`,
  `tests/test_workbench_performance.py` 및 직접 관련 검증 자료.
- 결정 사항: GUI는 실제 부하 실행으로 오해할 만한 simulated PASS를 제공하지 않는다. 사용자가 제공한
  독립 측정 plan·observation을 canonical profile로 재구성하고 counter profile hash, manifest hash,
  phase coverage, topology host, counter unit/chain, 목표·손실·자원 기준을 기존 oracle로 판정한다.
- 실제 기능 검증: 인증 API와 실제 Qt 페이지에서 프로필 17개를 불러오고 FLOW-DATAGRAM sustained와
  burst 증거를 판정했다. PASS, 안정 목표 미달 UNSUPPORTED, required counter unknown INCONCLUSIVE가
  서로 다른 verdict와 원인으로 유지됐다.
- 검증 명령: `.venv\Scripts\python.exe -m unittest tests.test_workbench_performance
  tests.test_performance_benchmark tests.test_workbench_runtime` 26개, 대상 `py_compile`,
  `.venv\Scripts\python.exe .codex-tmp\capture_performance_gui.py`, 디자인 compliance와
  `git diff --check` 통과.
- UI 검증: PASS 1280/768/390과 UNSUPPORTED 1280 실제 Qt 화면을
  `docs/verification/screenshots/2026-08-10/performance-evidence-gui/`와
  `.superloopy/evidence/frontend/2026-08-10-performance-evidence-gui/`에 저장했다.
- 남은 작업: 실제 benchmark execution adapter와 실험실 장비 실행은 이번 판정 GUI와 구분한다.
  capability 대 Workbench action 감사를 계속해 다음 미노출 사용자 기능을 선정한다. 전체 suite와
  장시간 성능 matrix는 마지막 Ultra에서 수행하며 현재 변경은 아직 커밋하지 않았다.

## 2026-08-11 빠른 대상 추가 사용성 개선

- 작업 브랜치: `feature/bootstrap-netconf-write`
- 현재 상태: CLI, SNMP, NETCONF 작업 화면에서 장비 관리 페이지로 이동하지 않고 바로 IP 또는 DNS
  주소와 연결정보를 입력할 수 있다. 프로젝트가 하나도 없으면 `로컬 테스트` 프로젝트를 자동으로
  생성하고, 장비와 Endpoint 저장 후 새 대상을 현재 프로토콜 화면에서 자동 선택한다.
- 포함 범위: NETCONF over SSH, SSH CLI, Telnet CLI, SNMP v1/v2c/v3 빠른 등록, 기존 프로젝트 선택,
  장비 이름 자동 생성, 기존 host key와 루프백 SNMP 안전 경계 유지.
- 보존한 동작: 기존 프로젝트 생성, Inventory import, 고급 장비 등록 화면과 API/저장 모델은 변경하지
  않았다. 새 의존성도 추가하지 않았다.
- 변경 파일: `src/netverify/ui/workbench_window.py`, `tests/test_workbench_quick_target.py`,
  `docs/PROJECT_STATE.md` 및 직접 관련 UI 검증 자료.
- 기능 검증: 프로젝트가 없는 실제 Workbench runtime에서 NETCONF 빠른 등록을 실행해 프로젝트 1개,
  장비 1개, Endpoint 1개가 생성되고 NETCONF 대상 combo에 자동 선택되는 것을 확인했다. 프로토콜
  전환 시 SNMP 루프백/Community와 Telnet 주소/인증 필드 및 기본 포트가 올바르게 전환되는 것도
  확인했다.
- 검증 명령: `.venv\Scripts\python.exe -m unittest tests.test_workbench_gui_coverage
  tests.test_workbench_quick_target` 5개, 대상 `py_compile`, 디자인 토큰 compliance와 390/768/1280
  실제 Qt 캡처를 수행했다.
- UI 검증: 작업 화면과 빠른 등록 dialog를
  `docs/verification/screenshots/2026-08-11/quick-target/`에 저장했고, 판정 기록은
  `.superloopy/evidence/frontend/2026-08-11-quick-target/VISUAL_QA.md`에 있다.
- 남은 검증: 전체 suite, 실제 원격 장비 연결, 고대비/DPI/NVDA 조합은 사용자가 요청한 마지막 Ultra
  검증으로 유지한다. 현재 변경은 아직 커밋하지 않았다.

## 2026-08-18 SSH 최초 서버 키 확인 흐름

- 작업 브랜치: `feature/bootstrap-netconf-write`
- 요청: 빠른 대상 추가에서 사용자가 SSH host key 지문을 직접 입력하지 않고, 최초 연결 때 서버가
  제시한 지문을 확인한 뒤 저장하도록 변경한다.
- 포함 범위: SSH CLI 및 NETCONF 빠른 등록, 인증 전 host-key 관찰, 주소·포트·키 종류·SHA-256
  지문 확인 모달, 승인 후 pinned 지문 저장, 거부 시 생성 작업 없음.
- 제외 범위: 고급 장비 등록 화면의 수동 pin 입력, 기존 SSH 실행 정책, Endpoint 저장 모델,
  새 의존성, 실제 장비의 키 교체 승인 절차.
- 보안 결정: `observe_cli_host_key`를 재사용해 password/public-key/kbd-interactive 인증을 모두 끈
  상태에서 서버 키만 관찰한다. 사용자가 확인한 뒤에도 저장 형식은 기존 `pinned-sha256`을 유지하므로
  다음 접속에서 키가 다르면 기존 로직이 fail-closed로 차단한다.
- 변경 파일: `src/netverify/ui/workbench_window.py`, `src/netverify/workbench/api.py`,
  `src/netverify/workbench/cli_service.py`, `tests/test_workbench_quick_target.py`, 본 문서와 UI 검증 자료.
- 자동 검증:
  - `.venv\Scripts\python.exe -m unittest tests.test_workbench_quick_target -v`: 4개 통과.
  - `.venv\Scripts\python.exe -m unittest tests.test_cli_ssh_trust tests.test_cli_ssh_session
    tests.test_cli_ssh_hardening tests.test_workbench_runtime -v`: 22개 통과.
  - 수정 파일 4개의 `py_compile`: 통과.
  - Ruff 0.12.7 검사에서 이번 추가 코드의 줄 길이 3건을 수정했다. 동일한 미커밋 Workbench
    파일에 기존 줄 길이·lambda·포맷 문제 34건이 남아 있으며, 관련 없는 일괄 포맷은 적용하지 않았다.
- 기능 검증: 승인 시 NETCONF와 SSH 대상이 정상 생성·선택되고, 거부 시 프로젝트와 CLI 대상이 하나도
  생성되지 않는 것을 실제 Workbench Local API 경로로 확인했다. 기존 SSH loopback, pre-auth key
  rejection, weak algorithm, CLI/Telnet/SNMP Workbench 회귀도 통과했다.
- UI 검증: Windows 네이티브 Qt 렌더러의 390/768/1280 빠른 등록 화면과 서버 신뢰 확인 모달을
  `docs/verification/screenshots/2026-08-18/ssh-host-key-confirmation/`에 저장했다. 한글, 지문,
  비밀번호 마스킹, 기본 취소 버튼과 가로 잘림이 없음을 확인했다. 판정은
  `.superloopy/evidence/frontend/2026-08-18-ssh-host-key-confirmation/VISUAL_QA.md`에 기록했다.
- 남은 리스크: 실제 사용 장비와의 상호운용은 수행하지 않았다. 최초 지문 자체의 진위를 보장하려면
  운영자는 장비 콘솔 또는 별도 관리 채널의 지문과 확인 모달 값을 비교해야 한다.
- 다음 세션 인계: 빠른 대상 추가만 승인형 최초 신뢰 흐름을 사용한다. 고급 등록 화면은 기존 수동 pin을
  유지한다. host/port/protocol 변경 시 승인 cache를 반드시 폐기하며, 키 관찰 전에 인증정보를
  전달하는 경로를 만들지 않는다.

## 2026-08-25 모든 SSH 기반 등록의 최초 서버 키 저장

- 작업 브랜치: `feature/bootstrap-netconf-write`
- 현재 상태: 빠른 대상 추가뿐 아니라 `장비` 화면의 고급 NETCONF 및 SSH CLI 등록도 최초 저장 시
  인증정보를 보내기 전에 서버 키를 관찰하고, 사용자가 승인한 SHA-256 지문을 Endpoint의
  `pinned-sha256` 정책으로 저장한다.
- UI 변경: 고급 NETCONF와 SSH CLI 등록의 수동 host-key 입력란을 제거했다. 보안 안내는 저장 시
  키 확인, 승인 후 고정 검증, 이후 키 변경 시 접속 차단 흐름을 설명한다. Telnet과 SNMP 흐름은
  변경하지 않았다.
- 안전 경계: 대상 host·port·protocol이 바뀌면 승인 cache를 즉시 폐기한다. 키 확인 중 대상이
  변경되면 저장을 중단한다. 사용자가 키를 거부하면 credential, device, endpoint를 만들지 않는다.
- 변경 파일: `src/netverify/ui/workbench_window.py`, `tests/test_workbench_quick_target.py`, `README.md`,
  `docs/PROJECT_STATE.md` 및 직접 관련 UI 검증 자료.
- 집중 검증: 고급 NETCONF와 SSH 승인 시 각각 관찰한 지문이 저장되고 대상 목록에 나타나는지,
  SSH 거부 시 대상이 생성되지 않는지, 기존 빠른 등록 승인·거부와 SNMP/Telnet 전환이 보존되는지
  실제 Workbench Local API 경로로 확인했다.
- 자동 검증:
  - `.venv\\Scripts\\python.exe -m unittest tests.test_workbench_quick_target
    tests.test_cli_ssh_trust tests.test_cli_ssh_session tests.test_cli_ssh_hardening
    tests.test_workbench_runtime tests.test_workbench_gui_coverage`: 30개 통과(97.676초).
  - 관련 UI, 테스트, API, SSH 서비스 모듈 `py_compile`: 통과.
  - 기존 `DESIGN.md` 기준 디자인 compliance와 문서 공백 검사: 통과.
- UI 검증: 고급 NETCONF/SSH 등록 화면을 390/768/1280 폭으로 캡처해
  `docs/verification/screenshots/2026-08-25/ssh-first-contact/`에 저장했다. 판정 기록은
  `.superloopy/evidence/frontend/2026-08-25-ssh-first-contact/VISUAL_QA.md`에 있다.
- 남은 검증: 실제 장비 지문은 장비 콘솔이나 별도 관리 채널과 사용자가 비교해야 한다. 전체 suite와
  실장비 상호운용은 마지막 Ultra 검증 범위로 유지한다. 현재 변경은 아직 커밋하지 않았다.

## 2026-08-25 프로토콜 간 장비 재사용

- 작업 브랜치: `feature/bootstrap-netconf-write`
- 현재 상태: 한 프로토콜 화면에서 등록하거나 확인한 장비를 NETCONF, CLI, SNMP 대상 선택기에서
  공통 장비로 볼 수 있다. 해당 프로토콜 Endpoint가 없으면 `연결 설정 필요`로 표시된다.
- 등록 흐름: `빠른 대상 추가`는 선택한 기존 장비의 이름, 관리 주소, 제조사와 제품을 재사용하고 새
  장비를 만들지 않는다. 사용자는 프로토콜별 포트, 전송 방식과 자격증명만 추가한다.
- SNMP 경계: 실제 관리 주소의 SNMP GET/WALK는 허용한다. SET, 로컬 Agent, MIB import 및
  Trap/Inform 로컬 Lab 기능은 루프백 Endpoint에서만 허용하는 기존 쓰기 안전 경계를 유지한다.
- 캐시 일관성: 빠른 등록, 고급 등록, Inventory import 및 새로 고침 뒤 프로젝트 장비 목록을 다시
  불러와 다른 프로토콜 화면에 즉시 반영한다.
- 집중 검증: `.venv\Scripts\python.exe -m unittest tests.test_workbench_quick_target` 6개 통과,
  관련 파일 `py_compile`, 디자인 compliance와 공백 검사 통과.
- UI 검증: Windows 네이티브 Qt 390/768/1280 캡처와 재사용 dialog를
  `docs/verification/screenshots/2026-08-25/shared-device-reuse/`에 저장했다. 판정은
  `.superloopy/evidence/frontend/2026-08-25-shared-device-reuse/VISUAL_QA.md`에 기록했다.
- 남은 검증: 전체 suite와 실제 장비 SNMP/NETCONF/CLI 상호운용은 마지막 Ultra 검증 범위로
  유지한다. 현재 변경은 아직 커밋하지 않았다.

## 2026-08-28 Nokia NETCONF 실장비 읽기 및 실행 상태

- 진단 결과: 초기 subsystem 거부를 장비에서 해소한 뒤 capability 103개를 정상 수신했다. 이후
  실패 원인은 프로그램의 4MB 수신 제한과 빈 필터 전체 GET의 15초 timeout이었다.
- 처리 범위: Workbench NETCONF 수신 상한을 32MB로 확장하되 chunk, buffer, node와 text 상한은
  별도로 유지했다. `get-config`의 keyword-only datastore 호출 오류도 함께 수정했다.
- 기본 읽기: 빈 필터 대신 표준 `ietf-netconf-monitoring` sessions subtree 필터를 실제 값으로
  제공한다. Nokia 7750 SR-12e에서 `PASSED`, 약 332ms로 확인했다.
- 장비별 결과: Nokia 네이티브 `nokia-state` system 필터는 약 1.29초에 성공했다. 기존
  `ietf-interfaces` 필터는 장비가 capability를 광고했음에도 `unknown-namespace`로 거부했다.
- 실행 상태 UI: 읽기 시작 즉시 이전 결과를 지우고 실행 중, 시작 시각과 대상을 표시한다. 완료 후
  성공 또는 실패, 완료 시각과 소요 시간을 결과 상단에 표시한다.
- 검증: 관련 codec, read builder와 Workbench 빠른 대상 테스트 38개, `py_compile`, 디자인
  compliance 및 공백 검사를 통과했다.
- UI 검증: 390/768/1280 Windows 네이티브 Qt 캡처를
  `docs/verification/screenshots/2026-08-28/netconf-run-state/`에 저장했다. 판정은
  `.superloopy/evidence/frontend/2026-08-28-netconf-run-state/VISUAL_QA.md`에 기록했다.
- 남은 검증: 전체 suite는 사용자가 요청한 마지막 Ultra 검증 범위로 유지한다. 현재 변경은 아직
  커밋하지 않았다.

## 2026-08-31 실장비 프로토콜 워크벤치 통합 개선

- 공통 장비: CLI에서 등록한 장비를 SNMP, NETCONF, SFTP 등 다른 화면에서
  재사용하며, 프로토콜 Endpoint가 없으면 연결 설정 필요를 표시한다. 프로젝트별 등록
  장비를 GUI에서 선택 삭제하는 경로도 추가했다.
- SSH 신뢰: CLI, NETCONF, SFTP의 최초 접속에서 인증정보 전송 전 서버 키를 관찰하고
  사용자가 승인한 SHA-256 지문을 저장한다. 이후 키 변경은 차단하며 SFTP와 CLI가 같은
  host-key identity를 사용하도록 정렬했다.
- NETCONF: Nokia SR OS 실장비에서 capability, get/get-config, XML 구조 보기와
  candidate edit-config/validate/commit을 확인했다. candidate lock 없이 다른 Global 사용자와 공유하는
  Nokia Global 쓰기 모드, confirmed-commit 보호, 장비 반영 후 후속 응답 판정과 실행 상태
  표시를 개선했다.
- SNMP/Syslog: Nokia v2c GET 실장비 성공을 확인했고 VarBind를 사람이 읽기 쉬운 표와
  예제 OID로 표시한다. Syslog 수신/생성은 loopback 제한을 풀고 실제 Lab NIC와 장비를
  사용할 수 있다.
- 파일 전송: SFTP와 FTP/명시적 FTPS에 Windows 탐색기 형식의 원격 디렉터리 목록,
  뒤로/위로/홈/경로 이동, 업로드·다운로드, 폴더 생성과 Windows 파일 drag-and-drop을
  추가했다. 장비 FTP LIST 형식 차이와 다운로드 파일명 파싱을 보정했고 FTP/FTPS/TFTP
  외부 Lab 주소를 허용했다.
- Flow/IPFIX: NetFlow v5/v9·IPFIX collector를 실제 NIC의 명시 주소 또는 0.0.0.0에
  bind하고 표준 포트 2055/4739를 사용할 수 있다. 수집 화면은 1초 자동 갱신,
  수신 관측 삭제, 조절 가능한 결과 패널, Wireshark 형식의 패킷 트리·hex/ASCII·JSON과
  SRC/DST MAC·IP·port·protocol 요약을 제공한다.
- NTP: Windows W32Time과 UDP/123 점유 상태를 읽기 전용으로 사전 점검하고, 정확한
  VPN/Lab NIC 수신 주소와 허용 장비 CIDR에 NTPv4 virtual-clock responder를 실행한다.
  Nokia 장비 `172.100.101.172`와 PC `172.20.4.138:123` 간 48-byte 요청/응답을 Wireshark와
  장비, 서버 요청 기록에서 확인했다. 통계·ledger는 1초 자동 갱신하고 `도움말 →
  NTP 처음 사용자 매뉴얼`에 W32Time, 방화벽, 수신 주소/CIDR 절차를 정리했다.
- 기타 외부 Lab 서비스: RADIUS, TACACS+, SNMP agent/notification, TFTP, Syslog generator의
  loopback-only 경로를 명시적 Lab 동의와 bind/client 범위를 사용하는 실장비 테스 경로로
  확장했다.
- 검증: 각 기능 구현 중 관련 `compileall`, `git diff --check`와 NETCONF/SNMP/파일
  전송/Flow/NTP 집중 테스를 수행했다. 실장비에서 NETCONF 읽기·쓰기, SNMP GET,
  SFTP, NetFlow v9, NTP 요청/응답을 사용자가 확인했다. 전체 suite·장시간·Ultra 검증은
  사용자 요청대로 마지막 통합 검증 범위로 남겨 두었다.
- Git: 본 스냅샷은 `feature/bootstrap-netconf-write` 브랜치에 커밋한다. 현재 로컬
  저장소에 remote URL이 설정되어 있지 않아 push는 remote 추가 후 수행해야 한다.
