# Feature Progress

## 2026-08-10 전체 로컬 사용자 기능 GUI 통합 감사

- 사용자 조작이 필요한 로컬 기능을 19개 Workbench 화면으로 분류하고 runtime service, 인증 Local API, 실제 action control 연결을 대조했다.
- Project/Inventory, protocol 작업군, NMS, NETCONF, Scenario/Run/Evidence, Analytics/Retention/Backup/Portability, Windows preflight, Performance, CurrentUser DPAPI Vault까지 GUI 실행 경로가 모두 존재한다.
- Worker isolation·supervision, typed redaction, evidence encryption은 내부 실행 경계다. Service/MSI, NETCONF regular/writable-running, NMS topology, Nokia vendor aggregation 등 POST-V1 또는 미승인 capability는 기존 안전 정책대로 비노출을 유지한다.
- GUI 커버리지 계약 1개와 직접 관련 Workbench 묶음 34개, 대상 `py_compile`, 디자인 compliance, `git diff --check`가 통과했다. 상세 매트릭스는 `docs/GUI_INTEGRATION_AUDIT.md`에 있다.
- 전체 저장소 suite와 장시간·실장비·접근성 matrix는 최종 Ultra 검증 범위이며 현재 변경은 아직 커밋하지 않았다.

> 기준일: 2026-08-06
> 브랜치: `feature/bootstrap-netconf-write`
> 최초 기준 커밋: `4701556`

## 1. 진행률 산정 기준

기획서의 전체 범위는 capability 95개와 FR/AC/capability 실행 edge 270개다.

- **Acceptance 증거 진행률**은 실제 executable case가 연결된 edge 수로 계산한다.
- **Capability 완료**는 해당 capability의 필수 FR/AC, 수직 slice, 필수 외부 상호운용과 승인까지 모두 충족한 경우에만 인정한다.
- **구현 구성요소 완료**는 코드와 로컬 테스트가 끝났다는 뜻이며 capability 출시 완료와 다르다.
- 테스트 개수나 작성한 코드 줄 수는 진행률 분모로 사용하지 않는다.

## 2. 전체 진행도

| 지표 | 현재 | 진행률 | 판정 |
|---|---:|---:|---|
| Acceptance executable edge | 99 / 270 | **36.7%** | 기존 98개 + closed backup 1개 edge |
| Release-ready capability | 0 / 95 | **0.0%** | 외부 상호운용·전체 수직 slice 미완료 |
| NETCONF read 필수 FR의 로컬 executable 근거 | 6 / 6 | **100.0%** | 외부 상호운용·O-02 승인 전이라 capability는 부분 완료 |
| NETCONF RFC 5277 notification 필수 edge의 로컬 executable 근거 | 1 / 1 | **100.0%** | 실제 장비/독립 oracle 상호운용 전이라 capability는 부분 완료 |
| NETCONF candidate write 필수 edge의 로컬 executable 근거 | 6 / 6 | **100.0%** | 실제 DUT/process-kill rollback·O-02 승인 전이라 capability는 부분 완료 |

`36.7%`는 일정이나 개발 공수 추정치가 아니라, 보수적인 release acceptance 증거
커버리지다. 현재 단계는 M0/E1 bootstrap과 NETCONF 기반 구현이다.

## 3. 완료된 구현 구성요소

다음 항목은 로컬 코드·테스트 기준으로 완료되었다.

| 구현 구성요소 | 상태 | 근거 | Capability 완료 여부 |
|---|---|---|---|
| Git 저장소·작업 브랜치·재현 가능한 dependency lock | 완료 | 최초 커밋 `4701556`, `uv.lock` | 해당 없음 |
| Run/Step/Safety 도메인 어휘 | 완료 | `src/netverify/domain/`, 단위 테스트 | Core/Scenario 실행 기능은 아래 capability별 로컬 구현 완료, 출시 수직 검증 대기 |
| FR/Capability/AC 추적성 원장·build capability manifest·drift/release gate | 로컬 edge 완료 | 257 FR·95 capability·59 AC exact set, 95개 action-profile 독립 verdict, code/test/doc evidence profile, 미구현 UI 비노출과 role/target/result-key/verifies/hash mutation gate | `CAP.CORE.TRACEABILITY` FR-TRC-001·AC-TRC-001 로컬 edge 1/1 완료; 전체 제품 release gate는 남은 edge와 V1 MUST capability를 계속 차단 |
| NETCONF O-02 문서·errata·oracle source pin·support 전파 검증기 | 로컬 edge 완료 | required field 제거·approval chain 변이 차단, exact approval hash, 미승인 O-02 연결 capability의 build manifest `unsupported` 강제 | `CAP.CORE.PROTOCOL.BASELINE` FR-TRC-002·AC-TRC-002 로컬 edge 1/1 완료; NETCONF owner/interop 승인은 pending |
| Typed secret redaction | 로컬 edge 완료 | `SecretValue` 안전 표현·pickle 차단·best-effort clear, dataclass/collection 재귀 redaction, deterministic structured log·JSON/export 경계, cycle/key-collision/unsupported-value fail-closed와 canary mutation | `CAP.SECURITY.REDACTION.TYPED` FR-SEC-001·AC-SEC-001 로컬 edge 1/1 완료; vault·DB/Parquet·clipboard·diagnostic 전체 E2E는 별 capability |
| AES-256-GCM secret artifact envelope | 완료 | AAD와 nonce/tag/ciphertext hash, 독립 envelope 검증 | 전체 Engine/worker surface E2E는 미완료 |
| DPAPI CurrentUser data-key wrapping primitive | 완료 | `src/netverify/security/dpapi.py` | 다른 사용자 거부 fixture/vault는 미완료 |
| Secret evidence protection | 로컬 edge 완료 | append-only durable nonce/artifact/commit/audit ledger, DPAPI CurrentUser project key vault, scope·purpose·expiry-bound decrypt/view/export, restart·tamper·audit-failure canary tests | `CAP.SECURITY.EVIDENCE.PROTECTION` FR-SEC-005~007 로컬 edge 3/3 완료; 다른 사용자와 DB·Parquet·clipboard·diagnostic/crash 전체 E2E는 별도 출시 검증 |
| Interactive credential vault | 로컬 edge 완료 | effective Windows SID-bound DPAPI CurrentUser, append-only create/CAS rotate/tombstone, purpose/audit gate, password/private-key/community/token, NETCONF reference resolver와 disk canary 0건 | `CAP.SECURITY.VAULT.INTERACTIVE` FR-SEC-002 로컬 edge 1/1 완료; credential-backed 두 번째 local account case는 환경변수 fixture가 없어 출시 검증에 유보 |
| Worker process/Job isolation | 로컬 edge 완료 | suspended launch 후 Job 원자 할당, CPU hard cap·job committed-memory·active-process·kill-on-close·no-breakaway, bounded request/result file exchange, strict typed result, deadline process-tree kill | `CAP.WORKER.PROCESS.ISOLATION` FR-ISO-001·002·004·005 로컬 edge 4/4 완료; Supervisor edge도 별도 완료 |
| Worker health supervision | 로컬 edge 완료 | Job-member heartbeat identity/sequence, queue/open-event 상태, OS private-memory·handle count/증가율, DEGRADED·drop·INCOMPLETE event, bounded generation restart와 failing-Job 전용 종료 | `CAP.WORKER.SUPERVISION` FR-ISO-003 로컬 edge 1/1 완료; mixed-load p95·malformed flood scale은 출시 검증 |
| Worker privilege boundary | POST-V1 로컬 기능 구현 완료·V1 비노출 | per-worker unique restricted SID, low-integrity restricted token, capability 0 AppContainer, exact request/response/socket inherited-handle allowlist, protected object DACL 실제 접근 전후 재검증, 직접 filesystem/network 거부, brokered socket 통과, Job의 security-boundary 오표현 차단 | `CAP.WORKER.PRIVILEGE.BOUNDARY` FR-ISO-006 로컬 경계 완료; 실제 설치 runtime/API pipe·vault·workspace·helper 전체 DACL과 mixed-load AC-ISO-001 profile/hash/traceability는 마지막 Ultra 출시 검증 범위이며 V1에는 계속 비노출 |
| NETCONF candidate confirmed-commit write preflight | 완료 | `src/netverify/netconf/write_policy.py` | executor와 연결 완료, 외부 승인은 pending |
| NETCONF candidate confirmed-commit write executor | 완료 | exact fixture·live capability·target 재검증, lock/edit/validate/confirmed/post-check/confirm/unlock, 실패·cancel cleanup, 응답 대기 중 취소의 outcome-unknown/session 종료, timeout rollback 로컬 테스트 16개 + 고정 profile | scripted peer 로컬 근거만 완료; 실제 DUT/process-kill/독립 oracle interop는 pending |
| NETCONF 골든 wire/state/fault fixture 12종 | 완료 | `tests/fixtures/netconf/` | 독립 runtime 상호운용은 pending |
| NETCONF base:1.0/1.1 incremental codec | 완료 | `src/netverify/netconf/codec.py`, executable case 2개 | `CAP.NETCONF.CLIENT.READ` 부분 완료 |
| NETCONF read-only session/RPC correlation worker | 완료 | `src/netverify/netconf/session.py`, executable case 1개 | 실제 장비/독립 oracle interop가 없어 부분 완료 |
| AsyncSSH NETCONF transport adapter | 완료 | adapter unit 18개 + 실제 localhost TCP loopback 6개, 고정 profile | 실제 장비/독립 oracle interop가 없어 부분 완료 |
| NETCONF read request builder | 완료 | get/get-config/close-session, subtree/XPath, datastore/capability gate 테스트 15개 + 고정 profile | 외부 interop가 없어 부분 완료 |
| RFC 8525 YANG Library inventory | 완료 | module/revision/feature/deviation/schema/datastore/content-id, 의미 hash, exact raw/unknown XML, RFC key/일관성/순환 참조 테스트 15개 + 고정 profile | 로컬 필수 FR은 완료했지만 외부 interop가 없어 부분 완료 |
| RFC 8525 YANG Library 사용자 GUI 수직 slice | 로컬 사용 흐름 완료 | 실제 NETCONF target 조회, module-set/module/revision/conformance/feature/deviation 필터·표·상세, schema/datastore/unknown XML 메타데이터, content-id/inventory hash, 보호된 raw RPC 증적 | 실제 장비·독립 oracle 상호운용 전이므로 NETCONF capability release-ready 승격 없음 |
| RFC 5277 notification subscriber | 완료 | stream discovery·per-stream replay gate, capability-bound create-subscription, subtree/XPath filter, interleave·completion lifecycle, exact raw XML/hash 처리 테스트 24개 + 고정 profile | 로컬 필수 FR은 완료했지만 실제 장비/독립 oracle interop는 pending |
| NETCONF RFC 5277 사용자 GUI 수직 slice | 로컬 사용 흐름 완료 | 실제 SSH target 기반 stream discovery, 장기 session 구독, none/subtree/XPath·replay 입력, lifecycle/알림 표, exact XML 건별 AES-256-GCM 증적, mock 장비 수직 테스트 | 실제 장비·독립 oracle·장시간/재연결 matrix 전이므로 NETCONF capability release-ready 승격 없음 |
| SQLite Repository/BulkObservationStore E1 경계 | 완료 | schema v9 project/device/endpoint 메타데이터, UUIDv7, canonical JSON, 원자적 관측 batch, 영속 API command/audit/event, Scenario recovery/event-match journal, artifact/index와 counter profile/sample, inventory import·session·listener·Run approval 상태, 재개·페이지 조회 + 고정 profile | `CAP.STORE.REPOSITORY.ABSTRACTION`의 FR-DAT-001과 별도 segment/query/retention/backup/portability capability 로컬 구현 완료; 출시 수직 검증 대기 |
| Segmented ingest Parquet writer | 로컬 capability 구현 완료 | canonical bulk v2, bounded memory/spill queue, SQLite WAL metadata journal, PyArrow 25.0.0 ZSTD Parquet, footer/schema/statistics/readback/hash/atomic rename, catalog-bound DuckDB 1.5.5 parity, partial/orphan/missing/corrupt recovery와 다섯 commit 경계 실제 Windows Job kill | `CAP.STORE.INGEST.SEGMENT` FR-DAT-002/003/005/006/007/008/009/014·AC-DAT-001 executable edge 8/8 완료; performance/soak·retention·독립 external Parquet reader는 별도 검증/capability |
| DuckDB read-only analytics query | 로컬 capability 구현 완료 | typed finite filter, SQLite COMMITTED metadata Arrow snapshot↔복수 Parquet filename join, actual `read_only=True` connection, exact artifact/file/hash/footer/canonical row-set provenance, retention segment lease, project/run/protocol/device/schema/time/keyset filter, scan/result/filter/memory hard limit와 query/snapshot evidence | `CAP.STORE.QUERY.DUCKDB` FR-DAT-004·AC-DAT-001 executable edge 1/1 완료; UI query builder·aggregate plan·performance는 별도 capability/출시 검증 |
| Windows local workspace gate | 로컬 capability 구현 완료 | 실제 Win32 volume/drive/filesystem/ancestor attribute/Known Folder/OneDrive root 판정, local fixed NTFS/ReFS allowlist, 생성 전 검사·생성 후 재검사와 SQLite catalog/writer 선행 gate | `CAP.STORE.WORKSPACE.LOCAL` FR-DAT-011/012·AC-DAT-002 executable edge 2/2 완료; 닫힌 network-share backup은 별도 `CAP.STORE.BACKUP.CLOSED` |
| Recoverable retention sweep | 로컬 capability 구현 완료 | age/byte quota, LOCKED·OPEN·LEGAL_HOLD와 segment/artifact reference 보호, shared writer lock, DuckDB query lease drain, candidate→tombstone→delete→hash-chain audit journal, 다섯 경계 실제 Windows Job kill 재개 | `CAP.STORE.RETENTION.SWEEP` FR-DAT-010·AC-DAT-001 executable edge 1/1 완료; 실제 운영 장기 보존·대용량 soak는 출시 검증 |
| Closed network-share backup copy | 로컬 capability 구현 완료 | Engine shutdown assertion, shared writer closure, 전체 SQLite checkpoint/backup snapshot/quick-check, COMMITTED segment hash, deterministic manifest ZIP, Win32 remote-only target, partial→hash→rename, 동일 snapshot 무복사와 다섯 경계 Job kill 재개 | `CAP.STORE.BACKUP.CLOSED` FR-DAT-013·AC-DAT-002 executable edge 1/1 완료; 물리 외부 SMB share 상호운용은 출시 환경 검증 |
| Secret-bearing artifact storage | 로컬 기능 구현 완료·추적성 연결 유보 | 동일 UUIDv7 AES-256-GCM 보호, content-addressed ciphertext atomic publish, SQLite에는 고정 `<redacted>` projection과 ciphertext hash만 저장, grant 목적·기간 기반 감사 복호화 | `CAP.STORE.ARTIFACT.SECRET` FR-DAT-015 수직 기능과 평문 canary 0건 최소 테스트 완료; profile·traceability edge와 전체 회귀는 마지막 Ultra 검증에서 연결 |
| Workspace import/export portability | 로컬 기능 구현 완료·추적성 연결 유보 | 일관 SQLite snapshot과 일반 파일의 결정적 ZIP/manifest, bounded path·file·byte/hash/CRC/schema/SQLite quick-check, destination identity 충돌·비정상 content mutation-free dry-run, clean import | `CAP.STORE.PORTABILITY.IMPORTEXPORT` FR-DAT-016의 ID·artifact hash 보존과 incompatible schema·변조·duplicate ID 거부 최소 테스트 완료; profile·traceability는 마지막 Ultra 검증에서 연결 |
| Windows endpoint/firewall preflight | 로컬 기능 구현 완료·추적성 연결 유보 | PowerShell→netstat fallback owner PID/service, IPv4/IPv6 TCP/UDP excluded/dynamic range, planned wildcard/dual-stack conflict, exact lab NIC/route/category, firewall profile/GPO/rule scope, exclusive bound socket lease, independent LOCAL/FIREWALL/REMOTE readiness | `CAP.WIN.PREFLIGHT` FR-WIN-001~006의 W32Time/other PID·excluded port·IPv6 wildcard·Public/GPO 최소 시나리오 완료; elevated firewall actual profile과 profile·traceability는 마지막 Ultra 검증에서 연결 |
| CLI SSH session | 로컬 기능 구현 완료·추적성 연결 유보 | password/public-key/keyboard-interactive 및 shell/exec 독립 flag, exact selected auth, PTY/banner/echo/prompt/privilege/paging/encoding profile, bounded command/output, 방향·timestamp raw ANSI와 normalized transcript, typed secret input event 0 | `CAP.CLI.SSH.SESSION` FR-CLI-001/004/005의 localhost password shell·paging·privilege·exec 최소 시나리오 완료; 두 번째 fixture·public-key/keyboard-interactive 실제 상호운용과 profile·traceability는 마지막 Ultra 검증에서 연결 |
| CLI SSH host trust | 로컬 기능 구현 완료·추적성 연결 유보 | exact SHA256 pin, bounded OpenSSH known-hosts, exact-principal host CA와 AsyncSSH certificate validity, revoked key, credential-free host-key observation과 endpoint/host/port/key/approver/expiry 결합 TOFU receipt | `CAP.CLI.SSH.TRUST` FR-CLI-002의 same-port key 교체·untrusted CA pre-auth hard fail 최소 시나리오 완료; 전체 matrix와 profile·traceability는 마지막 Ultra 검증에서 연결 |
| CLI SSH hardening | 로컬 기능 구현 완료·추적성 연결 유보 | version/hash exact KEX/host-key/cipher/MAC allowlist, SHA1/CBC/legacy family 선거부와 no fallback, bounded prompt pattern/input/work/time, idle read·overall prompt·channel EOF 독립 판정 | `CAP.CLI.SSH.HARDENING` FR-CLI-003/006의 weak-KEX auth 0과 세 interaction failure 최소 시나리오 완료; 전체 matrix와 profile·traceability는 마지막 Ultra 검증에서 연결 |
| CLI SSH one-hop jump | 로컬 기능 구현 완료·추적성 연결 유보 | content-hash approval에 exact jump/target endpoint·host·port·approver·expiry 고정, jump→target direct-tcpip only, 두 endpoint auth/trust/algorithm 별도 검증, fallback/2-hop 금지, session/jump 독립 result key와 provenance | `CAP.CLI.SSH.JUMP` FR-CLI-007의 localhost one-hop exec·wrong target identity·jump outage 최소 시나리오 완료; 전체 matrix와 profile·traceability는 마지막 Ultra 검증에서 연결 |
| CLI Telnet client | 로컬 기능 구현 완료·추적성 연결 유보 | Ed25519-signed LEGACY_PROTOCOL/endpoint/port/CIDR/secret policy/lease gate와 explicit opt-in, incremental split IAC/subnegotiation·escaped FF·NVT CR rules, ECHO/SGA/TTYPE/NAWS, async banner/allowlisted encoding, password event 0·echo redaction, bounded reconnect | `CAP.CLI.TELNET.CLIENT` FR-CLI-008~011 localhost 최소 시나리오 완료; 전체 matrix와 profile·traceability는 마지막 Ultra 검증에서 연결 |
| SSH/Telnet 사용자 GUI 수직 slice | 로컬 사용 흐름 완료 | 프로젝트·장비·CLI endpoint 등록, DPAPI CLI 비밀번호, SSH shell/exec 및 Telnet Lab opt-in, 정규화 출력, 통합 실행 기록, AES-256-GCM 보호 증적 조회 | 실제 장비 상호운용·전체 acceptance 연결 전이므로 CLI capability release-ready 승격 없음 |
| SNMP v1/v2c 사용자 GUI 수직 slice | 로컬 사용 흐름 완료 | 127.0.0.1 Lab endpoint와 DPAPI community 등록, GET/GETNEXT/GETBULK/WALK, plan-hash 사전 승인·1회 SET·readback·exact rollback, 통합 실행 기록과 AES-256-GCM 보호 증적 조회 | 실제 장비·독립 oracle·v3 사용자 흐름과 전체 acceptance 연결 전이므로 SNMP capability release-ready 승격 없음 |
| SNMP Trap/Inform 사용자 GUI 수직 slice | 로컬 사용 흐름 완료 | 기존 DPAPI community 대상에서 서명된 receiver/originator Lab 정책을 생성하고, 시간 제한 루프백 UDP 수신기 시작·조회·중지, v1/v2c Trap과 v2c Inform 송신·ACK/RTT·중복/오류 관측 표, 통합 실행 기록과 AES-256-GCM 보호 증적 조회 | v3 GUI·외부 manager/agent·독립 oracle·NMS alarm source adapter와 전체 acceptance 전이므로 notification capability release-ready 승격 없음 |
| Syslog 사용자 GUI 수직 slice | 로컬 사용 흐름 완료 | 프로젝트별 루프백 UDP/TCP/TLS 수신기 lifecycle, RFC 3164/5424 이벤트 표·원문/정규화 상세, bounded deterministic 생성·선택 이벤트 semantic replay, 통합 실행 기록과 AES-256-GCM 보호 증적 조회 | exact-wire replay 승인 UI·외부 sender/PKI·성능/soak·전체 acceptance 전이므로 Syslog capability release-ready 승격 없음 |
| FTP/명시적 FTPS/TFTP 사용자 GUI 수직 slice | 로컬 사용 흐름 완료 | DPAPI 파일 전송 비밀번호, FTP 목록·다운로드·REST 이어받기·검증 업로드·rename/delete, 명시적 FTPS AUTH TLS·PROT P와 TLS 증적, TFTP RRQ/WRQ, FTP/TFTP 루프백 서버 lifecycle, 통합 실행 기록과 AES-256-GCM 보호 증적 조회 | 외부 서버·독립 oracle·성능/soak·전체 acceptance 전이므로 파일 전송 capability release-ready 승격 없음 |
| NetFlow v5/v9·IPFIX 사용자 GUI 수직 slice | 로컬 사용 흐름 완료 | 프로젝트별 루프백 UDP collector lifecycle, 결정적 fixture 생성·bounded replay, sequence와 template/quarantine 관측 표, 정규화 레코드·raw hash/hex 상세, 통합 실행 기록과 AES-256-GCM 보호 증적 조회 | 외부 exporter·독립 oracle·성능/soak·전체 acceptance 전이므로 Flow capability release-ready 승격 없음 |
| PCAPNG offline Flow replay 사용자 GUI 수직 slice | 로컬 사용 흐름 완료 | 최대 64 MiB PCAPNG 파일 선택, offline-only 독립 v5/v9/IPFIX decode, interface·file/result hash·disposition/protocol 집계, 최대 100,000 Packet 판정과 1,000,000 정규화 레코드의 세션 보관·페이지 조회·상세 필드, transmitted packet 0건, 통합 실행 기록과 AES-256-GCM 보호 증적 | 분석 원문/전체 결과는 세션 메모리에 최대 2건 유지하며 외부 PCAPNG corpus·독립 oracle·전체 malformed matrix와 release acceptance는 마지막 Ultra 검증 범위 |
| NTPv4 사용자 GUI 수직 slice | 로컬 사용 흐름 완료 | 프로젝트별 bounded virtual-clock responder lifecycle, offset/drift/jitter/delay/drop/malformed profile, 다중 샘플 query, median offset/delay/root distance, 고정소수점 시각·raw hash/hex, responder ledger, 통합 기록과 AES-256-GCM 보호 증적 조회 | 외부 서버·독립 oracle·UDP/123 Windows preflight·NTS·성능/soak·전체 acceptance 전이므로 NTP capability release-ready 승격 없음 |
| RADIUS 사용자 GUI 수직 slice | 로컬 사용 흐름 완료 | DPAPI 공유 비밀, bounded AAA 서버 lifecycle, PAP/CHAP Access와 Accounting start/interim/stop NAS 생성기, RFC 5176 ACK/NAK 피어, CoA/Disconnect·duplicate/replay, AAA/CoA ledger, 통합 기록과 AES-256-GCM 보호 증적 조회 | 외부 NAS/server·독립 oracle·O-02 strict 승인·성능/soak·전체 acceptance 전이므로 RADIUS capability release-ready 승격 없음 |
| TACACS+ 사용자 GUI 수직 slice | 로컬 사용 흐름 완료 | DPAPI 공유 비밀, bounded stateful AAA 서버 lifecycle, ASCII/PAP Authentication, 명령 Authorization, Accounting start/watchdog/stop, single-connection, fault controls, 서버 ledger, 통합 기록과 AES-256-GCM 보호 증적 조회 | 외부 NAS/server·독립 oracle·O-02 승인·성능/soak·전체 acceptance 전이므로 TACACS+ capability release-ready 승격 없음 |
| NMS 사용자 GUI 수직 slice | 로컬 사용 흐름 완료 | 실제 Project/Device Inventory 검색·필드 선택·cursor, 최근 SNMP/NETCONF/SSH 영수증 기반 pinned KPI status snapshot, 저장된 Syslog 원본의 alarm dedup/raw linkage, same-epoch monotonic·cross-epoch uncertainty Timeline과 상세 drill-down | 상태·알람·Timeline은 세션 로컬이며 Trap/NETCONF 알람 source adapter·실제 장비·독립 oracle·전체 acceptance 전이므로 NMS capability release-ready 승격 없음; Topology/assignment는 V1 비노출 유지 |
| Inventory import 사용자 GUI 수직 slice | 로컬 사용 흐름 완료 | JSON/CSV 파일 선택·붙여넣기, 저장 없는 dry-run, CREATE/UPDATE/UNCHANGED 표와 before/after 상세, preview hash·project version 결합 원자적 commit, 적용 후 장비 재조회 | 200 장비·장비당 50 endpoint backend hard bound를 유지하며 대용량·동시 mutation 전체 matrix와 release acceptance는 마지막 Ultra 검증 범위 |
| CLI scripted mock server | 로컬 기능 구현 완료·V1 비노출·추적성 연결 유보 | 별도 process의 loopback SSH/Telnet listener, banner/auth/prompt, shell·exec command-response, delay/close, stdin secret bootstrap, ready/stop/snapshot binding | POST-V1 `CAP.CLI.MOCK.SERVER` FR-CLI-012 최소 시나리오 완료; V1 API/CLI 노출 없음, AC-CLI-004 전체 fixture matrix와 profile·traceability는 마지막 Ultra 검증에서 연결 |
| Project/Device model | 로컬 edge 완료 | UUIDv7 Project/Device/Endpoint, canonical policy/tags, 전체 Project·Device 필드와 endpoint linkage를 실제 인증 loopback API create→close→reopen→API canonical byte round-trip으로 검증 | `CAP.CORE.PROJECT.MODEL` FR-COM-001·002 로컬 edge 2/2 완료; Endpoint 독립 값 격리와 inventory import는 별 capability |
| Endpoint profile isolation | 로컬 edge 완료 | protocol/role/host/port/transport/address family/scope ID/timeout/trust policy/credential reference를 baseline에서 하나씩 변경한 11개 endpoint를 close→reopen하고 인증 API list/개별 조회로 값 비누출 검증 | `CAP.CORE.ENDPOINT.PROFILE` FR-COM-003 로컬 edge 1/1 완료; 실제 protocol transport 연결은 각 adapter capability |
| Inventory import atomicity | 로컬 edge 완료 | CSV/JSON create·change·unchanged preview의 mutation 0, preview-hash·project-version gate, duplicate input·existing collision·schema 오류와 중간 transaction fault rollback, close→reopen을 검증 | `CAP.CORE.INVENTORY.IMPORT` FR-COM-004 로컬 edge 1/1 완료; 외부 파일 공급·대규모 성능은 별 수직 검증 범위 |
| Run/Step 상태 관리 Engine service | 완료 | schema v9 Run/Step 저장, 상태표 전이, state_version CAS, 영속 idempotency, terminal 불변성, 원자적 hash-bound approval 기록·전이, reason/outcome/timeout owner와 retry attempt 저장 | Scenario runner와 로컬 recovery coordinator에 연결 완료 |
| 인증 loopback Local API | 로컬 edge 완료 | interactive process token, Service mTLS·clientAuth EKU·signed certificate ACL, Project/Device/Endpoint·Run/Step·manifest, CSV/JSON inventory dry-run/commit, Run approve/reject/cancel, session/listener lifecycle, 재시작 exact replay·hash-chain audit·cursor/WebSocket recovery | `CAP.CORE.LOCAL.API` FR-API-001~004 로컬 edge 4/4 완료; 외부 Service 배포 상호운용은 미완료 |
| Core command CLI | 로컬 edge 완료 | 문서화된 health/capability/project/scenario/preflight/run/status/cancel/listener/export/service 명령을 인증 Local API로만 실행하고 request/idempotency/CAS, stdout/stderr, exit code 0~6을 실제 subprocess·loopback API spy로 검증 | `CAP.CORE.COMMAND.CLI` FR-API-005·AC-API-002 로컬 edge 1/1 완료; 실제 제품 API route 전체 수직 배포는 출시 검증 범위 |
| Safe Scenario YAML DSL | 완료 | PyYAML 6.0.3 SafeLoader, canonical YAML/hash, JSON Schema, schema version, alias/tag/duplicate/code 차단과 구조·표현식 hard limit 테스트 | `CAP.SCENARIO.DSL.SAFE` 로컬 edge 2/2 완료 |
| Scenario core runner | 완료 | setup→sequence/parallel/event.await→assertion→cleanup, branch/for_each, timeout, deterministic allowlisted retry, 비멱등 retry 차단, Run/Step·manifest와 사전 recovery plan 연결 | `CAP.SCENARIO.RUNNER.CORE` 로컬 edge 2/2 완료 |
| Scenario durable compensation/cancel/crash recovery | 로컬 edge 완료 | 외부 action 전 hash-bound journal, 모든 nonterminal cancel·actual Windows root Job kill, descendant 0, postcondition-first 무재송신, cleanup·flush 재개, 완성 segment/artifact hash 보존, terminal 원자 commit | `CAP.SCENARIO.RECOVERY.CLEANUP` FR-SCN-008 로컬 edge 1/1 완료; protocol별 실제 외부 자원 복구는 각 adapter acceptance 범위 |
| Scenario safety/capability gate | 로컬 edge 완료 | action safety class 집합 합성·누락 차단, immutable Scenario version 대조, scenario/parameter/inventory/policy/fixture hash-bound approval 선차단, absent/unsupported preflight ABORTED 또는 NOT_APPLICABLE, 성공 합산 금지 | `CAP.SCENARIO.SAFETY.GATE`·`CAP.SCENARIO.CAPABILITY.GATE` FR-SCN-003·004·012 로컬 edge 완료; 실제 정책 배포 상호운용은 출시 검증 범위 |
| Scenario execution bounds | 로컬 edge 완료 | schema/semantic expanded step·branch·parallel·for_each·nesting·retry·step/Run timeout hard limit, deterministic regex subset의 pattern/input/repeat/work/monotonic-time budget, runtime budget ERROR·cleanup | `CAP.SCENARIO.EXECUTION.BOUNDS` FR-SCN-006·010 로컬 edge 2/2 완료 |
| Scenario event matcher | 로컬 edge 완료 | exact source, start-inclusive/end-exclusive window, collector health, de-dup count, timestamp sequence, within 판정과 exclusion count·matched IDs·verdict SQLite reopen, `event.await` adapter | `CAP.SCENARIO.EVENT.MATCHER` FR-SCN-009 로컬 edge 1/1 완료 |
| Scenario version snapshot | 로컬 edge 완료 | save별 immutable canonical content/hash, 실행 진입 시 parameter/inventory/effective-config 분리 snapshot, deterministic action-plan/oracle hash와 timestamp/response 증거 분리 | `CAP.SCENARIO.VERSION.SNAPSHOT` FR-SCN-011 로컬 edge 1/1 완료 |
| Run/Step evidence record | 로컬 edge 완료 | run/test-case ID, scenario version/hash/seed, parameter·inventory·actor, environment·completeness와 Run/Step state·reason·state_version을 immutable Manifest→실제 인증 IPv4 loopback API→독립 bundle에서 exact 대조; Run 7종·Step 8종 terminal matrix와 verdict 불일치 차단 | `CAP.EVIDENCE.RUN.RECORD` FR-EVD-001·010·011 로컬 edge 3/3 완료; 외부 배포 E2E는 출시 수직 검증 범위 |
| Evidence export bundle | 로컬 edge 완료 | 결정적 Run-scoped ZIP, manifest/verdict, typed-redacted event/transcript, non-secret raw, artifact별 disposition·reason·hash·size·provenance·linkage, 독립 변조 verifier, 기본 secret 제외와 run·목적·만료 grant 기반 ciphertext-only export | `CAP.EVIDENCE.EXPORT.BUNDLE` FR-EVD-008·009 로컬 edge 2/2 완료; 비동기 API job과 전체 environment/completeness 수직 연계는 후속 범위 |
| Evidence artifact provenance index | 로컬 edge 완료 | schema v9의 v8 `artifact`/`artifact_link` 계약, media/schema/plaintext·ciphertext hash/size/classification/encryption/redaction/provenance/state, Run·segment·row linkage, 고정 root streaming byte 검증, v7→v9 migration | `CAP.EVIDENCE.ARTIFACT.INDEX` FR-EVD-007 로컬 edge 1/1 완료; 실제 Parquet segment writer와 retention은 별 capability |
| Evidence runtime clock provenance | 로컬 edge 완료 | Engine instance/boot, worker generation, wall-clock source·offset, monotonic source·epoch와 start/end tick을 Manifest에 저장·재개봉하고 payload mutation과 cross-epoch 직접 비교를 차단 | `CAP.EVIDENCE.RUNTIME.CLOCK` FR-EVD-004 로컬 edge 1/1 완료; 독립 host clock 동기화 검증은 환경 수직 연계 범위 |
| Evidence counter profile | 로컬 edge 완료 | host/window/sequence, provider/version/privilege/deployment, nullable interface/reason, direction/unit, canonical filter/hash, interval, epoch, value/status/reason envelope와 stage별 required/optional/not_applicable을 schema v9 SQLite·Manifest에 무손실 저장; transport/semantic 직접 등식 차단 | `CAP.EVIDENCE.COUNTER.PROFILE` FR-EVD-005의 AC-EVD-001·AC-PERF-001 로컬 edge 2/2 완료; 실제 sustained benchmark는 `CAP.QUALITY.PERFORMANCE` 범위 |
| Evidence environment snapshot | 로컬 edge 완료 | app/Engine/worker build·commit·dependency·SBOM과 공급망 asset, 조건부 Watchdog binary/API/arm-schema/O-08/receipt, Windows/NIC/route/firewall/GPO, DUT/version/feature/before-after/OOB/rollback을 exact Manifest로 저장하고 필드별 mutation 차단 | `CAP.EVIDENCE.ENVIRONMENT.SNAPSHOT` FR-EVD-002·003·006의 AC-EVD-001 로컬 edge 3/3 완료; 실제 host/DUT 수집·외부 공급망 검증은 수직 연계 범위 |
| Evidence completeness verdict | 로컬 edge 완료 | profile별 required/optional/not_applicable을 고정하고 required counter/clock/raw linkage/segment hash의 누락·unknown만 assertion PASS를 INCONCLUSIVE로 강등; optional unknown은 reason 경고, not-applicable은 분모 제외 | `CAP.EVIDENCE.COMPLETENESS.VERDICT` FR-EVD-012의 AC-EVD-001 로컬 edge 1/1 완료; 실제 protocol/Parquet producer의 observation 공급은 각 수직 연계 범위 |
| Performance benchmark plan/runner/oracle | 로컬 기능 구현 완료·acceptance 연결 유보 | 명세 §18.2의 17개 고정 profile, Flow datagram/record 분리, NETCONF/AAA/TFTP RATE·CONCURRENCY·DURATION 독립 축, same-host 독립 process·external signed window, counter unit/chain/transform gate, required unknown INCONCLUSIVE·optional unknown 경고·미달 UNSUPPORTED, loss·안정 수치·CPU/RAM/queue/disk/UI 관측값 보존 | `CAP.QUALITY.PERFORMANCE` FR-PERF-001~008 판정 경계 최소 시나리오 완료; 실제 30분 sustained·2시간 duration/mixed-soak·독립 generator 실행과 AC-PERF-001/002 profile·traceability는 마지막 Ultra 검증에서 연결 |
| PySide6 capability navigation shell | 로컬 기능 구현 완료·acceptance 연결 유보 | build capability manifest의 implemented/interop-verified만 노출, QAbstractTableModel/QTableView·inspector·empty/error state, 실제 handler 기반 command action과 390/768/1280 responsive navigation | `CAP.UI.SHELL.NAVIGATION` FR-UI-001 로컬 구현 완료; NVDA/DPI/theme와 traceability는 마지막 Ultra 검증 범위 |
| PySide6 interactive NETCONF workbench | 로컬 수직 slice 구현 완료·실제 장비 검증 대기 | 프로젝트/Device/Endpoint 영속화, DPAPI CurrentUser 자격증명, 인증 루프백 API, NETCONF get/get-config, capability-bound candidate confirmed-commit preflight/승인/실행, AES-256-GCM 증적·실행 기록 UI | 로컬 API/DB/vault 통합과 390/768/1280 Windows native UI는 통과. 실제 DUT 읽기·쓰기, process-kill rollback, 독립 oracle/O-02는 pending이므로 release-ready 0/95는 유지 |
| PySide6 live viewer state | 로컬 기능 구현 완료·acceptance 연결 유보 | collector/storage counter와 render cursor 분리, viewer-only 표시 일시정지, bounded pending/catch-up/tail sampling, manual scroll follow/new-count, Live/수집 중지/Stale/Disconnected/Dropped/Sampled와 empty/loading/error 상태, 390/768/1280 responsive table | `CAP.UI.VIEWER.STATE` FR-UI-003 로컬 구현 완료; 실제 loopback Syslog UDP+SQLite에서 pause 중 수집/저장 지속 확인, profile·traceability와 NVDA/DPI/theme 전체 gate는 마지막 Ultra 검증 범위 |
| PySide6 bounded data table | 로컬 기능 구현 완료·acceptance 연결 유보 | opaque server cursor, page max 200, snapshot/query revision 검증, 제한 cache, tail live sampling, server-side search/sort request, column/selection/copy, explicit loading/empty/no-result/error, cell QWidget 0과 390/768/1280 responsive model/view | `CAP.UI.DATA.TABLE` FR-UI-005 로컬 구현 완료; 1천만 행 가상 fixture에서 4 page/800행 조회 시 cache 400행 유지와 sampled live update를 최소 검증, profile·traceability와 실제 부하/NVDA/DPI/theme gate는 마지막 Ultra 검증 범위 |
| PySide6 V1 safe exposure | 로컬 기능 구현 완료·acceptance 연결 유보 | verdict와 target release 이중 gate, NMS Inventory/Status/Alarm/Timeline exact allowlist, 금지 command 제거 audit, actual callback binding이 있는 action만 생성, compact overflow | `CAP.UI.SAFE.EXPOSURE` FR-UI-002 로컬 구현 완료; topology/assignment·comparison·JUnit/CSV/PDF/HTML·Run pause/resume·NETCONF regular/writable/Watchdog mutation 최소 검증, 전체 route inventory와 profile/hash/traceability는 마지막 Ultra 검증 범위 |
| PySide6 accessibility gate | 로컬 기능 구현 완료·acceptance 연결 유보 | stable accessible identifier/name/description, keyboard tab order와 refresh focus return, assertive error summary focus, table header/sort accessible state, light/dark contrast audit와 system high-contrast palette/focus boundary | `CAP.UI.ACCESSIBILITY.GATE` FR-UI-004 로컬 구현 완료; 17개 집중 UI 회귀와 light/dark/high-contrast 390/768/1280 캡처 완료, 실제 NVDA·100/125/150/200% DPI 전체 matrix와 profile/hash/traceability는 마지막 Ultra 검증 범위 |
| Windows portable runtime boundary | 로컬 기능 구현 완료·acceptance 연결 유보 | Windows CPython 3.12 x64 native preflight, WSL/container/remote dependency 금지, UI/Engine/worker/storage/CLI 별도 entrypoint/PID, PyInstaller 6.21 shared one-dir, README/schema/fixture/profile와 13개 dependency/license, manifest/file/hash/결정적 ZIP, clean-extract UI readiness·process ping·loopback UDP Syslog·program directory 무변경 스모크 | `CAP.PLATFORM.RUNTIME` FR-PLT-001~005 로컬 구현 완료; capability profile·traceability 정밀 연결과 전체 clean-machine 회귀는 마지막 Ultra 검증 범위 |
| Enterprise supply-chain SBOM gate | POST-V1 로컬 기능 구현 완료·V1 비노출 | actual portable bundle의 binary/native DLL/runtime/config/schema/data/driver 해시 인벤토리, package signature receipt·bundle manifest·SBOM·NOTICE exact hash binding, component/license file ownership, Ed25519 release approval, MIB/YANG/dictionary/packet-driver 재배포 승인, affected CVE owner/expiry/mitigation 예외 | `CAP.SUPPLY.SBOM` FR-LIC-001~004 로컬 경계 완료; 실제 Authenticode signed MSI와 조직 SBOM/NOTICE 승인, AC-LIC-001 profile/hash/traceability는 `CAP.WIN.PACKAGE` 이후 출시 검증 범위이며 V1에는 계속 비노출 |
| Windows signed MSI package boundary | POST-V1 로컬 기능 구현 완료·V1 비노출 | verified portable bundle 전체 파일과 manifest/hash sidecar를 embedded CAB로 포함하는 main/optional Service MSI, deterministic product/upgrade/package/component identity, bundle hash property, x64·최소 Windows build launch condition, Authenticode 재검증, exact edition/build/GPO/locale/IPv4/IPv6 matrix, offline install/repair/upgrade/uninstall command, writer drain→closed backup→migration과 실패 복원, app-owned service/rule/temp exact cleanup과 project/vault 기본 보존 | `CAP.WIN.PACKAGE` FR-PKG-001~006 로컬 경계 완료; 조직 인증서로 서명한 실제 MSI의 clean-machine install/upgrade/repair/uninstall와 AC-PKG-001 profile/hash/traceability는 마지막 Ultra 출시 검증 범위이며 V1에는 계속 비노출 |
| Windows unattended Engine Service boundary | POST-V1 로컬 기능 구현 완료·V1 비노출 | Authenticode와 Ed25519 approval에 helper/operation/compensation exact hash를 결합한 one-shot HOST_ADMIN 실행, mutation 전 SQLite FULL durable compensation journal, crash/reboot/termination 시 postcondition 기반 same-owner recovery, CurrentUser dedicated identity와 LocalMachine service-SID-only DACL 검사, LocalService 원격 identity 선거부, signed loopback mTLS Local API ACL, single writer lease, delayed-auto opt-in, graceful deadline·upgrade drain·bounded crash restart와 DRAINING 재개 | `CAP.WIN.SERVICE` FR-WIN-007~012 로컬 경계 완료; 실제 서명/elevated helper·SCM·service account·reboot·DACL·SMB/SSPI matrix와 AC-PKG-001/AC-SEC-002 profile/hash/traceability는 마지막 Ultra 출시 검증 범위이며 V1에는 계속 비노출 |
| Service identity credential vault boundary | POST-V1 로컬 기능 구현 완료·V1 비노출 | effective service account SID와 vault header/context를 결합한 DPAPI CurrentUser 기본 저장, DPAPI LocalMachine fallback과 service-SID-only protected DACL의 접근 전후 재검증, append-only create/CAS rotate/tombstone, purpose 선감사, LocalService SMB/SSPI 선거부, NETCONF service resolver | `CAP.SECURITY.VAULT.SERVICE` FR-SEC-003/004 로컬 경계 완료; 실제 두 번째 service account·elevated DACL·SMB/SSPI 상호운용과 AC-SEC-002 profile/hash/traceability는 마지막 Ultra 출시 검증 범위이며 V1에는 계속 비노출 |
| Syslog UDP/TCP/TLS 수집·generator | 완료 | RFC 3164/5424, malformed/reorder raw offset, RFC 6587 세 framing, mTLS identity/EKU/cipher, deterministic UDP/TCP/TLS generation, exact/semantic replay 테스트 38개 | Syslog 필수 edge 12/12 로컬 완료; 외부 sender·조직 PKI·Parquet·성능/soak는 미완료 |
| SNMP v1/v2c/v3 manager·안전 SET·MIB E1 | 완료 | read manager, v3 authPriv, durable salt, 안전 SET, exact-hash MIB provenance, Counter32/64 wrap/reset, textual convention, table index, 실제 loopback 테스트 42개 | v1/v2c read 전체 signed-policy, 독립 wire/MIB oracle와 외부 interop가 남아 `CAP.SNMP.MANAGER.UDP` executable edge는 미연결 |
| SNMP-over-TCP manager | 로컬 transport 구현 완료·unsupported(v1) 유지 | RFC 3430 outer BER length framing, bounded request/response/connect/read/close, split long-form response, truncation·indefinite/non-minimal length 차단, v1/v2c/v3 manager transport evidence | POST-V1 `CAP.SNMP.MANAGER.TCP` FR-SNM-010 localhost 최소 시나리오 완료; AC-SNMP-005 독립 target/interop와 capability profile·traceability는 마지막 Ultra 검증에서 연결 |
| SNMP mock-agent MIB import | 로컬 기능 구현 완료·추적성 연결 유보 | Ed25519 approval의 exact module/revision/manifest/source hash·expiry, atomic symbol/type/index/access instance 생성, module/OID/global-symbol conflict 차단, source/license/hash provenance agent evidence | `CAP.SNMP.AGENT.MIB_IMPORT` FR-SNM-021 policy-gated localhost agent 최소 시나리오 완료; AC-SNMP-003 전체 conflict/type/index matrix와 profile·traceability는 마지막 Ultra 검증에서 연결 |
| SNMPv3 mock agent | 로컬 기능 구현 완료·experimental 유지 | SQLite persistent engineID/boots/time generation과 monotonic time, SHA-256 localization identity, authPriv USM, context/user-bound VACM read/write view, bounded exact replay cache, restart/stale timeliness report | `CAP.SNMP.AGENT.V3` FR-SNM-022 localhost 최소 시나리오 완료; AC-SNMP-006 전체 USM/VACM/restart/replay matrix와 profile·traceability 연결 전에는 experimental 유지 |
| NetFlow v5 collector | 로컬 기능 구현 완료·acceptance 연결 유보 | bounded 24-byte header/48-byte fixed record parser, raw/padding 보존, export time·uint32 uptime 기반 start/end, sampling/interface/IPv4와 record-count 누적 sequence의 contiguous/gap/reset/wrap 분류, loopback UDP collector | `CAP.FLOW.COLLECTOR.V5` FR-FLO-001~003 localhost 최소 시나리오 완료; AC-FLOW-001 독립 oracle·전체 malformed/sequence matrix와 profile·traceability는 마지막 Ultra 검증에서 연결 |
| NetFlow v9 collector | 로컬 기능 구현 완료·acceptance 연결 유보 | exact exporter/source/destination/source-ID template key, data/options refresh·cross-kind redefinition generation, packet-based sequence/reset/wrap, bounded data-before-template quarantine·late decode order violation·TTL/limit eviction, reboot generation 격리, unknown IE raw와 loopback UDP | `CAP.FLOW.COLLECTOR.V9` FR-FLO-004/006/008/011 localhost 최소 시나리오 완료; AC-FLOW-001/003 독립 oracle·전체 template/cache matrix와 profile·traceability는 마지막 Ultra 검증에서 연결 |
| IPFIX collector | 로컬 기능 구현 완료·acceptance 연결 유보 | RFC 7011 message/Set, observation-domain template/options, enterprise bit/PEN, reduced-size, 1·3-octet variable length, unknown IE raw, Data Record sequence, bounded pre-template quarantine, UDP refresh/redefinition/expiry와 승인된 reliable withdrawal·ambiguous redefinition atomic rollback | `CAP.FLOW.COLLECTOR.IPFIX` FR-FLO-005/007/009/010 localhost UDP와 direct reliable 최소 시나리오 완료; AC-FLOW-002/003 독립 oracle·전체 cache/transport matrix와 profile·traceability는 마지막 Ultra 검증에서 연결 |
| Flow generator | 로컬 기능 구현 완료·acceptance 연결 유보 | collector codec 비공유 deterministic v5 batch·v9/IPFIX template/data/options/redefinition/reboot, 승인 reliable IPFIX withdrawal, protocol별 record/packet sequence, datagram/export-packet/IPFIX-message/data-record 분리 ledger, original/배속/fixed-rate와 destination/unit/record/byte/rate/duration hard cap replay | `CAP.FLOW.GENERATOR` FR-FLO-012~014 localhost v5 송신과 v9/IPFIX collector-chain 최소 시나리오 완료; AC-FLOW-004 독립 generator process·전체 timing/transport matrix와 profile·traceability는 마지막 Ultra 검증에서 연결 |
| PCAPNG offline Flow replay | 로컬 기능 구현 완료·acceptance 연결 유보 | bounded multi-section/endian SHB·IDB·EPB, Ethernet/RAW link, interface/options·exact timestamp resolution/offset/remainder·raw packet/block hash, offline-only independent v5/v9/IPFIX template reference decode, normalized comparison/result key, malformed block·unsupported link type 선거부·transmission count 0 | `CAP.FLOW.GENERATOR.PCAP_REPLAY` FR-FLO-015 mixed protocol 최소 fixture 완료; AC-FLOW-004 외부 PCAPNG corpus·독립 decoder provenance·전체 malformed matrix와 profile·traceability는 마지막 Ultra 검증에서 연결 |
| FTP client | 로컬 기능 구현 완료·acceptance 연결 유보 | bounded multi-line control reply/state, `SecretValue` login, strict PASV/control-peer·EPSV port policy, exact control-local active advertisement·server-peer bounce 차단·signed NAT profile, LIST/RETR/REST/STOR/RNFR/RNTO/DELE, temp upload→re-download SHA-256/size 검증→rename publish·실패 잔여물 정리, byte/reply/duration/partial ledger | `CAP.FILE.FTP.CLIENT` FR-FTP-001~006 localhost passive/active·resume·publish·partial/PASV mismatch 최소 시나리오 완료; AC-FILE-001/002 외부 FTP server·전체 mode/failure/NAT matrix와 profile·traceability는 마지막 Ultra 검증에서 연결 |
| FTP server | 로컬 기능 구현 완료·acceptance 연결 유보 | user root/permission/quota/file-size/passive-range/client-CIDR, PBKDF2 credential·expiry/audit legacy cleartext gate, canonical·opened-handle root proof와 reparse/junction/UNC/device/reserved/trailing/ADS 차단, bounded control/auth state, PASV/EPSV·opt-in PORT/EPRT anti-bounce·signed NAT, ASCII/image LIST/NLST/RETR/REST/STOR/RNFR/RNTO/DELE, temp hash/size→atomic publish·quota·lease/partial cleanup·secret-free ledger | `CAP.FILE.FTP.SERVER` FR-FTP-007~010/012~015 독립 stdlib `ftplib` localhost 최소 시나리오 완료; AC-FILE-002 전체 disconnect/kill·Windows junction/device·NAT·concurrency matrix와 profile·traceability는 마지막 Ultra 검증에서 연결 |
| Explicit FTPS client | 로컬 기능 구현 완료·optional/acceptance 연결 유보 | plaintext greeting 후 `AUTH TLS`로만 upgrade, chain·SAN identity·validity·serverAuth EKU·SHA-256 pin·TLS version·cipher allowlist policy, TLS 인증 후 USER/PASS→`PBSZ 0`→`PROT P`, Passive/Active data TLS와 channel/profile/negotiation evidence, clear data·implicit 990 API 부재 | `CAP.FILE.FTPS.EXPLICIT` FR-FTP-011 runtime CA/serverAuth 인증서·독립 TLS data peer localhost 최소 시나리오 완료; AC-FILE-003 외부 FTPS server·전체 trust/identity/expiry/EKU/cipher/version/PROT matrix와 profile·traceability는 마지막 Ultra 검증에서 연결 |
| TFTP client | 로컬 기능 구현 완료·acceptance 연결 유보 | RRQ/WRQ octet, dynamic server/local TID·rogue TID ERROR 5, bounded packet/size/retry/queue, blksize/timeout/tsize OACK·option fallback, initial/block timeout retransmit·duplicate/out-of-order·16-bit wrap·exact-size final zero·RRQ final-ACK dally, same-volume temp size/hash→atomic publish·failure cleanup, WRQ unverified/redownload-verified hash, fixed blksize/file-size/per-worker-rate/concurrency/duration benchmark manifest/runner | `CAP.FILE.TFTP.CLIENT` FR-TFT-001~004/006/008 localhost loss·duplicate·unknown-TID·OACK/fallback·atomic/hash 최소 시나리오 완료; AC-FILE-004 외부 TFTP server·전체 loss/wrap/OACK/error/benchmark/kill matrix와 profile·traceability는 마지막 Ultra 검증에서 연결 |
| TFTP server | 로컬 기능 구현 완료·acceptance 연결 유보 | RRQ/WRQ octet·request별 dynamic TID, client TID pin·rogue ERROR 5, run-scoped loopback firewall lease backend·external backend contract, blksize/timeout/tsize OACK·unknown-option fallback·hard limit, timeout retransmit·duplicate/out-of-order·16-bit wrap·exact-size final zero·WRQ final dally, FTP 공유 canonical/opened-handle Windows path hardening·quota/overwrite/file limit, same-volume WRQ temp hash/size→quota-locked atomic publish·cancel cleanup, TID/firewall/path/block/hash/rate ledger와 fixed benchmark policy | `CAP.FILE.TFTP.SERVER` FR-TFT-005/007/009~014 독립 raw UDP localhost 최소 시나리오 완료; AC-FILE-005/AC-WIN-001 실제 Windows firewall backend·전체 loss/wrap/OACK/kill/path mutation/benchmark/concurrency matrix와 profile·traceability는 마지막 Ultra 검증에서 연결 |
| NTPv4 client | 로컬 기능 구현 완료·acceptance 연결 유보 | bounded UDP query/retry/inbox, exact 32.32 timestamp·era pivot/ambiguity rejection, request originate 상관, four-timestamp offset/delay와 valid-sample median, leap·stratum·KoD·root delay/dispersion/distance 판정, scheduler p99 기반 허용 오차, raw packet/hash/time/result evidence, host clock·W32Time mutation 금지 boundary | `CAP.NTP.CLIENT` FR-NTP-001~004 독립 raw UDP localhost +500ms·KoD·stratum16·originate mismatch 최소 시나리오 완료; AC-NTP-001 전체 time mutation/era/root-distance/failure matrix와 profile·traceability는 마지막 Ultra 검증에서 연결 |
| NTP virtual-clock responder | 로컬 기능 구현 완료·acceptance 연결 유보 | exact-IP loopback/lab-NIC listener, offset/drift/deterministic jitter·stratum/leap/KoD·delay/drop/malformed profile, bounded request/inflight/client/rate/lease/ledger, client CIDR와 response≤request anti-amplification, UDP/123·lab-NIC Windows read-only owner/excluded-range/firewall preflight와 pre-bound socket, service/firewall/host-clock 무변경 receipt·packet/time/profile ledger | `CAP.NTP.RESPONDER` FR-NTP-005~008 제품 NTP client와 localhost +500ms·+1일/stratum16·KoD/drop/malformed 최소 시나리오 완료; AC-NTP-001/AC-SAF-001/AC-WIN-001 실제 UDP/123 W32Time·firewall·lab NIC/rate/lease 전체 matrix와 profile·traceability는 마지막 Ultra 검증에서 연결 |
| TACACS+ AAA server | 로컬 기능 구현 완료·acceptance 연결 유보 | RFC 8907 bounded TCP framing·legacy MD5/XOR obfuscation, client별 source/SecretValue, ASCII GETUSER/GETPASS/GETDATA·PAP와 unsupported auth type, connection/session 분리·single-connect multiplex·continuation/idle/reconnect, PBKDF2 user verifier, ordered user/group/service/privilege/command/argument authz와 default deny trace, accounting start/watchdog/stop·duplicate/missing correlation, delay/drop/disconnect/error/fallback fixture, signed exact listener/client/rate/lease/firewall/AAA-policy safety gate와 secret-free hash ledger | `CAP.TACACS.SERVER` FR-TAC-001~010 독립 wire client localhost multi-round/PAP·multiplex·deny/allow authz·accounting/duplicate·mid-disconnect 최소 시나리오 완료; AC-TAC-001/AC-AAA-002/AC-SAF-001/AC-SEC-001 외부 TACACS+ client·전체 malformed/fault/rate/lease/secret-canary matrix와 profile·traceability는 마지막 Ultra 검증에서 연결 |
| TACACS+ test generator | 로컬 기능 구현 완료·optional acceptance 연결 유보 | seed 기반 unique session ID·planned offset, count/session-rate/duration hard bound, exact destination/local bind와 signed LEGACY_PROTOCOL+TEST_TRAFFIC CIDR/secret-policy/lease opt-in, single-connect ASCII GETUSER/GETPASS/GETDATA·PAP·authz·accounting client, header/session/sequence/body/status correlation, no retry attempt=1, actual clock과 분리된 deterministic packet/session/run key, unsupported auth pre-wire 오류와 secret-reference-only plan/result | `CAP.TACACS.GENERATOR` FR-TAC-011 제품 TACACS server localhost 전체 지원 action·동일 plan 2회 deterministic key·CHAP 선거부 최소 시나리오 완료; AC-TAC-002 외부 server·전체 count/rate/seed/status/failure matrix와 profile·traceability는 마지막 Ultra 검증에서 연결 |
| RADIUS AAA server | 로컬 기능 구현 완료·acceptance 연결 유보 | bounded RADIUS/UDP codec, Access nonce와 code별 Request/Response/Message-Authenticator, dictionary version/hash/provenance와 unknown AVP/VSA order/type/raw, PAP·CHAP·EAP opaque, Access-Challenge State, ordered client/user/group/NAS/service/AVP policy trace, logical duplicate 1회 처리, Accounting start/interim/stop, primary/secondary delay/drop trace, signed listener/client/secret/rate/lease/AAA safety gate와 signed legacy missing-MA exception | `CAP.RADIUS.SERVER` FR-RAD-001~012/015 독립 localhost NAS valid-reordered/missing/invalid MA·Challenge/State·PAP/CHAP/EAP·Accounting RA/MA·duplicate 최소 시나리오 완료; O-02 draft -10 exact approval이 없어 strict claim은 `unsupported`, 외부 NAS·전체 malformed/fault/rate/lease matrix와 profile·traceability는 마지막 Ultra 검증에서 연결 |
| RADIUS NAS generator | 로컬 기능 구현 완료·acceptance 연결 유보 | seed/count/rate 기반 deterministic workflow·identifier/test nonce, dictionary-aware typed AVP/VSA, PAP/CHAP/EAP Access와 project-strict Accounting RA/MA, exact duplicate와 Challenge State 자동 round, signed destination/CIDR/secret-policy/dictionary/count/packet/rate/duration/response/retry lease 및 LEGACY_PROTOCOL+TEST_TRAFFIC opt-in, signed legacy missing-MA request gate, response source/code/id 상관 후 RA-first→MA 위치 무관 검증, invalid response의 동일 attempt·identifier·absolute deadline silent discard, raw/password/secret 없는 hash ledger | `CAP.RADIUS.GENERATOR` FR-RAD-013/016 제품 RADIUS server 앞 invalid-first localhost relay로 PAP Challenge/State·CHAP·EAP·Accounting start/interim/stop·duplicate와 reordered/missing/invalid response MA 최소 시나리오 완료; O-02 승인 없는 strict claim은 `unsupported`, 외부 server·전체 seed/count/rate/retry/failure matrix와 profile·traceability는 마지막 Ultra 검증에서 연결 |
| RADIUS CoA/Disconnect originator | 로컬 기능 구현 완료·optional acceptance 연결 유보 | RFC 5176 CoA/Disconnect Request·ACK/NAK code, request RA·MA와 response RA-first→MA, dictionary-aware session selector, deterministic identifier, signed exact endpoint/plan/dictionary/AAA intent/rate/packet/retry/lease와 AAA_DECISION+LEGACY_PROTOCOL+TEST_TRAFFIC gate, initial/duplicate/replay intent·invalid/replayed response·timeout uncertainty·Error-Cause hash ledger, 수신 listener 없는 originator-only boundary | `CAP.RADIUS.COA.ORIGINATOR` FR-RAD-014 독립 localhost Dynamic Authorization peer로 CoA-ACK·Disconnect-NAK·invalid RA·replayed response·exact duplicate/replay·timeout 최소 시나리오 완료; 외부 NAS·전체 RFC 5176 negative matrix와 profile·traceability는 마지막 Ultra 검증에서 연결 |
| NMS inventory view | 로컬 기능 구현 완료·acceptance 연결 유보 | 기존 Project/Device/Endpoint의 읽기 전용 snapshot, device·endpoint·hashed endpoint-profile·build capability profile field 선택, search·vendor/protocol/capability/verdict filter·signed cursor pagination, source inventory+manifest SHA-256 및 page 간 mutation 탐지, implemented/interoperable manifest command와 explicit safe allowlist의 교집합만 bulk action으로 노출, Topology/assign 요소 없음 | `CAP.NMS.INVENTORY` FR-NMS-001/002 실제 loopback Local API로 2-page 조회·검색·필터·field selection·source hash·unsupported action 숨김·snapshot change 409 최소 시나리오 완료; 전체 query/mutation/concurrency matrix와 profile·traceability는 마지막 Ultra 검증에서 연결 |
| NMS leased KPI status | 로컬 기능 구현 완료·acceptance 연결 유보 | KPI profile에 SNMP/NETCONF/SSH source query hash·Decimal normalization rule·output unit·explicit semantic equivalence mapping pin, 동등 mapping 없는 fallback adapter 호출 0, source 변경 시 generation별 새 health series·audit·비연속 명시, run/finite lease·interval·per-target budget·cycle/attempt hard cap·stale, V1 24x7 금지, source sample ID/raw value hash-only result와 optional Local API status snapshot | `CAP.NMS.STATUS` FR-NMS-003~006 가상 clock·scripted source adapter와 실제 loopback API로 pinned normalization, mapped SNMP→NETCONF fallback·새 series/audit, unmapped SSH 호출 0, lease 종료 후 poll 중지·전 KPI stale, 24x7 선거부 최소 시나리오 완료; 실제 protocol adapter·장기/delay/budget/concurrency matrix와 profile·traceability는 마지막 Ultra 검증에서 연결 |
| NMS alarm normalization | 로컬 기능 구현 완료·acceptance 연결 유보 | 기존 Syslog event·SNMP notification receipt·RFC 5277 record를 공통 source event로 변환하고 versioned exact event-code rule로 alarm code/state/severity를 pin, project/device/source-instance/source-kind/alarm/object/profile dedup key와 receive-time window, 동일 event replay idempotency, 모든 raw event ID·SHA-256·source/receive time linkage, active/cleared/stale와 단조 state version·transition ledger, bounded alarm/raw-link store와 filter·snapshot cursor Local API, assign 기능 없음 | `CAP.NMS.ALARM` FR-NMS-007~009 Syslog repeat/clear·동일 event replay·다른 device/source·window 밖 분리, SNMP Trap·NETCONF notification 혼합 정규화, stale 전이와 loopback alarm API를 1개 최소 통합 시나리오로 확인; 영속 store·전체 rule/malformed/concurrency/source adapter matrix와 profile·traceability는 마지막 Ultra 검증에서 연결 |
| NMS run/event timeline | 로컬 기능 구현 완료·acceptance 연결 유보 | device status·alarm·collector health·run action의 공통 clock/event/link 모델, host+Engine instance+monotonic epoch scope 안 receive monotonic chain, scope 간 UTC receive uncertainty interval과 stable ingest sequence 기반 k-way merge, 겹침·역전 order의 explicit uncertainty, source wall time 정렬 제외, scope sequence·clock provenance·raw event/run drill-down, bounded idempotent store와 filter·snapshot cursor Local API | `CAP.NMS.TIMELINE` FR-NMS-010 동일 epoch의 source wall-clock 역행에도 monotonic 순서 유지, restart/다른 host의 작은 monotonic 값 비비교, 겹치는 UTC uncertainty·stable tie, 네 event 종류와 raw/run link, loopback 2-page API·snapshot change 409 최소 시나리오 완료; 영속 reopen·대량/복합 clock jump/concurrency matrix와 profile·traceability는 마지막 Ultra 검증에서 연결 |
| SNMP v1/v2c policy-gated mock agent | 로컬 edge 완료 | v1 GET/GETNEXT/SET, v2c GET/GETNEXT/GETBULK/SET, scalar/table/access/atomic SET, per-OID error·delay·drop·wrong-type·counter wrap·sequence, reset/persist restart와 signed listener policy를 실제 loopback UDP 5개 테스트로 검증 | `CAP.SNMP.AGENT.V1V2` 로컬 edge 5/5 완료; 독립 구현·실제 장비 interop는 미완료 |
| SNMP Trap/Inform receiver·originator E1 | 완료 | v1 Trap, v2c/v3 Trap·Inform, signed legacy listener/test-traffic policy, duplicate·auth·engine state·raw PDU, Inform response/processing delay와 sender ack·RTT·timeout/retry, 실제 loopback UDP 테스트 10개 | `CAP.SNMP.NOTIFY.RECEIVER`와 `CAP.SNMP.NOTIFY.ORIGINATOR`의 로컬 edge 8/8 완료; 독립 구현·실제 장비 interop는 미완료 |

## 4. Capability별 현재 상태

### 상세 진행 중 capability

| Capability | 상태 | 완료된 범위 | 남은 필수 범위 |
|---|---|---|---|
| `CAP.NETCONF.CLIENT.READ` | 로컬 FR 완료·출시 부분 완료 | FR-NCF-001 localhost TCP SSH/hello, FR-NCF-002 framing, FR-NCF-003 get/get-config/close-session와 subtree/capability-gated XPath, FR-NCF-004 RPC correlation/rpc-error, FR-NCF-005 XML security, FR-NCF-006 YANG Library inventory/hash/raw XML | FR-NCF-001 실제 장비/독립 oracle interop와 O-02 owner 승인 |
| `CAP.NETCONF.NOTIFICATION.RFC5277` | 로컬 edge 완료·출시 부분 완료 | stream discovery와 exact inventory hash, per-stream replay gate, capability-bound create-subscription, subtree/XPath filter, completion marker lifecycle, exact notification raw XML/hash | 실제 장비/독립 oracle 상호운용과 O-02 owner 승인 |
| `CAP.NETCONF.WRITE.CANDIDATE` | 로컬 edge 완료·출시 부분 완료 | FR-NCF-008~012: exact fixture·승인 context·Lab gate, 전용 lock/edit/optional validate/confirmed/post-check/confirm/unlock, 실패·cancel의 cancel/discard/unlock, unlock 실패 시 session 종료, timeout 전 상태 hash 검증; generic RPC write 차단 | 실제 DUT/독립 oracle 상호운용, 별도 Engine process-kill timeout rollback, O-02 owner 승인 |
| `CAP.NETCONF.MOCK.SERVER` | 로컬 edge 완료·출시 부분 완료 | in-process hello/framing, schema datastore, lock/error, confirmed rollback, delay/drop, notification runtime과 실제 NetconfSession read/subscriber/write 연결 테스트 14개 | 독립 oracle 상호운용과 O-02 mock-server owner 승인 |
| `CAP.STORE.REPOSITORY.ABSTRACTION` | 로컬 FR 완료·출시 부분 완료 | FR-DAT-001 Repository/BulkObservationStore 계약과 SQLite E1 구현, private connection, bounded pagination, atomic batch, reopen round-trip | Parquet/DuckDB 분리, retention, crash recovery와 전체 AC-DAT-001 수직 검증 |
| `CAP.STORE.INGEST.SEGMENT` | 로컬 implemented·출시 검증 대기 | FR-DAT-002/003/005/006/007/008/009/014: metadata-only SQLite catalog, schema-versioned date/hour ZSTD Parquet, bounded queue, single writer, temp→footer/readback→hash→rename→COMMITTED, exact index, recovery/quarantine, SQLite↔PyArrow↔DuckDB semantic parity와 실제 process-kill 재개 | 독립 external Parquet reader, sustained 128 MiB/250,000-row rotation·performance/soak 출시 검증; retention·full analytics는 별도 capability |
| `CAP.STORE.QUERY.DUCKDB` | 로컬 implemented·출시 검증 대기 | FR-DAT-004: caller SQL 없는 typed API, SQLite COMMITTED snapshot과 exact Parquet join, read-only connection, query lifetime exact segment lease, provenance 재검증, deterministic keyset pagination, segment/row/byte/result/filter/memory bound와 mutation fail-closed | aggregate/query-plan allowlist, UI query builder, large-workspace sustained analytics performance |
| `CAP.CORE.PROJECT.MODEL` | 로컬 edge 완료·출시 부분 완료 | FR-COM-001·002 UUIDv7, Project name/owner/timezone/tags/safety/retention/schema와 Device management/resolved-IP/vendor/product/OS/release/CLI/tags/endpoint linkage의 인증 API create→close→reopen canonical round-trip | 전체 제품 수직 release smoke와 다른 capability의 Project 참조 무결성 검증 |
| `CAP.CORE.ENDPOINT.PROFILE` | 로컬 edge 완료·출시 부분 완료 | FR-COM-003 10개 독립 필드 one-at-a-time 변형, SQLite reopen과 인증 API canonical list/get 격리 검증 | 각 protocol adapter가 profile 값을 실제 세션에 정확히 적용하는 수직 상호운용 |
| `CAP.CORE.INVENTORY.IMPORT` | 로컬 edge 완료·출시 부분 완료 | FR-COM-004 CSV/JSON exact create/update/unchanged preview, hash·version CAS commit, duplicate/existing collision/schema 거부, 중간 write fault 전체 rollback과 reopen | 전체 제품 수직 import smoke와 대규모 inventory 성능·운영 파일 상호운용 |
| `CAP.CORE.LOCAL.API` | 로컬 edge 완료·출시 부분 완료 | IPv4 loopback `/v1`, process token과 Service mTLS/signed ACL, Project/inventory/Run/session/listener/event API, hash·CAS·idempotency·audit, opaque cursor/max 200, RFC 6455 slow-consumer recovery | 외부 Service 배포·운영 인증서/ACL 상호운용 |
| `CAP.CORE.COMMAND.CLI` | 로컬 edge 완료·출시 부분 완료 | 인증 Local API만 사용하는 전체 문서 명령, mutation idempotency와 state-version CAS, terminal/approval/error/usage exit code, 비밀 bootstrap token의 stdin/상속 FD 전달, direct repository·vault·protocol import 차단 | 제품 Local API의 모든 명령 route와 실제 Engine/export worker를 잇는 전체 배포 smoke |
| `CAP.CORE.TRACEABILITY` | 로컬 edge 완료·출시 부분 완료 | FR/CAP/AC 단일 원장, matrix exact set/union, case ownership, 95개 action-profile verdict cardinality, build manifest의 code/test/doc·UI exposure·gate-document exact hash와 release blocker를 deterministic 생성·검증 | 로컬 구현과 별개로 남은 executable edge·독립 interop·출시 evidence profile이 미연결되어 전체 제품 release gate는 의도적으로 닫힘 |
| `CAP.CORE.PROTOCOL.BASELINE` | 로컬 edge 완료·출시 부분 완료 | RFC/공개 errata snapshot, 적용 조항, fixture/oracle/owner approval chain과 approval hash를 exact 검증하고 필드 제거·승인 구성 변이를 차단하며 미승인 O-02 연결 capability를 build manifest에서 `unsupported`로 강제 | O-02 두 NETCONF record의 독립 oracle 상호운용과 project owner 최종 승인; 전체 제품 release-ready capability는 아직 0 |
| `CAP.SECURITY.REDACTION.TYPED` | 로컬 edge 완료·출시 부분 완료 | typed `SecretValue`가 직접 formatting·logging·nested dataclass/collection serialization·deterministic JSON/ZIP export에서 동일한 `<redacted>` 경로를 사용하고 plaintext canary 0건을 유지하며 cycle·key collision·unsupported value를 안전한 오류로 차단 | AC-SEC-001의 전체 V1 DB·Parquet·clipboard·diagnostic/crash E2E와 interactive vault·evidence protection은 각 독립 capability |
| Run/Step state 기반 | Engine+API+recovery slice 완료·acceptance 미연결 | Run/Step enum, 허용 전이, CAS, 영속 transition idempotency replay, terminal 불변성, cleanup PASS gate, Step outcome/timeout owner, 실제 HTTP·durable audit와 restart recovery 및 bundle 생성 | 전체 environment/artifact/counter/completeness 수직 판정 |
| `CAP.SCENARIO.RECOVERY.CLEANUP` | 로컬 edge 완료·출시 부분 완료 | durable plan/journal, 모든 nonterminal cancel, Windows root Job actual kill·descendant 0, postcondition-first compensation, cleanup/flush 재개, 완성 hash 보존, atomic terminal commit | protocol별 실제 외부 자원 postcondition/rollback 상호운용 |
| `CAP.SCENARIO.VERSION.SNAPSHOT` | 로컬 edge 완료·출시 부분 완료 | immutable save version/hash, Run 입력 snapshot 분리, 동일 scenario/version/seed/parameter/inventory/effective-config의 action-plan/oracle hash 재현 | 독립 runtime에서의 장기 재현성과 전체 evidence export 연계 |
| `CAP.EVIDENCE.EXPORT.BUNDLE` | 로컬 edge 완료·출시 부분 완료 | FR-EVD-008/009 결정적 ZIP, redacted event/transcript, non-secret raw, default secret exclusion, scoped grant 기반 encrypted blob/key reference, 독립 누락·변조·plaintext·key 단절 verifier | 비동기 `/v1/exports` job과 실제 환경·artifact repository·completeness verdict를 포함한 전체 V1 E2E |
| `CAP.EVIDENCE.RUN.RECORD` | 로컬 edge 완료·출시 부분 완료 | FR-EVD-001/010/011 immutable Run/Step record, exact enum·reason·state_version, environment/completeness Manifest와 인증 API·bundle equality, verdict-state gate, SQLite reopen | 실제 protocol 실행부터 export까지의 외부 환경 전체 수직 release smoke |
| `CAP.EVIDENCE.ARTIFACT.INDEX` | 로컬 edge 완료·출시 부분 완료 | FR-EVD-007 durable media/schema/hash/size/provenance/redaction index, plaintext/ciphertext actual-byte 대조, Run owner 및 segment/row orphan·dangling 차단과 reopen 재검증 | `CAP.STORE.INGEST.SEGMENT`의 실제 Parquet segment/row catalog와 retention·portability 수직 연계 |
| `CAP.EVIDENCE.RUNTIME.CLOCK` | 로컬 edge 완료·출시 부분 완료 | FR-EVD-004 Engine instance/boot·worker generation·wall source/offset·monotonic source/epoch·start/end tick의 immutable capture와 Manifest reopen, cross-epoch 비교 거부 | 실제 다중 host clock source/offset 수집과 environment/completeness verdict 수직 연계 |
| `CAP.EVIDENCE.COUNTER.PROFILE` | 로컬 edge 완료·출시 부분 완료 | FR-EVD-005 typed stage envelope, fixed requirement, known/unknown/not_applicable 불변식, JSON↔SQLite↔Manifest 무손실 round-trip과 transport/semantic cardinality transform gate | 실제 independent generator sustained/burst/mixed workload와 environment/completeness·performance verdict 수직 연계 |
| `CAP.EVIDENCE.ENVIRONMENT.SNAPSHOT` | 로컬 edge 완료·출시 부분 완료 | FR-EVD-002·003·006 exact build/supply-chain/Windows/NIC/route/firewall/GPO/DUT snapshot, 조건부 Watchdog 계약, 필드별 removal mutation과 Manifest reopen | 실제 Windows·DUT collector 및 독립 SBOM/policy/receipt 검증과 completeness verdict 수직 연계 |
| `CAP.EVIDENCE.COMPLETENESS.VERDICT` | 로컬 edge 완료·출시 부분 완료 | FR-EVD-012 immutable profile hash, required/optional/not_applicable 판정, false-PASS 방지, terminal state 비승격, exact Manifest reopen/state 일치 gate | protocol별 counter/raw/segment producer와 실제 export bundle을 잇는 전체 E2E 수직 검증 |
| `CAP.SYSLOG.COLLECTOR.UDP.BASE` | 로컬 edge 완료·출시 부분 완료 | FR-SYS-001/002/004 RFC 3164/5424 raw-preserving parse, normalized fields/NILVALUE, profile timezone inference, loopback UDP와 E1 SQLite observation | 독립 sender 상호운용, Parquet segment와 성능·soak |
| `CAP.SYSLOG.COLLECTOR.UDP.EDGE` | 로컬 edge 완료·출시 부분 완료 | FR-SYS-003 invalid UTF-8/BOM/control/oversize/truncation offset과 source-scoped reorder high-watermark/raw timestamp span | 독립 sender 상호운용과 sustained-load ordering |
| `CAP.SYSLOG.COLLECTOR.TCP` | 로컬 edge 완료·출시 부분 완료 | FR-SYS-005~007 octet-counting/non-transparent/auto-bounded, arbitrary split/multi-frame/embedded LF, ambiguous·oversize·truncated connection 격리 | 외부 sender 상호운용과 성능·soak |
| `CAP.SYSLOG.COLLECTOR.TLS` | 로컬 edge 완료·출시 부분 완료 | FR-SYS-008/009 trust·expected identity·clientAuth EKU·TLS version/cipher profile hash, invalid peer hard fail, negotiated context hash | 조직 PKI와 외부 sender 상호운용, 인증서 운영 lifecycle |
| `CAP.SYSLOG.GENERATOR` | 로컬 edge 완료·출시 부분 완료 | FR-SYS-010~012 seed/transport/source/count/rate ledger, malformed fixture, UDP/TCP/TLS send, encrypted-source exact replay, semantic regenerate와 loop marker/allowlist/lease | 외부 collector 상호운용과 성능·soak |
| `CAP.SNMP.MANAGER.UDP` | 로컬 manager·SET·MIB 기반 완료·acceptance 미연결 | v1/v2c/v3 read, BER, v3 authPriv·durable salt, 안전 SET, exact-hash MIB symbol/revision/provenance, Counter32/64 wrap/reset, textual convention, 단일·복합 table index | v1/v2c read 전체 signed-policy 적용, 독립 wire/MIB fixture oracle와 외부 interop |
| `CAP.SNMP.MANAGER.TCP` | 로컬 transport 구현 완료·unsupported(v1) 유지 | FR-SNM-010: RFC 3430 BER message boundary, bounded TCP transaction, fragmented long-form response와 malformed/truncated framing fail-closed, 기존 v1/v2c/v3 manager 재사용 | AC-SNMP-005 별도 target matrix·독립 interop와 마지막 Ultra capability profile/hash/traceability 연결 전에는 implemented 승격 금지 |
| `CAP.SNMP.AGENT.V1V2` | 로컬 edge 완료·출시 부분 완료 | FR-SNM-017~020: exact endpoint의 signed `LEGACY_PROTOCOL+EXTERNAL_LISTENER` policy, client CIDR/version/secret policy/rate/response size/lease/expiry, v1/v2c scalar·table·walk·SET, fault fixture와 hash-bound restart state | 독립 manager/oracle 및 실제 장비 상호운용과 성능·soak |
| `CAP.SNMP.AGENT.MIB_IMPORT` | 로컬 구현 완료·acceptance 연결 대기 | FR-SNM-021: signed approval-bound module/revision/manifest/source hash, source byte 검증, scalar/table index OID와 syntax/access 적용, atomic module/OID/global-symbol conflict 차단, result key·source/license/hash provenance를 live agent evidence에 보존 | AC-SNMP-003 전체 malformed/conflict/type/index matrix와 마지막 Ultra capability profile/hash/traceability 연결 |
| `CAP.SNMP.AGENT.V3` | 로컬 구현 완료·experimental 유지 | FR-SNM-022: durable engineID/boots/time generation, reopen/restart state, monotonic time, localized USM authPriv, VACM context/read/write subtree, hidden walk filtering, bounded replay cache와 authenticated timeliness report | AC-SNMP-006 전체 engine overflow/concurrency, USM/VACM/restart/timeliness/replay matrix와 마지막 Ultra capability profile/hash/traceability 연결 전에는 implemented 승격 금지 |
| `CAP.FLOW.COLLECTOR.V5` | 로컬 구현 완료·acceptance 연결 대기 | FR-FLO-001~003: exact-size fixed v5 header/record parser, raw SHA-256·reserved byte 보존, export timestamp와 uint32 uptime wrap 기반 flow 시간, sampling/input/output/ingress direction/IPv4 normalization, exporter별 record-count cumulative sequence contiguous/gap/duplicate/reset/wrap, bounded localhost UDP queue | AC-FLOW-001의 독립 wire oracle, malformed·1/7/30 record·reset/wrap 전체 matrix와 마지막 Ultra capability profile/hash/traceability 연결 |
| `CAP.FLOW.COLLECTOR.V9` | 로컬 구현 완료·acceptance 연결 대기 | FR-FLO-004/006/008/011: complete v9 template key, data/options kind generation metadata, refresh/redefinition/reboot/expiry lifecycle, export-packet sequence ledger, source-port/source-ID cache 격리, unknown IE exact raw, fixed-template decode와 bounded pre-template quarantine·late forensic `ORDER_VIOLATION`·`TEMPLATE_MISSING`, 이전 generation 재사용 차단 | AC-FLOW-001/003 독립 v9 oracle, 두 exporter/domain·same ID·kind/redefinition/expiry/wrap 전체 matrix와 마지막 Ultra capability profile/hash/traceability 연결 |
| `CAP.FLOW.COLLECTOR.IPFIX` | 로컬 구현 완료·acceptance 연결 대기 | FR-FLO-005/007/009/010: v9와 분리된 complete domain/template key와 선행 Data Record sequence, data/options·scope·sampling, enterprise PEN, valid reduced-size, short/extended variable-length, unknown IE exact raw, bounded message/Data Set/byte/TTL quarantine와 late order violation, UDP withdrawal 거부·generation replacement/expiry, approval-bound reliable withdrawal와 differing redefinition 격리·transactional state rollback | AC-FLOW-002/003 독립 RFC decoder, 두 exporter/domain·same ID·options/variable/padding/expiry/reboot/wrap와 실제 approved transport 전체 matrix 및 마지막 Ultra profile/hash/traceability 연결 |
| `CAP.FLOW.GENERATOR` | 로컬 구현 완료·acceptance 연결 대기 | FR-FLO-012~014: seed/hash deterministic independent wire builders, v5 1/7/30 batch와 cumulative-record sequence, v9 export-packet sequence·options/redefinition/reboot/wrap, IPFIX preceding-record sequence·options/PEN/variable/redefinition/reboot/wrap와 approved reliable withdrawal, wire unit/datagram/export packet/IPFIX message/data record/byte 분리 ledger, IP literal CIDR allowlist 및 unit/record/byte/rate/duration/connect hard cap의 original/배속/fixed-rate UDP/TCP replay | AC-FLOW-004 별도 generator process provenance, 전체 destination/transport/timing/failure matrix·collector E2E 수량과 마지막 Ultra capability profile/hash/traceability 연결 |
| `CAP.FLOW.GENERATOR.PCAP_REPLAY` | 로컬 구현 완료·acceptance 연결 대기 | FR-FLO-015: bounded file/block/section/interface/packet/byte/options/template/field/record limits, multi-section byte order와 IDB `if_tsresol`/`if_tsoffset`, EPB interface/timestamp/raw hashes, Ethernet·RAW IPv4 UDP extraction, 제품 collector를 import하지 않는 v5 fixed/v9 template/IPFIX PEN·variable reference state와 reboot cache, deterministic normalized comparison/result key, network send API 부재와 malformed block/link type fail-before-decode | AC-FLOW-004 외부 PCAPNG·다중 section/link/timestamp corpus, 독립 reference implementation provenance와 전체 malformed/mutation matrix 및 마지막 Ultra profile/hash/traceability 연결 |
| `CAP.FLOW.VENDOR.AGGREGATION` Nokia 7750 SR OS cflowd v8 | Nokia format 로컬 구현 완료·capability unsupported 유지 | 공통 signed pack framework에 `NETFLOW_V8`을 연결하고 Nokia 7750 SR 전용 profile, 28-byte v8 header와 AS matrix·protocol/port·source prefix·destination prefix·source/destination prefix fixed record decoder, exact size/count/version/reserved/prefix/time bound, raw/hash provenance, scheme별 pack factory와 deterministic aggregation adapter 구현. SR-1·v8 ID 6~14·raw(v5)를 fail-closed 거부 | synthetic fixture 로컬 검증만 완료. 실제 7750 chassis/SR OS 버전의 capture·독립 interop receipt와 O-03 owner 서명 전에는 `unsupported(v1)` 유지 |
| `CAP.FILE.FTP.CLIENT` | 로컬 구현 완료·acceptance 연결 대기 | FR-FTP-001~006: bounded RFC-style single/multi-line reply, serialized control state, passive EPSV/PASV port pool·strict peer address policy, active listener port pool·exact control-local advertisement·data peer bounce 차단·Ed25519 signed exact NAT rewrite, ASCII/image mode, LIST/download/REST resume/upload/rename/delete, local byte SHA-256와 re-download byte/size 일치 근거, temp-name upload→verify→atomic rename publish와 failure cleanup, address/mode/byte/reply/duration/partial/result-key ledger | AC-FILE-001/002 외부 product-independent FTP server, 전체 active/passive·ASCII/image·partial/cancel·NAT profile matrix와 마지막 Ultra capability profile/hash/traceability 연결 |
| `CAP.FILE.FTP.SERVER` | 로컬 구현 완료·acceptance 연결 대기 | FR-FTP-007~010/012~015: per-user root/permission/quota/max-file/passive range/client CIDR, PBKDF2 secret verification과 legacy cleartext explicit opt-in·expiry·audit·anonymous default-off, canonical path와 opened file/directory handle final path root proof, symlink/reparse/junction·UNC/device·drive·reserved name·trailing dot/space·ADS 차단, bounded USER/PASS/SYST/FEAT/TYPE/PWD/CWD/NOOP/QUIT state, bounded passive lease와 active exact-peer/signed NAT, LIST/NLST/RETR/STOR/REST/RNFR/RNTO/DELE permission·offset·quota, same-directory temp size/hash verification→atomic publish·failure cleanup, control/transfer/result-key ledger | AC-FILE-002 외부 FTP client 전체 invalid-sequence·pool exhaustion·disconnect/kill·quota·junction/ADS/UNC/escape·NAT matrix, Windows handle-race mutation, concurrency 및 마지막 Ultra capability profile/hash/traceability 연결 |
| `CAP.FILE.FTPS.EXPLICIT` | 로컬 구현 완료·optional acceptance 연결 대기 | FR-FTP-011: plaintext greeting→`AUTH TLS` 234→TLS 제어채널→USER/PASS→`PBSZ 0`→`PROT P` exact state, CA trust·SAN DNS/IP identity·certificate validity·serverAuth EKU·optional exact DER SHA-256 pin·TLS 1.2/1.3 range·cipher allowlist, optional client certificate, Passive outgoing와 Active accepted socket에서도 FTP client TLS role로 암호화, control/data peer certificate·profile·negotiated-context hash evidence, `PROT C` 및 implicit 990 `unsupported(v1)` | AC-FILE-003 외부 explicit FTPS server의 trust/hostname/IP/pin/expiry/EKU/version/cipher·PBSZ/PROT 순서·active/passive 전체 matrix와 마지막 Ultra capability profile/hash/traceability 연결 |
| `CAP.FILE.TFTP.CLIENT` | 로컬 구현 완료·acceptance 연결 대기 | FR-TFT-001~004/006/008: RRQ/WRQ octet PDU, IP-literal request endpoint와 OS-routed exact local TID, 첫 valid response의 dynamic server TID pin·다른 IP/port ERROR 5, malformed ERROR 4, bounded datagram inbox/packet/file/retry, RFC blksize/timeout/tsize OACK subset/value 검증·option fallback, request·block timeout retransmit·duplicate/previous/future block ACK·16-bit block wrap·exact-multiple final zero·RRQ final ACK dally, destination same-directory temp handle/size/hash verification→atomic replace·failure temp cleanup, WRQ remote hash default `unverified`와 explicit RRQ redownload 일치만 verified, endpoint/TID/options/block/retry/duplicate/byte/hash/result ledger, deterministic payload와 blksize/file-size/per-worker-rate/concurrency/duration fixed benchmark manifest/runner | AC-FILE-004 독립 server 전체 RRQ/WRQ·OACK/fallback·unknown TID·duplicate/loss/wrap/final-zero·timeout/error·kill/temp·RATE/CONCURRENCY/DURATION matrix 및 마지막 Ultra capability profile/hash/traceability 연결 |
| `CAP.FILE.TFTP.SERVER` | 로컬 구현 완료·acceptance 연결 대기 | FR-TFT-005/007/009~014: bounded listener request parser/CIDR/session/packet/inbox/file/retry, request key별 OS-assigned dynamic UDP TID와 exact client TID pin·rogue ERROR 5, run ID-bound lease acquire/release·residual gate의 loopback no-mutation firewall backend와 non-loopback external backend contract, RRQ/WRQ octet·ERROR PDU, blksize/timeout/tsize OACK·unknown option fallback·profile hard rejection, timeout retransmission·duplicate previous/future DATA/ACK·16-bit wrap·exact-multiple zero DATA·WRQ final-ACK dally, FTP 공유 root jail·opened handle·reparse/UNC/device/ADS/reserved/trailing 경계와 overwrite/file/quota, WRQ same-directory temp handle/fsync/size/hash→publish-lock quota rescan→atomic replace·failure/cancel cleanup, endpoint/TID/lease/options/path/block/retry/duplicate/byte/hash/result/rate/result-key ledger, blksize/file-size/per-transfer-rate/concurrency/duration fixed benchmark manifest·acceptance window·RRQ pacing | AC-FILE-005/AC-WIN-001 실제 Windows temporary firewall provider, 독립 client 전체 loss/duplicate/wrap/OACK/error/kill/publish race/path mutation/RATE/CONCURRENCY/DURATION matrix 및 마지막 Ultra capability profile/hash/traceability 연결 |
| `CAP.NTP.CLIENT` | 로컬 구현 완료·acceptance 연결 대기 | FR-NTP-001~004: IP-literal bounded NTPv4 UDP query/retry/inbox, exact integer 32.32 encode/decode와 nearest-era 선택·half-era ambiguity 거부, exact request transmit/originate 상관, T1/T2/T3/T4 offset·delay와 valid-only median, leap·stratum·zero timestamp·KoD·signed root delay·dispersion·root distance·host wall/monotonic divergence 판정, `max(20ms, calibrated_p99_scheduler_jitter)` tolerance/profile, raw request/response·endpoint·timestamp·hash·result-key evidence, host clock discipline·W32Time 변경 금지 및 NTS `unsupported(v1)` | AC-NTP-001 전체 +1day/era/root-distance/negative-delay/timeout/malformed/host-clock·W32Time diff matrix와 마지막 Ultra capability profile/hash/traceability 연결 |
| `CAP.NTP.RESPONDER` | 로컬 구현 완료·acceptance 연결 대기 | FR-NTP-005~008: real-time anchor 기반 offset와 integer ppb drift·seed/sequence deterministic jitter virtual clock, stratum/leap/4-byte KoD/root delay·dispersion, bounded 0~60s delay·Nth drop·truncated malformed injection, exact NTPv4 client-mode/48-byte/nonzero-transmit request gate, exact client CIDR·per-client 1s rate·run lease·total/inflight/client-state/packet ledger hard cap과 single response≤request anti-amplification, exact loopback/lab-NIC bind 및 비-loopback interface/firewall/program/lease 필수, UDP/123·lab-NIC에서 기존 Windows read-only owner/service/excluded-range/firewall preflight의 pre-bound socket만 수락하고 service stop/firewall mutation 없음, NTS·host discipline `unsupported(v1)`/`forbidden` receipt | AC-NTP-001/AC-SAF-001/AC-WIN-001 실제 UDP/123 W32Time owner conflict·excluded range·firewall lease·lab NIC/CIDR/rate/expiry와 전체 fault/concurrency matrix 및 마지막 Ultra capability profile/hash/traceability 연결 |
| `CAP.TACACS.SERVER` | 로컬 구현 완료·acceptance 연결 대기 | FR-TAC-001~010: 12-byte header/version/type/odd sequence/flags/session/body exact bound와 per-client RFC 8907 MD5/XOR transform을 `legacy obfuscation`으로 명시, TCP connection과 auth protocol session 분리, negotiated single-connect의 active ASCII/PAP session multiplex·continuation sequence/no-wrap·idle/reconnect/mid-disconnect ledger, ASCII GETUSER→GETPASS→optional GETDATA와 3회 user bound·PAP one-shot·CHAP/MSCHAP/ARAP `unsupported(v1)`, SecretValue client secret과 PBKDF2-SHA256 user/data verifier, source binding·ordered user/group/service/privilege/cmd/cmd-arg first-match/default-deny policy 및 모든 rule deterministic trace, authn과 독립된 authz invocation, accounting task/session start/watchdog/stop·logical duplicate/missing correlation과 bounded response cache/state, signed Ed25519 exact listener/client CIDR/secret policy/AAA+fixture hash/firewall scope/rate/connection/session/body/lease/expiry/fail-closed 및 AAA_DECISION+LEGACY_PROTOCOL+EXTERNAL_LISTENER 합집합 gate, bounded request/ledger와 delay/drop/disconnect/error/FOLLOW fixture, weakly protected raw/password/secret를 저장하지 않는 hash-only ledger | AC-TAC-001/AC-AAA-002/AC-SAF-001/AC-SEC-001 독립 product client와 wrong-secret/sequence/length·simultaneous session·idle/reconnect·all fixture/rate/lease/policy mutation 및 전체 DB/Parquet/log/export canary matrix와 마지막 Ultra profile/hash/traceability 연결 |
| `CAP.TACACS.GENERATOR` | 로컬 구현 완료·optional acceptance 연결 대기 | FR-TAC-011: typed request template와 secret reference를 가진 ASCII/PAP/authz/accounting action, seed `random.Random` 기반 nonzero unique uint32 session ID와 index/rate exact planned offset, count/rate/duration hard cap 및 Ed25519 signed exact destination/IP CIDR/secret policy/lease/expiry/explicit warning opt-in·LEGACY_PROTOCOL+TEST_TRAFFIC gate, exact local IP bind·connect/response/run deadline, negotiated single-connect와 GETUSER/GETPASS/GETDATA bounded round, version/type/session/sequence/flags/length/status exact response 상관, CHAP/MSCHAP/ARAP 등 unsupported type의 connect 전 typed error, no retry attempt=1, obfuscated raw request/response hash·bytes·status와 actual wall observation을 보존하되 deterministic key에서는 actual time을 제외한 packet/session/run ledger, password/shared secret 원문이 없는 manifest/result | AC-TAC-002 독립 TACACS+ server의 전체 action/status/failure·count/RATE/seed mutation·deadline matrix와 마지막 Ultra capability profile/hash/traceability 연결 |
| `CAP.RADIUS.SERVER` | 로컬 구현 완료·acceptance 연결 대기 | FR-RAD-001~012/015: 20-byte/4095-byte bounded codec와 ordered raw AVP/VSA, dictionary version/source hash/provenance, Access Request Authenticator `UNVERIFIABLE_BY_DESIGN`, 위치 무관 valid MA와 policy 전 missing/invalid silent discard, signed CIDR/reason/expiry legacy missing-MA 예외, Accounting Request Authenticator와 project-strict request MA, 모든 response의 MA-first 계산 후 Response Authenticator, typed 5상태 인증 결과, client/code/id/request-auth/packet identity bounded duplicate cache와 policy/accounting 1회 반영, PAP PBKDF2·optional CHAP typed secret·EAP opaque, bounded State round-trip, ordered client/user/group/NAS/service/AVP first-match trace, start/interim/stop와 primary/secondary delay/drop evidence, Ed25519 exact listener/client CIDR/secret policy/AAA+dictionary+fault hash/firewall/rate/packet/cache/state/ledger/lease 및 AAA_DECISION+LEGACY_PROTOCOL+EXTERNAL_LISTENER gate, secret-free hash ledger, draft -10 O-02 exact snapshot/hash/clauses 승인 없이는 strict profile 생성 거부 | AC-RAD-001/002·AC-AAA-002·AC-SAF-001 독립 외부 NAS/oracle, RFC 3579의 Accounting MA 금지와 프로젝트 strict Accounting MA 계약 간 상호운용 결정, 전체 malformed/VSA/dictionary/rate/lease/fault/failover/retransmit/secret-canary matrix 및 마지막 Ultra capability profile/hash/traceability 연결 |
| `CAP.RADIUS.GENERATOR` | 로컬 구현 완료·acceptance 연결 대기 | FR-RAD-013/016: seed 기반 deterministic initial identifier/16-byte test nonce와 planned offset, count/rate/duration 및 challenge/duplicate/retry를 포함한 worst-case packet hard cap, exact local/destination IP UDP, signed destination CIDR/secret policy/dictionary hash/response/retry/lease·explicit legacy warning와 LEGACY_PROTOCOL+TEST_TRAFFIC gate, dictionary name/type 기반 text/integer/IPv4/bytes/VSA encode와 reserved field 충돌 차단, PAP ciphertext·CHAP challenge/response·fragmented EAP opaque, 기본 Access MA와 project-strict Accounting MA→RA 계산, signed destination/request-ID/reason/expiry legacy missing-MA negative fixture만 허용, exact duplicate resend와 State 기반 새 deterministic round identity, Accounting start/interim/stop, response source/code/id 상관 뒤 Response Authenticator 우선 검증 및 valid RA일 때만 MA 존재/값을 attribute 위치와 무관하게 검증, invalid/missing 응답은 같은 pending identifier/attempt/absolute deadline에서 silent discard하고 timeout 때만 동일 packet retry, raw/secret/password 없는 request/response hash·auth status·attempt/deadline·logical key ledger와 server-provided State를 명시한 deterministic/result key 분리, O-02 exact draft -10 승인 없이는 strict profile claim 거부 | AC-RAD-001/002 독립 외부 server와 전체 PAP/CHAP/EAP/VSA/fragment/count/RATE/seed/duplicate/challenge/accounting/retry/source/correlation/RA/MA/Protocol-Error matrix, signed legacy positive fixture 및 마지막 Ultra capability profile/hash/traceability 연결 |
| `CAP.RADIUS.COA.ORIGINATOR` | 로컬 구현 완료·optional acceptance 연결 대기 | FR-RAD-014: RFC 5176 Disconnect 40/41/42·CoA 43/44/45 code, MA를 먼저 zero-authenticator HMAC한 뒤 packet별 zero-field Request Authenticator를 계산하는 request, dictionary typed selector AVP·Message-Authenticator 예약 차단, response source/code/identifier 상관·RA 우선·MA 위치 무관 검증·NAK Error-Cause, seed 기반 unique identifier, Ed25519 signed exact destination/CIDR/local IP/secret policy/dictionary/plan/AAA policy/fail-closed/actions/rate/packet/duration/response/retry/lease·explicit warning과 AAA_DECISION+LEGACY_PROTOCOL+TEST_TRAFFIC gate, exact request duplicate/replay intent와 cached response byte 일치, invalid/replayed response의 동일 attempt·identifier·absolute deadline silent discard, timeout uncertainty·hash-only ledger, 제품 receiver/listener 없음 | AC-RAD-003 외부 Dynamic Authorization Server·전체 wrong code/ID/source/RA/MA/replay/duplicate/retry/timeout/Error-Cause matrix 및 마지막 Ultra capability profile/hash/traceability 연결 |
| `CAP.NMS.INVENTORY` | 로컬 구현 완료·acceptance 연결 대기 | FR-NMS-001/002: ProjectDeviceService를 통한 bounded read-only source snapshot, device/endpoint 정규화와 trust policy SHA-256·credential reference 존재 여부만 가진 deterministic endpoint profile, exact build manifest bytes hash와 capability/action-profile/verdict/profile hash, device/endpoint field search·vendor/protocol·capability/verdict filter·field projection·1~200 page, source hash-bound authenticated cursor와 page 사이 source mutation 409, manifest `implemented|interop-verified` ui command와 backend explicit safe action allowlist의 교집합만 노출하고 주입된 unsupported action ID는 응답 0개, 기존 `/v1/projects/{id}/inventory` 계약에 optional NMS adapter로 연결하며 비설정 시 기존 응답 보존, Topology/assign API 없음 | AC-NMS-001 전체 field/query/cursor 변조·대용량·동시 mutation·실제 build manifest matrix 및 마지막 Ultra capability profile/hash/traceability 연결 |
| `CAP.NMS.STATUS` | 로컬 구현 완료·acceptance 연결 대기 | FR-NMS-003~006: versioned KPI profile에 ordered SNMP/NETCONF/SSH source ID/kind/query SHA-256와 source/output unit·Decimal multiplier/offset normalization rule hash를 pin, source pair semantic SHA-256 equivalence mapping이 없으면 fallback adapter를 호출하지 않고 `fallback_blocked` attempt/audit, mapping 있는 fallback이나 primary 복귀로 source가 바뀌면 profile/rule hash와 generation을 가진 새 series를 만들고 `continuous_from_series_id=null`로 과거와 연속 금지·previous series는 audit에만 연결, finite run/lease 시간·interval·poll budget·stale threshold·cycle/attempt/target/store hard cap을 wire adapter 앞에서 강제하고 lease 만료 이후 새 poll 0·모든 KPI stale, `continuous_24x7=true` V1 선거부, sample/attempt/series/audit/current view result와 source sample ID·raw value hash-only `/v1/projects/{id}/status` optional query API | AC-NMS-002 실제 SNMP/NETCONF/SSH adapter·source return·multi-fallback·timeout/budget boundary·재시작/영속성·장기 stale/concurrency matrix 및 마지막 Ultra capability profile/hash/traceability 연결 |
| `CAP.NMS.ALARM` | 로컬 구현 완료·acceptance 연결 대기 | FR-NMS-007~009: Syslog `msgid/app-name`, SNMP trap OID, RFC 5277 content QName을 공통 source event로 변환하고 versioned profile rule이 alarm code·active/cleared·severity를 결정, project/device/source kind/source instance/alarm code/object/profile hash가 모두 같은 receive-time window 안 event만 dedup하며 동일 source event ID 재처리는 count를 늘리지 않음, count/first/last와 모든 raw ID·SHA-256·source/receive time linkage 보존, distinct ingest와 stale flip마다 단조 `state_version`·transition 추가, active alarm만 stale threshold 전환, 10,000 alarm·100,000 raw-link 기본 hard cap, source/state/severity/device/stale filter와 snapshot-bound signed cursor를 가진 optional `/v1/projects/{id}/alarms` 읽기 API, multi-user assign API/field 없음 | AC-NMS-001의 mixed-source/dedup/state 부분에 대해 제품 Syslog/SNMP/NETCONF record adapter와 loopback API 최소 시나리오 완료; durable reopen·profile/rule mutation·전체 malformed/window/concurrency/capacity matrix 및 마지막 Ultra capability profile/hash/traceability 연결 |
| `CAP.NMS.TIMELINE` | 로컬 구현 완료·acceptance 연결 대기 | FR-NMS-010: device status·alarm·collector health·run action을 immutable common event로 저장하고 모든 항목이 raw event 또는 run으로 drill-down, host/Engine instance/monotonic epoch가 같은 chain은 receive monotonic과 scope sequence로 정렬하여 source wall time을 사용하지 않음, 다른 host/epoch chain의 head만 UTC receive time과 stable global sequence로 merge하여 monotonic 수치를 직접 비교하지 않음, UTC uncertainty interval이 겹치거나 chain constraint와 UTC가 충돌하면 `receive_utc_uncertain`/`order_uncertain=true`, 분리된 interval만 `receive_utc_certain`, clock source·epoch·uncertainty·stable/scope sequence를 API에 그대로 표시, 100,000 event hard cap·source event idempotency·kind/device/collector/run/UTC filter와 snapshot-bound signed cursor를 가진 optional `/v1/projects/{id}/timeline` API, Topology/assign 요소 없음 | AC-NMS-001 동일 epoch/다른 host·restart/UTC overlap/stable tie와 four-kind raw/run linkage 최소 시나리오 완료; durable reopen·clock source mutation·복합 backward jump·대량/concurrency matrix 및 마지막 Ultra capability profile/hash/traceability 연결 |
| `CAP.NMS.TOPOLOGY` | POST-V1 로컬 구현 완료·V1 비노출 | FR-NMS-011: active/blind scan 없이 inventory에 등록된 local device의 LLDP/CDP/static-import 인접 관측만 profile source allowlist로 수락, IEEE LLDP-MIB SNMP walk의 local/remote port·chassis subtype·system-name row를 bounded observation으로 변환, device chassis/management alias와 외부 node를 결정적으로 정규화, identity 충돌·동일 port 다중 neighbor·one-sided/bidirectional/stale link를 raw event hash/observation ID와 함께 보존, device/varbind/neighbor/observation/node/link/future-skew/TTL hard bound, 입력 순서 독립 snapshot hash와 semantic topology diff 구현. Alarm assignment field/action 없음 | AC-NMS-003 기존 V1 safe-exposure에서 topology/assignment navigation·tab·command 0개 유지. 실제 장비 LLDP/CDP 상호운용·durable snapshot store·대규모 topology와 마지막 Ultra profile/hash/traceability 연결 전까지 support verdict는 `unsupported(v1)` 유지 |
| `CAP.QUALITY.PERFORMANCE` | 로컬 구현 완료·acceptance 연결 대기 | FR-PERF-001~008: `U7-155H-32G-LAB` 환경·generator provenance·독립 PID·raw/capture/UI/disk/retention·counter profile을 hash-bound manifest로 고정, §18.2 정확한 17개 profile과 백터 target, sustained/burst exact phase, same-host scope와 cross-host signed window/clock uncertainty, 이종 chain/unit transform gate, required/optional/not-applicable 판정, 목표·기간·loss·drop·misclassification·worker/orphan·UI와 mixed CPU/RAM/queue 상한을 판정하는 bounded async runner/oracle | AC-PERF-001/002의 판정 로직과 catalog mutation 최소 검증 완료; 실제 독립 generator process로 전 profile의 10/30분·2시간 부하를 수행한 실측 결과, Windows telemetry·profile/hash/traceability 연결은 마지막 Ultra 검증 범위 |
| `CAP.UI.SHELL.NAVIGATION` | 로컬 구현 완료·acceptance 연결 대기 | FR-UI-001: build manifest 기반 작업군/navigation과 capability table/inspector, implemented·interop-verified 필터, explicit empty/error, 720/1000 breakpoint | AC-UI-001 전체 unsupported mutation·keyboard/NVDA/DPI/theme와 profile/hash/traceability 연결은 마지막 Ultra 검증 범위 |
| `CAP.UI.VIEWER.STATE` | 로컬 구현 완료·acceptance 연결 대기 | FR-UI-003: collector/storage 누적값·source cursor·render cursor 분리, viewer-only pause, pending 1,000/catch-up 50/batch 200/visible 200 기본 bound, tail sampling과 dropped 분리, manual follow/new count, source 상태·empty/loading/error·Ctrl+Space·accessible description, responsive model/view | AC-UI-001 실제 localhost Syslog UDP+SQLite counter 지속과 render cursor 정지·bounded resume 최소 시나리오 완료; 전체 부하/profile/hash/traceability 및 접근성 gate는 마지막 Ultra 검증 범위 |
| `CAP.UI.DATA.TABLE` | 로컬 구현 완료·acceptance 연결 대기 | FR-UI-005: `QAbstractTableModel/QTableView`와 delegate, opaque cursor/max 200, snapshot/query revision fail-closed, bounded cache, sampled live update, server-side search/sort request, column/selection/copy, loading/empty/no-result/error와 responsive column priority | AC-UI-001의 1천만 행 가상 fixture·4 page·cache 400·cell QWidget 0·UI module DB/network/filter/export import 0 최소 시나리오 완료; 실제 Engine API 부하·ingest backpressure 계측과 profile/hash/traceability·접근성 전체 gate는 마지막 Ultra 검증 범위 |
| `CAP.UI.SAFE.EXPOSURE` | 로컬 구현 완료·acceptance 연결 대기 | FR-UI-002: implemented/interop + V1 target 이중 gate, NMS 네 capability exact allowlist, 금지 command tokenizer, hidden profile/command audit, 실제 callback 없는 command placeholder 0, 390 compact overflow | AC-UI-001 지원/미지원 mutation에서 topology/assignment·일반 comparison·JUnit/CSV/PDF/HTML·Run pause/resume·Candidate regular/writable-running/Watchdog element 0 최소 시나리오 완료; 전체 route/action inventory와 profile/hash/traceability는 마지막 Ultra 검증 범위 |
| `CAP.UI.ACCESSIBILITY.GATE` | 로컬 구현 완료·acceptance 연결 대기 | FR-UI-004: shell/viewer/data table stable accessible identifier/name/description, keyboard tab order·refresh focus return, 오류 요약 focus와 assertive announcement, header/sort AccessibleTextRole, light/dark token contrast, Windows high-contrast palette 보존과 visible focus | AC-UI-001의 representative keyboard-only·error·sort·contrast 경계 및 390/768/1280 light/dark/high-contrast 최소 시나리오 완료; 실제 NVDA와 100/125/150/200% DPI 전체 조합·profile/hash/traceability는 마지막 Ultra 검증 범위 |
| `CAP.PLATFORM.RUNTIME` | 로컬 구현 완료·acceptance 연결 대기 | FR-PLT-001~005: native Windows/cp312/x64 검사, Linux runtime dependency 금지, five-role process receipt, PyInstaller UI/console `MERGE`·shared `COLLECT`, console alias dispatch, release asset와 13개 installed dependency/license stage, portable file/hash inventory와 deterministic ZIP verifier, clean-extract UI/process/loopback Syslog 스모크 | 전체 clean-machine 회귀와 capability profile/hash/traceability 연결은 마지막 Ultra 검증 범위 |
| `CAP.SNMP.NOTIFY.RECEIVER` | 로컬 edge 완료·출시 부분 완료 | FR-SNM-011~014: v1 Trap, v2c/v3 Trap·Inform parse, signed legacy listener policy, Response-PDU 성공/실패와 processing delay, duplicate·auth·engine state·raw PDU, Trap 비확인 의미 | 독립 sender/실제 장비 상호운용과 성능·soak |
| `CAP.SNMP.NOTIFY.ORIGINATOR` | 로컬 edge 완료·출시 부분 완료 | FR-SNM-015~016: v1/v2c/v3 Trap·Inform, OID/varbind, signed legacy test-traffic policy, count/rate/seed, Inform request-id 응답 상관·ack·RTT·timeout/retry | 독립 receiver/실제 장비 상호운용과 성능·soak |
| `CAP.SECURITY.EVIDENCE.PROTECTION` | 로컬 edge 완료·출시 부분 완료 | AES-256-GCM과 AAD, durable nonce 선예약과 ciphertext/receipt commit, DPAPI CurrentUser project key, artifact/purpose/expiry grant와 durable allow/deny audit, ciphertext-only export·변조 거부 | 다른 Windows 사용자 DPAPI 거부와 전체 Engine/worker DB·Parquet·clipboard·diagnostic/crash canary E2E |
| `CAP.SECURITY.VAULT.INTERACTIVE` | 로컬 edge 완료·출시 부분 완료 | 실제 CurrentUser DPAPI 저장·재개봉, effective SID owner gate, append-only version/CAS rotation/tombstone, purpose·audit fail-closed, NETCONF password/private-key resolver | `NETVERIFY_TEST_OTHER_LOCAL_USER/PASSWORD`를 사용한 실제 두 번째 계정 LogonUserW acceptance |
| `CAP.WORKER.PROCESS.ISOLATION` | 로컬 edge 완료·출시 부분 완료 | parser/collector/protocol/CPU one-shot worker, bounded external bytes와 exact internal result, queried CPU/memory/process limit, no live breakaway, blocking descendant deadline kill | malformed flood mixed-load p95와 외부 workload 출시 검증; privilege boundary는 POST-V1 |
| `CAP.WORKER.PRIVILEGE.BOUNDARY` | POST-V1 로컬 구현 완료·V1 비노출 | FR-ISO-006: unique restricted SID와 LUA/max-privilege restricted token, low integrity, capability-free AppContainer, protected object explicit-deny DACL의 실제 PowerShell SDDL 접근 전후 재검증, request/response 및 선택적 exact socket handle만 상속, 직접 file/network와 generic operation 선거부, 기존 Job limit 독립 유지 | 실제 packaged runtime AppContainer read ACL과 Local API pipe·vault/DPAPI key·workspace DB/artifact·다른 worker·elevated helper 전체 open matrix, malformed mixed-load 및 AC-ISO-001 profile/hash/traceability 연결 대기; V1 support verdict는 `unsupported(v1)` 유지 |
| `CAP.NETCONF.WRITE.CANDIDATE.REGULAR` | POST-V1 로컬 구현 완료·V1 비노출 | FR-NCF-016: 별도 failure-domain/OOB/authority/before/rollback hash arm record, durable SQLite CAS 상태기, replay nonce, Ed25519 ARMED·heartbeat·confirm·rollback audit receipt, AES-256-GCM rollback plan, candidate regular commit과 commit 응답 유실 후 exact rollback | 실제 독립 Windows Watchdog host/service·OOB DUT·kill/reboot/partition/deadline matrix와 O-08/profile/traceability 연결 대기; V1 support verdict와 UI/API 노출은 `unsupported(v1)` 유지 |
| `CAP.NETCONF.WRITE.RUNNING` | POST-V1 로컬 구현 완료·V1 비노출 | FR-NCF-013/014: candidate 부재+writable-running capability, exact schema/fixture·OOB·before·rollback·approval·signed ARMED gate, `lock(running)→edit-config(running)→독립 postcheck/confirm→unlock(running)`, edit 응답 유실 후 Watchdog exact rollback, commit/discard-changes 0건 | 실제 독립 Windows Watchdog host/service·OOB DUT·kill/reboot/partition 및 O-08/profile/traceability 연결 대기; V1 support verdict와 UI/API 노출은 `unsupported(v1)` 유지 |
| `CAP.WORKER.SUPERVISION` | 로컬 edge 완료·출시 부분 완료 | FR-ISO-003 heartbeat identity/generation, queue/last-sequence/open-event, OS memory/handle count·증가율, threshold/crash DEGRADED·drop·incomplete, bounded restart와 peer isolation | AC-ISO-001 mixed-load p95·malformed flood scale 및 외부 workload 상호운용 |
| `CAP.STORE.WORKSPACE.LOCAL` | 로컬 edge 완료·출시 부분 완료 | DRIVE_FIXED, writable NTFS/ReFS, ancestor reparse/cloud state, OneDrive root와 redirected Documents를 실제 Win32 API·mutation으로 판정하고 catalog/writer open 전에 차단 | closed backup network-share copy는 `CAP.STORE.BACKUP.CLOSED`; 설치 환경 다양성은 출시 검증 |
| `CAP.STORE.RETENTION.SWEEP` | 로컬 edge 완료·출시 부분 완료 | age/size 선별, lock/open/legal hold/reference 보호, writer·benchmark 직렬화, query lease drain, tombstone/delete/audit의 실제 process-kill idempotent resume와 orphan 0 | 운영 장기 보존, 대용량 quota·lease 부하 및 설치 환경 다양성은 출시 검증 |
| `CAP.STORE.BACKUP.CLOSED` | 로컬 edge 완료·출시 부분 완료 | Engine/writer closed gate, SQLite checkpoint와 backup snapshot, segment/artifact hash 검증, content-addressed ZIP, UNC/mapped-only 분류, idempotent copy journal과 실제 process-kill resume | 실제 외부 SMB server·자격 증명·연결 단절/재연결 상호운용은 출시 환경 검증 |
| `CAP.STORE.ARTIFACT.SECRET` | 로컬 구현 완료·acceptance 연결 대기 | FR-DAT-015: AES-256-GCM envelope와 durable nonce, ciphertext-only atomic artifact, 동일 ID SQLite index, 고정 redacted query projection, ciphertext/index/envelope 무결성 결합과 grant 기반 audited decrypt | 마지막 Ultra 단계의 profile/hash/traceability 연결, 전체 회귀와 제품 API·retention·portability 수직 검증 |
| `CAP.STORE.PORTABILITY.IMPORTEXPORT` | 로컬 구현 완료·acceptance 연결 대기 | FR-DAT-016: 결정적 workspace package, SQLite consistent backup, manifest self-hash와 모든 file hash/CRC, safe path와 bounded extraction, schema-compatible dry-run, clean destination ID·artifact byte 보존, schema/hash/duplicate-ID mutation-zero rejection | 마지막 Ultra 단계의 profile/hash/traceability 연결, 대형 workspace·중단 복구와 장기 schema migration package 검증 |
| `CAP.WIN.PREFLIGHT` | 로컬 구현 완료·acceptance 연결 대기 | FR-WIN-001~006: read-only owner/service·port/NIC/route/category/firewall/GPO inspection, loopback/default와 exact lab NIC, signed exact wildcard receipt, external CIDR/rule/lease/safety gate, exclusive bind socket handoff와 3축 readiness | 관리자/elevated ActiveStore actual rule fixture, IPv4/IPv6 remote DUT probe matrix와 마지막 Ultra profile/hash/traceability 연결 |
| `CAP.SUPPLY.SBOM` | POST-V1 로컬 구현 완료·V1 비노출 | FR-LIC-001~004: verified portable bundle 및 signed-package receipt 기반 전 파일 kind/size/hash, dependency/license/NOTICE exact ownership, canonical SBOM, Ed25519 owner approval, vendor MIB/YANG/dictionary/packet-driver exact redistribution approval, affected CVE별 current owner/expiry/mitigation 예외 | AC-LIC-001의 실제 Authenticode signed MSI·조직 승인 SBOM/NOTICE/redistribution 대조와 마지막 Ultra profile/hash/traceability 연결 대기; V1 support verdict는 `unsupported(v1)` 유지 |
| `CAP.WIN.PACKAGE` | POST-V1 로컬 구현 완료·V1 비노출 | FR-PKG-001~006: main/optional Service MSI와 embedded offline bundle·hash binding, deterministic MSI identity, unsupported x64/Windows build 선거부, pinned host matrix, current Authenticode·MSI receipt 재검증, install/repair/upgrade/uninstall command, upgrade drain/backup/migration/restore, exact app-owned cleanup과 project/vault 보존 | AC-PKG-001의 실제 조직 서명 MSI와 clean/GPO/locale/IP Windows matrix install·upgrade·repair·uninstall 실행, 마지막 Ultra profile/hash/traceability 연결 대기; V1 support verdict는 `unsupported(v1)` 유지 |
| `CAP.WIN.SERVICE` | POST-V1 로컬 구현 완료·V1 비노출 | FR-WIN-007~012: signed one-shot exact host-admin operation, mutation-before durable compensation and owner-scoped recovery, dedicated service identity CurrentUser default, LocalMachine service-SID-only DACL evidence without DPAPI isolation overclaim, LocalService SMB/SSPI rejection, signed loopback mTLS API, exclusive writer lease, delayed-auto approval, graceful/upgrade drain and crash-loop ceiling | 실제 Authenticode helper/SCM/elevated mutation·두 service identities·reboot·SMB/SSPI 및 AC-PKG-001/AC-SEC-002 전체 matrix와 마지막 Ultra profile/hash/traceability 연결 대기; V1 support verdict는 `unsupported(v1)` 유지 |
| `CAP.SECURITY.VAULT.SERVICE` | POST-V1 로컬 구현 완료·V1 비노출 | FR-SEC-003/004: effective account SID·service SID·vault header/context에 결합된 versioned credential storage, CurrentUser 기본과 LocalMachine fallback, protected service-SID-only DACL 접근 전후 검사, create/rotate/delete/resolve와 purpose 선감사, LocalService SMB/SSPI preflight 차단, NETCONF service credential resolver | 실제 두 번째 service account와 elevated DACL provisioning·SMB/SSPI 상호운용, AC-SEC-002 전체 matrix와 마지막 Ultra profile/hash/traceability 연결 대기; V1 support verdict는 `unsupported(v1)` 유지 |
| `CAP.CLI.SSH.SESSION` | 로컬 구현 완료·acceptance 연결 대기 | FR-CLI-001/004/005: 명시적 auth/channel flag, AsyncSSH shell/exec, custom PTY·banner·echo·bounded prompt·privilege·pagination·allowlisted encoding, 방향/timestamp event와 raw ANSI SHA-256·normalized output, 인증/privilege secret event 0 | AC-CLI-001의 두 독립 server fixture와 public-key/keyboard-interactive 실제 경로, 마지막 Ultra profile/hash/traceability 연결; trust/hardening/jump는 독립 capability |
| `CAP.CLI.SSH.TRUST` | 로컬 구현 완료·acceptance 연결 대기 | FR-CLI-002: pin/known-hosts/host-CA/approved-TOFU 독립 mode, immutable material hash, exact endpoint/principal/expiry/revocation binding, host-key mismatch와 untrusted CA의 credential 전송 전 hard fail | AC-CLI-002 전체 host-key/certificate rotation matrix, 마지막 Ultra profile/hash/traceability 연결; weak algorithm 판정은 `CAP.CLI.SSH.HARDENING` 독립 결과 |
| `CAP.CLI.SSH.HARDENING` | 로컬 구현 완료·acceptance 연결 대기 | FR-CLI-003/006: versioned deterministic hash policy, exact supported algorithm 전달·negotiated cipher/MAC/host-key 재검증, weak family 생성 시 거부, prompt regex length/input/work/time bound와 3종 failure code | AC-CLI-001/002 전체 vendor prompt·algorithm matrix와 마지막 Ultra profile/hash/traceability 연결; identity 결과는 `CAP.CLI.SSH.TRUST`와 독립 |
| `CAP.CLI.SSH.JUMP` | 로컬 구현 완료·acceptance 연결 대기 | FR-CLI-007: explicit one-hop approval, no nested route/direct retry, jump/target separate credential·trust·algorithm evidence, tunnel target identity pre-auth 검증, route/session 독립 result key와 target-only transcript events | AC-CLI-001 외부 SSH implementations 및 failure matrix, 마지막 Ultra profile/hash/traceability 연결 |
| `CAP.CLI.TELNET.CLIENT` | 로컬 구현 완료·acceptance 연결 대기 | FR-CLI-008~011: socket 전 signed policy/profile double allowlist, bounded incremental NVT/IAC codec, split option/subnegotiation, line/FF restoration, negotiated echo evidence, typed password transcript/history/local echo 0, generation-tagged reconnect | AC-CLI-003 전체 option order/invalid stream/remote device matrix와 마지막 Ultra profile/hash/traceability 연결 |
| `CAP.CLI.MOCK.SERVER` | 로컬 구현 완료·V1 비노출·acceptance 연결 대기 | FR-CLI-012: process-isolated loopback SSH/Telnet scripted banner/auth/prompt/command-response/delay/close, typed secret stdin 전달·소거, PID/scenario-bound ready/stop/snapshot protocol | AC-CLI-004 전체 fixture/process-failure matrix와 마지막 Ultra profile/hash/traceability 연결; V1 UI/API command에는 노출하지 않음 |

### 전체 capability 도메인

아래 `완료` 수는 release-ready capability 기준이다.

| 도메인 | 전체 | 완료 | 현재 상태 |
|---|---:|---:|---|
| CLI | 6 | 0 | SSH session/trust/hardening/jump, Telnet client와 POST-V1 scripted mock 로컬 구현; 출시 profile·전체 acceptance 연결 대기 |
| CORE | 7 | 0 | 도메인 어휘·추적성·Project/Device·Run/Step Local API와 API-backed command CLI slice 구현 |
| EVIDENCE | 7 | 0 | Run/Step 영속 manifest, artifact provenance index와 redacted export bundle 로컬 edge 구현 |
| FILE | 5 | 0 | FTP client/server·explicit FTPS client·TFTP client/server 로컬 구현 완료; 외부 구현 상호운용·Windows firewall/path matrix와 출시 acceptance 연결 대기 |
| FLOW | 6 | 0 | NetFlow v5/v9·IPFIX collector, deterministic lifecycle/timing generator와 bounded PCAPNG offline replay 로컬 구현; vendor-private aggregation은 명세대로 unsupported(v1), 출시 acceptance 미연결 |
| NETCONF | 6 | 0 | read·RFC 5277 notification·candidate write·stateful mock server 로컬 acceptance 완료, 실제 장비/독립 oracle 등 출시 범위 미완료 |
| NMS | 5 | 0 | V1 inventory·status·alarm·timeline과 POST-V1 bounded topology snapshot/diff 로컬 구현; topology는 V1 비노출·unsupported 유지 |
| NTP | 2 | 0 | NTPv4 client와 bounded virtual-clock responder 로컬 구현; 출시 acceptance 미연결 |
| PLATFORM | 1 | 0 | Windows/cp312 preflight·five-process entrypoint·PyInstaller spec/stage·portable manifest/ZIP/offline verifier 구현; 실제 bundle/offline smoke 대기 |
| QUALITY | 1 | 0 | 고정 17-profile benchmark plan·runner·counter/loss/resource oracle 로컬 구현; 실제 장시간 부하·독립 generator·출시 acceptance 연결 대기 |
| RADIUS | 3 | 0 | stateful AAA server·deterministic NAS generator·CoA/Disconnect originator 로컬 구현; 출시 acceptance 미연결 |
| SCENARIO | 8 | 0 | Safe DSL·core runner·safety approval·execution bounds·event matcher·version snapshot·capability gate와 Windows process-kill recovery 구현 |
| SECURITY | 4 | 0 | typed redaction·interactive vault와 POST-V1 service identity vault 로컬 구현, 출시 identity/DACL matrix·acceptance 연결 대기 |
| SNMP | 7 | 0 | v1/v2c/v3 manager, TCP transport, reversible SET, exact-hash MIB·agent import, v1/v2c agent, persistent/VACM/replay-aware v3 agent와 Trap/Inform 로컬 경로 구현 |
| STORE | 8 | 0 | repository·Parquet segment ingest/recovery·DuckDB query·workspace gate·retention·closed backup·secret artifact·portability 로컬 구현 완료; 외부 reader/SMB·대용량/장기·출시 acceptance 연결 대기 |
| SUPPLY | 1 | 0 | POST-V1 SBOM·NOTICE·vendor redistribution·CVE exception 로컬 기능 구현, 실제 signed MSI 및 조직 승인 acceptance 연결 대기 |
| SYSLOG | 5 | 0 | UDP base/edge, TCP, TLS, generator 필수 로컬 edge 12/12 구현 |
| TACACS | 2 | 0 | stateful TACACS+ AAA server와 deterministic test generator 로컬 구현; 출시 acceptance 미연결 |
| UI | 5 | 0 | 다섯 capability 로컬 기능 구현 완료; 실제 NVDA·전체 DPI/theme matrix와 출시 profile·acceptance 연결 대기 |
| WIN | 3 | 0 | preflight와 POST-V1 signed MSI package·unattended Engine Service 로컬 구현; 실제 조직 서명/elevated SCM·service account/reboot matrix와 출시 acceptance 연결 대기 |
| WORKER | 3 | 0 | process isolation·health supervision과 POST-V1 capability-free AppContainer/restricted-token 권한 경계 로컬 구현; 출시 전체 DACL·mixed-load acceptance 연결 대기 |
| **합계** | **95** | **0** | **release-ready capability 0개** |

## 5. 다음 구현 순서

1. ~~Local API Service mTLS/client ACL과 inventory import·listener/session lifecycle~~ (로컬 구현 완료)
2. ~~Scenario version snapshot~~ (로컬 구현 완료)
3. ~~Evidence artifact provenance index~~ (로컬 구현 완료)
4. ~~Evidence runtime clock provenance~~ (로컬 구현 완료)
5. ~~Evidence counter profile~~ (로컬 구현 완료)
6. ~~Evidence environment snapshot~~ (로컬 구현 완료)
7. ~~Evidence completeness verdict~~ (로컬 구현 완료)
8. ~~Core Endpoint profile~~ (로컬 구현 완료)
9. ~~Core Inventory import acceptance~~ (로컬 구현 완료)
10. ~~Run evidence record acceptance~~ (로컬 구현 완료)
11. ~~Core API-backed command CLI~~ (로컬 구현 완료)
12. ~~Core traceability acceptance~~ (로컬 구현 완료)
13. ~~Core protocol baseline acceptance~~ (로컬 구현 완료)
14. ~~Security typed redaction acceptance~~ (로컬 구현 완료)
15. ~~Security evidence protection과 durable nonce reservation~~ (로컬 구현 완료)
16. ~~Security interactive vault와 effective-SID 접근 거부~~ (로컬 구현 완료)
17. ~~Worker process isolation과 root Job lifecycle~~ (로컬 구현 완료)
18. ~~Worker supervision heartbeat·generation·restart·handle threshold~~ (로컬 구현 완료)
19. ~~Storage segmented ingest writer와 crash recovery~~ (로컬 구현 완료)
20. ~~`CAP.PLATFORM.RUNTIME` 실제 PyInstaller one-dir/ZIP과 offline smoke~~ (로컬 구현 완료)
21. ~~`CAP.UI.VIEWER.STATE` viewer pause/render cursor~~ (로컬 구현 완료)
22. ~~`CAP.UI.DATA.TABLE` server cursor pagination과 bounded bulk table~~ (로컬 구현 완료)
23. ~~`CAP.UI.SAFE.EXPOSURE` 미구현·POST-V1·금지 action 전수 비노출 gate~~ (로컬 구현 완료)
24. ~~`CAP.UI.ACCESSIBILITY.GATE` keyboard/focus/name/state와 DPI/theme 기반 접근성 경계~~ (로컬 구현 완료)

V1 문서 기능의 로컬 구현 순서는 완료했다. deferred profile/hash/traceability 연결과
실제 장비·독립 oracle·NVDA·전체 DPI/theme·장시간 부하 matrix는 사용자가 지정한
마지막 Ultra 검증으로 유지한다. 아래부터는 V1 support verdict와 UI 비노출을 보존한
채 문서의 POST-V1 capability를 내부 구현한다.

25. ~~`CAP.SUPPLY.SBOM` actual file/dependency/license hash와 vendor/CVE 승인 gate~~ (POST-V1 로컬 구현 완료·V1 비노출)
26. ~~`CAP.WIN.PACKAGE` signed MSI install/upgrade/repair/uninstall과 owner-scoped cleanup~~ (POST-V1 로컬 구현 완료·V1 비노출)
27. ~~`CAP.WIN.SERVICE` least-privilege Windows Service lifecycle과 authenticated Local API~~ (POST-V1 로컬 구현 완료·V1 비노출)
28. ~~`CAP.SECURITY.VAULT.SERVICE` service identity CurrentUser vault와 LocalMachine DACL fallback~~ (POST-V1 로컬 구현 완료·V1 비노출)
29. ~~`CAP.WORKER.PRIVILEGE.BOUNDARY` restricted token/AppContainer/DACL 기반 worker privilege boundary~~ (POST-V1 로컬 구현 완료·V1 비노출)
30. ~~`CAP.NETCONF.WRITE.CANDIDATE.REGULAR` candidate regular-commit watchdog path~~ (POST-V1 로컬 구현 완료·V1 비노출)
31. ~~`CAP.NETCONF.WRITE.RUNNING` writable-running watchdog path~~ (POST-V1 로컬 구현 완료·V1 비노출)
32. ~~`CAP.FLOW.VENDOR.AGGREGATION` vendor-private Flow aggregation extension~~ (Nokia 7750 SR OS cflowd v8 5개 scheme 로컬 구현 완료, 실제 장비 interop·O-03 승인은 마지막 검증 대기)
33. ~~`CAP.NMS.TOPOLOGY` bounded discovery evidence→topology snapshot/diff~~ (POST-V1 로컬 구현 완료·V1 비노출)

실제 장비·독립 oracle·O-02 및 process-kill 검증은 로컬 기능 구현 이후 출시
검증 단계로 유보한다.

## 2026-08-07 실제 사용 가능 Scenario/Safety/Run GUI 수직 slice

- 완료 범위: 안전 YAML 작성·검증, setup/steps/assertions/cleanup 구조 표시, Parameters JSON,
  등록 Action 목록, 불변 Scenario 버전 저장, Scenario/Parameter/Inventory/Policy/Fixture 해시
  결합 사전 확인, 위험 등급 Lab 승인, 실제 ScenarioRunner 실행, 영속 Run/Step/Manifest 조회 UI.
- 실행 Action: core, CLI, SNMP, NETCONF, Syslog, File, Flow, NTP, RADIUS, TACACS+의
  총 32개 Action을 GUI 시나리오에서 사용할 수 있다. Listener/server/collector/responder는
  setup의 start 출력 ID를 실행과 cleanup stop에서 `${steps.id.field}`로 참조할 수 있다.
- 안전 결정: `READ_ONLY` 이외 등급은 승인 없이는 Run 생성과 adapter 호출 전에 차단한다.
  SNMP SET과 NETCONF 쓰기는 승인된 시나리오 안에서도 기존 프로토콜 전용 preflight를 다시
  수행한다. Pause/resume·breakpoint·부분 실행은 명세대로 노출하지 않았다.
- 최소 검증: Scenario API/승인 차단/불변 버전/Run·Step·Manifest 수직 테스트, 실제 Flow
  collector 시작·fixture 전송·cleanup 중지, 기존 parser/runner 회귀 총 18개와 대상
  `py_compile`, `git diff --check`를 통과했다.
- UI 검증: 실제 RUNNING→CANCELLING→CANCELLED Run과 cleanup Step reason을 표시한 Windows
  native Qt 1280/768/390 화면을
  `docs/verification/screenshots/2026-08-07/scenario-workbench/`에 저장했다.
- 남은 범위: 전체 GUI 노출 누락 감사를 수행한다. 전체 프로토콜 Action의 외부 장비·독립
  oracle·장시간 matrix는 마지막 Ultra 검증 범위로 유지한다.

## 2026-08-07 Scenario 전체 프로토콜 Action 통합

- 완료 범위: Syslog listener/generator, FTP·FTPS·TFTP server/transfer, Flow collector/generator,
  NTP responder/query, RADIUS server/peer/NAS/CoA, TACACS+ server/generator의 start·execute·stop을
  기존 Workbench 서비스에 직접 연결했다.
- 사용성: Action 탭에서 32개 Action의 target, 필수 입력, 선택 입력, 안전 등급, 재시도 안전을
  선택해 확인할 수 있다. 비밀번호·OTP는 Scenario YAML literal 대신 Parameters 참조 사용을
  안내한다.
- 안전 결정: 외부 listener, test traffic, legacy protocol, file mutation, AAA decision,
  configuration change를 독립 안전 등급 집합으로 합성한다. 위험 Action은 hash-bound 승인 전
  adapter에 도달하지 않는다.
- 실제 검증: 승인된 Scenario가 NetFlow v5 collector를 시작하고 실제 UDP fixture를 전송한 뒤
  cleanup에서 collector를 중지했다. 세 Step과 Run은 모두 PASSED이고 normalized observation과
  evidence manifest가 저장됐다.

## 2026-08-07 비동기 Scenario 실행·실시간 Run Monitor·협력적 취소

- 완료 범위: GUI 실행 요청은 Run ID와 RUNNING 상태를 즉시 반환하고 실행 모니터로 이동한다.
  모니터는 1초 간격으로 영속 Run/Step 상태를 갱신하며 현재 Run 선택과 마지막 갱신 시각을
  보존한다.
- 취소 동작: 선택 Run을 CANCELLING으로 원자 전환하고 Runner에 취소 신호를 전달한다. 진행 중인
  프로토콜 호출은 bounded timeout 안에서 반환된 뒤 남은 본 실행 단계를 CANCELLED로 만들며,
  cleanup은 계속 실행한다. cleanup 성공 후 Run은 CANCELLED와 `cleanup_status=SUCCEEDED`로 확정되고
  manifest가 commit된다.
- 수명주기: SQLite writer transaction을 프로세스 내에서 직렬화해 백그라운드 Runner와 Local API
  취소 요청의 동시 write 충돌을 막았다. 런타임 종료는 Scenario job 종료를 제한 시간 내 기다리고,
  GUI는 활성 Run이 끝나기 전 창 종료를 차단한다.
- 최소 검증: 신규 start/cancel API 수직 테스트와 기존 Scenario API·Flow Action·Runner 회귀
  12개, 관련 모듈 `py_compile`, 실제 GUI의 RUNNING→CANCELLING→CANCELLED 및 cleanup/manifest를
  확인했다.
- UI 증거: Run Monitor의 live/cancelling/final 데스크톱 화면과 final 768/390 화면을
  `docs/verification/screenshots/2026-08-07/scenario-workbench/` 및 Superloopy evidence 폴더에
  저장했다.

## 2026-08-07 Run 증적 검증·bundle 내보내기 GUI

- 완료 범위: terminal Run의 immutable manifest를 현재 Run/Step/Scenario 기록과 검증하고,
  결정적 `evidence-bundle-index/v1` ZIP을 생성하는 `/v1/exports` job과 인증 binary 다운로드
  경로를 추가했다. JSON/base64 응답 제한에 bundle 본문을 싣지 않는다.
- 안전 결정: nonterminal Run은 생성 단계에서 차단한다. bundle은
  `default-secret-excluding/v1` 정책을 사용하고 exact manifest와 verdict만 포함하며, 별도
  SECRET_BEARING artifact 및 암호화 원본은 기본 export에 포함하지 않는다.
- GUI 사용성: Run Monitor에서 terminal Run을 선택하면 `증적 검증`과 `번들 저장`이 활성화된다.
  저장 전 download byte count와 SHA-256을 job metadata와 비교하고 같은 디렉터리의 임시 파일을
  flush한 뒤 원자적으로 교체한다. 저장 결과 경로·크기·hash를 inspector에 표시한다.
- 실제 검증: PASSED 및 CANCELLED Run bundle의 생성·binary download·SHA-256·크기와 독립
  `verify_evidence_bundle` 재검증을 통과했다. RUNNING Run export는
  `EVIDENCE_RUN_NOT_TERMINAL`로 차단했다.
- UI 증거: bundle 저장 결과가 표시된 native Qt 1280/768/390 화면을 Scenario Workbench
  screenshot 및 Superloopy evidence 폴더에 저장했다.

AsyncSSH 2.24.0 도입과 strict host-key/algorithm/credential 정책, 실제 localhost
TCP handshake, FR-NCF-003 request builder, FR-NCF-006 YANG Library inventory와
FR-NCF-007 RFC 5277 subscriber와 FR-NCF-015 stateful mock server는 완료했다.
NETCONF read, notification, candidate write와 mock server의 로컬 executable
edge는 각각 6/6, 1/1, 6/6, 1/1이지만 실제 장비/독립 oracle
상호운용, 별도 process-kill rollback과 O-02 owner 승인을 대체하지 않으므로
release-ready capability 완료 수는 아직 0이다.

## 2026-08-07 SNMPv3 USM manager GUI 수직 slice

- 완료 범위: USM 사용자·인증 암호·암호화 암호의 DPAPI Vault 저장, v3 loopback endpoint
  등록, GET·GETNEXT·GETBULK·WALK, hash-bound 사전 확인과 1회 SET·readback·원상복구 UI.
- 보안/증적: v3는 authPriv, HMAC-SHA-256-192, AES-128-CFB만 제공한다. engine discovery,
  boots/time, message/request ID, 응답 hash, 영속 privacy salt와 관측 ID를 보존하며 두 암호
  원문은 결과와 증적에 기록하지 않는다.
- 사용성: 선택 대상의 v3/authPriv 수준을 표시하고 현재 v1/v2c 전용인 Trap/Inform 탭은
  v3 대상에서 비활성화한다.
- 최소 검증: 실제 `SnmpV3MockAgent`의 GET 1→안전 SET 2 수직 테스트와 기존 v1/v2c 경로,
  vault·v3·SET 회귀를 포함해 30개가 통과했다. 대상 `py_compile`과 `git diff --check`도
  통과했다. Ruff는 현재 venv에 설치되어 있지 않아 이번 최소 검증에서는 실행하지 않았다.
- UI 검증: native Qt 1280/768/390 manager와 1280 등록 화면을
  `docs/verification/screenshots/2026-08-07/snmp-v3-usm-gui/`에 저장했다.
- 남은 범위: 전체 GUI 통합 목표는 진행 중이다. 다음 누락 감사에서는 SNMP TCP와 로컬
  v1/v2c/v3 agent·MIB import 사용자 경로를 우선 대조한다. 외부 장비·독립 oracle·장시간
  matrix는 마지막 Ultra 검증 범위로 유지한다.

## 2026-08-07 SNMP-over-TCP Manager GUI 수직 slice

- 완료 범위: SNMP 대상 등록에서 UDP 또는 RFC 3430 TCP를 선택하고 v1/v2c/v3의 기존
  GET·GETNEXT·GETBULK·WALK와 안전 SET을 같은 작업대에서 실행한다. 대상 목록과 보안 상태에
  실제 transport를 표시한다.
- 전송/증적: TCP는 요청마다 bounded connection을 열고 외부 BER SEQUENCE 길이를 message
  boundary로 사용한다. private length prefix를 추가하지 않으며 실제 transport를 receipt,
  AES-256-GCM 보호 증적, SQLite observation에 기록한다.
- 안전 결정: TCP도 기존 `127.0.0.1` 경계를 유지한다. UDP 전용 Trap/Inform은 TCP 대상에서
  GUI 탭을 비활성화하고 API도 `SNMP_NOTIFICATION_TRANSPORT_INVALID`로 차단한다.
- 실제 검증: 인증 Local API가 실제 loopback TCP peer에 v2c GET을 수행했고, 실제 v3
  authPriv agent adapter와 discovery·GET·안전 SET을 각각 독립 TCP connection으로 수행해
  값 33→34를 확인했다. 결과 transport는 모두 `tcp`이며 community와 USM 암호는 비노출이다.
- 최소 회귀: TCP framing, 안전 SET, Workbench UDP/TCP v1/v2c/v3와 UDP Inform 관련 14개
  테스트, 대상 `py_compile`, `git diff --check`가 통과했다. Ruff는 현재 venv에 설치되어 있지
  않아 실행하지 않았다.
- UI 검증: native Qt 1280/768/390 manager와 1280 등록 화면을
  `docs/verification/screenshots/2026-08-07/snmp-tcp-manager-gui/`에 저장했다.
- 남은 범위: 외부 TCP agent·독립 oracle·persistent connection·성능/soak·전체 acceptance는
  마지막 Ultra 검증 범위다. 다음 GUI 누락은 로컬 v1/v2c/v3 agent lifecycle과 승인형 MIB
  import 사용자 경로다.

## 2026-08-07 로컬 SNMP Lab Agent GUI 수직 기능

- 완료 범위: 선택한 UDP SNMP endpoint에 대해 fixture JSON, writable OID, restart 상태 정책,
  10~3600초 lease와 명시적 Lab 동의를 입력하고 로컬 Agent를 시작·조회·중지할 수 있다.
- v1/v2c Agent는 서명된 loopback 정책, 요청률/응답 크기 제한, reset/persist 상태와 fault fixture를
  사용한다. v3 Agent는 기존 USM authPriv 자격증명, 영속 engine boots/time, VACM read/write view와
  replay 차단을 사용하며 legacy fault fixture는 거부한다.
- 기존 Manager GUI/API가 새 Agent를 별도 adapter 없이 그대로 사용한다. 실제 UDP v2c 및 v3
  Agent에서 GET과 hash-bound 승인형 SET/readback을 수행한 뒤 요청·응답·SET 통계와 보호된
  시작/중지 증거를 확인했다. API 응답과 증거에는 Community 및 USM passphrase가 노출되지 않는다.
- GUI 검증: 실제 GUI 시작/중지 경로, 실행 목록·상세·통계 렌더링을 native Qt 1280/768/390에서
  확인했다. 캡처는 `docs/verification/screenshots/2026-08-07/snmp-local-agent-gui/`에 있다.
- 최소 검증: 신규 v2c/v3 lifecycle 통합 테스트 1개, 관련 `py_compile`, `git diff --check`,
  실제 GUI 자동화가 통과했다. 전체 suite와 외부 장비/독립 oracle/성능 검증은 마지막 Ultra 검증으로
  유지한다.
- 다음 독립 기능: 승인된 MIB import 결과를 Agent fixture로 선택·적용하는 GUI 경로. 현재 변경은
  아직 커밋하지 않았다.

## 2026-08-07 승인형 SNMP MIB import Agent GUI 수직 기능

- 완료 범위: Agent 입력을 Fixture JSON 또는 승인된 MIB import로 전환하고, Manifest JSON,
  MIB source, typed Instance JSON을 직접 편집하거나 각 탭에 최대 4 MiB UTF-8 파일로 불러온다.
- 승인 계약: 사전 확인은 endpoint, module/revision, manifest/source/instance exact SHA-256,
  instance 및 writable 수를 결합한다. 입력 변경, endpoint 변경, 승인 만료 또는 확인 checkbox 미선택
  상태에서는 import가 차단된다. 프로젝트별 import는 세션 내 최대 20개, instance는 최대 10,000개다.
- Agent 연결: 시작 요청은 JSON fixture와 승인된 MIB 결과 중 정확히 하나만 허용한다. v1/v2c는
  `SnmpAgentMibImportResult`를 코어 Agent에 전달해 access와 provenance를 강제하고, v3는 같은
  entries/writable 범위를 VACM에 적용하며 Workbench 시작/중지 증적에 provenance를 보존한다.
- 실제 검증: 승인 이후 instance 값을 변경한 import는 거부됐다. 승인된 scalar/table 결과는 같은
  프로젝트의 실제 UDP v2c와 v3 Agent에서 GET 및 hash-bound SET/readback을 통과했고, module,
  license, manifest/source/fixture/import hash와 normalized instances가 보호 증적에 남았다.
- GUI 검증: 실제 사전 확인, checkbox 승인, import, 결과 선택, v3 Agent 시작, Manager GET, 통계
  갱신, 중지 경로를 자동 실행했다. native Qt 1280/768/390 캡처는
  `docs/verification/screenshots/2026-08-07/snmp-mib-import-gui/`에 있다.
- 최소 검증: 갱신된 v2c/v3 lifecycle 통합 테스트, 관련 `py_compile`, `git diff --check`, GUI
  자동화가 통과했다. 전체 suite, 외부 MIB corpus, 실제 장비, 독립 oracle, 성능/장시간 검증은 마지막
  Ultra 검증으로 유지한다.
- 다음 작업: 전체 capability와 Workbench/GUI 노출 감사를 다시 수행해 다음 실제 미노출 기능 하나를
  선정한다. 현재 변경은 아직 커밋하지 않았다.

## 2026-08-07 SSH 1홉 Jump GUI 수직 기능

- 완료 범위: 같은 프로젝트에 등록된 서로 다른 SSH endpoint를 최종 대상과 Jump로 선택하고,
  경로 사전 확인 → 명시적 승인 → shell/exec 명령 실행 → 보호 증적 조회까지 GUI에서 수행한다.
- 승인/보안: 사전 확인은 Jump/대상의 endpoint ID, host, port와 5분 유효시간을 SHA-256 승인 ID에
  결합한다. 선택 변경·만료·확인 미선택 시 실행을 차단하며 정확히 1홉만 허용하고 직접 연결 폴백은
  금지한다. 두 홉은 별도 Vault 자격증명과 pinned SHA-256 호스트키로 인증한다.
- 실제 검증: 실제 localhost Jump SSH 서버가 승인된 최종 SSH 서버에만 `direct-tcpip` 전달했고,
  최종 장비의 `show route` 결과 `via-approved-jump`를 GUI에 표시했다. receipt/evidence에는 두 홉의
  호스트키·알고리즘·역할과 Jump 승인 ID가 남고 두 비밀번호는 노출되지 않았다.
- 최소 회귀: 신규 Workbench Jump 수직 테스트와 기존 직접 SSH/Telnet Workbench 테스트 2개가
  통과했다. 실제 GUI 자동화와 native Qt 1280/768/390 캡처는
  `docs/verification/screenshots/2026-08-07/cli-ssh-jump-gui/`에 있다.
- 남은 범위: 전체 GUI 통합 목표는 계속 진행 중이다. 다음 독립 기능 후보는 저장 결과의 DuckDB
  조회·내보내기 사용자 경로이며 전체 suite, 외부 장비, 성능/장시간 검증은 마지막 Ultra에서 수행한다.
  현재 변경은 아직 커밋하지 않았다.

## 2026-08-07 Parquet/DuckDB 저장 분석 GUI 수직 기능

- 완료 범위: 선택 프로젝트의 canonical observation JSONL을 GUI에서 가져와 기존 bounded
  `SegmentedIngestWriter`로 ZSTD Parquet segment를 commit하고, 사용자 SQL 없이 기존
  `DuckDbObservationQueryService`로 조회한다.
- 입력/조회 경계: import는 UTF-8 16 MiB·10,000행, 선택 project ID exact match를 강제한다.
  쿼리는 protocol, Run, Device, schema version, 수신 시각과 1~500행 page만 받으며 core의
  segment/scan/result/filter/memory hard limit, hash/footer 재검증, retention lease를 그대로 사용한다.
- GUI 사용성: 명시적 empty state, keyset 다음 페이지, row inspector의 observation/query evidence,
  현재 page JSON/CSV 원자 저장을 제공한다. SQL 입력·workspace 내 DuckDB scratch 파일은 없다.
- 실제 검증: GUI 파일 선택으로 3행 JSONL을 1개 Parquet segment에 적재하고 FLOW/Run/Device
  필터로 2행 첫 page와 1행 다음 page를 조회했다. 결과는 `READ_ONLY`, export JSON은 2행이며
  workspace의 `.duckdb` 파일은 0개다.
- 최소 회귀: 신규 Workbench 수직 테스트, 기존 core 다중 segment/keyset 테스트, 기존 SSH/Telnet
  Workbench 테스트 3개와 실제 GUI 자동화가 통과했다. 1280/768/390 캡처는
  `docs/verification/screenshots/2026-08-07/analytics-duckdb-gui/`에 있다.
- 남은 범위: 전체 GUI 통합 목표는 계속 진행 중이다. 자동 프로토콜 observation→segment 생산자
  연결, aggregate plan, retention/backup/portability UI와 전체 성능/Ultra 검증은 별도 후속 범위다.
  현재 변경은 아직 커밋하지 않았다.

## 2026-08-07 SQLite observation 증분 동기화 GUI 수직 기능

- 완료 범위: 실제 Workbench가 SQLite `bulk_observation`에 저장한 Syslog와 Flow 원본을 프로젝트별
  durable cursor로 읽어 기존 Parquet/DuckDB 분석 저장소에 증분 동기화한다. 저장 분석 화면에서
  전체 또는 현재 protocol filter만 선택해 최대 10,000행을 실행할 수 있다.
- 재시작/중복 경계: 원본 UUIDv7 순서를 cursor로 사용하고 observation page의 첫 ID를 결정적 segment
  ID로 사용한다. segment commit 뒤 cursor를 원자 저장하므로 commit 직후 중단되어도 같은 page는
  resume되고 중복 segment를 만들지 않는다. 재시작 후 동일 동기화는 0행이다. GUI는 요청 세대로
  오래된 sync-status 응답이 최신 동기화 결과를 덮지 못하게 한다.
- identity/clock: 원본 source host가 inventory management host와 정확히 하나 일치하면 실제 Device ID를
  사용한다. 불일치/모호한 source, repository stream, listener, sync worker는 project-bound 결정적
  UUIDv7을 사용하고 결과에 identity/clock policy를 명시한다. 원본 payload와 received time은 보존한다.
- 실제 검증: 실제 UDP Syslog 1건과 NetFlow v5 1건을 Workbench collector로 SQLite에 저장한 뒤 GUI
  동기화로 2개 Parquet segment와 SYSLOG/FLOW DuckDB 2행을 생성했다. runtime 재시작 후 cursor가
  유지되고 재동기화 결과는 0행이었다.
- 최소 검증: 신규 실제 수집·재시작 수직 테스트, 기존 JSONL import/query 테스트와 GUI 자동화가
  통과했다. 1280/768/390 캡처는
  `docs/verification/screenshots/2026-08-07/analytics-sync-gui/`에 있다.
- 남은 범위: 다른 protocol producer의 canonical observation 연결, background 자동 sync 정책,
  retention/closed backup/portability GUI와 전체 성능/Ultra 검증은 후속 범위다. 현재 변경은 아직
  커밋하지 않았다.

## 2026-08-07 승인형 Retention sweep 관리 GUI 수직 기능

- 완료 범위: 전체 로컬 분석 Parquet 저장소에 보존 일수와 용량 상한을 적용하는 비파괴 사전 계산,
  삭제 후보·보호 대상·현재/예상 용량 표시, 명시적 체크 승인과 sweep 실행을 GUI로 연결했다.
- 안전 경계: preview는 파일과 catalog를 변경하지 않는다. 정책, 계산 시각, 후보·복구 대기 대상,
  보호 목록과 용량을 SHA-256에 결합하고 5분 만료 승인과 실행 시 core 재계산 hash가 모두
  일치해야 삭제한다. 정책·참조·guard·query lease 보호와 tombstone·감사 체인은 기존 core를 쓴다.
- 실제 검증: 임시 분석 저장소의 비압축성 Parquet 4개를 사용해 preview 전후 파일 유지, 승인 전
  실행 비활성, 승인 뒤 quota 충족 삭제, 감사 레코드와 체인 검증을 확인했다. 운영 데이터는
  검증 중 변경하지 않았다.
- 최소 검증: Workbench analytics 2개, 기존 retention core 6개, 대상 `py_compile`,
  `git diff --check`, GUI 자동화가 통과했다. 캡처는
  `docs/verification/screenshots/2026-08-07/retention-gui/`에 있다.
- 남은 범위: 전체 GUI 통합 목표는 계속 진행 중이며 다음 저장 기능은 closed backup 또는 workspace
  portability다. 전체 suite와 성능·장시간 검증은 마지막 Ultra에서 수행한다. 현재 변경은 아직
  커밋하지 않았다.

## 2026-08-07 Closed backup GUI 수직 기능

- 완료 범위: 분석 Parquet 작업공간을 잠시 quiesce하고 기존 Closed backup 코어로 SQLite
  checkpoint, committed segment hash, manifest ZIP, 네트워크 복사 SHA-256과 감사 체인을 검증하는
  background job을 GUI에서 시작하고 상태·결과를 확인한다.
- 대상 경계: 운영 경로는 기존 계약대로 UNC 또는 원격 매핑 드라이브만 허용한다. 로컬 폴더와
  device namespace는 거부한다. GUI에는 대상 직접 입력·폴더 선택, 작업공간 일시 정지 동의,
  진행 중 프로그램 종료 차단을 제공한다.
- 실제 검증: 임시 analytics workspace의 Parquet segment를 백업했고 테스트에서만 로컬 폴더를 원격
  공유로 분류했다. 목적지 ZIP과 응답 SHA-256 일치, 감사 레코드 1개, 백업 뒤 read-only 조회 재개를
  확인했다. 운영 정책의 로컬 폴더 거부는 기존 코어 테스트로 유지된다.
- 최소 검증: Workbench analytics 3개와 기존 Closed backup core 7개, 대상 `py_compile`,
  `git diff --check`, GUI 자동화가 통과했다. 1280/768/390 캡처는
  `docs/verification/screenshots/2026-08-07/closed-backup-gui/`에 있다.
- 남은 범위: 저장 생명주기 GUI는 2/3 완료이며 workspace portability가 남았다. 전체 suite,
  실제 네트워크 공유 장애·대용량·장시간 검증은 마지막 Ultra에서 수행한다. 현재 변경은 아직
  커밋하지 않았다.

## 2026-08-07 Workspace portability GUI 수직 기능

- 완료 범위: 전체 Workbench data root를 서비스 종료 뒤 결정적 `.nvspkg`로 내보내고, package
  hash·manifest·SQLite integrity/schema·identity 충돌 dry-run 뒤 비어 있는 새 폴더로 승인형
  가져오기를 수행하는 GUI를 추가했다.
- 안전 경계: 현재 실행 중인 data root에는 import하지 않는다. dry-run은 대상 폴더를 만들거나
  변경하지 않으며, package 경로·destination·SHA-256·크기·5분 만료를 결합한 승인 hash가
  재검사 결과와 일치해야 import한다. export는 active Run과 저장 job을 차단하고 모든 runtime
  writer/listener를 닫은 뒤 수행하므로 완료 후 재시작이 필요하다.
- 실제 검증: 임시 Workbench에서 프로젝트를 만든 뒤 runtime을 닫아 export하고, 별도 control
  runtime의 GUI/API로 dry-run 무변경, 승인 전 import 비활성, clean import와 Project ID 보존을
  확인했다. GUI export도 서비스 종료 뒤 실제 패키지 파일과 manifest/hash 결과를 만들었다.
- 사용 주의: DPAPI key는 Windows 사용자에 결합되므로 다른 사용자나 PC로 이동한 Vault 암호와
  보호 키는 자동 복호화되지 않는다. GUI에 이 제한을 표시했다.
- 최소 검증: Workbench analytics 4개와 core portability 1개, 대상 `py_compile`,
  디자인 토큰 검사, `git diff --check`, 실제 GUI 자동화가 통과했다. 1280/768/390 자료는
  `docs/verification/screenshots/2026-08-07/portability-gui/`에 있다.
- 저장 생명주기 GUI는 retention, Closed backup, portability까지 3/3 완료했다. 전체 GUI 통합
  목표는 계속 진행 중이며 다음 작업은 capability 대 GUI 노출 감사를 갱신하는 것이다. 현재 변경은
  아직 커밋하지 않았다.

## 2026-08-07 Syslog Live Viewer Workbench 재통합

- 완료 범위: 기존 `CAP.UI.VIEWER.STATE`의 bounded model/view를 실제 실행 진입점인 Workbench의
  Syslog 화면에 연결했다. 프로젝트별 UUIDv7 cursor로 1초마다 신규 이벤트만 조회하며, `Ctrl+Space`
  또는 버튼으로 표시만 일시정지하고 수집·SQLite 저장·source cursor는 계속 진행한다.
- 상태/상한: 수집기 실행 여부를 Live/수집 중지로 표시하고 API 실패는 연결 끊김으로 표시한다.
  최대 화면 200행, pending 1,000행, 재개 catch-up 50행과 dropped/sampled 분리를 기존 controller가
  유지한다. 프로젝트 전환은 화면·cursor·listener 통계를 원자적으로 초기화하고 stale 응답을 버린다.
- 실제 검증: 실제 loopback UDP listener에서 최초 2건을 렌더링하고 표시 정지 중 6건을 추가로
  수집·저장했다. 화면은 2행과 render cursor 2를 유지한 채 수신/저장 8, pending 6이 됐고 재개 후
  8행과 render cursor 8로 catch-up했다. 별도 자동 테스트에서는 4건 수집·저장과 수신기 중지 상태를
  검증했다.
- 최소 검증: 신규 Workbench 수직 테스트와 기존 Live Viewer 테스트 5개, 대상 `py_compile`, 실제
  GUI 자동화가 통과했다. 1280/768/390 캡처는
  `docs/verification/screenshots/2026-08-07/syslog-live-viewer-gui/`에 있다.
- 남은 범위: 전체 GUI 통합 목표는 계속 진행 중이다. 다음 capability 대조에서는 내부 인프라 기능과
  별도 사용자 조작이 필요한 기능을 구분해 다음 미노출 수직 기능 하나를 선정한다. 전체 suite,
  고부하 장시간 수집과 NVDA/DPI matrix는 마지막 Ultra 검증에서 수행한다. 현재 변경은 아직
  커밋하지 않았다.

## 2026-08-10 Windows 환경 사전점검 GUI 수직 기능

- 완료 범위: `CAP.WIN.PREFLIGHT` 코어를 인증 Workbench API와 새 `환경 점검` 화면에 연결했다.
  사용자는 IPv4/IPv6, TCP/UDP, loopback/LAB NIC, exact bind 주소·포트, dual-stack, interface,
  동적 포트 opt-in, 원격 CIDR, 기존 firewall rule/program/lease를 최대 32개 endpoint 계획으로
  구성하고 전체 계획을 한 번에 검사할 수 있다.
- 안전 경계: 화면과 API는 서비스·firewall·route를 변경하지 않는다. LAB NIC는 명시적 읽기 전용
  검사 동의를 요구하고 exact CIDR/rule/lease가 없으면 코어에서 차단한다. Wildcard는 검증된 서명
  정책 발급 경로가 없으므로 임의 승인 checkbox로 우회하지 않고 비노출한다. 원격 protocol probe는
  각 실제 기능 시작 단계에 남겨 둔다.
- 결과: Local/Firewall/Remote 세 readiness 축, 안정된 error code, endpoint별 issue, 계획 SHA-256,
  host mutation 없음과 diagnostic socket 해제를 GUI에 표시한다. 확인용 exclusive bind socket은 API
  응답 전에 항상 닫으므로 독립 진단이 실제 listener 자원을 점유하지 않는다.
- 실제 검증: 실제 Windows PowerShell inspector와 loopback TCP free port로 `LOCAL_BOUND`,
  `FIREWALL_SCOPED`, READY를 확인하고 응답 직후 같은 포트를 재bind했다. 실제 점유 socket은
  `ENDPOINT_OWNED_BY_ANOTHER_PROCESS`와 NOT READY로 차단됐고, LAB NIC 미동의 API 요청은 inspector
  실행 전에 400으로 거부됐다.
- 최소 검증: 신규 GUI/API 테스트, 기존 Windows preflight와 Workbench runtime 회귀 22개,
  대상 `py_compile`, 실제 Qt GUI 자동화가 통과했다. 1280/768/390과 점유 포트 화면은
  `docs/verification/screenshots/2026-08-10/windows-preflight-gui/`에 있다.
- 남은 범위: 전체 GUI 통합 목표는 계속 진행 중이다. 실제 elevated ActiveStore firewall/GPO fixture,
  remote DUT probe matrix, wildcard 정책 발급은 마지막 Ultra 또는 별도 승인 인프라 범위다. 다음에는
  사용자 조작이 필요한 다른 미노출 capability를 계속 감사한다. 현재 변경은 아직 커밋하지 않았다.

## 2026-08-10 성능 증거 판정 GUI 수직 기능

- 완료 범위: 기존 `CAP.QUALITY.PERFORMANCE`의 17개 고정 V1 프로필과 counter 기반 oracle을 인증
  Workbench API와 새 `성능 판정` 화면에 연결했다. 프로필·목표·입력 계약 조회, template-only 계획과
  phase observation 작성, 계획/측정 JSON 불러오기, 판정, phase별 원인·경고·counter delta 확인,
  manifest SHA-256과 결과 JSON 저장을 사용할 수 있다.
- 증거 경계: Workbench는 generator나 collector 부하를 실행하거나 측정값을 만들지 않는다. 템플릿은
  빈 문자열·0·null을 포함하고 `template_only=true`로 표시되며 실제 독립 generator, 환경, topology,
  counter snapshot과 자원 관측값으로 교체해야 한다. 응답도 `measurement_executed_by_workbench=false`를
  보존한다.
- 판정 결과: 동일한 고정 FLOW-DATAGRAM 계획에서 정상 증거는 PASS, sustained 안정 수치 1 미달은
  UNSUPPORTED와 `stable_target_not_reached`, 필수 generator counter unknown은 INCONCLUSIVE와
  `required_counter_unknown`으로 분리됐다. optional counter unknown은 경고로 보존됐다.
- 최소 검증: 신규 Workbench 성능 테스트, 기존 performance core와 Workbench runtime 회귀 26개,
  대상 `py_compile`, 디자인 compliance, `git diff --check`, 실제 Qt GUI 자동화가 통과했다.
  PASS 1280/768/390과 UNSUPPORTED 화면은
  `docs/verification/screenshots/2026-08-10/performance-evidence-gui/`에 있다.
- 남은 범위: 이번 기능은 이미 구현된 성능 oracle의 사용자 판정 경로 완료다. 실제 30분 sustained,
  2시간 duration/mixed-soak를 자동 실행하는 protocol별 독립 generator adapter와 실험실 장비는 별도
  미구현 실행 기능이며 마지막 Ultra 검증으로 완료를 가장하지 않는다. 전체 GUI 통합 목표는 계속
  진행 중이고 현재 변경은 아직 커밋하지 않았다.

## 2026-08-10 대화형 자격 증명 금고 GUI 수직 기능

- 완료 범위: CurrentUser DPAPI 금고의 생성, 같은 ID 버전 교체, 명시적 확인 후 tombstone 폐기, 접근 감사 조회를 Workbench의 `자격 증명` 화면과 인증 Local API에 연결했다.
- 지원 종류: CLI/파일 전송/NETCONF 암호, NETCONF 개인키, SNMP community/USM, RADIUS/TACACS+ shared secret이다. 기존 API 호출에서 `kind`가 생략되면 NETCONF 암호로 처리하는 호환성도 유지한다.
- 비밀 경계: API와 GUI는 공개 메타데이터와 비밀 필드 이름만 반환한다. 평문 비밀 조회(`SECRET_VIEW`)는 노출·캡처·클립보드 위험 때문에 제품 화면에 제공하지 않으며 입력값은 저장 직후 지운다.
- 실제 검증: DPAPI 자격 증명을 생성하고 같은 ID를 version 2로 교체한 뒤 실제 금고 resolve에서 새 비밀만 사용되는지 확인했다. stale version 교체는 409로 차단되고, 폐기 후 resolve는 실패하며 허용/거부 접근 감사에는 SID와 비밀이 포함되지 않는다.
- 최소 검증: `tests.test_workbench_credentials`, `tests.test_interactive_vault`, `tests.test_workbench_runtime` 27개 통과. 1280/768/390 및 감사 화면은 `docs/verification/screenshots/2026-08-10/credential-vault-gui/`에 저장했다.
- 한정 범위: 현재 프로토콜 소비자가 없는 `API_TOKEN` 종류는 GUI에서 제외했다. 전체 GUI 통합 목표는 계속 진행 중이며 현재 변경은 아직 커밋하지 않았다.

## 2026-08-31 실장비 사용 진행도

| 기능 | 현재 상태 | 실장비/사용자 확인 | 남은 주요 검증 |
|---|---|---|---|
| 공통 장비/자격증 | GUI 사용 가능 | 프로토콜 간 장비 재사용, 최초 SSH 키 승인/고정, 장비 삭제 | 전체 동시성·파괴적 삭제 matrix |
| NETCONF | 읽기/쓰기 GUI 사용 가능 | Nokia SR OS capability/get/get-config, Global shared edit-config/commit 반영 | 다중 사용자 충돌·rollback 장시간 matrix |
| SNMP | GET/WALK GUI 사용 가능 | Nokia v2c sysDescr GET 성공, 표 표시·예제 OID | v1/v3·SET·trap 실장비 matrix |
| Syslog | 외부 Lab 수신/생성 가능 | Live Viewer와 외부 NIC bind 경로 구현 | TLS/다중 source·soak |
| 파일 전송 | SFTP/FTP/FTPS/TFTP GUI 사용 가능 | SFTP 실장비 탐색/전송, FTP 장비 LIST 파싱 보정 | 명시적 FTPS 인증서·TFTP 실장비 matrix |
| Flow/IPFIX | 외부 collector GUI 사용 가능 | NetFlow v9 UDP/2055 수신, 1초 자동 갱신, 패킷 트리/SRC-DST 요약 | v5/IPFIX 실장비·template loss·soak |
| NTP | NTPv4 서버/클라이언트 GUI 사용 가능 | Nokia↔PC UDP/123 요청/응답, 서버 요청 기록, W32Time/방화벽 매뉴얼 | 다중 client·lease/rate/fault·soak |
| RADIUS/TACACS+ | 외부 Lab listener 경로 구현 | exact bind/client CIDR GUI/API 연결 | 실장비 AAA 인증/회계/CoA matrix |

- 현재 판정은 '주요 기능 구현 및 부분 실장비 확인'이다. 전체 capability를 release-ready로
  승격하는 최종 Ultra 통합 검증은 아직 수행하지 않았다.
- 상세 변경, 실장비 주소 흐름, 안전 경계와 Git 상태는 `docs/PROJECT_STATE.md` 의
  `2026-08-31 실장비 프로토콜 워크벤치 통합 개선`을 기준으로 한다.
