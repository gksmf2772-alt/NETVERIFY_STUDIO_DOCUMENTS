# Verification Guide

## 1. 자동 검증 명령

### Install

지원 환경은 CPython 3.12 x64다.

```powershell
uv sync --frozen --python 3.12
```

### Test

```powershell
uv run python -m unittest discover -s tests -t . -v
```

현재 구현 속도를 우선하는 집중 검증 명령:

```powershell
.venv\Scripts\python.exe -m unittest tests.test_platform_release tests.test_platform_runtime tests.test_platform_processes tests.test_ui_shell
.venv\Scripts\python.exe -m unittest tests.test_ui_viewer_state tests.test_ui_shell
.venv\Scripts\python.exe -m unittest tests.test_ui_data_table tests.test_ui_viewer_state
.venv\Scripts\python.exe -m unittest tests.test_ui_safe_exposure tests.test_ui_shell
```

### PySide6 V1 safe exposure

```powershell
.venv\Scripts\python.exe -m unittest tests.test_ui_safe_exposure tests.test_ui_shell
.venv\Scripts\python.exe tools\capture_ui_safe_exposure.py docs\verification\screenshots\2026-08-05\ui-safe-exposure
node "$env:USERPROFILE\.codex\skills\superloopy-frontend\scripts\ds-compliance.mjs" DESIGN.md src\netverify\ui\shell.py src\netverify\ui\capabilities.py src\netverify\ui\exposure.py
```

- 잘못 `implemented`로 주입한 POST-V1 profile과 NMS 네 화면 밖 capability가 navigation/model에 0개인지 확인한다.
- topology/assignment, 일반 comparison, JUnit/CSV/PDF/HTML export, Run pause/resume, NETCONF regular/writable/Watchdog command가 0개인지 확인한다.
- V1 허용 command라도 실제 `UiCommandBinding` callback이 없으면 action/placeholder를 만들지 않는지 확인한다.
- 390px에서는 허용 action과 manifest refresh가 `명령` overflow에 있고 768/1280px에서는 handler가 연결된 action만 표시되는지 확인한다.

### PySide6 bounded data table

```powershell
.venv\Scripts\python.exe -m unittest tests.test_ui_data_table
.venv\Scripts\python.exe tools\capture_ui_data_table.py docs\verification\screenshots\2026-08-05\ui-data-table
node "$env:USERPROFILE\.codex\skills\superloopy-frontend\scripts\ds-compliance.mjs" DESIGN.md src\netverify\ui\data_table.py src\netverify\ui\data_table_state.py
```

- 1천만 행 fixture는 요청된 최대 200행만 생성하고 전체 행을 메모리에 만들지 않는다.
- UI는 opaque cursor를 해석하지 않고 page request signal만 내보내며 DB·network·대량 filter·export를 실행하지 않는다.
- 네 페이지를 조회해도 cache 400행을 넘지 않고, live pending 50행 중 tail 10행만 표시하는 최소 경계를 확인한다.
- `QAbstractTableModel/QTableView`와 delegate를 사용하고 cell `QWidget`은 0개인지 확인한다.

### Portable one-dir build

`PyInstaller==6.21.0` 승인·설치 후 Windows CPython 3.12 x64에서 실행한다.

```powershell
.venv\Scripts\python.exe tools\build_portable.py --version 1.0.0 --build-id <build-id>
.venv\Scripts\python.exe tools\smoke_portable.py .codex-tmp\portable-build\NetVerifyStudio-1.0.0-windows-x64.zip --receipt .codex-tmp\portable-build\offline-smoke-receipt.json
```

생성된 folder는 `nvs-bundle.exe verify <folder>`로, ZIP은
`nvs-bundle.exe verify-zip <zip>`으로 확인한다. 스모크는 깨끗한 압축 해제 폴더에서
five-role 별도 PID, Windows CPython 3.12 x64, UI readiness, Engine/worker/storage ping,
CLI loopback UDP Syslog, 외부/Linux runtime 요청 0건과 program directory write 0건을
영수증으로 검증한다.

### Spec inventory

```powershell
uv run python tools/check_spec_counts.py
```

### Traceability structure

```powershell
uv run python -m tools.traceability check
```

- FR 257개, capability 95개, AC 59개의 정의와 matrix 양방향 집합을 대조한다.
- 현재 bootstrap 원장은 NETCONF 14개, repository 1개, Syslog 12개와 SNMP
  notification 8개, Scenario 12개, SNMP agent 5개, Local API 4개, Command CLI 1개, Traceability 1개, Protocol baseline 1개, Typed redaction 1개, Security evidence protection 3개, interactive vault 1개, Worker process isolation 4개, Worker supervision 1개, segmented ingest 8개, DuckDB query 1개, local workspace 2개, retention sweep 1개, closed backup 1개, Evidence export 2개, artifact index 1개, runtime clock 1개, counter profile 2개, environment snapshot 3개, completeness verdict 1개, Run/Step record 3개, Project model 2개, Endpoint profile 1개, Inventory import 1개, 합계 99개 edge가 executable case로 연결되고 171개가 pending인
  상태로 구조 검사를 통과한다.
- release 차단 검사는 `uv run python -m tools.traceability check --release-gate`다. 남은
  171개 edge가 모두 실제 case로 연결되기 전에는 실패가 정상이다.

### Build capability manifest and traceability acceptance

```powershell
uv run python -m tools.capability_manifest generate
uv run python -m tools.traceability check
uv run python -m unittest tests.test_traceability_acceptance tests.test_traceability tests.test_scenario_profiles -v
```

- 원장의 95개 capability와 finite action profile마다 role·target·독립 support verdict가 정확히 하나인지 확인한다.
- executable case result key와 `verifies` ownership, matrix FR exact set과 acceptance union을 양방향 대조한다.
- `implemented`/`interop-verified` verdict는 capability-specific profile로 code/test/doc를 exact hash binding하고, 다른 capability evidence 차용을 차단한다.
- `planned`/`experimental`/`unsupported` capability가 UI command를 노출하지 않는지 확인한다.
- role, target, profile 중복·병합, result-key merge, verifies 제거, hash drift, unsupported 승격과 experimental warning 누락 mutation을 각각 거부한다.
- `--release-gate`는 현재 남은 171개 edge와 미구현 V1 MUST capability 때문에 실패하는 것이 정상이다.

### Segmented ingest Parquet writer

```powershell
uv run python -m unittest tests.test_segmented_ingest_core tests.test_segment_writer_core tests.test_parquet_segment tests.test_segment_writer_process_recovery tests.test_segment_ingest_acceptance tests.test_storage_repository -v
```

- `pyarrow==25.0.0`의 ZSTD Parquet 2.6 header/footer, canonical bulk v2 schema, row count·schema version·min/max timestamp statistics와 exact readback을 검증한다.
- SQLite M1 source, PyArrow readback, catalog-COMMITTED file만 선택하는 generated DuckDB 1.5.5 query의 schema/count/PK set·digest/semantic digest가 모두 같은지 대조한다.
- bounded memory/spill queue의 high-water·policy·drop/spill/recovery count와 single-writer OS lock, PREPARING→partial→footer/readback→hash→rename→segment/artifact COMMITTED 순서를 검증한다.
- Windows Job worker를 prepare/temp/footer/rename/catalog-commit 각 경계에서 실제 종료하고 descendant 0, duplicate/lost committed row 0, valid resume와 invalid partial/orphan/missing/corrupt의 quarantine/INCONCLUSIVE를 확인한다.

### DuckDB read-only analytics query

```powershell
uv run python -m unittest tests.test_duckdb_query tests.test_duckdb_query_acceptance tests.test_parquet_segment tests.test_segment_writer_core -v
```

- caller SQL 없는 typed request만 받고 project/run/protocol/device/schema/start-inclusive·end-exclusive time/keyset cursor를 bind parameter로 적용하는지 검증한다.
- SQLite의 COMMITTED segment/artifact metadata를 Arrow snapshot으로 고정하고 exact Parquet `filename` 경로와 join하며, 실제 질의 connection은 `read_only=True`인지 확인한다.
- segment/file/row/byte/result/filter/memory bound, deterministic `(received_at_ns,event_id)` pagination, query/snapshot SHA-256·scan/result/truncation evidence를 검증한다.
- PREPARING segment, fixture format, artifact/file 누락, Parquet byte 변조, SQLite-only context 변조, 경로 이탈과 raw SQL 입력이 모두 fail-closed인지 확인한다.
- 질의 후 product Parquet hash/mtime가 같고 product workspace 안에 `.duckdb` scratch가 남지 않는지 확인한다.

### Windows local workspace gate

```powershell
uv run python -m unittest tests.test_workspace_policy tests.test_workspace_policy_acceptance tests.test_segment_writer_core -v
```

- 실제 Windows 임시 경로의 DRIVE_FIXED와 NTFS/ReFS를 검사하고 workspace 생성 후 같은 Win32 metadata로 재검사한다.
- UNC/device namespace, mapped/remote/nonfixed, unsupported/read-only volume과 각 reparse/cloud attribute mutation을 fail-closed 확인한다.
- OneDrive root, redirected/불명확 Documents와 거부된 생성/catalog open의 file mutation 0건을 확인한다.

### Recoverable retention sweep

```powershell
uv run python -m unittest tests.test_retention_sweep tests.test_retention_process_recovery tests.test_retention_acceptance tests.test_duckdb_query tests.test_duckdb_query_acceptance -v
```

- age와 byte quota가 가장 오래된 eligible COMMITTED segment만 고르고 LOCKED·OPEN·LEGAL_HOLD run과 segment/artifact reference를 보존하는지 확인한다.
- actual DuckDB read-only query가 exact segment lease를 실행 끝까지 유지하고, sweep가 lease drain 뒤 tombstone→file delete→hash-chain audit 순서로 진행하는지 확인한다.
- 다섯 journal 경계의 실제 Windows Job 종료와 query worker 종료 후 재시작이 audit 1건, live index·lease·orphan Parquet 0건으로 수렴하는지 확인한다.

### Closed network-share backup copy

```powershell
uv run python -m unittest tests.test_closed_backup tests.test_closed_backup_process_recovery tests.test_closed_backup_acceptance -v
```

- Engine shutdown assertion과 shared writer closure 뒤 전체 SQLite checkpoint·quick-check·backup API snapshot 및 COMMITTED segment/artifact hash를 확인한다.
- canonical per-file manifest를 가진 deterministic ZIP만 Win32 UNC/mapped-remote 판정 대상에 partial→fsync→hash→rename으로 복사하고 actual local target은 mutation 전에 거부한다.
- 동일 snapshot 무복사, 변경 snapshot 1개 추가 복사와 checkpoint/local-finalize/copy-partial/destination-commit/audit의 실제 Job kill 재개가 audit 1건·stale path 0건으로 수렴하는지 확인한다.

### Typed secret redaction

```powershell
uv run python -m unittest tests.test_redaction tests.test_redaction_acceptance -v
```

- `SecretValue`의 직접 `str`/`repr`/formatting과 실제 logging에서 plaintext canary 0건을 확인한다.
- nested dataclass·mapping·list·tuple·set을 동일한 typed redaction 경로로 처리하고 deterministic UTF-8 JSON을 생성한다.
- 같은 JSON bytes를 ZIP export에 넣어 serialization과 export가 다른 redaction 규칙을 사용하지 않는지 확인한다.
- typed metadata 제거 mutation은 log·JSON·export canary scanner가 모두 탐지하고, cycle·redacted key collision·unsupported value는 secret-safe 오류로 실패해야 한다.
- 이 로컬 edge는 AC-SEC-001의 전체 DB·Parquet·clipboard·diagnostic/crash E2E나 vault/evidence protection 완료를 뜻하지 않는다.

### Secret evidence protection

```powershell
uv run python -m unittest tests.test_artifact_crypto tests.test_dpapi tests.test_evidence_protection tests.test_evidence_protection_acceptance tests.test_evidence_bundle -v
```

- ciphertext commit 전에 data-key별 nonce를 append-only 파일로 원자 생성·fsync하며, 미완료 예약도 재시작 뒤 재사용하지 않는지 확인한다.
- AES-256-GCM envelope의 AAD와 nonce/tag/ciphertext hash, key reference 및 commit receipt 변조를 거부한다.
- 실제 Windows DPAPI CurrentUser로 감싼 project data key가 같은 사용자 재시작 뒤에만 복호화되는 로컬 round-trip을 확인한다.
- artifact scope·purpose·발급/만료 시간에 맞는 decrypt/view/export만 허용하고 allow/deny audit commit 실패 시 결과를 반환하지 않는다.
- durable vault/evidence/audit 파일과 ciphertext export에서 plaintext canary가 0건인지 확인한다.
- 다른 Windows 사용자 거부와 전체 Engine/worker DB·Parquet·clipboard·diagnostic/crash 표면은 별도 출시 acceptance로 남는다.

### Interactive DPAPI credential vault

```powershell
uv run python -m unittest tests.test_dpapi tests.test_interactive_vault tests.test_interactive_vault_acceptance -v
```

- 실제 effective Windows token SID를 vault owner로 고정하고 같은 로그인 사용자에서 create→close→reopen→resolve가 되는지 확인한다.
- password/private-key/community/token의 secret field만 DPAPI CurrentUser로 보호하고 SID·ID·kind·label·version·public field·secret field 이름을 entropy에 결합한다.
- append-only create, expected-version CAS rotation과 tombstone, purpose 제한 및 durable allow/deny audit가 실패 시 secret 반환을 차단하는지 확인한다.
- NETCONF endpoint가 credential 원문 대신 reference를 넘기고 resolver가 한 연결 시도용 typed password/private-key를 반환하며 이후 clear하는지 확인한다.
- 실제 다른 local account 검증은 `NETVERIFY_TEST_OTHER_LOCAL_USER`와 `NETVERIFY_TEST_OTHER_LOCAL_PASSWORD`를 제공하면 `LogonUserW` impersonation으로 실행된다. 현재 환경에서는 이 1개 case가 skip되므로 출시 완료 근거가 아니다.

### Worker process/Job isolation

```powershell
uv run python -m unittest tests.test_worker_process_isolation tests.test_scenario_process_recovery tests.test_scenario_recovery tests.test_scenario_runner -v
```

- worker root가 suspended 상태로 생성되고 Job 할당과 limit 설정이 끝난 뒤에만 resume되는지 확인한다.
- Job에서 조회한 CPU hard cap, job committed-memory, active-process, `KILL_ON_JOB_CLOSE` 값이 요청한 limit와 일치하고 breakaway flag가 0인지 확인한다.
- parser/collector 외부 bytes는 bounded request 파일로만 worker에 전달하고 Engine은 request/role/operation/input-hash와 exact field/type를 검증한 flat internal result만 수용한다.
- excess child와 `CREATE_BREAKAWAY_FROM_JOB` 시도는 Windows가 거부하거나 Job 안에 남겨 close 시 종료해야 한다.
- 의도적으로 멈춘 blocking worker와 descendant가 deadline에서 해당 Job만 종료되고 active/live descendant 0이 되는지 확인한다.
- heartbeat, generation, restart, incomplete event와 memory/handle threshold는 아래 `CAP.WORKER.SUPERVISION` 검증에 포함한다.

### Worker health supervision

```powershell
uv run python -m unittest tests.test_worker_supervision tests.test_worker_process_isolation tests.test_scenario_process_recovery tests.test_scenario_recovery tests.test_scenario_runner -v
```

- heartbeat의 instance ID·generation·Job-member PID·monotonic sequence와 queue/open-event 상태를 exact field로 검증한다.
- OS에서 private memory와 handle count를 직접 읽고 연속 sample의 증가율까지 evidence에 보존한다.
- crash·malformed/missing heartbeat·memory/handle threshold가 해당 listener만 `DEGRADED`로 만들고 Job descendant 0을 남기는지 확인한다.
- queued/open work의 drop·`INCOMPLETE_WORKER_CRASH` 수와 bounded restart의 새 instance ID·generation을 확인한다.
- 실패 Job과 별도인 healthy peer의 PID·instance·generation·heartbeat가 유지되는지 확인한다.
- 이 로컬 검증은 AC-ISO-001의 mixed-load p95나 외부 workload 상호운용 완료를 주장하지 않는다.

### API-backed command CLI

```powershell
uv run python -m unittest tests.test_command_cli_acceptance tests.test_scenario_profiles tests.test_traceability -v
```

- 문서화된 12개 명령 변형이 인증된 IPv4 loopback Local API request로만 변환되는지 확인한다.
- mutation의 request/idempotency key와 cancel/listener의 state-version CAS, canonical body를 확인한다.
- Run terminal·approval·usage·API/transport error의 stdout/stderr와 exit code 0~6을 실제 subprocess로 확인한다.
- bootstrap token은 명령 인수나 평문 환경변수가 아니라 stdin pipe 또는 상속 descriptor로만 전달한다.
- CLI package가 repository, vault/security, protocol adapter, API server를 직접 import하지 않는지 확인한다.

### Authenticated loopback Local API

```powershell
uv run python -m unittest tests.test_api_runtime tests.test_api_websocket tests.test_local_api tests.test_local_api_control tests.test_inventory_import_acceptance tests.test_storage_repository tests.test_project_device_service tests.test_project_model_acceptance tests.test_endpoint_profile_acceptance tests.test_run_state_service -v
```

- `0.0.0.0` bind 거부와 missing/expired/wrong-process bootstrap token의 동일한 401
  응답을 확인한다.
- 실제 `127.0.0.1` HTTP에서 Project/Device/Endpoint와 Run/Step
  create/get/list/transition을 확인한다.
- terminal Run의 manifest와 evidence-verification route가 live Run/Step API와
  byte-equivalent JSON snapshot을 반환하는지 확인한다.
- mutation의 `Idempotency-Key`/`X-Request-ID`, Run/Step `If-Match` CAS,
  재시작 후 동일 retry의 exact 응답, command hash 충돌·ambiguous IN_PROGRESS
  fail-closed와 hash-chain audit를 확인한다.
- list cursor가 원본 ID가 아닌 scope-bound opaque token이고 limit 200을 넘지
  못하는지 확인한다.
- 실제 RFC 6455 handshake와 인증 비노출, control/error/assertion 우선순위 보존,
  bulk-only sampling의 `dropped_bulk_count`, signed cursor 이후 durable REST
  event query 복구를 확인한다.
- Service mTLS clientAuth 인증서, exact fingerprint와 Ed25519-signed
  CIDR/method/path ACL, 인증서 누락·불일치·ACL 불일치의 선차단을 확인한다.
- CSV/JSON inventory preview/commit, Run approve/reject/cancel, session/listener
  lifecycle의 exact replay, hash·CAS mutation-zero와 cursor pagination을 확인한다.

### Safe Scenario runner and Run evidence

```powershell
uv run python -m unittest tests.test_scenario_parser tests.test_scenario_model tests.test_scenario_safety tests.test_scenario_bounds tests.test_scenario_event_matcher tests.test_scenario_version_snapshot tests.test_scenario_runner tests.test_scenario_profiles tests.test_run_state_service tests.test_evidence_run_manifest tests.test_evidence_run_record_acceptance tests.test_evidence_runtime_clock tests.test_evidence_counter_profile tests.test_evidence_environment_snapshot tests.test_evidence_completeness tests.test_evidence_artifact_index tests.test_evidence_bundle tests.test_artifact_crypto tests.test_local_api tests.test_storage_repository tests.test_traceability -v
```

- PyYAML SafeLoader의 canonical round-trip과 JSON Schema `schema_version`,
  alias/anchor/tag/duplicate/code payload 차단을 확인한다.
- setup→sequence/parallel/event.await→assertion→cleanup 순서, branch/for_each,
  step timeout과 seed-bound allowlisted retry를 확인한다.
- 비멱등 retry binding 누락은 dispatch 전에 실패하고 실제 attempt 수는 terminal
  Step과 manifest에 동일하게 남는지 확인한다.
- 위험 safety class는 immutable Scenario version과 scenario/parameter/inventory/policy/fixture
  hash에 결합된 현재 승인 없이는 Run 생성·adapter dispatch 전에 실패하는지 확인한다.
- expanded step/branch/parallel/for_each/nesting/retry/timeout 제한과 bounded regex의
  pattern/input/repeat/work/time budget, runtime 초과 시 branch ERROR·cleanup을 확인한다.
- event matcher의 exact source/window/collector health/count/sequence/within과
  duplicate/wrong-source/out-of-window exclusion, SQLite reopen·adapter evidence를 확인한다.
- save별 immutable Scenario content/hash와 Run 진입 시 parameter/inventory/effective-config
  snapshot 분리, 동일 입력의 action-plan/oracle hash 재현을 확인한다.
- absent/unsupported capability가 preflight ABORTED 또는 zero-attempt
  NOT_APPLICABLE가 되며 PASSED에 합산되지 않는지 확인한다.
- Evidence ZIP의 manifest/verdict, typed-redacted event/transcript, non-secret raw와
  artifact별 disposition/reason/hash/size/provenance/linkage를 독립 verifier로 확인한다.
- default bundle의 secret 원본과 평문 canary 0건, 유효한 Run-scoped export grant에서만
  encrypted blob/key reference 연결, 누락·변조·plaintext disposition·key 단절 차단을 확인한다.
- Artifact index의 media/schema/plaintext·ciphertext hash/size/provenance/redaction state와
  Run·segment·row linkage가 schema v9 close/reopen 뒤에도 lossless한지 확인한다.
- 등록 전후 실제 byte hash/size 변조, missing owner, orphan segment, dangling row와
  path traversal·secret encryption/redaction 불일치가 persistence 전에 차단되는지 확인한다.
- Counter envelope의 host/window/provider/version/privilege/deployment/interface/direction/unit/filter/interval/epoch와
  known/unknown/not_applicable 불변식, stage requirement가 SQLite·Manifest 재개봉 뒤에도
  무손실인지 확인한다.
- Transport와 semantic chain 또는 이종 unit의 직접 등식을 거부하고 profile-bound
  cardinality transform이 양쪽 chain/unit을 정확히 결합하는지 확인한다.
- scenario version/hash/seed, parameter hash, inventory snapshot, actor/test-case,
  terminal Run/Step이 immutable manifest로 reopen 후에도 검증되는지 확인한다.
- export bundle·durable compensation/crash recovery는 이 집중 검증의 완료 범위가 아니다.

### Scenario durable compensation, cancellation and crash recovery

```powershell
uv run python -m unittest tests.test_scenario_process_recovery tests.test_scenario_recovery tests.test_scenario_runner tests.test_run_state_service tests.test_storage_repository tests.test_scenario_profiles tests.test_traceability -v
```

- 외부 action 전에 compensation과 cleanup plan이 canonical hash·idempotency key로
  SQLite에 먼저 commit되는지 확인한다.
- 모든 nonterminal Run을 reopen 후 복구하고 persisted Run enum에 `RECOVERING`이나
  `PAUSED`를 추가하지 않는지 확인한다.
- compensation 실행 중 중단되면 재시작 후 postcondition을 먼저 검사하여 이미
  수렴한 action을 다시 송신하지 않는지 확인한다.
- side effect 전 cancel은 cleanup 송신 0으로 직접 `CANCELLED`, resource 가능성이
  있으면 `CANCELLING→CANCELLED|ABORTED`가 되는지 확인한다.
- cancel cleanup 중 Engine crash는 `ABORTED_ENGINE_CRASH` 우선순위를 유지하고,
  `continue_on_error`는 후속 cleanup만 실행하며 기존 실패를 성공으로 바꾸지 않는지
  확인한다.
- cleanup/flush 결과, residual resource, recovery error, 비종결 Step 정리와 terminal
  Run 상태가 한 SQLite transaction으로 commit되는지 확인한다.
- Windows root Job을 모든 nonterminal 상태와 cleanup·flush 중 실제 종료해 active/descendant
  0, postcondition 무재송신, 완성 segment/artifact hash 보존을 확인한다.
- 실제 Engine/root Job process-kill, descendant 0과 완성 segment/artifact hash 보존은
  별도 출시 검증 전까지 FR-SCN-008 executable edge로 계산하지 않는다.

### Syslog UDP edge, TCP/TLS, generator

```powershell
uv run python -m unittest tests.test_syslog_udp tests.test_syslog_edge tests.test_syslog_tcp tests.test_syslog_tls tests.test_syslog_generator -v
```

- source timestamp reorder는 source/hostname/app high-watermark와 exact raw timestamp offset을 확인한다.
- TCP는 octet-counting, non-transparent, auto-bounded framing과 connection 격리를 확인한다.
- TLS는 trust, expected SAN, clientAuth EKU, 기간, TLS version/cipher와 negotiated hash를 확인한다.
- generator는 seed ledger, malformed schedule, target/source/count/rate/lease gate와 encrypted exact-wire/semantic replay 구분을 확인한다.
- 모든 listener와 generator는 현재 로컬 검증 범위에서 IPv4 `127.0.0.1`만 허용한다.

### SNMP Trap/Inform receiver and originator

```powershell
uv run python -m unittest tests.test_snmp_notification -v
```

- 실제 `127.0.0.1` UDP에서 v1 Trap, v2c/v3 Trap·Inform과 v3 authPriv를 확인한다.
- legacy listener와 sender는 각각 서명된 `LEGACY_PROTOCOL+EXTERNAL_LISTENER`,
  `LEGACY_PROTOCOL+TEST_TRAFFIC` policy를 socket 생성 전에 검증한다.
- receiver는 duplicate, auth/engine-state 실패, raw PDU와 Inform Response-PDU
  성공/실패를 구분하고 processing delay를 RTT로 기록하지 않는다.
- originator는 count/rate/seed를 고정하고 Inform만 ack, sender RTT,
  timeout/retry를 기록한다. Trap에는 delivery 보장이나 acknowledgement가 없다.

### SNMP v1/v2c policy-gated agent

```powershell
uv run python -m unittest tests.test_snmp_agent -v
```

- v1 GET/GETNEXT/SET과 v2c GET/GETNEXT/GETBULK/SET, scalar/table의 lexicographic
  순서, type/access와 atomic multi-varbind SET을 실제 loopback UDP로 확인한다.
- socket 생성 전 signed `LEGACY_PROTOCOL+EXTERNAL_LISTENER` policy의 exact IP/port,
  client CIDR, version, secret policy ID, rate, response size, lease와 expiry를 확인한다.
- per-OID error/delay/drop/wrong-type/counter-wrap/sequence fixture를 확인한다.
- restart policy `reset`과 exact fixture hash에 결합된 `persist` 상태 및 evidence hash를
  확인하고 community가 evidence/state/error에 남지 않는지 확인한다.

### O-02 protocol baseline

```powershell
uv run python -m tools.protocol_baseline
uv run python -m unittest tests.test_protocol_baseline tests.test_protocol_baseline_acceptance -v
```

- RFC/errata snapshot metadata, 적용/비적용 조항, capability 소유권, 골든 픽스처 매니페스트 해시, oracle 소스 pin, 승인 gate를 검사한다.
- 모든 필수 nested field 제거, fixture/oracle/owner/support marker 변이와 approval hash drift를 거부한다.
- 미승인 O-02 record에 연결된 NETCONF capability가 build capability manifest에서 모두 `unsupported`이며 UI command가 비어 있는지 검사한다.
- 다운로드 cache가 있는 개발 PC에서는 다음 명령으로 exact byte/hash도 다시 확인한다.

```powershell
uv run python -m tools.protocol_baseline --snapshot-dir .codex-tmp/protocol-baseline
```

- 검증 전용 source archive cache가 있으면 공식 tag archive도 같은 방식으로 재검증한다.

```powershell
uv run python -m tools.protocol_baseline --oracle-source-dir .codex-tmp/oracle-sources
```

- release 차단 검사는 `uv run python -m tools.protocol_baseline --require-approved`다. owner·golden fixture·독립 oracle 승인 전에는 실패가 정상이며 연결 capability는 `unsupported`다.

### NETCONF golden fixtures

```powershell
uv run python -m tools.netconf_fixtures check
```

- 12개 artifact의 exact byte/SHA-256, RFC 참조, O-02 역할 10개, 디렉터리 파일 집합을 검사한다.
- base:1.0 EOM과 base:1.1 chunked framing을 실제로 decode하고 XML root, message-id, operation을 대조한다.
- DTD/entity 선언, 잘못된 chunk 길이, 누락 역할, 파일 변조를 거부한다.
- fixture 정의나 schema를 의도적으로 변경했을 때만 다음 명령으로 corpus를 재생성한다.

```powershell
uv run python -m tools.netconf_fixtures generate
uv run python -m tools.netconf_fixtures check
```

- `*.wire`는 SHA-256에 결합된 exact octet이므로 편집기나 Git의 줄바꿈 정규화를 적용하지 않는다.
- JSON schema 파일은 엄격한 JSON이다. Ruff formatter에 JSON 경로를 직접 넘기지 않으며 단위 테스트에서 파싱 가능 여부를 검사한다.

### NETCONF incremental codec

```powershell
uv run python -m unittest tests.test_netconf_codec -v
```

- 양측 hello는 base:1.1 광고 여부와 무관하게 EOM으로 처리한다.
- 두 hello가 모두 base:1.1을 광고한 뒤의 첫 application message부터 chunked framing을 사용한다.
- delimiter/chunk가 byte 단위로 분할되거나 여러 message가 한 번에 병합·pipeline되어도 완성된 XML만 순서대로 publish한다.
- capability URI와 NETCONF XML namespace를 구분하고 rpc/rpc-reply message-id를 강제한다.
- UTF-8이 아닌 XML, DTD/entity, 잘못된 namespace/chunk, 불완전 XML, buffer/message/chunk/node/depth/attribute/text limit 위반을 publish 전에 거부한다.
- `tests/cases/netconf-codec-profile.json`이 기본 limit과 exact fixture manifest hash를 고정한다.

### NETCONF session/RPC correlation

```powershell
uv run python -m unittest tests.test_netconf_session -v
```

- 인증·host-key 검증이 완료된 SSH context만 port 830의 `netconf` subsystem을 열 수 있다.
- plaintext credential 대신 `credential_ref`만 session 경계를 통과한다.
- generic session은 get/get-config/close-session/create-subscription만 허용하고 write 또는 복수 operation RPC를 wire 전에 차단하며, close-session reply 뒤 transport를 종료한다.
- concurrent/pipelined RPC reply는 도착 순서가 달라도 message-id로 정확히 상관한다.
- rpc-error type/tag/severity/app-tag/path/message/info를 구조화하고 원문 reply를 보존한다.
- RFC 5277 notification은 bounded queue로 RPC lifecycle과 독립 전달한다.
- timeout, cancel, unknown reply, EOF와 queue overflow는 pending state를 정리하고 전체 session을 fail-closed로 종료한다.
- `tests/cases/netconf-session-profile.json`이 SSH/session bound와 codec/fixture hash를 고정한다.
- 실제 SSH socket, 인증 library, 장비와 외부 상호운용은 이 테스트에 포함되지 않는다.

### NETCONF read request builder

```powershell
uv run python -m unittest tests.test_netconf_read_requests -v
```

- RFC 6241 `get`, `get-config`, `close-session` RPC를 호출자가 제공한 bounded
  message-id로 결정적으로 생성한다.
- `candidate`, `startup`, XPath는 peer hello의 정확한 capability URI가 있을 때만
  허용하고, 거부 경로는 `NetconfSession` write 전에 끝난다.
- subtree filter는 여러 최상위 element를 허용하되 DTD/entity/comment/PI와
  비정상 UTF-8, 최상위 text, size/node/depth/attribute/text limit 위반을 거부한다.
- namespace를 canonical prefix로 직렬화하며 RFC 6241 wildcard 의미를 보존하도록
  namespace가 없는 subtree element에는 `xmlns=""`를 명시한다.
- XPath filter는 로컬에서 평가하지 않고 빈 `<filter type="xpath" select="..."/>`
  형태로만 전송하며, expression과 prefix/namespace binding에 hard limit을 적용한다.
- `tests/cases/netconf-read-request-profile.json`이 source/session/codec/fixture hash,
  capability gate, limit과 외부 상호운용 미완료 경계를 고정한다.

### RFC 5277 notification subscriber

```powershell
uv run python -m unittest tests.test_netconf_notifications -v
```

- peer hello의 base/notification capability와 exact capability-set hash에
  `create-subscription` 요청을 결합한다.
- default/explicit stream, subtree와 capability-gated XPath filter,
  timezone-aware `startTime`/`stopTime`을 RFC 순서로 결정적으로 생성한다.
- RFC 5277 filter의 `type` 속성은 NETCONF base namespace로 한정하고 request,
  stream, filter, replay time과 live capability drift를 wire 전에 검사한다.
- 한 session의 pending/active subscription은 하나로 제한한다. `:interleave`가
  없으면 `close-session`만 허용하고, bounded replay의 `replayComplete` 뒤에는
  일반 RPC window를 열며 `notificationComplete`에서 subscription을 종료한다.
- RPC reply와 notification marker가 한 SSH read에 합쳐져도 marker 상태를
  유실하지 않는다.
- exact unframed notification XML과 SHA-256을 보존하고 eventTime, event content,
  replay/notification completion marker 순서를 검증한다.
- malformed notification, 잘못된 marker 순서와 queue overflow는 session을
  fail-closed로 종료한다.
- `tests/cases/netconf-notification-profile.json`이 source/test/fixture/RFC/limit,
  local-only release claim과 RFC 8639 제외 경계를 고정한다.
- 실제 장비·독립 oracle 상호운용, stream discovery와 O-02 owner 승인은 이
  테스트에 포함되지 않는다.

### NETCONF candidate confirmed-commit write executor

```powershell
uv run python -m unittest tests.test_netconf_write_policy tests.test_netconf_write_executor tests.test_netconf_session -v
```

- V1 public write path는 `candidate.confirmed` 하나만 노출하며 generic
  `NetconfSession.rpc()`는 계속 read/subscription operation만 허용한다.
- 실행 직전에 open session endpoint, approval expiry, immutable plan context,
  `CONFIGURATION_CHANGE`, exact fixture SHA-256과 live base:1.1/candidate/
  confirmed-commit/validate/rollback-on-error capability를 재검사한다.
- approved configuration은 exact UTF-8 bytes만 받으며 DTD/entity/comment/PI,
  malformed XML, top-level text, unnamespaced top-level data, NETCONF protocol
  element와 byte/node/depth/attribute/text limit 위반을 application RPC 전에
  거부한다.
- 정상 경로는 lock→edit-config→optional validate→persisted confirmed-commit
  →caller-owned post-check→confirm-commit→unlock 순서다.
- 실패와 controlled cancel은 단계에 따라 cancel-commit/discard-changes/unlock을
  시도하며 cleanup RPC 하나가 실패해도 이후 cleanup과 unlock 시도를 계속한다.
- confirmed-commit reply 대기 중 task cancel처럼 서버 적용 여부를 알 수 없는
  경계는 `confirmed_commit_outcome_unknown=true`로 남기고 cancel-commit을
  시도한 뒤 session을 종료한다.
- unlock 실패는 session 종료로 lock release 경계를 강제한다.
- timeout probe는 confirmed-commit 뒤 session을 종료하고 timeout+grace 후 외부
  rollback check의 observed snapshot hash가 exact before-state hash와 같을 때만
  통과한다.
- 결과와 예외에는 configuration/reply plaintext 대신 operation/message-id,
  request/reply SHA-256, outcome과 stable code만 남는다.
- `tests/cases/netconf-write-executor-profile.json`이 source/test/session/public API,
  fixture manifest, RFC 조항, hard limit과 local-only release claim을 고정한다.
- 이 검증은 scripted peer를 사용한다. 실제 DUT, 독립 oracle, 별도 Engine
  process-kill과 O-02 owner 승인을 대체하지 않는다.

### RFC 8525 YANG Library inventory

```powershell
uv run python -m unittest tests.test_netconf_yang_library -v
```

- 골든 chunked rpc-reply와 기존 `NetconfSession` reply에서 RFC 8525
  module-set/module/revision/namespace/location/submodule/feature/deviation,
  schema/datastore/content-id를 구조화한다.
- known keyed collection과 unordered leaf-list를 정렬한 의미 inventory SHA-256은
  message-id·공백·element 순서와 독립적이며 content-id와 unknown raw fragment
  hash를 포함한다.
- unframed rpc-reply와 `yang-library` subtree를 exact bytes/SHA-256으로 보존하고,
  foreign namespace·future element·metadata attribute는 가장 바깥 exact raw
  fragment/path/hash로 별도 보존한다.
- rpc-error, DTD/entity, malformed envelope, duplicate key, invalid
  identifier/revision/namespace, dangling reference와 모든 구조·collection hard
  limit 위반은 inventory publish 전에 stable error code로 거부한다.
- deviation graph는 반복형으로 검사하며 1,100-module acyclic chain은 허용하고
  direct/indirect cycle은 recursion failure 없이 stable error code로 거부한다.
- schema URL retrieval, entity/schema resolver와 network access는 사용하지 않는다.
- `tests/cases/netconf-yang-library-profile.json`이 source/test/public API/
  session/codec/request builder, fixture/manifest hash, RFC 조항, limits와 외부
  상호운용 미완료 경계를 고정한다.

### AsyncSSH NETCONF transport adapter

```powershell
uv run python -m unittest tests.test_netconf_asyncssh_transport -v
```

- port 830, `netconf` subsystem과 `encoding=None` raw byte I/O만 허용한다.
- fingerprint pin 또는 명시적 known-hosts 중 하나를 요구하고, pin mode가
  `~/.ssh/known_hosts`로 fallback하지 않는지 검사한다.
- OpenSSH config, agent, 기본 identity, GSS, host-based, keyboard-interactive,
  compression과 trivial authentication을 끈 exact options를 검사한다.
- `NETCONF-SSH-V1-2026-07`의 KEX/host-key/cipher/MAC allowlist와 canonical
  policy SHA-256을 고정하고 weak/wildcard/duplicate/empty policy를 거부한다.
- password/private-key resolver의 성공·실패·취소 경로에서 adapter 소유 secret을
  best-effort clear하고 backend 오류를 redaction-safe code로 변환한다.
- 인증 후 fingerprint, host-key algorithm, 양방향 cipher/MAC 증거를 재검사한다.
- raw subsystem read/write, unexpected extended data 거부, idempotent close와 기존
  `NetconfSession` hello/RPC 연결을 검증한다.
- `tests/cases/netconf-asyncssh-profile.json`이 dependency, 정책 hash와 endpoint
  contract를 고정한다.
- 이 테스트는 connector를 결정적으로 주입하므로 실제 TCP socket·장비 side effect는
  없다. 실제 TCP loopback은 다음 검증에서 다루고, 장비/독립 oracle interop는
  별도 acceptance로 남긴다.

### AsyncSSH localhost TCP loopback

```powershell
uv run python -m unittest tests.test_netconf_asyncssh_loopback -v
```

- 실제 AsyncSSH client/server socket을 `127.0.0.1`에서 생성한다.
- adapter가 logical remote port 830을 요청했는지 먼저 검사한 뒤, 테스트 connector가
  충돌 없는 OS-assigned listener port로 localhost 연결을 전달한다.
- 고정 `SHA256:` fingerprint + password와 명시적 known-hosts + 암호화된 PKCS#8
  private key 인증을 각각 수행한다.
- raw `netconf` subsystem에서 base:1.1 hello와 `get` RPC/reply를 실제 SSH channel로
  왕복한다.
- 잘못된 pin은 password 인증 시도 전에 차단하고, 잘못된 password는 예외·로그에
  노출하지 않으며, subsystem 거부는 연결을 fail-closed로 종료한다.
- 서버 host/client key와 password/passphrase는 매 실행 시 메모리에서 생성하는
  합성값이며 실제 credential 또는 장비 side effect가 없다.
- `tests/cases/netconf-asyncssh-loopback-profile.json`이 source/profile/fixture hash,
  알고리즘, 인증 mode, localhost-only network scope와 release claim을 고정한다.
- 이 검증은 FR-NCF-001의 로컬 executable 근거다. 물리·가상 장비, 독립 oracle,
  O-02 owner 승인을 대체하지 않는다.

### Compile smoke

```powershell
uv run python -m compileall -q src tests tools
```

### Lint

```powershell
uvx --from ruff==0.12.7 ruff check .
uvx --from ruff==0.12.7 ruff format --check src tests tools
```

### Typecheck

- 아직 도구를 선택하지 않았다.

### Build

- 애플리케이션 build는 아직 없다.

## 2. 수동 기능 검증

### 시나리오 1: 안전한 candidate confirmed-commit plan

- 절차:
  1. candidate/confirmed-commit/cancel-commit을 광고하는 capability fixture를 사용한다.
  2. target allowlist, Lab opt-in, exact schema/fixture, before snapshot과 유효 승인을 제공한다.
  3. `build_write_plan`을 실행한다.
- 기대 결과:
  - lock → edit-config → optional validate → confirmed-commit → confirm → unlock 순서가 생성된다.
  - `CONFIGURATION_CHANGE` safety class와 rollback evidence가 포함된다.
- 실제 결과:
  - Windows DPAPI를 포함한 집중 테스트에서 round-trip, 재시작, 변조 거부와 durable 파일 canary 0건이 통과했다.

### 시나리오 2: 위험한 write 선행 차단

- 절차:
  1. `candidate.regular` 또는 `running.watchdog` path를 요청한다.
  2. 다른 입력은 모두 유효하게 둔다.
- 기대 결과:
  - plan을 만들지 않고 `NETCONF_WRITE_PATH_POST_V1`로 실패한다.
  - network side effect는 0이다.
- 실제 결과:
  - 자동 테스트 후 `docs/PROJECT_STATE.md`에 기록한다.

### 시나리오 3: Secret artifact 보호

- 절차:
  1. data key와 durable nonce reservation fixture를 만든다.
  2. SECRET_BEARING canary를 AES-256-GCM으로 암호화한다.
  3. 동일 AAD/key로 복호화하고 AAD/ciphertext/key를 각각 변조한다.
  4. data key를 DPAPI CurrentUser로 wrap/unlock한다.
- 기대 결과:
  - 정상 round-trip만 성공한다.
  - 모든 변조와 다른 context가 거부된다.
  - serialized envelope에 plaintext canary가 없다.
- 실제 결과:
  - 자동 테스트 후 `docs/PROJECT_STATE.md`에 기록한다.

### 시나리오 4: Traceability/O-02 선행 차단

- 절차:
  1. 정상 원장에 FR matrix edge 누락 또는 다른 capability의 FR을 검증하는 case를 주입한다.
  2. O-02 snapshot hash를 제거하거나 pending record의 support marker를 `implemented`로 바꾼다.
  3. 각 validator를 실행한다.
- 기대 결과:
  - 모든 drift와 잘못된 소유권을 거부한다.
  - 승인되지 않은 O-02 record는 반드시 `unsupported`로 유지된다.
  - 일반 구조 검사와 release 차단 검사를 구분해 미완료를 성공으로 오인하지 않는다.
- 실제 결과:
  - 자동 테스트 후 `docs/PROJECT_STATE.md`에 기록한다.

### 시나리오 5: NETCONF 골든 픽스처 무결성

- 절차:
  1. 결정적으로 생성된 corpus를 검증한다.
  2. 임시 corpus의 chunk 길이, fixture byte, 필수 역할, XML DTD/entity를 각각 변조한다.
  3. O-02의 fixture manifest hash와 source-selected oracle image digest를 변조한다.
- 기대 결과:
  - 정상 corpus 12종과 O-02 역할 10개만 통과한다.
  - 모든 변조가 명시적인 검증 오류로 거부된다.
  - source만 선정한 oracle은 runtime image나 상호운용 완료를 주장할 수 없다.
- 실제 결과:
  - 자동 테스트 후 `docs/PROJECT_STATE.md`에 기록한다.

### 시나리오 6: NETCONF framing state machine

- 절차:
  1. base:1.1을 광고하는 양측 hello를 EOM으로 byte 단위 feed한다.
  2. hello와 첫 chunked RPC를 한 번에 병합해 feed한다.
  3. chunked message를 마지막 byte 전후로 나눠 incomplete publish 여부를 확인한다.
  4. confirmed-commit fixture 6개를 pipeline하고 message-id/operation 순서를 확인한다.
  5. base:1.0 fallback과 XML hard-limit 실패 case를 실행한다.
- 기대 결과:
  - framing 전환 지점과 message 순서가 정확하다.
  - incomplete/invalid/over-limit XML은 한 건도 publish되지 않는다.
  - socket·subprocess·장비 side effect는 0이다.
- 실제 결과:
  - `tests.test_netconf_codec` 자동 테스트 17개로 검증한다.

### 시나리오 7: NETCONF session과 RPC correlation

- 절차:
  1. 인증·host-key 검증 증거가 있는 scripted SSH transport를 주입한다.
  2. port 830의 `netconf` subsystem에서 hello를 교환한다.
  3. RPC 두 개를 pipeline하고 reply를 역순으로 반환한다.
  4. rpc-error와 notification을 정상 reply 사이에 전달한다.
  5. timeout, cancel, unknown message-id, EOF와 queue overflow를 각각 주입한다.
- 기대 결과:
  - reply는 정확한 message-id의 pending RPC 하나만 완료한다.
  - rpc-error와 notification 원문/구조 정보가 보존된다.
  - 실패 경로에서 pending RPC와 transport가 남지 않으며 session 재사용이 차단된다.
  - 실제 network·credential side effect는 0이다.
- 실제 결과:
  - `tests.test_netconf_session` 자동 테스트 17개로 검증한다.

### 시나리오 8: strict AsyncSSH adapter 경계

- 절차:
  1. 고정 fingerprint와 password credential reference를 주입한다.
  2. connector에 전달된 trust/auth/algorithm option과 인증 후 negotiation evidence를
     검사한다.
  3. private key + known-hosts 경로를 별도로 실행한다.
  4. host-key/auth/KEX 실패, pin mismatch, weak algorithm, extended data, 취소와
     backend evidence 오류를 각각 주입한다.
  5. adapter를 기존 `NetconfSession`에 연결해 hello와 read RPC를 왕복한다.
- 기대 결과:
  - 암묵적 SSH config/trust/credential source가 사용되지 않는다.
  - adapter 소유 secret은 모든 connection attempt 뒤 best-effort clear된다.
  - 잘못된 신뢰·협상·I/O는 stable error로 실패하고 연결이 닫힌다.
  - 실제 socket 또는 장비 support 완료를 주장하지 않는다.
- 실제 결과:
  - `tests.test_netconf_asyncssh_transport` 자동 테스트 18개로 검증한다.

### 시나리오 9: 실제 localhost SSH/NETCONF 왕복

- 절차:
  1. Ed25519 server/client key와 합성 password/passphrase를 메모리에서 생성한다.
  2. 실제 AsyncSSH server를 `127.0.0.1`의 OS-assigned port에 연다.
  3. 제품 adapter에는 logical port 830 endpoint를 전달하고 시험 connector에서 그
     요청을 확인한 뒤 localhost listener로 연결한다.
  4. fingerprint pin + password와 known-hosts + encrypted private key 경로에서 각각
     NETCONF hello와 `get` RPC를 왕복한다.
  5. wrong pin, wrong password와 rejected `netconf` subsystem을 각각 실행한다.
- 기대 결과:
  - 두 정상 인증 방식 모두 실제 SSH channel에서 hello/RPC 왕복에 성공한다.
  - wrong pin은 사용자 인증 전에 실패한다.
  - 인증·subsystem 실패는 credential을 노출하지 않고 연결을 남기지 않는다.
  - 실제 장비·외부 network·실제 credential side effect는 0이다.
- 실제 결과:
  - `tests.test_netconf_asyncssh_loopback` 자동 테스트 6개로 검증한다.

### 시나리오 10: capability-aware NETCONF 읽기 요청

- 절차:
  1. peer hello capability로 builder를 만들고 get/get-config/close-session을 생성한다.
  2. 여러 최상위 element, qualified element와 unqualified wildcard가 섞인 subtree
     filter를 생성한다.
  3. XPath capability가 있는 경우와 없는 경우에 같은 XPath filter를 요청한다.
  4. candidate/startup capability 누락과 subtree/XPath hard-limit 위반을 주입한다.
  5. 정상 get과 close-session 요청을 기존 `NetconfSession`으로 왕복한다.
- 기대 결과:
  - 같은 입력은 byte 단위로 같은 XML을 만들고 message-id/XML escaping이 보존된다.
  - capability가 없는 datastore/XPath 요청과 unsafe/over-limit filter는 wire 전에
    stable error code로 거부된다.
  - subtree의 namespace와 unqualified wildcard 의미가 outer NETCONF namespace에
    포획되지 않는다.
  - 정상 get은 기존 RPC correlation을 사용하고 close-session reply 뒤 transport가
    닫힌다.
- 실제 결과:
  - `tests.test_netconf_read_requests` 자동 테스트 15개로 검증한다.

### 시나리오 11: YANG Library inventory와 unknown raw XML

- 절차:
  1. 기존 request builder와 `NetconfSession`으로 RFC 8525 subtree get을 실행하고
     골든 YANG Library reply를 전달한다.
  2. module/feature/schema 순서와 message-id만 바꾼 의미상 동일 reply를 파싱한다.
  3. foreign namespace, future element와 metadata attribute를 각각 추가한다.
  4. content-id/feature/unknown raw bytes를 각각 변경한다.
  5. rpc-error, DTD/entity, malformed XML, duplicate key, 깨진 reference와 모든
     parser hard limit을 주입한다.
- 기대 결과:
  - 의미가 같은 known inventory는 동일 SHA-256, 실제 의미 변경은 다른 SHA-256을 만든다.
  - unknown data와 전체 reply/library XML은 exact bytes와 hash로 손실 없이 남는다.
  - 모든 잘못된 입력은 inventory가 생성되기 전에 stable code로 거부된다.
  - socket·장비·schema retrieval·network side effect는 0이다.
- 실제 결과:
  - `tests.test_netconf_yang_library` 자동 테스트 15개로 검증한다.

### 시나리오 12: candidate confirmed-commit write와 rollback

- 절차:
  1. target/Lab opt-in/exact fixture/schema/before-state/승인 context가 결합된 plan과
     candidate/confirmed-commit:1.1을 광고하는 scripted peer를 연다.
  2. validate와 rollback-on-error capability를 각각 켜고 끈 정상 경로를 실행한다.
  3. fixture hash/XML/target/capability/expiry drift를 wire 전에 주입한다.
  4. validate 실패, post-check 거부, controlled cancel, confirmed-commit reply
     대기 중 task cancel, confirm/cancel/discard/unlock 오류를 각각 주입한다.
  5. persisted confirmed-commit 직후 session을 종료하고 timeout+grace 후
     before-state와 같은 hash 및 다른 hash를 각각 반환한다.
- 기대 결과:
  - 정상 경로만 lock/edit/optional validate/confirmed/post-check/confirm/unlock을
    완료한다.
  - pre-wire gate 실패는 application RPC를 하나도 보내지 않는다.
  - 실패·cancel은 stage-correct cancel/discard와 최종 unlock을 시도하고, unlock
    실패 시 session을 종료한다.
  - confirmed-commit 결과를 확정할 수 없는 task cancel은 outcome-unknown을
    기록하고 session을 재사용하지 않는다.
  - timeout rollback은 observed snapshot hash가 exact before-state hash와 같을
    때만 통과한다.
  - 결과 repr/예외에 fixture/reply plaintext가 없다.
- 실제 결과:
  - `tests.test_netconf_write_policy`, `tests.test_netconf_write_executor`,
    `tests.test_netconf_session` 자동 테스트로 검증한다.

### 시나리오 13: RFC 5277 replay subscription 수명주기

- 절차:
  1. base/notification capability를 광고하는 scripted peer로 session을 연다.
  2. explicit stream, NETCONF-qualified subtree filter, 과거 `startTime`과 미래
     `stopTime`을 포함한 subscription을 생성한다.
  3. event notification, `replayComplete`, live event와
     `notificationComplete`를 순서대로 전달한다.
  4. `:interleave` 유무, coalesced reply/marker, request/capability hash drift,
     duplicate subscription과 잘못된 marker 순서를 각각 주입한다.
- 기대 결과:
  - 선택 stream/filter/replay와 peer capability hash가 request/result에 남는다.
  - exact notification XML/hash가 보존되고 bounded replay completion 뒤
    session RPC window와 subscription 종료 상태가 RFC 5277에 맞게 바뀐다.
  - unsupported/drift/duplicate/invalid input은 wire 전에 거부되거나 session을
    fail-closed로 종료한다.
  - socket·장비·credential side effect는 0이다.
- 실제 결과:
  - `tests.test_netconf_notifications` 자동 테스트 18개로 검증한다.

### 시나리오 14: SNMP Trap/Inform 송수신

- 절차:
  1. 서명된 legacy listener/test-traffic policy와 v3 authPriv profile로 loopback
     receiver와 originator를 만든다.
  2. v1 Trap, v2c/v3 Trap과 Inform을 송신한다.
  3. 첫 Inform 응답 drop, 응답 send failure, unused port timeout을 각각 주입한다.
  4. 같은 datagram 재전송, 잘못된 v3 인증과 stale engine state를 주입한다.
- 기대 결과:
  - version/kind, duplicate, auth/engine error와 exact raw PDU가 구분된다.
  - receiver는 request-id에 대응하는 Inform 응답과 processing delay만 기록한다.
  - sender는 Inform 응답을 request-id로 상관해 ack·RTT·timeout/retry를 기록한다.
  - Trap에는 응답·RTT·delivery guarantee가 없고 secret은 관측/오류에 노출되지 않는다.
- 실제 결과:
  - `tests.test_snmp_notification` 자동 테스트 10개로 검증한다.

### 시나리오 15: Local API Service와 control lifecycle

- 절차:
  1. interactive bootstrap endpoint와 별도의 mTLS Service endpoint를 loopback에 연다.
  2. 정상·누락·다른 clientAuth 인증서와 signed ACL method/path mismatch를 주입한다.
  3. JSON/CSV inventory dry-run과 preview hash/project version commit을 실행한다.
  4. Run approve/reject/cancel과 session/listener create/start/stop/close를 같은
     idempotency key로 재전송하고 stale binding/hash/version을 주입한다.
  5. session/listener 목록을 limit 1 cursor로 끝까지 순회한다.
- 기대 결과:
  - 인증 실패는 route/resource 조회와 mutation 전에 동일한 401로 끝난다.
  - exact retry는 같은 response/resource ID를 반환하고 stale 입력은 mutation 0의
    409와 request-linked audit를 남긴다.
  - inventory commit과 Run approval은 각각 하나의 SQLite transaction이다.
  - 활성 listener를 소유한 session은 종료되지 않고 cursor에는 중복·누락이 없다.
- 실제 결과:
  - `tests.test_local_api_control`, `tests.test_local_api`, `tests.test_api_runtime`,
    `tests.test_api_websocket` 자동 테스트로 검증한다.

## 3. UI 검증

- 변경 전 캡처: 해당 없음(신규 셸)
- 변경 후 캡처: `docs/verification/screenshots/2026-08-04/platform-runtime-shell/`
- 데스크톱 확인: Windows native Qt renderer에서 390/768/1280px 확인
- 모바일 확인: 데스크톱 제품
- 콘솔 에러: Qt 경고·예외 없음
- 네트워크 에러: 해당 없음

build manifest 기반 navigation과 unsupported capability 비노출, compact navigation,
inspector breakpoint, 표 가로 overflow와 한글 렌더링을 확인했다. NVDA·고 DPI·dark/high
contrast·1,000만 row gate는 마지막 Ultra 검증으로 유보한다.

접근성 로컬 기능 경계는 `tests.test_ui_accessibility`에서 stable accessible identifier/name,
keyboard tab order와 focus return, 오류 요약 focus/announcement, table header/sort state,
light/dark contrast 및 high-contrast system palette/focus로 확인한다. 대표 오류 상태는
`docs/verification/screenshots/2026-08-05/ui-accessibility-gate/`의 390/768/1280px
light/dark/high-contrast 캡처로 확인했다. 실제 NVDA와 100/125/150/200% DPI 전체 조합은
마지막 Ultra 검증으로 유보한다.

## 4. 회귀 검증

- Run/Step enum에서 임의 상태나 `PAUSED`가 생기지 않았는지 확인
- 여덟 Safety class 집합이 유지되는지 확인
- Spec의 FR/Capability/AC 수와 priority/target 분포 확인
- Traceability 원장의 정의·matrix·action profile 양방향 일치 확인
- 실행 case가 없는 edge를 release-ready로 표시하지 않는지 확인
- traceability 재생성이 기존 executable case를 삭제하지 않는지 확인
- O-02 owner/fixture/oracle 미승인 record가 `unsupported`인지 확인
- 골든 fixture 12종이 O-02 역할 10개를 모두 덮고 exact hash와 framing 검사를 통과하는지 확인
- oracle source tag/commit/archive hash가 고정되어도 runtime 상호운용 전에는 pending인지 확인
- RFC/errata cache가 있으면 byte count와 SHA-256 재확인
- NETCONF regular/running path가 V1에서 열리지 않았는지 확인
- NETCONF codec 구현만으로 SSH adapter 또는 O-02 interop 완료를 주장하지 않는지 확인
- AsyncSSH localhost socket 근거만으로 실제 장비/독립 oracle interop 완료를
  주장하지 않는지 확인
- pinned fingerprint mode가 사용자 홈의 기본 known-hosts로 fallback하지 않는지 확인
- RPC timeout/cancel/unknown reply 뒤 같은 session을 재사용하지 않는지 확인
- generic session으로 edit-config/lock/commit 또는 복수 operation RPC를 보낼 수 없는지 확인
- subtree의 unqualified element가 `xmlns=""` 없이 NETCONF namespace로 바뀌지 않는지 확인
- peer capability가 없는 XPath/candidate/startup 요청이 RPC write 전에 거부되는지 확인
- YANG inventory 의미 hash가 known XML 순서/공백에는 안정적이고 content/unknown raw
  변경에는 민감한지 확인
- unknown namespace/future element/metadata attribute와 전체 reply/library XML이 exact
  bytes로 보존되는지 확인
- 로컬 FR 6/6만으로 NETCONF read capability를 release-ready로 표시하지 않는지 확인
- 로컬 RFC 5277 edge 1/1만으로 실제 장비/독립 oracle/O-02 검증 완료나
  release-ready capability를 주장하지 않는지 확인
- RFC 5277 filter `type` 속성이 unqualified로 직렬화되거나 coalesced
  reply/marker에서 completion 상태가 유실되지 않는지 확인
- 로컬 candidate write edge 6/6만으로 실제 DUT/process-kill/O-02 검증 완료나
  release-ready capability를 주장하지 않는지 확인
- generic session write allowlist가 열리지 않고 V1 public write path가
  `candidate.confirmed` 하나인지 확인
- write 실패·cancel·cleanup 오류에서 final unlock 시도가 누락되지 않는지 확인
- timeout rollback observed hash가 exact before-state hash와 다르면 실패하는지 확인
- redaction repr/serialization에서 canary가 노출되지 않는지 확인

## 5. 검증 실패 시 처리

- 실패 로그를 `docs/PROJECT_STATE.md`에 요약한다.
- 원인이 제품 코드인지 현재 Python 3.10 호환 smoke 환경인지 구분한다.
- 실패 상태에서는 capability 완료를 주장하지 않는다.
- 수정 후 전체 명령을 다시 실행하고 재검증 결과를 기록한다.
