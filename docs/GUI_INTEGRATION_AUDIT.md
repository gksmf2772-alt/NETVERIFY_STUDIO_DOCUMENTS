# GUI Integration Audit

## Product entry-point audit

- `nvs-ui`, `python -m netverify.ui`, and the portable `NetVerifyStudio.exe --runtime-smoke` path now build the same `WorkbenchWindow` instead of validating the legacy capability-list shell.
- The runtime-smoke receipt requires the visible 19-page Workbench, completed initial Local API requests, and a ready loopback API.
- Frozen startup reads the release-staged `data/build-capability-manifest.json`, and portable smoke directs Workbench state to the external smoke data directory.
- `tests.test_workbench_entrypoint`, `tests.test_workbench_gui_coverage`, and `tests.test_workbench_cli_jump` passed together (5 tests), and all 11 `test_workbench*.py` modules passed (37 tests). No visual surface changed, so the existing final 390/768/1280 captures remain the applicable visual evidence.

검증 결과: 2026-08-10 현재 커버리지 계약 2개와 직접 관련 Workbench GUI·서비스 회귀가 통과했다. 실제 `WorkbenchRuntime`과 인증 loopback API를 기동해 19개 화면을 1280px 좌측 탐색으로 클릭하고 390px compact 선택기로 전환했으며, 768px을 포함한 세 breakpoint에서 사용자에게 노출되는 가로 스크롤이 없음을 확인했다. 전체 저장소 suite, 장시간 부하, 실제 장비·독립 oracle, NVDA/DPI matrix는 최종 Ultra 검증 범위다.

Superloopy 완료 게이트가 과거 전체 suite를 재실행한 결과는 697개 중 26 failure, 3 error, 1 skip이었다. 26건의 source/profile/traceability/manifest hash drift는 공식 생성 도구와 직접 관련 60개 테스트로 복구했고 구조 검사도 통과했다. 남은 3건은 worker privilege boundary의 제한 토큰 환경 실행이며 사용자 지시대로 최종 Ultra 단계에서 재검증한다.

기준일은 2026-08-10이며 대상은 로컬 사용자가 직접 조작하는 Workbench 기능이다. 내부 안전 경계와 출시 전 비노출 capability를 사용자 기능으로 잘못 계산하지 않는다.

## 사용자 조작 기능

| Workbench 화면 | 실제 조작 범위 | 연결 서비스 |
|---|---|---|
| 개요 | 로컬 엔진 상태와 기능 진입 | Workbench runtime |
| 장비 | 프로젝트, 장비, endpoint, JSON/CSV inventory dry-run·commit | ProjectDevice, InventoryImport |
| CLI | SSH/Telnet 실행, one-hop jump, 보호 증적 | CLI |
| SNMP | v1/v2c/v3, UDP/TCP, GET/Walk/SET, Agent, MIB import, Trap/Inform | SNMP |
| Syslog | UDP/TCP/TLS 수신, 생성, replay, live viewer | Syslog |
| 파일 전송 | FTP/FTPS/TFTP client와 local server | FileTransfer |
| Flow/IPFIX | collector, generator, PCAPNG offline 분석 | Flow |
| NTP | virtual-clock responder와 query | NTP |
| RADIUS | AAA server, Access/Accounting generator, CoA/Disconnect | RADIUS |
| TACACS+ | AAA server와 Authentication/Authorization/Accounting generator | TACACS+ |
| NMS | inventory, pinned status, alarm, timeline | NMS |
| NETCONF | read, candidate confirmed-commit, RFC 5277, RFC 8525 | NETCONF |
| 시나리오 | YAML 작성, 검증, safety preflight, 승인, 실행 | Scenario |
| 실행 모니터 | Run/Step 상태, 취소, 증거 검증·bundle export | Scenario, Evidence |
| 결과 | protocol receipt 통합 조회와 보호 증적 열기 | protocol services, EvidenceProtection |
| 저장 분석 | SQLite 동기화, Parquet/DuckDB 조회, retention, closed backup, portability | Analytics, Storage |
| 환경 점검 | Windows endpoint/firewall/route readiness | WindowsPreflight |
| 성능 판정 | 17개 고정 profile의 외부 측정 증거 판정 | Performance |
| 자격 증명 | CurrentUser DPAPI 생성, CAS 교체, tombstone, 접근 감사 | CredentialVault |

## GUI가 필요하지 않은 내부 capability

- Traceability와 protocol baseline은 build/release gate이며 직접 조작 대상이 아니다.
- Worker process isolation, supervision, typed redaction, evidence encryption은 모든 실행에 적용되는 내부 안전 경계다.
- Platform runtime은 프로그램 시작·패키징 경계다.

## 의도적으로 비노출인 capability

- Service identity vault, Windows Service/MSI, worker privilege boundary는 실제 서명·권한·서비스 계정 검증 전 POST-V1 범위다.
- NETCONF candidate regular commit과 writable-running은 독립 Watchdog/OOB/실제 DUT 검증 전 V1에서 노출하지 않는다.
- NMS topology와 Nokia cflowd v8 vendor aggregation은 실제 장비·독립 oracle 근거 전 V1에서 노출하지 않는다.
- CLI mock server는 개발 fixture이며 제품 Workbench 조작 기능이 아니다.

## 실행 가능한 회귀 계약

`tests/test_workbench_gui_coverage.py`는 19개 navigation/compact navigation/page가 일치하고 각 사용자 기능의 실제 action control이 존재하는지 검사한다. 두 번째 계약은 실제 좌측 navigation 클릭과 compact selector 전환, API background task 완료, context 동기화, 모든 페이지의 visible horizontal scroll 부재를 검증한다. 비노출 capability가 navigation으로 유출되지 않는지도 함께 확인한다. 각 기능의 실제 프로토콜 동작은 기존 Workbench 서비스·GUI 수직 테스트와 화면 증거가 담당한다.

화면 증거와 SHA-256 영수증은 `docs/verification/screenshots/2026-08-10/gui-integration-runtime/`에 있다.
