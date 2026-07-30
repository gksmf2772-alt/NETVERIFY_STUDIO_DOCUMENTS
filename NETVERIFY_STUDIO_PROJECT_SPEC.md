# NetVerify Studio(가칭) 프로젝트 구현 기획서

> 문서 버전: **v0.5 Lab Baseline**  
> 문서 상태: 사용자 환경 반영 구현 기준선  
> 제품 형태: Windows 11 x64 네이티브 데스크톱 애플리케이션  
> 기준 기술: CPython 3.12, PySide6/Qt Widgets, asyncio/qasync  
> 1차 대상: 벤더 비종속 표준 프로토콜 기반 통신장비 기능 검증  
> 동반 문서: `NETVERIFY_STUDIO_DESIGN_GUIDE.md`

---

## 0. 문서 효력과 읽는 법

이 문서는 기능, 안전, 데이터, API, 배포, 시험과 수용 기준의 단일 구현 계약이다. 개발자는 이 문서에 열거된 capability만 구현하며, 열거되지 않은 기능을 유사 기능에서 추론하지 않는다.

UI의 레이아웃, 토큰, 접근성, 화면별 상호작용과 시각 검수는 동반 문서 `NETVERIFY_STUDIO_DESIGN_GUIDE.md`를 따른다. 본문은 디자인 상세를 반복하지 않는다. 두 문서가 충돌하면 다음 순서로 해석한다.

1. 안전·보안·데이터 무결성·capability 노출·상태 모델은 이 구현 기획서가 우선한다.
2. IA·컴포넌트·밀도·테마·접근성·시각 검수는 디자인 가이드가 우선한다.
3. 미구현 capability는 디자인 가이드에 화면 예시가 있어도 UI에서 숨긴다.

Protocol wire 의미는 본문 요약만으로 확정하지 않는다. §4.5와 O-02에서 고정한 RFC·공개 errata·버전과 독립 fixture/oracle이 adapter 구현과 지원 판정의 기준이다. 특정 벤더의 CLI, MIB, YANG, VSA, private IE는 표준 기능 위에 설치하는 선택 확장으로만 취급한다.

### 0.1 확정된 제품 프로파일

V1의 기본 프로파일은 한 명의 검증 엔지니어가 Windows 11 노트북에서 실행하는 `INTERACTIVE_LAB`이다.

- 목적은 각 표준 프로토콜의 연결, 송수신, 상태 전이, 오류 처리와 결과 보존이 정상 동작하는지 확인하는 것이다.
- 기본 실행은 로그인한 사용자 권한의 데스크톱 앱이며 Windows Service, 전용 서비스 계정, 별도 Recovery Watchdog host를 요구하지 않는다.
- FIPS 인증·준수 주장을 하지 않는다. 암호 기능은 검증된 라이브러리와 안전한 기본 알고리즘을 사용하되 규제 인증은 범위 밖이다.
- 사내 개인 시험용 V1은 코드 서명 인증서나 MSI를 요구하지 않고 portable one-dir/ZIP으로 배포한다. SmartScreen 신뢰와 조직 배포가 필요해질 때 서명 MSI를 POST-V1로 추가한다.
- NETCONF read/notification과 함께 `candidate + confirmed-commit` 쓰기를 V1 필수 capability로 제공한다. 실제 write action은 DUT가 candidate와 confirmed-commit을 광고하고 Lab opt-in, CONFIGURATION_CHANGE 승인, exact schema/fixture, before snapshot과 DUT timeout rollback 검증을 모두 통과한 경우에만 활성화한다.
- 독립 Watchdog가 필요한 NETCONF candidate regular-commit과 writable-running 자동 변경은 V1에서 구현·노출하지 않는다.
- `SECRET_BEARING` 원본은 V1부터 AES-256-GCM으로 암호화하고 data key는 로그인한 사용자의 DPAPI `CurrentUser`로 보호한다. 기본 export에는 평문 원본을 포함하지 않으며 decrypt/view/export는 권한·목적·만료·감사에 결합한다.
- 모든 server/collector는 loopback 또는 사용자가 고른 단일 Lab NIC에만 bind하며 wildcard와 운영망 자동 탐색은 금지한다.

---

## 1. 규범 용어와 단일 추적성 모델

### 1.1 네 가지 필수 필드

모든 기능 요구사항은 아래 네 필드를 가진다.

| 필드 | 허용 값 | 의미 |
|---|---|---|
| `priority` | `MUST`, `SHOULD`, `COULD` | 해당 `target_release`의 중요도. MUST 미충족은 해당 release 차단, SHOULD는 승인된 예외가 있어야 이월, COULD는 비차단 |
| `target_release` | `E1-PROTOTYPE`, `V0.5-INTERNAL`, `V1.0`, `POST-V1` | 요구사항이 처음 완료되어야 하는 산출물 |
| `capability_id` | `CAP.<DOMAIN>.<ROLE>.<FEATURE>` | UI/API/문서에서 지원 상태를 독립 판정할 최소 기능 단위 |
| `acceptance_id` | `AC-<DOMAIN>-NNN` | 완료를 판정하는 자동·수동 시험 계약 |

용어 사용 규칙:

- `E1-PROTOTYPE`은 첫 수직 slice일 뿐 지원 제품이나 MVP가 아니다.
- `V0.5-INTERNAL`은 사내 통합 preview이며 외부 지원 선언을 하지 않는다.
- `V1.0`이 최초 지원 제품이다.
- `M0`~`M7`은 일정상의 milestone이고 release나 priority가 아니다.
- 과거 검토에서 사용한 P0/P1 위험 등급은 이 문서의 요구사항 우선순위로 사용하지 않는다.
- “MVP”라는 표현은 target 이름에서 폐기한다.
- 한 요구사항의 priority는 target_release와 함께 해석한다. 예를 들어 `MUST/E1-PROTOTYPE`은 E1 완료 조건이지 V1 전체 범위를 뜻하지 않는다.

### 1.2 단일 원장

저장소의 `docs/requirements/traceability.yaml`을 추적성 단일 원장으로 둔다. 이 문서의 표, capability manifest, CI requirement report는 원장에서 생성하거나 원장과 자동 대조한다.

```yaml
requirements:
  - id: FR-COM-001
    priority: MUST
    target_release: E1-PROTOTYPE
    capability_id: CAP.CORE.PROJECT.MODEL
    acceptance_id: [AC-SYS-001]
    text: "프로젝트 식별자와 버전된 설정을 저장한다."
capabilities:
  - id: CAP.CORE.PROJECT.MODEL
    role: project_device_model
    target_release: E1-PROTOTYPE
    action_profiles: [default]
    verdict_scope: per_action_profile
```

원장 검증 규칙:

1. FR ID, capability ID, AC ID는 전역 유일하다.
2. 모든 FR은 존재하는 capability와 하나 이상의 AC를 참조한다.
3. 모든 V1.0 MUST capability는 하나 이상의 interop 또는 system AC를 가진다.
4. capability 상태는 `planned`, `implemented`, `interop-verified`, `experimental`, `unsupported` 중 하나다.
5. UI와 사용자 문서는 현재 build manifest가 `implemented` 또는 `interop-verified`로 보고한 capability만 노출한다.
6. `experimental`은 명시적 lab opt-in과 경고를 요구하며 지원 완료 수에 포함하지 않는다.
7. 요구사항 또는 AC 변경은 원장, schema, 문서, 시험을 같은 PR에서 갱신한다.
8. 한 capability는 정확히 하나의 역할과 하나의 `target_release`를 가진다. 한 capability가 둘 이상의 target을 소유하거나 client/server/collector/generator 역할을 합치면 CI가 실패한다.
9. §6 matrix의 FR 집합은 해당 `capability_id`를 소유한 실제 FR 집합과 정확히 같고, `acceptance_id union`은 그 FR들이 참조한 AC의 정렬된 합집합과 정확히 같아야 한다. extra/missing 항목은 허용하지 않는다.
10. 각 capability는 하나 이상의 유한한 `action_profile_id`를 선언한다. 하위 동작을 부분 지원할 수 있는 capability는 profile별 support verdict를 독립 저장하며, 한 profile의 통과를 sibling profile로 전파하지 않는다. 하위 구분이 없는 capability는 `default` profile 하나만 가진다.
11. 모든 executable acceptance case는 정확히 한 `(acceptance_id, capability_id, action_profile_id)` result key와 non-empty `verifies: [FR-…]`를 선언한다.
12. CI는 capability별 target/role cardinality, action-profile별 독립 verdict, matrix 양방향 집합 일치, 모든 `(FR, acceptance_id, capability_id)` edge의 executable `verifies` coverage, FR/CAP/AC 중복·dangling과 §30 집계까지 한 번에 검증한다.

### 1.3 지원 판정

한 protocol의 client가 통과했다고 server/collector/generator를 지원한 것으로 계산하지 않는다. 각 역할은 다음 공통 gate를 통과해야 한다.

Support verdict의 저장 key는 `(capability_id, action_profile_id, build_id, profile_hash)`이고 해당 capability가 소유한 FR의 `acceptance_id union` 중 그 action profile에 적용되는 executable case 결과로만 계산한다. 같은 AC를 공유해도 결과는 capability/action-profile별 case로 기록하며 sibling capability나 sibling action profile의 통과·실패가 전파되지 않는다. UI/API는 action의 정확한 profile verdict와 runtime precondition을 함께 확인하며 capability 상위 label 하나로 부분 지원을 추론하지 않는다.

| 역할 | 공통 gate |
|---|---|
| Client/Manager | 정상 연결·인증·요청, 거절·timeout·malformed 응답, 취소, secret redaction, scenario action |
| Server/Mock | bind/readiness/stop, client 제한, 정상·거절·지연·drop fixture, size/rate/path 상한, 외부 노출 감사 |
| Collector/Receiver | raw↔parsed linkage, malformed 후 정상 처리, 단계별 counter, bounded queue, 검색·event match |
| Generator/Originator | 결정적 seed/ledger, count/rate, 목적지 allowlist, 취소, 송신 증적, 상한 초과 거부 |

---

## 2. 문제 정의

통신장비 검증은 터미널, Syslog 서버, SNMP 도구, Flow collector, NETCONF client, 파일/NTP/AAA 서버와 스프레드시트를 개별 실행하는 방식에 의존한다. 이 방식은 다음 문제를 만든다.

- 명령 순서, 대기 시간, 수신 조건과 판정 근거가 작업자마다 달라 재현성이 낮다.
- CLI, Syslog, Trap/Inform, Flow, NETCONF notification, AAA accounting의 시간을 한 타임라인에서 상관하기 어렵다.
- 도구마다 credential과 원본 증적 저장 방식이 달라 유출과 감사 누락 위험이 있다.
- packet loss, parser reject, queue drop, disk 지연을 DUT 결함으로 오판할 수 있다.
- 장비별 차이가 표준 동작과 섞여 도구의 지원 범위를 판단하기 어렵다.
- 장기 수집과 야간 실행이 GUI session에 묶여 중단 복구와 책임 추적이 어렵다.
- mock server와 generator를 운영망에 잘못 노출할 위험이 있다.

NetVerify Studio는 장비 접속, protocol client/server/collector/generator, 시나리오, 공통 증거와 판정을 Windows 11 로컬 도구로 통합한다.

---

## 3. 목표와 비목표

### 3.1 목표

1. 벤더와 무관하게 RFC/공개 표준에 정의된 프로토콜 시험을 versioned scenario로 재현한다.
2. 이 문서의 capability matrix에 열거된 역할만 명확한 profile로 제공한다.
3. wire 원본, 정규화 값, 장비 상태, 환경과 stage counter를 하나의 증거 계약으로 보존한다.
4. 읽기 검증과 변경 검증을 독립 safety class 집합으로 통제한다.
5. 로그인 세션 안에서 장시간 대화형 실행을 안정적으로 유지하고 종료·재시작 시 증거와 자원을 복구한다.
6. 고용량 Syslog/Flow/metric을 손실과 오파싱 없이 저장·검색할 수 있는 하이브리드 저장소를 제공한다.
7. 벤더 확장은 표준 adapter를 변경하지 않는 선택 data pack/SPI로 격리한다.

### 3.2 비목표

- 전사 NMS의 discovery, topology, capacity planning, SLA, ticket, 자동 remediation
- NMS alarm의 multi-user `assign`/ownership workflow
- 운영 AAA의 AD/LDAP/IdP 연동, password lifecycle, HA
- authoritative NTP 또는 Windows 도메인 시간 서비스 대체
- 운영 FTP/TFTP 저장소와 무제한 데이터레이크
- 인터넷/운영망 scan, flood, source spoof
- 장비 firmware upgrade와 대규모 configuration deployment
- sFlow, RESTCONF, gNMI/gNOI, BMP, Kafka
- RADIUS EAP 종단 처리, RadSec, NTS
- arbitrary Python/shell을 실행하는 scenario step
- Wireshark 수준의 범용 decoder
- 제품 실행을 위해 필요한 Linux VM, WSL, container

NMS topology/discovery는 `POST-V1`이다. Alarm assign은 capability/FR가 아직 없는 비목표이며 별 요구사항 승인 전까지 target을 추정하지 않고 navigation, disabled tab, placeholder를 포함해 UI/API에서 숨긴다.

---

## 4. 플랫폼·런타임·지원 기준

### 4.1 Windows 네이티브 계약

- 제품 UI, Engine, protocol worker, storage writer, DuckDB query와 CLI는 Windows에서 직접 실행한다.
- 기준 런타임은 CPython 3.12 x64와 PySide6/Qt Widgets다.
- 제품 정상 실행에 Linux VM, WSL, Docker/Podman, 원격 Linux daemon을 요구하지 않는다.
- FreeRADIUS, `tac_plus` 등 독립 상호운용 기준 서버를 실행하는 선택적 Linux VM은 release 시험용으로만 허용한다. 이 VM은 설치물에 포함되지 않고 사용자 runtime dependency가 아니며, 없을 때 제품 기능 시험은 내부 fixture로 가능하되 해당 interop gate를 통과한 것으로 표시하지 않는다.
- Windows 내장 OpenSSH/SNMP 선택 기능에 핵심 구현을 의존하지 않는다.
- 인터넷 없이 압축 해제 후 실행할 수 있는 portable one-dir/ZIP bundle을 제공한다.

### 4.2 지원 Windows matrix

V1 필수 기준은 사용자의 Windows 11 x64 PC다. Pro/Enterprise/Education 구분은 핵심 기능 계약으로 삼지 않으며 실제 시험한 edition/build를 manifest에 기록한다. ARM64는 V1 범위 밖이다.

Release 시험 matrix:

| 축 | 필수 조합 |
|---|---|
| Edition | 사용자 PC의 Windows 11 x64 build; 가능한 경우 clean VM smoke |
| 정책 | 일반 사용자 profile, 기업 GPO가 있으면 제한 결과 기록 |
| Locale | ko-KR, en-US |
| Network | IPv4, IPv6, dual-stack, multi-homed lab NIC |
| 배포 | portable one-dir/ZIP, offline 실행 |
| Display | 100/125/150/200%, light/dark/high contrast |
| 권한 | standard user 기본; firewall rule이 필요할 때만 사용자가 승인한 일회 UAC |

정확한 Windows build는 release branch마다 pin하고 manifest에 저장한다.

### 4.3 벤더 비종속 검증 기준

표준 capability의 완료 여부는 특정 제조사 장비명으로 판정하지 않는다.

| 계층 | V1 판정 기준 | 벤더 확장 처리 |
|---|---|---|
| Wire protocol | 고정 RFC/공개 errata fixture와 독립 구현 간 정상·오류 상호운용 | 표준 판정에 영향 없음 |
| Data model | 표준 MIB, YANG Library, IANA/IPFIX IE, 표준 RADIUS/TACACS+ attribute | private OID/namespace/PEN/VSA/IE는 numeric/raw 보존 |
| CLI | SSH/Telnet transport, prompt/timeout/transcript 기능 | 명령어·prompt pattern은 사용자 정의 profile |
| 결과 | protocol role별 capability/AC | 제조사별 pack 통과는 별 provenance일 뿐 표준 지원과 혼합 금지 |

실제 장비 시험은 사용자가 보유한 어떤 벤더에서도 수행할 수 있다. 특정 장비의 private 기능이 필요할 때만 별 data pack 요구사항을 추가한다.

### 4.4 기준 하드웨어와 성능 프로파일

사용자 기준 장비는 Windows 11 x64, Intel Core Ultra 7 155H(16 cores/22 threads, 최대 4.8 GHz), RAM 32 GB다. 저장소는 NVMe SSD, 수집 NIC는 1 GbE 유선을 권장한다. [Intel 공식 제품 사양](https://www.intel.com/content/www/us/en/products/sku/236847/intel-core-ultra-7-processor-155h-24m-cache-up-to-4-80-ghz/specifications.html)은 CPU 급을 설명하는 근거일 뿐 실제 수집 성능을 보장하지 않는다.

V1은 이 장비에서 UI, Engine, parser worker와 저장 writer를 동시에 실행하는 `U7-155H-32G-LAB` 프로파일을 기준으로 한다. §18의 수치는 노트북 발열·전원 제한과 Python/Windows overhead를 고려해 링크 최대치보다 낮게 잡은 보수적 기능 검증 목표다.

### 4.5 Protocol 규범 baseline

각 protocol adapter는 구현 전에 `docs/protocol-baseline.yaml`의 O-02 record를 승인받아야 한다. Record는 protocol/역할별 규범 RFC와 공개 errata snapshot, 문서 버전·조회일·content hash, 적용/비적용 조항, vendor deviation, golden fixture, 독립 reference oracle의 image/version/hash와 승인 owner를 고정한다. Record가 없거나 undecided이면 adapter와 연결 capability는 `unsupported`이며 내부 fixture 통과만으로 support를 선언하지 않는다.

아래 목록은 O-02 검토를 시작하기 위한 후보일 뿐 지원 주장이나 승인 snapshot이 아니다.

| Protocol | 초기 후보 문서군 | O-02에서 확정할 oracle |
|---|---|---|
| SSH | RFC 4251, 4252, 4253, 4254, 8308, 8332와 공개 errata | 독립 SSH server/client와 algorithm-negotiation capture |
| Telnet | RFC 854, 855와 구현하는 option별 RFC·공개 errata | 독립 client/server와 NVT/IAC byte fixture |
| Syslog | RFC 3164, 5424, 5425, 6587와 공개 errata | 독립 sender/collector와 wire capture |
| SNMP/USM | RFC 3411~3418, 3826, 5343, 7860과 공개 errata | 독립 manager/agent와 BER fixture |
| NetFlow v5/v9·IPFIX | 승인된 v5/v9 공개 format 문서, RFC 3954, 5655, 7011~7015 및 공개 errata | 독립 exporter/collector와 reference decoder |
| NETCONF | RFC 5277, 6241, 6242, 8525와 공개 errata | 독립 client/server와 XML/framing oracle |
| FTP/FTPS | RFC 959, 2428, 3659, 4217과 공개 errata | 독립 client/server |
| TFTP | RFC 1350, 2347, 2348, 2349와 공개 errata | 독립 client/server와 loss/OACK fixture |
| NTP | RFC 5905와 공개 errata | 독립 timestamp oracle |
| TACACS+ | RFC 8907과 공개 errata | 독립 client/server |
| RADIUS/CoA | RFC 2865, 2866, 2869, 3579, 5080, 5176, 9765, 공개 errata와 WIP 후보 `draft-ietf-radext-deprecating-radius-10`(2026-07-03 snapshot; O-02 content hash 필수) | 독립 NAS/server와 authenticator oracle |

표준 후보가 바뀌어도 release branch의 승인 snapshot은 자동 변경하지 않는다. Internet-Draft는 RFC가 아니며 `-10`보다 새 버전을 자동 추종하지 않는다. O-02 owner가 exact retrieved content의 SHA-256과 적용 조항을 승인하지 않으면 그 draft에 의존하는 strict RADIUS response profile은 `unsupported`다. Errata 또는 oracle 변경은 영향 capability의 AC 재실행과 provenance 갱신을 요구한다.

---

## 5. 사용자와 핵심 유스케이스

### 5.1 사용자

| 사용자 | 목표 | 핵심 권한 |
|---|---|---|
| 검증 엔지니어 | 수동 탐색과 회귀 scenario 실행 | 장비 read, 승인된 write, collector |
| 자동화 엔지니어 | DSL, fixture, CLI/API, 실행 결과·증적 검토 | scenario version과 test data |
| 시험실 관리자 | NIC/port/service/vault/retention | host mutation 승인 |
| protocol 개발자 | raw/parsed/sequence/template 분석 | 민감 원본의 승인된 조회 |
| 결과 리뷰어 | 조건·판정·무결성 확인 | immutable manifest와 감사 |

### 5.2 대표 유스케이스

- **UC-01 통합 상관:** SSH 사전 상태→승인된 자극→Syslog/Trap/Flow 수신→NETCONF/CLI 사후 상태→통합 판정.
- **UC-02 SNMP:** v1/v2c/v3 manager, Trap/Inform receiver/originator, v1/v2c mock agent와 v3 negative 검증.
- **UC-03 Flow:** NetFlow v5/v9와 IPFIX의 template/sequence/sampling/unknown IE 및 exporter 재시작 검증.
- **UC-04 NETCONF:** get/get-config, capability/YANG inventory와 RFC 5277 notification을 검증한다. Candidate confirmed-commit 쓰기는 장비 capability와 안전 gate를 통과한 Lab opt-in V1 기능이며 regular-commit/writable-running 자동 변경은 V1에서 숨긴다.
- **UC-05 파일·시간:** FTP/TFTP push/pull과 deterministic NTP responder를 host 설정 변경 없이 검증.
- **UC-06 AAA:** TACACS+와 RADIUS 상태형 mock server에서 policy trace, duplicate, failover, accounting 검증.
- **UC-07 장시간 실행:** 데스크톱 앱이 로그인 세션 안에서 collector/run을 유지하고 재시작 시 완료된 증거와 미완료 상태를 복구한다.
- **UC-08 장애 격리:** malformed flood나 worker crash 중 다른 protocol과 control API가 생존.

---

## 6. Capability 범위와 추적성

### 6.1 Capability matrix

| capability_id | 역할/프로파일 | priority | target_release | support_verdict policy | FR exact set | acceptance_id union |
|---|---|---|---|---|---|---|
| `CAP.CORE.TRACEABILITY` | FR/capability/AC ledger | MUST | E1-PROTOTYPE | required | `FR-TRC-001` | `AC-TRC-001` |
| `CAP.CORE.PROTOCOL.BASELINE` | normative protocol snapshot | MUST | E1-PROTOTYPE | required | `FR-TRC-002` | `AC-TRC-002` |
| `CAP.CORE.PROJECT.MODEL` | project/device model | MUST | E1-PROTOTYPE | required | `FR-COM-001`, `FR-COM-002` | `AC-SYS-001` |
| `CAP.CORE.ENDPOINT.PROFILE` | endpoint profile | MUST | V0.5-INTERNAL | required | `FR-COM-003` | `AC-SYS-001` |
| `CAP.CORE.INVENTORY.IMPORT` | inventory import transaction | MUST | V1.0 | required | `FR-COM-004` | `AC-SYS-001` |
| `CAP.CORE.LOCAL.API` | authenticated control/query API | MUST | E1-PROTOTYPE | required | `FR-API-001`, `FR-API-002`, `FR-API-003`, `FR-API-004` | `AC-API-001` |
| `CAP.CORE.COMMAND.CLI` | API-backed command client | MUST | V1.0 | required | `FR-API-005` | `AC-API-002` |
| `CAP.SCENARIO.DSL.SAFE` | safe YAML DSL | MUST | E1-PROTOTYPE | required | `FR-SCN-001`, `FR-SCN-002` | `AC-SCN-001` |
| `CAP.SCENARIO.RUNNER.CORE` | core plan runner | MUST | E1-PROTOTYPE | required | `FR-SCN-005`, `FR-SCN-007` | `AC-SCN-001` |
| `CAP.SCENARIO.RECOVERY.CLEANUP` | cleanup/crash recovery | MUST | E1-PROTOTYPE | required | `FR-SCN-008` | `AC-SCN-002` |
| `CAP.SCENARIO.SAFETY.GATE` | safety composition gate | MUST | V0.5-INTERNAL | required | `FR-SCN-003`, `FR-SCN-004` | `AC-SAF-001` |
| `CAP.SCENARIO.EXECUTION.BOUNDS` | execution bounds | MUST | V0.5-INTERNAL | required | `FR-SCN-006`, `FR-SCN-010` | `AC-SCN-001` |
| `CAP.SCENARIO.EVENT.MATCHER` | event matcher | MUST | V0.5-INTERNAL | required | `FR-SCN-009` | `AC-EVD-001` |
| `CAP.SCENARIO.VERSION.SNAPSHOT` | immutable scenario snapshot | MUST | V1.0 | required | `FR-SCN-011` | `AC-SYS-001` |
| `CAP.SCENARIO.CAPABILITY.GATE` | step applicability gate | MUST | V1.0 | required | `FR-SCN-012` | `AC-SCN-001` |
| `CAP.EVIDENCE.RUN.RECORD` | run/step record | MUST | E1-PROTOTYPE | required | `FR-EVD-001`, `FR-EVD-010`, `FR-EVD-011` | `AC-EVD-001`, `AC-SCN-001`, `AC-SCN-002` |
| `CAP.EVIDENCE.RUNTIME.CLOCK` | runtime/clock provenance | MUST | V0.5-INTERNAL | required | `FR-EVD-004` | `AC-EVD-001` |
| `CAP.EVIDENCE.ARTIFACT.INDEX` | artifact provenance index | MUST | V0.5-INTERNAL | required | `FR-EVD-007` | `AC-EVD-001` |
| `CAP.EVIDENCE.COUNTER.PROFILE` | counter evidence profile | MUST | V0.5-INTERNAL | required | `FR-EVD-005` | `AC-EVD-001`, `AC-PERF-001` |
| `CAP.EVIDENCE.ENVIRONMENT.SNAPSHOT` | build/host/DUT snapshot | MUST | V1.0 | required | `FR-EVD-002`, `FR-EVD-003`, `FR-EVD-006` | `AC-EVD-001` |
| `CAP.EVIDENCE.EXPORT.BUNDLE` | redacted evidence bundle | MUST | V1.0 | required | `FR-EVD-008`, `FR-EVD-009` | `AC-EVD-001`, `AC-SEC-001` |
| `CAP.EVIDENCE.COMPLETENESS.VERDICT` | completeness verdict | MUST | V1.0 | required | `FR-EVD-012` | `AC-EVD-001` |
| `CAP.STORE.REPOSITORY.ABSTRACTION` | storage repository boundary | MUST | E1-PROTOTYPE | required | `FR-DAT-001` | `AC-DAT-001` |
| `CAP.STORE.INGEST.SEGMENT` | segmented ingest writer | MUST | V0.5-INTERNAL | required | `FR-DAT-002`, `FR-DAT-003`, `FR-DAT-005`, `FR-DAT-006`, `FR-DAT-007`, `FR-DAT-008`, `FR-DAT-009`, `FR-DAT-014` | `AC-DAT-001` |
| `CAP.STORE.QUERY.DUCKDB` | read-only analytics query | MUST | V0.5-INTERNAL | required | `FR-DAT-004` | `AC-DAT-001` |
| `CAP.STORE.WORKSPACE.LOCAL` | local workspace gate | MUST | V0.5-INTERNAL | required | `FR-DAT-011`, `FR-DAT-012` | `AC-DAT-002` |
| `CAP.STORE.RETENTION.SWEEP` | retention sweep | MUST | V1.0 | required | `FR-DAT-010` | `AC-DAT-001` |
| `CAP.STORE.BACKUP.CLOSED` | closed backup copy | MUST | V1.0 | required | `FR-DAT-013` | `AC-DAT-002` |
| `CAP.STORE.PORTABILITY.IMPORTEXPORT` | import/export portability | SHOULD | V1.0 | optional | `FR-DAT-016` | `AC-DAT-001` |
| `CAP.STORE.ARTIFACT.SECRET` | secret artifact storage | MUST | V1.0 | required | `FR-DAT-015` | `AC-DAT-001` |
| `CAP.PLATFORM.RUNTIME` | Windows-native portable runtime | MUST | V1.0 | required | `FR-PLT-001`, `FR-PLT-002`, `FR-PLT-003`, `FR-PLT-004`, `FR-PLT-005` | `AC-PLT-001` |
| `CAP.WORKER.PROCESS.ISOLATION` | worker process/Job isolation | MUST | V0.5-INTERNAL | required | `FR-ISO-001`, `FR-ISO-002`, `FR-ISO-004`, `FR-ISO-005` | `AC-ISO-001` |
| `CAP.WORKER.SUPERVISION` | worker health supervision | MUST | V0.5-INTERNAL | required | `FR-ISO-003` | `AC-ISO-001` |
| `CAP.WORKER.PRIVILEGE.BOUNDARY` | AppContainer/restricted-token hardening | COULD | POST-V1 | unsupported(v1) | `FR-ISO-006` | `AC-ISO-001` |
| `CAP.SECURITY.REDACTION.TYPED` | typed secret redaction | MUST | E1-PROTOTYPE | required | `FR-SEC-001` | `AC-SEC-001` |
| `CAP.SECURITY.VAULT.INTERACTIVE` | interactive DPAPI vault | MUST | V1.0 | required | `FR-SEC-002` | `AC-SEC-002` |
| `CAP.SECURITY.VAULT.SERVICE` | service identity vault | COULD | POST-V1 | unsupported(v1) | `FR-SEC-003`, `FR-SEC-004` | `AC-SEC-002` |
| `CAP.SECURITY.EVIDENCE.PROTECTION` | encrypted secret-bearing evidence | MUST | V1.0 | required | `FR-SEC-005`, `FR-SEC-006`, `FR-SEC-007` | `AC-SEC-001` |
| `CAP.QUALITY.PERFORMANCE` | counter/benchmark oracle | MUST | V1.0 | required | `FR-PERF-001`, `FR-PERF-002`, `FR-PERF-003`, `FR-PERF-004`, `FR-PERF-005`, `FR-PERF-006`, `FR-PERF-007`, `FR-PERF-008` | `AC-PERF-001`, `AC-PERF-002` |
| `CAP.WIN.PACKAGE` | signed MSI/service package | COULD | POST-V1 | unsupported(v1) | `FR-PKG-001`, `FR-PKG-002`, `FR-PKG-003`, `FR-PKG-004`, `FR-PKG-005`, `FR-PKG-006` | `AC-PKG-001` |
| `CAP.SUPPLY.SBOM` | enterprise supply-chain gate | COULD | POST-V1 | unsupported(v1) | `FR-LIC-001`, `FR-LIC-002`, `FR-LIC-003`, `FR-LIC-004` | `AC-LIC-001` |
| `CAP.UI.SHELL.NAVIGATION` | capability navigation | MUST | V0.5-INTERNAL | required | `FR-UI-001` | `AC-UI-001` |
| `CAP.UI.VIEWER.STATE` | viewer pause state | MUST | V0.5-INTERNAL | required | `FR-UI-003` | `AC-UI-001` |
| `CAP.UI.DATA.TABLE` | bounded bulk table | MUST | V0.5-INTERNAL | required | `FR-UI-005` | `AC-UI-001` |
| `CAP.UI.SAFE.EXPOSURE` | unsupported-feature hiding | MUST | V1.0 | required | `FR-UI-002` | `AC-UI-001` |
| `CAP.UI.ACCESSIBILITY.GATE` | accessible UI gate | MUST | V1.0 | required | `FR-UI-004` | `AC-UI-001` |
| `CAP.WIN.PREFLIGHT` | port/NIC/firewall/GPO | MUST | V0.5-INTERNAL | required | `FR-WIN-001`, `FR-WIN-002`, `FR-WIN-003`, `FR-WIN-004`, `FR-WIN-005`, `FR-WIN-006` | `AC-SAF-001`, `AC-WIN-001` |
| `CAP.WIN.SERVICE` | unattended Engine service | COULD | POST-V1 | unsupported(v1) | `FR-WIN-007`, `FR-WIN-008`, `FR-WIN-009`, `FR-WIN-010`, `FR-WIN-011`, `FR-WIN-012` | `AC-PKG-001`, `AC-SEC-002` |
| `CAP.CLI.SSH.SESSION` | SSH auth/shell session | MUST | V0.5-INTERNAL | required | `FR-CLI-001`, `FR-CLI-004`, `FR-CLI-005` | `AC-CLI-001` |
| `CAP.CLI.SSH.TRUST` | SSH host identity | MUST | V0.5-INTERNAL | required | `FR-CLI-002` | `AC-CLI-002` |
| `CAP.CLI.SSH.HARDENING` | SSH algorithm/prompt guard | MUST | V1.0 | required | `FR-CLI-003`, `FR-CLI-006` | `AC-CLI-001`, `AC-CLI-002` |
| `CAP.CLI.SSH.JUMP` | one-hop jump host | SHOULD | V1.0 | optional | `FR-CLI-007` | `AC-CLI-001` |
| `CAP.CLI.TELNET.CLIENT` | NVT/IAC client | MUST | V1.0 | required | `FR-CLI-008`, `FR-CLI-009`, `FR-CLI-010`, `FR-CLI-011` | `AC-CLI-003` |
| `CAP.CLI.MOCK.SERVER` | scripted SSH/Telnet server | COULD | POST-V1 | unsupported(v1) | `FR-CLI-012` | `AC-CLI-004` |
| `CAP.SYSLOG.COLLECTOR.UDP.BASE` | UDP 3164/5424 base | MUST | E1-PROTOTYPE | required | `FR-SYS-001`, `FR-SYS-002`, `FR-SYS-004` | `AC-SYSLOG-001` |
| `CAP.SYSLOG.COLLECTOR.UDP.EDGE` | UDP malformed edge handling | MUST | V0.5-INTERNAL | required | `FR-SYS-003` | `AC-SYSLOG-001` |
| `CAP.SYSLOG.COLLECTOR.TCP` | framed TCP collector | MUST | V1.0 | required | `FR-SYS-005`, `FR-SYS-006`, `FR-SYS-007` | `AC-SYSLOG-002` |
| `CAP.SYSLOG.COLLECTOR.TLS` | TLS collector | MUST | V1.0 | required | `FR-SYS-008`, `FR-SYS-009` | `AC-SYSLOG-003` |
| `CAP.SYSLOG.GENERATOR` | exact/semantic send/replay | MUST | V1.0 | required | `FR-SYS-010`, `FR-SYS-011`, `FR-SYS-012` | `AC-SYSLOG-004` |
| `CAP.SNMP.MANAGER.UDP` | v1/v2c/v3 manager | MUST | V1.0 | required | `FR-SNM-001`, `FR-SNM-002`, `FR-SNM-003`, `FR-SNM-004`, `FR-SNM-005`, `FR-SNM-006`, `FR-SNM-007`, `FR-SNM-008`, `FR-SNM-009` | `AC-SAF-001`, `AC-SNMP-001` |
| `CAP.SNMP.MANAGER.TCP` | SNMP-over-TCP manager | COULD | POST-V1 | unsupported(v1) | `FR-SNM-010` | `AC-SNMP-005` |
| `CAP.SNMP.NOTIFY.RECEIVER` | Trap/Inform receiver | MUST | V1.0 | required | `FR-SNM-011`, `FR-SNM-012`, `FR-SNM-013`, `FR-SNM-014` | `AC-SAF-001`, `AC-SNMP-002`, `AC-SNMP-004` |
| `CAP.SNMP.NOTIFY.ORIGINATOR` | Trap/Inform originator | MUST | V1.0 | required | `FR-SNM-015`, `FR-SNM-016` | `AC-SAF-001`, `AC-SNMP-004` |
| `CAP.SNMP.AGENT.V1V2` | v1/v2c mock agent | MUST | V1.0 | required | `FR-SNM-017`, `FR-SNM-018`, `FR-SNM-019`, `FR-SNM-020` | `AC-SAF-001`, `AC-SNMP-003` |
| `CAP.SNMP.AGENT.MIB_IMPORT` | mock-agent MIB import | SHOULD | V1.0 | optional | `FR-SNM-021` | `AC-SNMP-003` |
| `CAP.SNMP.AGENT.V3` | v3 mock agent | SHOULD | V1.0 | experimental until AC | `FR-SNM-022` | `AC-SNMP-006` |
| `CAP.FLOW.COLLECTOR.V5` | NetFlow v5 collector | MUST | V0.5-INTERNAL | required | `FR-FLO-001`, `FR-FLO-002`, `FR-FLO-003` | `AC-FLOW-001` |
| `CAP.FLOW.COLLECTOR.V9` | NetFlow v9 collector | MUST | V0.5-INTERNAL | required | `FR-FLO-004`, `FR-FLO-006`, `FR-FLO-008`, `FR-FLO-011` | `AC-FLOW-001`, `AC-FLOW-003` |
| `CAP.FLOW.COLLECTOR.IPFIX` | IPFIX collector | MUST | V0.5-INTERNAL | required | `FR-FLO-005`, `FR-FLO-007`, `FR-FLO-009`, `FR-FLO-010` | `AC-FLOW-002`, `AC-FLOW-003` |
| `CAP.FLOW.GENERATOR` | v5/v9/IPFIX exporter | MUST | V1.0 | required | `FR-FLO-012`, `FR-FLO-013`, `FR-FLO-014` | `AC-FLOW-004` |
| `CAP.FLOW.GENERATOR.PCAP_REPLAY` | PCAPNG offline replay | SHOULD | V1.0 | optional | `FR-FLO-015` | `AC-FLOW-004` |
| `CAP.FLOW.VENDOR.AGGREGATION` | vendor-private Flow aggregation extension | COULD | POST-V1 | unsupported(v1) | `FR-FLO-016` | `AC-FLOW-005` |
| `CAP.NETCONF.CLIENT.READ` | NETCONF read client | MUST | V1.0 | required | `FR-NCF-001`, `FR-NCF-002`, `FR-NCF-003`, `FR-NCF-004`, `FR-NCF-005`, `FR-NCF-006` | `AC-NCF-003` |
| `CAP.NETCONF.NOTIFICATION.RFC5277` | RFC 5277 subscriber | MUST | V1.0 | required | `FR-NCF-007` | `AC-NCF-003` |
| `CAP.NETCONF.WRITE.CANDIDATE` | candidate confirmed-commit write | MUST | V1.0 | required, lab opt-in | `FR-NCF-008`, `FR-NCF-009`, `FR-NCF-010`, `FR-NCF-011`, `FR-NCF-012` | `AC-NCF-001`, `AC-NCF-002`, `AC-SAF-001` |
| `CAP.NETCONF.WRITE.CANDIDATE.REGULAR` | candidate regular-commit watchdog path | COULD | POST-V1 | unsupported(v1) | `FR-NCF-016` | `AC-NCF-001`, `AC-NCF-002`, `AC-SAF-001` |
| `CAP.NETCONF.WRITE.RUNNING` | writable-running watchdog path | COULD | POST-V1 | unsupported(v1) | `FR-NCF-013`, `FR-NCF-014` | `AC-NCF-001`, `AC-NCF-002`, `AC-SAF-001` |
| `CAP.NETCONF.MOCK.SERVER` | stateful NETCONF fixture | SHOULD | V1.0 | internal test capability | `FR-NCF-015` | `AC-NCF-004` |
| `CAP.FILE.FTP.CLIENT` | FTP transfer client | MUST | V1.0 | required | `FR-FTP-001`, `FR-FTP-002`, `FR-FTP-003`, `FR-FTP-004`, `FR-FTP-005`, `FR-FTP-006` | `AC-FILE-001`, `AC-FILE-002` |
| `CAP.FILE.FTP.SERVER` | bounded FTP server | MUST | V1.0 | required | `FR-FTP-007`, `FR-FTP-008`, `FR-FTP-009`, `FR-FTP-010`, `FR-FTP-012`, `FR-FTP-013`, `FR-FTP-014`, `FR-FTP-015` | `AC-FILE-002` |
| `CAP.FILE.FTPS.EXPLICIT` | explicit FTPS client | SHOULD | V1.0 | optional | `FR-FTP-011` | `AC-FILE-003` |
| `CAP.FILE.TFTP.CLIENT` | TFTP transfer client | MUST | V1.0 | required | `FR-TFT-001`, `FR-TFT-002`, `FR-TFT-003`, `FR-TFT-004`, `FR-TFT-006`, `FR-TFT-008` | `AC-FILE-004` |
| `CAP.FILE.TFTP.SERVER` | bounded TFTP server | MUST | V1.0 | required | `FR-TFT-005`, `FR-TFT-007`, `FR-TFT-009`, `FR-TFT-010`, `FR-TFT-011`, `FR-TFT-012`, `FR-TFT-013`, `FR-TFT-014` | `AC-FILE-005`, `AC-WIN-001` |
| `CAP.NTP.CLIENT` | NTPv4 query client | MUST | V1.0 | required | `FR-NTP-001`, `FR-NTP-002`, `FR-NTP-003`, `FR-NTP-004` | `AC-NTP-001` |
| `CAP.NTP.RESPONDER` | virtual-clock responder | MUST | V1.0 | required | `FR-NTP-005`, `FR-NTP-006`, `FR-NTP-007`, `FR-NTP-008` | `AC-NTP-001`, `AC-SAF-001`, `AC-WIN-001` |
| `CAP.TACACS.SERVER` | stateful TACACS+ server | MUST | V1.0 | required | `FR-TAC-001`, `FR-TAC-002`, `FR-TAC-003`, `FR-TAC-004`, `FR-TAC-005`, `FR-TAC-006`, `FR-TAC-007`, `FR-TAC-008`, `FR-TAC-009`, `FR-TAC-010` | `AC-AAA-002`, `AC-SAF-001`, `AC-SEC-001`, `AC-TAC-001` |
| `CAP.TACACS.GENERATOR` | TACACS+ test client | SHOULD | V1.0 | optional | `FR-TAC-011` | `AC-TAC-002` |
| `CAP.RADIUS.SERVER` | stateful RADIUS server | MUST | V1.0 | required | `FR-RAD-001`, `FR-RAD-002`, `FR-RAD-003`, `FR-RAD-004`, `FR-RAD-005`, `FR-RAD-006`, `FR-RAD-007`, `FR-RAD-008`, `FR-RAD-009`, `FR-RAD-010`, `FR-RAD-011`, `FR-RAD-012`, `FR-RAD-015` | `AC-AAA-002`, `AC-RAD-001`, `AC-RAD-002`, `AC-SAF-001` |
| `CAP.RADIUS.GENERATOR` | RADIUS NAS generator | MUST | V1.0 | required | `FR-RAD-013`, `FR-RAD-016` | `AC-RAD-001`, `AC-RAD-002` |
| `CAP.RADIUS.COA.ORIGINATOR` | CoA/Disconnect originator | SHOULD | V1.0 | optional | `FR-RAD-014` | `AC-RAD-003` |
| `CAP.NMS.INVENTORY` | inventory view | MUST | V1.0 | required | `FR-NMS-001`, `FR-NMS-002` | `AC-NMS-001` |
| `CAP.NMS.STATUS` | leased KPI status | MUST | V1.0 | required | `FR-NMS-003`, `FR-NMS-004`, `FR-NMS-005`, `FR-NMS-006` | `AC-NMS-002` |
| `CAP.NMS.ALARM` | deduplicated alarm | MUST | V1.0 | required | `FR-NMS-007`, `FR-NMS-008`, `FR-NMS-009` | `AC-NMS-001` |
| `CAP.NMS.TIMELINE` | run/event timeline | MUST | V1.0 | required | `FR-NMS-010` | `AC-NMS-001` |
| `CAP.NMS.TOPOLOGY` | discovery/topology | COULD | POST-V1 | unsupported(v1), hidden | `FR-NMS-011` | `AC-NMS-003` |

`support_verdict policy`는 release가 요구하는 정책이고 실제 verdict는 build manifest에서 `(capability_id, action_profile_id)`별 `planned/implemented/interop-verified/experimental/unsupported` 중 정확히 하나로 저장한다. 같은 행이나 shared AC로 둘 이상의 capability 또는 action-profile verdict를 합치지 않는다.

대부분 capability의 action profile은 `default` 하나다. V1의 `CAP.NETCONF.WRITE.CANDIDATE`는 DUT가 confirmed-commit을 광고하고 timeout rollback을 실제로 검증한 `candidate.confirmed` profile만 가진다. `CAP.NETCONF.WRITE.CANDIDATE.REGULAR`과 `CAP.NETCONF.WRITE.RUNNING`은 POST-V1이며 별도 Watchdog 정책이 승인되기 전에는 구현·노출하지 않는다.

NetFlow v5/v9와 IPFIX 표준 wire capability는 제조사 pack 없이 판정한다. private IE나 비표준 aggregation은 별 vendor-extension capability와 fixture가 생기기 전에는 numeric/raw로만 보존한다.

---

## 7. 시스템 아키텍처

### 7.1 논리 구성

```mermaid
flowchart TB
    UI["PySide6 UI / CLI"] --> API["Authenticated Local API"]
    API --> ENG["Engine Orchestrator"]
    ENG --> SCN["Scenario / Safety / Resource Broker"]
    ENG --> SUP["Worker Supervisor"]
    SUP --> WRK["Protocol Worker Processes"]
    WRK --> BUS["Bounded Evidence Bus"]
    BUS --> STW["Single Storage Writer"]
    STW --> SQL["SQLite Metadata"]
    STW --> PAR["Partitioned Parquet"]
    SQL --> QRY["Read-only Query Service"]
    PAR --> QRY
    QRY --> DDB["DuckDB Read-only"]
```

### 7.2 배포 모드

#### 대화형 모드

- UI가 Engine child process를 Windows `spawn`으로 시작한다.
- Engine API는 `127.0.0.1` 임의 포트에 bind한다.
- 부모가 생성한 256-bit 일회 token을 command line이 아닌 상속 anonymous pipe로 전달한다.
- UI 종료 시 실행 중인 run/listener를 확인하고 사용자가 종료를 승인하면 cleanup 후 Engine도 종료한다. 임의 orphan Engine을 남기지 않는다.

#### Windows Service 모드 — POST-V1

- V1 범위 밖이다. 장시간 수집을 로그아웃 뒤에도 유지해야 한다는 실제 요구가 생겼을 때만 동일 Engine의 서비스화를 검토한다.
- 구현 시 동일 Engine 코드를 최소 권한 service identity로 실행한다.
- 기본 API endpoint는 loopback 고정 포트이며 TLS/client credential과 local ACL을 사용한다.
- UI는 Service가 소유한 workspace에 attach하며 두 번째 writer를 시작하지 않는다.
- Service는 UI session과 상호작용하지 않는다.

#### 독립 Recovery Watchdog 모드 — POST-V1

- V1 범위 밖이다. `NetVerify Recovery Watchdog`는 향후 위험한 NETCONF regular-commit/writable-running 자동화를 요구할 때만 필요한 선택 배포 구성요소다.
- Watchdog는 Engine과 다른 승인된 Windows host/service에 설치하고, Engine root Job·host·service identity·workspace·vault·전원/하이퍼바이저 failure domain을 공유하지 않는다. DUT에는 Engine 경로와 독립된 OOB management network로 접근한다.
- Watchdog host에는 대상별 OOB credential reference, 조직 CA의 service identity와 rollback allowlist를 사전 프로비저닝한다. Engine이 credential 또는 generic shell을 전달하지 않는다.
- O-08이 미결정이거나 독립 failure domain/OOB reachability가 preflight에서 증명되지 않으면 candidate regular-commit 경로와 `CAP.NETCONF.WRITE.RUNNING`을 `unsupported`로 유지하고 UI/API에서 숨긴다.

### 7.3 구성 계층과 project 소유권

유효 설정은 `조직 잠금 정책 → Engine mode → project → device/protocol profile → scenario resource → action` 순으로 합성한다. 하위 설정은 상위의 `wildcard deny`, rate, 암호 allowlist, write deny를 완화할 수 없다. 합성된 redacted 설정과 policy decision hash를 run manifest에 저장한다.

- workspace에는 `engine_instance_id`, PID/service SID, API endpoint, heartbeat를 가진 writer lease가 하나만 존재한다.
- stale lease는 process/service 확인, SQLite integrity, Parquet recovery 후 명시적으로 회수한다.
- port, firewall, temp account/file과 passive pool은 run-scoped resource lease와 compensation journal로 관리한다.

### 7.4 선택 Vendor extension pack

표준 기능은 pack 없이 동작해야 한다. 선택 pack ID는 `(vendor, product_family, os, release_range, pack_version)`이며 private MIB/OID, YANG deviation, private IE, RADIUS VSA, TACACS+ argument, Syslog mapping, CLI prompt/command와 fixture만 포함할 수 있다.

- pack은 서명/hash/license metadata를 가지며 side-by-side load와 rollback을 지원한다.
- unknown OID/IE/AVP/XML은 삭제하지 않고 numeric ID/namespace/PEN/raw offset를 보존한다.
- pack update는 capability 상태를 자동 승격하지 않는다. 대상 interop AC를 다시 통과해야 한다.

### 7.5 POST-V1 독립 Recovery Watchdog 참고 계약

이 절은 V1 구현 대상이 아니다. 향후 regular-commit/writable-running 자동 변경을 범위에 넣을 때 재승인할 안전 계약을 보존한다. V1 Codex 작업은 이 API, 서비스, MSI, UI를 만들지 않는다. Watchdog는 Engine 장애 후에도 rollback을 실행할 수 있는 별도 안전 시스템이며 같은 PC의 orphan process나 Engine Service sibling은 독립 watchdog으로 인정하지 않는다.

#### Arm record

Engine은 write 전 mTLS와 상호 pinning을 거쳐 `POST /watchdog/v1/arms`로 다음 불변 record를 보낸다.

| 필드 | 계약 |
|---|---|
| identity | `arm_id`, run/action ID, nonce, Engine/Watchdog certificate fingerprint |
| target | vendor/product/release, management/OOB endpoint, host-key 또는 server identity pin |
| before | datastore, canonical before snapshot hash, reachability probe 결과와 시각 |
| rollback | schema-validated exact NETCONF RPC/명령 sequence, step별 precondition/postcondition과 convergence rule, expected post-rollback hash, plan hash, 사전 검증 fixture hash |
| authority | O-08 policy version/hash, CONFIGURATION_CHANGE approval hash, approver, expiry |
| lease | Engine 요청 duration/wall deadline, Watchdog가 `ARMED`에서 고정한 local monotonic epoch/hard deadline, heartbeat interval·첫 deadline·grace·max misses·next deadline, 양 host wall/monotonic provenance, 허용 max skew, bounded retry/backoff |

Watchdog는 immutable arm record를 durable journal에 `ARMING`으로 먼저 기록한 뒤 record signature, replay nonce, target/plan allowlist, 자체 OOB credential availability, before checksum과 rollback dry-run/fixture proof를 확인한다. 검증 성공만 signed `ARMED` receipt를 돌려주고, 실패는 signed `REJECTED` receipt와 reason을 journal한 뒤 `DISARMED`로 닫는다. `ARMING` 중 재시작하면 동일 record/nonce를 재검증해 `ARMED` 또는 `REJECTED`로만 수렴한다. Engine은 signed `ARMED` receipt를 evidence writer에 durable commit하기 전 write wire byte를 보내지 않는다.

#### API와 상태 기계

- `POST /watchdog/v1/arms/{arm_id}/heartbeat`는 monotonic sequence와 현재 action phase를 서명해 갱신하고 `next_heartbeat_deadline=min(hard_deadline, now+interval+grace)`를 durable commit한다. Heartbeat는 hard deadline을 연장하지 않으며 Engine wall clock은 deadline source가 아니다.
- `POST /watchdog/v1/arms/{arm_id}/confirm`은 Engine의 post-check hash와 approval-bound confirm nonce를 받는다. Watchdog가 OOB로 target identity와 post-check 조건을 독립 확인한 경우에만 confirm한다.
- `GET /watchdog/v1/arms/{arm_id}`와 signed append-only evidence feed는 상태, attempt, OOB transcript hash와 결과를 제공한다.
- 상태 전이는 `DISARMED → ARMING → ARMED|REJECTED`, `REJECTED → DISARMED`, `ARMED → HEARTBEATING`, `HEARTBEATING → HEARTBEATING`, `ARMED|HEARTBEATING → CONFIRMED → DISARMED` 또는 `ARMED|HEARTBEATING → EXPIRED → ROLLING_BACK → ROLLED_BACK|ROLLBACK_FAILED`만 허용한다. `ARMING`의 journal 경계에서 재시작하면 검증을 재개하거나 `REJECTED`로 닫으며 묵시적으로 arm/disarm하지 않는다. 첫 heartbeat 전 fast confirm도 독립 post-check가 통과하면 허용한다. Engine cancel·disconnect·crash는 arm을 해제하지 않는다.
- Signed lease에는 heartbeat interval, 첫 heartbeat deadline, grace와 최대 연속 누락 횟수를 포함한다. 각 deadline은 Watchdog local monotonic epoch에 고정한다. Confirm과 expiry는 state version을 포함한 하나의 durable CAS로 직렬화하며 `now < min(hard_deadline,next_heartbeat_deadline)`에서만 confirm이 이긴다. 경계 tick과 그 이후에는 expiry가 이긴다.
- heartbeat 누락, local monotonic deadline 만료와 허용치 밖 clock skew/jump는 reason `HEARTBEAT_MISSED|LEASE_EXPIRED|CLOCK_UNCERTAIN`으로 `EXPIRED`를 만든다. Engine identity 변경 또는 confirm 검증 실패는 reason `IDENTITY_CHANGED|CONFIRM_REJECTED`의 명시적 rollback trigger로 같은 `EXPIRED` trigger state에 기록한다. Watchdog는 reason과 원 event를 보존한 뒤 durable idempotency key로 **rollback 결정과 원장 상태 전이**를 exactly-once commit한다. DUT wire 부작용의 exactly-once 전달을 주장하지 않는다. Rollback은 `(arm_id, step_id)`별 durable journal, precondition/postcondition과 idempotent 또는 convergent desired-state operation을 사용한다. 응답 유실 시 bounded retry 전에 OOB postcondition을 다시 읽어 이미 수렴했음을 증명하거나 남은 단계만 실행한다. 모든 step과 최종 before checksum이 기대 상태로 수렴해야 `ROLLED_BACK`이며 증명 불가 시 `ROLLBACK_FAILED`다.

Watchdog service는 모든 state transition과 rollback step 송신 전에 arm/state/step journal을 fsync한다. Process kill, service restart 또는 host reboot 뒤 모든 nonterminal arm과 미완료 rollback step을 재개하며 묵시적으로 disarm하지 않는다. Reboot로 monotonic epoch가 바뀌었거나 durable wall deadline/skew로 잔여 시간을 안전하게 증명할 수 없으면 해당 arm을 즉시 `EXPIRED`로 처리해 rollback을 시도한다. OOB partition은 bounded retry 후 `ROLLBACK_FAILED`와 지속 경보를 남기며 성공으로 닫지 않는다.

Watchdog는 signed arm/heartbeat/confirm/expiry/rollback audit를 자체 durable store에 보존하고 다음 Engine이 이를 동기화할 때 원본 signature/hash를 유지한다. Arm receipt는 Watchdog binary/version/hash, API/arm-schema version, SBOM hash, O-08 policy hash와 certificate fingerprint를 묶는다. Engine evidence가 없더라도 Watchdog 원장이 rollback 사실과 실패를 증명해야 한다.

Rollback plan과 OOB transcript의 secret field는 typed metadata를 사용한다. Watchdog store는 plan/transcript를 AES-256-GCM으로 암호화하고 data key를 Watchdog service identity의 local DPAPI vault로 보호한다. 암호문마다 같은 data key에서 재사용되지 않는 96-bit CSPRNG nonce를 쓰고 artifact/arm/schema/classification/provenance를 AAD로 인증하며 nonce 예약을 암호문 commit 전에 durable 기록한다. OOB credential은 Watchdog-local `credential_ref`로만 해석하며 Engine이 원문 credential을 전달하지 않는다. Signed feed, audit/log/crash/diagnostic은 redacted derivative와 ciphertext hash만 내보낸다.

---

## 8. 프로세스·스레드·비동기·격리 모델

### 8.1 프로세스 경계

| 프로세스 | 책임 | 권한/상한 |
|---|---|---|
| UI | Qt model/view, 사용자 조작, local Engine API/WebSocket client | standard user, DUT/listener socket·DB write 금지; 인증된 loopback Engine API만 허용 |
| Engine | API, run/safety/resource orchestration | V1 standard user |
| Storage writer | SQLite/Parquet commit, recovery, retention | workspace write 전용, 단일 instance |
| Protocol worker | 외부 packet/XML/AAA/file parsing과 listener | Engine root Job 하위; protocol별 CPU/job-memory/queue 상한 |
| CPU worker | Flow batch decode, export compression | bounded process pool |
| Elevated helper | exact firewall/service/ACL operation 1회 | UAC, allowlist, generic shell 금지 |
| Recovery watchdog(POST-V1) | 위험 NETCONF rollback과 OOB verification | V1 미설치·미실행 |

외부에서 유래한 packet, stream, XML, AAA, file byte와 그 파생 parser 입력은 크기와 codec 규모에 관계없이 worker process에서만 처리한다. Engine process의 in-process 처리는 schema 검증을 통과해 직렬화된 trusted internal value에만 허용하며 외부 byte를 다시 parse하지 않는다. Parser worker는 per-worker AppContainer 또는 deny-only restricted token, unique SID와 low-integrity token으로 실행하고 필요한 exact socket/pipe/file handle만 broker가 allowlist로 전달한다. Workspace DB/artifact root, API control pipe, vault, elevated helper와 다른 worker object는 DACL로 접근을 거부한다. Windows Job Object는 resource/lifecycle containment이며 이 권한 경계를 대신하지 않는다.

### 8.2 Async와 thread 규칙

- UI main thread는 Qt widget/model 접근만 수행하고 qasync로 API I/O를 통합한다.
- Engine과 worker는 asyncio loop, bounded semaphore, connect/read/overall timeout을 사용한다.
- cooperative cancel과 socket close로 deadline 내 반환이 검증된 blocking call만 bounded thread pool에 넣는다.
- Python thread는 강제 종료할 수 있는 것처럼 설계하거나 기록하지 않는다.
- `ncclient` 또는 외부 codec처럼 종료 보장이 없는 call은 전용 worker process에서 실행한다.
- deadline 초과 process는 Windows Job Object로 process tree를 종료하고 incomplete event와 counter를 기록한다.
- daemon thread, unbounded executor, blocking `join()`은 금지한다.

### 8.3 Supervisor와 복구

- Engine은 시작 즉시 root Windows Job Object를 만들고 storage writer, protocol worker, CPU worker와 그 모든 descendant를 할당한다. Root Job은 `KILL_ON_JOB_CLOSE`, no-breakaway, active-process limit, job committed-memory limit과 CPU limit을 강제하며 nested protocol limit은 이를 완화할 수 없다.
- Job Object는 handle-count hard limit을 제공하는 것으로 가정하지 않는다. Supervisor가 process별 handle count와 증가율을 측정하고 profile threshold를 넘으면 evidence를 flush 가능한 범위에서 남긴 뒤 해당 protocol Job을 종료한다.
- worker heartbeat, queue depth, last accepted sequence, memory/handle을 감시한다.
- crash 시 해당 worker의 listener를 `DEGRADED`, open event를 `INCOMPLETE_WORKER_CRASH`로 기록한다.
- restart 가능 정책이면 새 `worker_instance_id`와 generation으로 재시작한다. 이전 transport session/template state를 묵시적으로 재사용하지 않는다.
- graceful cancel은 새 step 차단→cooperative cancel→cleanup→storage flush→resource compensation 순서다.
- Engine crash 후 다음 Engine의 recovery coordinator는 persisted Run enum을 바꾸지 않는 내부 `recovery_phase`로 journal replay를 수행한다. Compensation row의 durable idempotency key와 compare-and-set state로 각 **보상 결정과 원장 commit**을 exactly-once 처리한다. 외부 wire/host 부작용은 bounded retry와 read-after-write postcondition으로 desired state에 수렴시키며, 불명확하면 완료를 주장하지 않는다.
- Recovery는 cleanup/compensation/storage flush 결과를 함께 묶어 하나의 transaction으로 terminal `ABORTED_ENGINE_CRASH`를 commit한다. `RECOVERING`은 persisted Run state가 아니다.
- Terminal record는 `cleanup_status`, 미회수 `residual_resources`, recovery error code/chain과 각 compensation attempt/result를 보존한다. Mandatory rollback 또는 cleanup이 실패·unknown이면 `PASSED`를 금지한다.

### 8.4 Bounded queue와 stage counter

모든 counter sample은 다음 envelope를 빠짐없이 가진다.

```json
{
  "host_id": "generator-or-collector-host",
  "measurement_window_id": "uuidv7",
  "window_sequence": 1,
  "provider": "ledger|etw|pktmon|driver|winsock|queue|parser|storage",
  "version": "pinned-provider-version",
  "interface": "if-index-or-null",
  "interface_reason": null,
  "direction": "inbound|outbound|internal",
  "unit": "datagram|frame|byte|message|record|transaction|row",
  "filter": "canonical-filter-and-hash",
  "interval": {"start_ns": 0, "end_ns": 0},
  "epoch": {"kind": "monotonic", "id": "uuidv7"},
  "value": 0,
  "status": "known",
  "reason": null
}
```

Envelope은 discriminated invariant를 가진다. `status=known`이면 `value`는 JSON number이고 `reason=null`이다. `status=unknown|not_applicable`이면 `value=null`이고 `reason`은 비어 있지 않은 구조화 code/message다. Interface가 적용되지 않거나 식별 불가하면 `interface=null`과 non-empty `interface_reason`을 사용하며 sentinel 문자열을 넣지 않는다. Provider는 sample 생성 주체의 실제 provenance이고 `not_applicable` 같은 상태값이 될 수 없다. Unknown 또는 not-applicable을 숫자 0으로 직렬화하거나 집계하는 구현은 schema 오류다.

Transport chain은 `generator_datagram/frame/byte → NIC_datagram/frame/byte → Winsock_datagram/byte → queue_datagram/byte`이고 semantic chain은 `generator_message/record/transaction → parser_message/record/transaction → storage_row`다. 서로 다른 unit은 직접 같다고 비교하지 않고, protocol profile이 승인한 cardinality transform과 양쪽 입력 unit을 evidence로 가진 경우에만 변환한다.

- TCP packet/frame/byte counter를 Syslog message, NETCONF RPC/notification 또는 AAA transaction에 직접 대응시키지 않는다. Framing/parser가 만든 semantic counter를 별도로 사용한다.
- Generator가 없는 client/manager benchmark의 generator stage와 해당되지 않는 interface/provider는 `not_applicable`이다. 이를 `unknown`이나 0으로 대체하지 않는다.
- Evidence profile은 각 stage를 `required`, `optional`, `not_applicable` 중 하나로 고정한다. `required` stage만 unknown일 때 INCONCLUSIVE이며 optional unknown은 경고와 reason을 남기고, not_applicable은 완전성 분모에서 제외한다.
- Windows counter provider는 generator ledger, O-04에서 승인한 ETW/Pktmon/driver, Winsock, app queue, parser, storage다. Provider/version, filter, privilege, 배포 조건을 manifest에 저장한다.
- 한 host 안의 stage interval은 같은 monotonic epoch에서 직접 비교한다. 서로 다른 host는 monotonic tick/epoch를 직접 비교하지 않고, 양 host가 공유한 `measurement_window_id`와 증가하는 `window_sequence`, coordinator의 signed start→steady→drain→end marker, 각 host wall-clock source/offset/uncertainty를 사용해 포함 구간을 정렬한다. 불확실성이 O-04 상한을 넘으면 required cross-host comparison은 INCONCLUSIVE다.
- UDP queue full은 `drop-new`가 기본이며 drop 수와 첫/마지막 sequence를 기록한다.
- TCP는 reader pause/backpressure 후 connection별 hard limit을 넘으면 이유를 기록하고 닫는다.
- control/error/assertion event는 sampling하지 않는다.
- UI stream은 저장과 분리하여 sampling하며 느린 UI가 ingest를 막지 않는다.

---

## 9. 하이브리드 저장소 계약

### 9.1 확정 구조

SQLite 단독은 V1 저장 구조가 아니다.

| 구성요소 | 저장 대상 | 쓰기 규칙 |
|---|---|---|
| SQLite WAL | project/config, capability, run/step, listener/session, safety/audit, artifact/segment index, alarm, 고가치 event metadata | Storage writer 하나만 write |
| Partitioned Parquet | Syslog bulk row, Flow record, metric/health sample, 대량 normalized observation | immutable segment, ZSTD, schema version |
| Artifact store | raw PDU/stream, transcript, XML, PCAPNG, file, encrypted secret-bearing blob | temp→hash→atomic rename |
| DuckDB | SQLite index와 committed Parquet를 조인한 분석/검색 | read-only connection만; 제품 DB/Parquet write 금지 |

고가치 event는 assertion, error, listener/worker lifecycle, audit, alarm, config mutation, template lifecycle, drop/health 전이를 뜻한다. 대량 Syslog/Flow row 전체 JSON을 SQLite `event`에 중복 저장하지 않는다.

### 9.2 Segment layout와 commit

```text
workspace/
├─ project.sqlite3
├─ bulk/
│  ├─ protocol=syslog/date=YYYY-MM-DD/hour=HH/run_id=<id>/segment-<uuid>.parquet
│  ├─ protocol=flow/date=YYYY-MM-DD/hour=HH/run_id=<id>/segment-<uuid>.parquet
│  └─ protocol=metric/date=YYYY-MM-DD/hour=HH/segment-<uuid>.parquet
├─ artifacts/sha256/ab/cd/<cipher-or-content-hash>
├─ exports/
├─ backups/
└─ recovery/
```

Segment 기본 rotation은 60초 또는 uncompressed 128 MiB/250,000 row 중 먼저 도달할 때다. profile별 조정은 가능하나 hard limit을 넘을 수 없다.

Commit 순서:

1. worker batch를 bounded storage queue에서 수신한다.
2. `.partial` local file에 Arrow record batch를 기록한다.
3. Parquet footer/schema/row count/min-max timestamp를 검증한다.
4. file SHA-256을 계산하고 final path로 atomic rename한다.
5. SQLite transaction으로 `bulk_segment`와 event index를 commit한다.
6. manifest generation을 증가시킨다.

DuckDB는 SQLite에서 `COMMITTED`인 segment만 읽는다.

### 9.3 Crash recovery

- 시작 시 `.partial`, orphan final segment, SQLite에만 있는 missing segment를 모두 검사한다.
- footer가 완전한 `.partial`은 hash 검증 후 finalize하고, 불완전 파일은 quarantine하여 run completeness를 낮춘다.
- orphan final segment는 run/segment metadata를 검증해 index에 재연결하거나 quarantine한다.
- hash/row count/schema가 불일치하면 해당 run은 `INCONCLUSIVE` 또는 `ERROR`이며 `PASS`로 복구하지 않는다.
- SQLite WAL checkpoint, segment recovery, artifact recovery가 끝나기 전 workspace writer lease를 READY로 만들지 않는다.

### 9.4 Retention

- policy는 일수와 byte quota를 모두 가지며 locked run은 삭제하지 않는다.
- 삭제 후보 mark→DuckDB query lease drain→SQLite index tombstone→Parquet/artifact 삭제→감사 commit의 2단계로 수행한다.
- reference count가 남은 segment/artifact는 삭제하지 않는다.
- benchmark 중 retention purge를 중지하고 예상 산출량의 2배 disk를 preflight한다.

### 9.5 Local fixed disk 강제

쓰기 가능한 workspace는 지원 filesystem의 **로컬 고정 disk**에만 둔다.

- UNC, mapped network drive, 원격 filesystem, 동기화 placeholder/Files-on-Demand, redirected Documents 위치에서는 workspace 생성·열기를 거부한다.
- reparse/sync 상태가 불명확하면 안전하게 거부하고 로컬 경로 선택을 요구한다.
- 기본 workspace는 `%LOCALAPPDATA%\Company\NetVerifyStudio\Workspaces`다.
- network share는 Engine과 writer를 닫고 SQLite checkpoint/segment hash 검증을 끝낸 immutable backup 또는 export ZIP의 복사 대상으로만 허용한다.

### 9.6 M1 임시 SQLite와 M3 migration gate

E1/M1은 `BulkObservationStore` 인터페이스 뒤에서 저율 Syslog를 SQLite로 임시 저장할 수 있다. 단:

1. schema/API는 bulk row location을 추상화해 후속 migration을 막지 않아야 한다.
2. M3 Flow adapter와 성능 benchmark 착수 전 Parquet writer, DuckDB read-only query, segment manifest, crash recovery, retention을 구현한다.
3. M1 SQLite bulk 데이터를 Parquet로 이동하고 row/hash/count를 대조하는 migration AC를 통과한다.
4. 이 gate 미통과 시 Flow collector와 V0.5 build를 `implemented`로 표시하지 않는다.

---

## 10. 공통 기능 요구사항

### 10.1 Project·Inventory

| ID | priority | target_release | capability_id | acceptance_id | 계약 |
|---|---|---|---|---|---|
| FR-COM-001 | MUST | E1-PROTOTYPE | CAP.CORE.PROJECT.MODEL | AC-SYS-001 | Project는 UUIDv7 ID, 이름, owner, timezone, tags, safety/retention policy와 schema version을 가진다. |
| FR-COM-002 | MUST | E1-PROTOTYPE | CAP.CORE.PROJECT.MODEL | AC-SYS-001 | Device는 name, management host, resolved IP snapshot, vendor/product/OS/release, CLI mode, tags와 endpoint를 가진다. |
| FR-COM-003 | MUST | V0.5-INTERNAL | CAP.CORE.ENDPOINT.PROFILE | AC-SYS-001 | Endpoint는 protocol/role/host/port/transport/address family/scope ID/timeout/trust policy/credential reference를 독립 저장한다. |
| FR-COM-004 | MUST | V1.0 | CAP.CORE.INVENTORY.IMPORT | AC-SYS-001 | CSV/JSON inventory import는 dry-run, schema validation, 중복/변경 preview와 rollback 가능한 transaction을 제공한다. |

### 10.2 증거·판정

| ID | priority | target_release | capability_id | acceptance_id | 계약 |
|---|---|---|---|---|---|
| FR-EVD-001 | MUST | E1-PROTOTYPE | CAP.EVIDENCE.RUN.RECORD | AC-EVD-001 | 모든 run은 run/test-case ID, scenario version/hash/seed, parameter hash, inventory snapshot과 실행자를 저장한다. |
| FR-EVD-002 | MUST | V1.0 | CAP.EVIDENCE.ENVIRONMENT.SNAPSHOT | AC-EVD-001 | Manifest는 app/Engine/worker build, commit, dependency/SBOM hash, vendor pack/MIB/YANG/dictionary/O-02 oracle version/hash를 저장한다. Watchdog가 필요한 run은 Watchdog binary/version/hash, API/arm-schema, SBOM, O-08 policy와 signed arm receipt hash도 저장한다. |
| FR-EVD-003 | MUST | V1.0 | CAP.EVIDENCE.ENVIRONMENT.SNAPSHOT | AC-EVD-001 | Manifest는 Windows edition/build/locale/timezone, CPU/RAM, NIC name/index/driver/offload/MTU, route, firewall/GPO snapshot을 저장한다. |
| FR-EVD-004 | MUST | V0.5-INTERNAL | CAP.EVIDENCE.RUNTIME.CLOCK | AC-EVD-001 | Manifest는 engine_instance_id/boot_id, worker generation, wall-clock source/offset, monotonic epoch와 시작/종료 tick을 저장한다. |
| FR-EVD-005 | MUST | V0.5-INTERNAL | CAP.EVIDENCE.COUNTER.PROFILE | AC-EVD-001, AC-PERF-001 | 모든 stage counter를 `host_id`, `measurement_window_id/window_sequence`, 실제 `provider/version`, nullable `interface/interface_reason`, `direction`, `unit`, `filter`, `interval`, host-local `epoch`, value/status/reason이 있는 counter envelope로 저장하고 evidence profile의 `required/optional/not_applicable`을 stage별 고정한다. JSON↔SQLite projection은 lossless해야 한다. |
| FR-EVD-006 | MUST | V1.0 | CAP.EVIDENCE.ENVIRONMENT.SNAPSHOT | AC-EVD-001 | DUT vendor/product/release/feature, serial alias, before/after config checksum과 OOB/rollback 결과를 저장한다. |
| FR-EVD-007 | MUST | V0.5-INTERNAL | CAP.EVIDENCE.ARTIFACT.INDEX | AC-EVD-001 | Artifact마다 media/schema, plaintext 또는 ciphertext hash, size, provenance, segment/row linkage, redaction state를 기록한다. |
| FR-EVD-008 | MUST | V1.0 | CAP.EVIDENCE.EXPORT.BUNDLE | AC-EVD-001 | 기본 ZIP은 manifest, verdict, redacted event/transcript와 secret 없는 raw만 포함하며 각 artifact 상태를 `included/excluded/redacted/encrypted`와 이유로 기록한다. |
| FR-EVD-009 | MUST | V1.0 | CAP.EVIDENCE.EXPORT.BUNDLE | AC-SEC-001 | SECRET_BEARING 원본은 기본 export에서 제외하고 별도 권한 시 암호화 blob/key reference만 연결한다. |
| FR-EVD-010 | MUST | E1-PROTOTYPE | CAP.EVIDENCE.RUN.RECORD | AC-SCN-002 | Run terminal 상태는 `PASSED`, `FAILED`, `INCONCLUSIVE`, `ERROR`, `CANCELLED`, `ABORTED`, `ABORTED_ENGINE_CRASH`를 포함한다. `PAUSED`와 `RECOVERING`은 persisted Run enum에 존재하지 않는다. |
| FR-EVD-011 | MUST | E1-PROTOTYPE | CAP.EVIDENCE.RUN.RECORD | AC-SCN-001 | Step 상태는 `PASSED`, `FAILED`, `INCONCLUSIVE`, `ERROR`, `TIMED_OUT`, `SKIPPED`, `NOT_APPLICABLE`, `CANCELLED`을 구분한다. |
| FR-EVD-012 | MUST | V1.0 | CAP.EVIDENCE.COMPLETENESS.VERDICT | AC-EVD-001 | Evidence profile에서 `required`인 evidence/counter/clock/raw linkage의 unknown 또는 누락만 PASS를 금지하고 INCONCLUSIVE로 판정한다. `optional` unknown은 사유를 남기고, `not_applicable`은 unknown으로 세지 않는다. |

### 10.3 저장소

| ID | priority | target_release | capability_id | acceptance_id | 계약 |
|---|---|---|---|---|---|
| FR-DAT-001 | MUST | E1-PROTOTYPE | CAP.STORE.REPOSITORY.ABSTRACTION | AC-DAT-001 | 저장소 접근은 repository/BulkObservationStore 계약 뒤에 두며 UI와 worker의 직접 DB write를 금지한다. |
| FR-DAT-002 | MUST | V0.5-INTERNAL | CAP.STORE.INGEST.SEGMENT | AC-DAT-001 | SQLite는 run/config/capability/index/고가치 metadata만 저장하고 WAL/foreign key/busy timeout을 활성화한다. |
| FR-DAT-003 | MUST | V0.5-INTERNAL | CAP.STORE.INGEST.SEGMENT | AC-DAT-001 | Syslog/Flow/metric bulk row는 schema-versioned partitioned Parquet segment에 저장한다. |
| FR-DAT-004 | MUST | V0.5-INTERNAL | CAP.STORE.QUERY.DUCKDB | AC-DAT-001 | DuckDB는 committed segment와 SQLite snapshot에 대한 read-only 분석 질의만 수행한다. |
| FR-DAT-005 | MUST | V0.5-INTERNAL | CAP.STORE.INGEST.SEGMENT | AC-DAT-001 | Storage writer 하나가 SQLite transaction, Parquet finalize와 artifact commit을 직렬화한다. |
| FR-DAT-006 | MUST | V0.5-INTERNAL | CAP.STORE.INGEST.SEGMENT | AC-DAT-001 | 모든 ingest/storage queue는 bounded이며 high-water, policy, drop/spill 수를 evidence로 남긴다. |
| FR-DAT-007 | MUST | V0.5-INTERNAL | CAP.STORE.INGEST.SEGMENT | AC-DAT-001 | Segment는 temp→footer 검증→hash→atomic rename→SQLite COMMITTED 순서로 publish한다. |
| FR-DAT-008 | MUST | V0.5-INTERNAL | CAP.STORE.INGEST.SEGMENT | AC-DAT-001 | Segment index는 protocol/partition/schema/row count/byte/min-max time/hash/run/worker generation을 가진다. |
| FR-DAT-009 | MUST | V0.5-INTERNAL | CAP.STORE.INGEST.SEGMENT | AC-DAT-001 | 시작 시 partial/orphan/missing segment와 artifact를 복구·quarantine하고 결과 완전성에 반영한다. |
| FR-DAT-010 | MUST | V1.0 | CAP.STORE.RETENTION.SWEEP | AC-DAT-001 | Retention은 lock/reference/query lease를 존중하는 mark-and-sweep과 감사 로그를 사용한다. |
| FR-DAT-011 | MUST | V0.5-INTERNAL | CAP.STORE.WORKSPACE.LOCAL | AC-DAT-002 | 쓰기 workspace는 지원 filesystem의 local fixed disk만 허용한다. |
| FR-DAT-012 | MUST | V0.5-INTERNAL | CAP.STORE.WORKSPACE.LOCAL | AC-DAT-002 | UNC/mapped/remote/sync placeholder/redirected Documents workspace는 무조건 거부한다. |
| FR-DAT-013 | MUST | V1.0 | CAP.STORE.BACKUP.CLOSED | AC-DAT-002 | Network share는 writer 종료와 checkpoint/hash 검증 후 closed backup/export 복사에만 사용한다. |
| FR-DAT-014 | MUST | V0.5-INTERNAL | CAP.STORE.INGEST.SEGMENT | AC-DAT-001 | M1 SQLite bulk와 Parquet 결과를 동일 schema version의 canonical row serialization로 정규화한 semantic digest, primary-key set, row count로 대조해 모두 일치한 뒤에만 M3를 연다. |
| FR-DAT-015 | MUST | V1.0 | CAP.STORE.ARTIFACT.SECRET | AC-DAT-001 | Secret-bearing artifact는 암호화 저장하고 query/index에는 redacted projection만 둔다. |
| FR-DAT-016 | SHOULD | V1.0 | CAP.STORE.PORTABILITY.IMPORTEXPORT | AC-DAT-001 | Export/import는 schema 호환성, artifact hash와 duplicate ID를 dry-run 검증한다. |

### 10.4 Windows·readiness·권한

| ID | priority | target_release | capability_id | acceptance_id | 계약 |
|---|---|---|---|---|---|
| FR-WIN-001 | MUST | V0.5-INTERNAL | CAP.WIN.PREFLIGHT | AC-WIN-001 | 시작 전 IPv4/IPv6 TCP/UDP endpoint와 owning PID/service를 검사한다. |
| FR-WIN-002 | MUST | V0.5-INTERNAL | CAP.WIN.PREFLIGHT | AC-WIN-001 | Dynamic/excluded port, wildcard/dual-stack 충돌, selected NIC/route/category, Firewall profile/GPO merge를 검사한다. |
| FR-WIN-003 | MUST | V0.5-INTERNAL | CAP.WIN.PREFLIGHT | AC-WIN-001 | Server socket은 예외 ADR이 없으면 exclusive bind를 사용하고 기존 service/rule을 자동 중지·수정하지 않는다. |
| FR-WIN-004 | MUST | V0.5-INTERNAL | CAP.WIN.PREFLIGHT | AC-WIN-001 | Readiness는 세 축으로 고정한다. Local endpoint는 `LOCAL_BOUND` 또는 `LOCAL_BIND_FAILED`, Firewall은 `FIREWALL_SCOPED`·`FIREWALL_BLOCKED`·`FIREWALL_UNVERIFIED`, remote path는 `REMOTE_PROBE_VERIFIED`·`REMOTE_PROBE_UNVERIFIED`·`REMOTE_PROBE_FAILED`를 독립 기록하며 실패·미검증 상태는 error code와 reason을 가진다. |
| FR-WIN-005 | MUST | V0.5-INTERNAL | CAP.WIN.PREFLIGHT | AC-WIN-001 | Bind 성공을 원격 DUT 도달 성공으로 표시하지 않으며 profile이 요구하는 readiness가 충족될 때만 scenario를 시작한다. |
| FR-WIN-006 | MUST | V0.5-INTERNAL | CAP.WIN.PREFLIGHT | AC-SAF-001 | Listener 기본은 loopback, DUT 수신 시 선택한 단일 lab NIC 주소이며 wildcard는 서명 정책 없이는 거부한다. |
| FR-WIN-007 | COULD | POST-V1 | CAP.WIN.SERVICE | AC-PKG-001 | Service/firewall/host ACL 변경은 서명된 one-shot elevated helper의 allowlisted exact operation만 사용한다. |
| FR-WIN-008 | COULD | POST-V1 | CAP.WIN.SERVICE | AC-PKG-001 | Host mutation 전 durable compensation journal을 쓰고 owner ID가 일치하는 자원만 종료/crash/reboot에서 복구한다. |
| FR-WIN-009 | COULD | POST-V1 | CAP.WIN.SERVICE | AC-SEC-002 | Service vault 기본은 전용 service identity의 로드된 profile과 DPAPI CurrentUser scope다. |
| FR-WIN-010 | COULD | POST-V1 | CAP.WIN.SERVICE | AC-SEC-002 | DPAPI LocalMachine 사용 시 vault file/key metadata를 service SID 전용 DACL로 제한하며 DPAPI 자체가 service 격리를 제공한다고 주장하지 않는다. |
| FR-WIN-011 | COULD | POST-V1 | CAP.WIN.SERVICE | AC-SEC-002 | SMB/SSPI 등 원격 Windows identity가 필요하면 LocalService를 금지하고 관리형/지정 service account를 요구한다. |
| FR-WIN-012 | COULD | POST-V1 | CAP.WIN.SERVICE | AC-PKG-001 | Service는 delayed-auto를 opt-in으로 제공하고 graceful deadline, crash-loop 상한, upgrade drain을 구현한다. |

---

## 11. 프로토콜 기능 요구사항

### 11.1 SSH·Telnet

| ID | priority | target_release | capability_id | acceptance_id | 계약 |
|---|---|---|---|---|---|
| FR-CLI-001 | MUST | V0.5-INTERNAL | CAP.CLI.SSH.SESSION | AC-CLI-001 | SSH password/public-key/keyboard-interactive와 shell/exec를 별 capability flag로 제공한다. |
| FR-CLI-002 | MUST | V0.5-INTERNAL | CAP.CLI.SSH.TRUST | AC-CLI-002 | Host key는 pinned/known-hosts/CA/승인된 TOFU 정책을 구분하고 mismatch를 credential 전송 전에 hard fail한다. |
| FR-CLI-003 | MUST | V1.0 | CAP.CLI.SSH.HARDENING | AC-CLI-002 | KEX/host-key/cipher/MAC allowlist를 version/hash로 저장하며 약한 algorithm으로 자동 downgrade하지 않는다. |
| FR-CLI-004 | MUST | V0.5-INTERNAL | CAP.CLI.SSH.SESSION | AC-CLI-001 | PTY type/size, banner, command echo, prompt 전환, privilege, pagination과 encoding을 profile화한다. |
| FR-CLI-005 | MUST | V0.5-INTERNAL | CAP.CLI.SSH.SESSION | AC-CLI-001 | Raw ANSI stream과 normalized output, 방향/timestamp가 있는 transcript를 연결한다. |
| FR-CLI-006 | MUST | V1.0 | CAP.CLI.SSH.HARDENING | AC-CLI-001 | Prompt regex 길이/시간을 제한하고 prompt-not-found, read timeout, channel close를 구분한다. |
| FR-CLI-007 | SHOULD | V1.0 | CAP.CLI.SSH.JUMP | AC-CLI-001 | 승인된 한 단계 SSH jump host를 지원한다. |
| FR-CLI-008 | MUST | V1.0 | CAP.CLI.TELNET.CLIENT | AC-CLI-003 | Telnet은 분할 IAC, escaped 0xFF, NVT CR-LF/CR-NUL, echo와 최소 option negotiation을 처리한다. |
| FR-CLI-009 | MUST | V1.0 | CAP.CLI.TELNET.CLIENT | AC-CLI-003 | Telnet profile은 LEGACY_PROTOCOL class, lab target allowlist와 명시 opt-in을 요구한다. |
| FR-CLI-010 | MUST | V1.0 | CAP.CLI.TELNET.CLIENT | AC-CLI-003 | Password prompt 입력은 local echo/history/transcript/export에서 redaction한다. |
| FR-CLI-011 | MUST | V1.0 | CAP.CLI.TELNET.CLIENT | AC-CLI-003 | Stream 분할, async banner, encoding, reconnect fixture를 통과한다. |
| FR-CLI-012 | COULD | POST-V1 | CAP.CLI.MOCK.SERVER | AC-CLI-004 | Scripted mock은 banner/auth/prompt/command-response/delay/close를 제공하되 V1 UI에는 숨긴다. |

### 11.2 Syslog

| ID | priority | target_release | capability_id | acceptance_id | 계약 |
|---|---|---|---|---|---|
| FR-SYS-001 | MUST | E1-PROTOTYPE | CAP.SYSLOG.COLLECTOR.UDP.BASE | AC-SYSLOG-001 | UDP listener는 RFC 3164/5424와 vendor malformed input을 raw-preserving parse한다. |
| FR-SYS-002 | MUST | E1-PROTOTYPE | CAP.SYSLOG.COLLECTOR.UDP.BASE | AC-SYSLOG-001 | PRI/facility/severity/version/time/host/app/procid/msgid/structured-data/message와 NILVALUE를 정규화한다. |
| FR-SYS-003 | MUST | V0.5-INTERNAL | CAP.SYSLOG.COLLECTOR.UDP.EDGE | AC-SYSLOG-001 | Invalid UTF-8/BOM/control/oversize/truncation/reorder를 issue와 raw offset로 보존한다. |
| FR-SYS-004 | MUST | E1-PROTOTYPE | CAP.SYSLOG.COLLECTOR.UDP.BASE | AC-SYSLOG-001 | Timezone 없는 source timestamp는 profile timezone과 `inferred=true`를 저장한다. |
| FR-SYS-005 | MUST | V1.0 | CAP.SYSLOG.COLLECTOR.TCP | AC-SYSLOG-002 | Listener profile은 `octet-counting`, `non-transparent`, `auto-bounded` framing을 명시 저장한다. |
| FR-SYS-006 | MUST | V1.0 | CAP.SYSLOG.COLLECTOR.TCP | AC-SYSLOG-002 | Auto-bounded는 첫 완전 frame까지만 판정하고 모호하면 connection을 거부한다. |
| FR-SYS-007 | MUST | V1.0 | CAP.SYSLOG.COLLECTOR.TCP | AC-SYSLOG-002 | Prefix/payload 임의 분할, 한 read 다중 frame, embedded LF, oversized length 후 해당 connection만 격리한다. |
| FR-SYS-008 | MUST | V1.0 | CAP.SYSLOG.COLLECTOR.TLS | AC-SYSLOG-003 | TLS profile은 trust store, expected identity, EKU, client-auth, minimum version/cipher와 hash를 가진다. |
| FR-SYS-009 | MUST | V1.0 | CAP.SYSLOG.COLLECTOR.TLS | AC-SYSLOG-003 | Identity mismatch, expired, untrusted, client cert 오류는 hard fail하고 negotiated context를 증거화한다. |
| FR-SYS-010 | MUST | V1.0 | CAP.SYSLOG.GENERATOR | AC-SYSLOG-004 | Generator는 seed, transport, source bind, count/rate, sequence ledger와 malformed fixture를 제공한다. |
| FR-SYS-011 | MUST | V1.0 | CAP.SYSLOG.GENERATOR | AC-SYSLOG-004 | Replay를 권한 있는 암호화 원본의 `exact-wire`와 새 메시지인 `semantic-regenerate`로 구분한다. |
| FR-SYS-012 | MUST | V1.0 | CAP.SYSLOG.GENERATOR | AC-SYSLOG-004 | Semantic replay를 original wire replay로 표시하지 않고 forwarding loop marker/rate/target allowlist를 적용한다. |

### 11.3 SNMP

| ID | priority | target_release | capability_id | acceptance_id | 계약 |
|---|---|---|---|---|---|
| FR-SNM-001 | MUST | V1.0 | CAP.SNMP.MANAGER.UDP | AC-SNMP-001 | UDP manager는 v1의 GET/GETNEXT/SET/WALK와 v2c/v3의 GET/GETNEXT/GETBULK/SET/WALK를 version별로 지원하며 v1에서 GETBULK를 송신하지 않는다. |
| FR-SNM-002 | MUST | V1.0 | CAP.SNMP.MANAGER.UDP | AC-SNMP-001 | BER length/integer/OID arc, exception value, tooBig, error-index, malformed PDU를 구분한다. |
| FR-SNM-003 | MUST | V1.0 | CAP.SNMP.MANAGER.UDP | AC-SNMP-001 | V3는 discovery, authoritative engineID, boots/time window, report PDU, key localization을 처리한다. |
| FR-SNM-004 | MUST | V1.0 | CAP.SNMP.MANAGER.UDP | AC-SNMP-001 | 기본 USM wire profile은 auth OID `1.3.6.1.6.3.10.1.1.5`, `Kul = SHA-256(Ku + engineID + Ku)`, whole-message HMAC 시 24-octet auth field zeroing과 leftmost-24 truncation을 사용한다. Privacy OID는 `1.3.6.1.6.3.10.1.2.4`, privacy Kul 32 octet의 첫 16 octet AES-128 key, IV는 32-bit engineBoots, 32-bit engineTime, 64-bit salt를 network order로 연결한 값, 8-octet `msgPrivacyParameters`이며 localized key별 salt는 restart를 넘어 재사용하지 않는다. |
| FR-SNM-005 | MUST | V1.0 | CAP.SNMP.MANAGER.UDP | AC-SAF-001, AC-SNMP-001 | V1/v2c 및 MD5/SHA-1/DES weak profile은 조직 서명 policy·lab target CIDR·secret policy·expiry로 opt-in하며 자동 fallback하지 않는다. |
| FR-SNM-006 | MUST | V1.0 | CAP.SNMP.MANAGER.UDP | AC-SNMP-001 | OID numeric/type/raw/display/MIB symbol/revision을 함께 저장하고 MIB 부재 시 numeric 값을 유지한다. |
| FR-SNM-007 | MUST | V1.0 | CAP.SNMP.MANAGER.UDP | AC-SAF-001, AC-SNMP-001 | SET은 OID/type/value allowlist, before/after readback, no-auto-retry, 영향·복구 plan과 승인을 요구한다. |
| FR-SNM-008 | MUST | V1.0 | CAP.SNMP.MANAGER.UDP | AC-SNMP-001 | Counter32/64 wrap, textual convention, table index와 atomic SET error를 fixture로 검증한다. |
| FR-SNM-009 | MUST | V1.0 | CAP.SNMP.MANAGER.UDP | AC-SNMP-001 | outstanding request ID, timeout, transport, auth, report, exception을 독립 오류로 기록한다. |
| FR-SNM-010 | COULD | POST-V1 | CAP.SNMP.MANAGER.TCP | AC-SNMP-005 | SNMP-over-TCP는 별 target matrix와 interop 통과 전 unsupported다. |
| FR-SNM-011 | MUST | V1.0 | CAP.SNMP.NOTIFY.RECEIVER | AC-SAF-001, AC-SNMP-002 | Receiver는 v1 Trap과 v2c/v3 Trap/Inform을 version별로 parse한다. V1/v2c listener는 LEGACY_PROTOCOL+EXTERNAL_LISTENER의 서명 lab policy·secret·expiry를 요구한다. |
| FR-SNM-012 | MUST | V1.0 | CAP.SNMP.NOTIFY.RECEIVER | AC-SNMP-004 | Inform receiver는 request-id에 대응한 Response-PDU 송신 성공/실패와 `received_at→response_sent_at` 처리 지연을 기록하며 이를 RTT라 부르지 않는다. |
| FR-SNM-013 | MUST | V1.0 | CAP.SNMP.NOTIFY.RECEIVER | AC-SNMP-002 | Receiver는 engine state/auth 실패/duplicate와 raw PDU를 보존한다. |
| FR-SNM-014 | MUST | V1.0 | CAP.SNMP.NOTIFY.RECEIVER | AC-SNMP-002 | Trap에는 acknowledgement가 없음을 명시하고 수신 성공을 sender delivery 보장으로 표현하지 않는다. |
| FR-SNM-015 | MUST | V1.0 | CAP.SNMP.NOTIFY.ORIGINATOR | AC-SAF-001, AC-SNMP-004 | Originator는 Trap/Inform version, OID/varbind, v3 profile, count/rate/seed를 지원한다. V2c는 LEGACY_PROTOCOL+TEST_TRAFFIC의 서명 lab policy·secret·rate/lease/expiry를 요구한다. |
| FR-SNM-016 | MUST | V1.0 | CAP.SNMP.NOTIFY.ORIGINATOR | AC-SNMP-004 | Inform originator만 Response-PDU를 상관해 ack 수신, RTT, timeout/retry를 기록한다. |
| FR-SNM-017 | MUST | V1.0 | CAP.SNMP.AGENT.V1V2 | AC-SAF-001, AC-SNMP-003 | Mock agent는 v1의 GET/GETNEXT/SET과 v2c의 GET/GETNEXT/GETBULK/SET, scalar/table, type, access와 lexicographic walk를 제공한다. LEGACY_PROTOCOL+EXTERNAL_LISTENER의 서명 lab policy·client CIDR·secret·rate/lease/expiry를 요구한다. |
| FR-SNM-018 | MUST | V1.0 | CAP.SNMP.AGENT.V1V2 | AC-SNMP-003 | Per-OID error/delay/drop/wrong type/changing counter/sequence fixture를 제공한다. |
| FR-SNM-019 | MUST | V1.0 | CAP.SNMP.AGENT.V1V2 | AC-SNMP-003 | Community는 secret reference이고 client CIDR/rate/response size를 제한한다. |
| FR-SNM-020 | MUST | V1.0 | CAP.SNMP.AGENT.V1V2 | AC-SNMP-003 | Restart 시 fixture state reset/persist 정책을 명시하고 증거화한다. |
| FR-SNM-021 | SHOULD | V1.0 | CAP.SNMP.AGENT.MIB_IMPORT | AC-SNMP-003 | 승인된 MIB import와 conflict/provenance 표시를 제공한다. |
| FR-SNM-022 | SHOULD | V1.0 | CAP.SNMP.AGENT.V3 | AC-SNMP-006 | V3 mock은 persistent engineID/boots/time, localization, USM/VACM, restart/timeliness negative AC를 모두 통과하기 전 experimental이다. |

### 11.4 NetFlow v5/v9·IPFIX

| ID | priority | target_release | capability_id | acceptance_id | 계약 |
|---|---|---|---|---|---|
| FR-FLO-001 | MUST | V0.5-INTERNAL | CAP.FLOW.COLLECTOR.V5 | AC-FLOW-001 | NetFlow v5는 고정 record 전용 parser로 식별한다. |
| FR-FLO-002 | MUST | V0.5-INTERNAL | CAP.FLOW.COLLECTOR.V5 | AC-FLOW-001 | Export time/uptime로 계산한 start/end와 원본 timestamp/counter를 함께 보존한다. |
| FR-FLO-003 | MUST | V0.5-INTERNAL | CAP.FLOW.COLLECTOR.V5 | AC-FLOW-001 | `flow_sequence`는 승인 v5 format에 따라 이 export packet 이전까지 누적 export한 flow record 수를 나타내며 packet count가 아니다. Varying records/datagram에서 sequence/reset/wrap과 sampling/interface/direction/IPv4를 벤더 비종속 golden fixture로 검증한다. |
| FR-FLO-004 | MUST | V0.5-INTERNAL | CAP.FLOW.COLLECTOR.V9 | AC-FLOW-003 | V9 template key는 `(listener_instance, wire_version, transport_protocol, exporter_source_address, exporter_source_port_or_session, collector_destination_address, collector_destination_port, source_id, template_id)`이며 template/options kind는 generation metadata다. 같은 ID의 새 정의는 이전 kind/definition을 대체하고 sequence ledger는 export packet 기준이다. |
| FR-FLO-005 | MUST | V0.5-INTERNAL | CAP.FLOW.COLLECTOR.IPFIX | AC-FLOW-003 | IPFIX template key는 `(listener_instance, wire_version, transport_protocol, exporter_source_address, exporter_source_port_or_session, collector_destination_address, collector_destination_port, observation_domain_id, template_id)`이며 kind는 generation metadata다. Sequence ledger는 선행 Data Record 기준이고 V9 state를 공유하지 않는다. UDP의 새 정의는 이전 kind/definition을 대체하며 reliable transport에서 required withdrawal 없는 differing redefinition은 exporter malfunction/ambiguous로 격리한다. |
| FR-FLO-006 | MUST | V0.5-INTERNAL | CAP.FLOW.COLLECTOR.V9 | AC-FLOW-003 | V9에는 template withdrawal 의미를 부여하지 않는다. Refresh/expiry/redefinition/exporter reboot/session change만 generation으로 기록하고 새 data를 이전 generation schema로 해석하지 않는다. |
| FR-FLO-007 | MUST | V0.5-INTERNAL | CAP.FLOW.COLLECTOR.IPFIX | AC-FLOW-003 | IPFIX withdrawal은 O-02가 withdrawal을 지원한다고 승인한 transport에서만 적용한다. IPFIX/UDP는 refresh/expiry/redefinition/reboot로 관리하고 withdrawal로 해석하지 않으며, 지원 transport의 유효 withdrawal 후에는 새 template까지 data를 undecodable로 둔다. |
| FR-FLO-008 | MUST | V0.5-INTERNAL | CAP.FLOW.COLLECTOR.V9 | AC-FLOW-001 | V9 data-before-template는 exporter/listener별 byte·datagram·Data FlowSet count·TTL hard limit 안에서 quarantine한다. Template 없이 record boundary/count를 추측하지 않고 decoded-record 상한은 template 해석 성공 뒤에만 적용한다. 늦은 template로 forensic 재해석해도 원래 `ORDER_VIOLATION`을 유지하고 eviction은 `TEMPLATE_MISSING` event를 만든다. |
| FR-FLO-009 | MUST | V0.5-INTERNAL | CAP.FLOW.COLLECTOR.IPFIX | AC-FLOW-002 | IPFIX data-before-template는 exporter/listener별 byte·message·Data Set count·TTL hard limit 안에서 quarantine한다. Template 없이 variable-length/padding의 record boundary/count를 추측하지 않고 decoded-record 상한은 template 해석 성공 뒤에만 적용한다. 늦은 template로 forensic 재해석해도 원래 `ORDER_VIOLATION`을 유지하고 eviction은 `TEMPLATE_MISSING` event를 만든다. |
| FR-FLO-010 | MUST | V0.5-INTERNAL | CAP.FLOW.COLLECTOR.IPFIX | AC-FLOW-002 | Options template, sampling metadata, enterprise bit/PEN, variable-length, reduced-size, unknown IE raw를 보존한다. |
| FR-FLO-011 | MUST | V0.5-INTERNAL | CAP.FLOW.COLLECTOR.V9 | AC-FLOW-003 | V9에서 동일 template ID를 쓰는 exporter/source ID/kind 간 cache 교차오염과 false gap을 금지하며, V9 cache를 IPFIX state와 공유하지 않는다. |
| FR-FLO-012 | MUST | V1.0 | CAP.FLOW.GENERATOR | AC-FLOW-004 | Generator는 v5 batch와 v9/IPFIX template/data/options/redefinition/reboot/sequence fixture를 제공한다. V9 withdrawal은 생성하지 않고, IPFIX withdrawal은 O-02가 승인한 지원 transport에서만 생성하며 IPFIX/UDP는 refresh/expiry fixture를 사용한다. |
| FR-FLO-013 | MUST | V1.0 | CAP.FLOW.GENERATOR | AC-FLOW-004 | Ledger는 datagram과 record count를 별도 기록하고 enterprise test sequence로 end-to-end 수량을 증명한다. |
| FR-FLO-014 | MUST | V1.0 | CAP.FLOW.GENERATOR | AC-FLOW-004 | Replay는 original timing/배속/fixed rate와 목적지 allowlist/hard cap을 가진다. |
| FR-FLO-015 | SHOULD | V1.0 | CAP.FLOW.GENERATOR.PCAP_REPLAY | AC-FLOW-004 | PCAPNG offline replay와 raw/normalized comparison을 제공한다. |
| FR-FLO-016 | COULD | POST-V1 | CAP.FLOW.VENDOR.AGGREGATION | AC-FLOW-005 | 특정 벤더의 private Flow aggregation은 V1 unsupported다. 요구 시 format별 FR/decoder/fixture/interop AC를 새로 승인한다. |

### 11.5 NETCONF

| ID | priority | target_release | capability_id | acceptance_id | 계약 |
|---|---|---|---|---|---|
| FR-NCF-001 | MUST | V1.0 | CAP.NETCONF.CLIENT.READ | AC-NCF-003 | SSH subsystem 830, 양측 hello, capability/session ID와 base:1.0/1.1을 협상한다. |
| FR-NCF-002 | MUST | V1.0 | CAP.NETCONF.CLIENT.READ | AC-NCF-003 | 양측 `<hello>`는 협상 전이므로 항상 base:1.0 `]]>]]>` delimiter로 송수신한다. 두 hello가 모두 base:1.1을 광고한 뒤 첫 후속 message부터 chunked framing으로 전환하며, delimiter/chunk를 분할·병합·pipeline 가능한 독립 state machine으로 처리한다. |
| FR-NCF-003 | MUST | V1.0 | CAP.NETCONF.CLIENT.READ | AC-NCF-003 | get/get-config/close-session, subtree filter와 capability가 있는 XPath를 지원한다. |
| FR-NCF-004 | MUST | V1.0 | CAP.NETCONF.CLIENT.READ | AC-NCF-003 | Message-id correlation과 rpc-error type/tag/severity/app-tag/path/message/info를 구조화한다. |
| FR-NCF-005 | MUST | V1.0 | CAP.NETCONF.CLIENT.READ | AC-NCF-003 | DTD/external entity/network resolution을 금지하고 XML node/depth/attribute/text hard limit을 둔다. |
| FR-NCF-006 | MUST | V1.0 | CAP.NETCONF.CLIENT.READ | AC-NCF-003 | YANG module/revision/feature/deviation와 YANG Library hash를 inventory화하며 unknown namespace/raw XML을 보존한다. |
| FR-NCF-007 | MUST | V1.0 | CAP.NETCONF.NOTIFICATION.RFC5277 | AC-NCF-003 | V1 notification은 RFC 5277 create-subscription이며 stream/filter/replay capability를 각각 기록한다. RFC 8639는 별 POST-V1 capability다. |
| FR-NCF-008 | MUST | V1.0 | CAP.NETCONF.WRITE.CANDIDATE | AC-NCF-001, AC-SAF-001 | V1 write는 server가 candidate와 confirmed-commit을 모두 광고하고 CONFIGURATION_CHANGE safety를 통과할 때만 Lab opt-in으로 노출한다. |
| FR-NCF-009 | MUST | V1.0 | CAP.NETCONF.WRITE.CANDIDATE | AC-NCF-002 | V1 candidate 경로는 `lock(candidate)→edit-config(candidate)→validate(지원 시)→confirmed-commit`만 사용하고 성공·실패·cancel 모두 `finally`에서 `unlock(candidate)`을 실행·증거화한다. |
| FR-NCF-010 | MUST | V1.0 | CAP.NETCONF.WRITE.CANDIDATE | AC-NCF-002 | Confirmed-commit timer/confirm/cancel-commit을 관리하고 Engine 종료 시 DUT timeout rollback을 검증한다. |
| FR-NCF-011 | MUST | V1.0 | CAP.NETCONF.WRITE.CANDIDATE | AC-NCF-002 | Candidate 실패는 적용 단계에 맞는 cancel-commit 또는 discard-changes와 unlock을 실행·기록한다. |
| FR-NCF-012 | MUST | V1.0 | CAP.NETCONF.WRITE.CANDIDATE | AC-NCF-001 | Validated exact YANG schema 또는 승인된 exact XML fixture가 없으면 임의 write를 차단한다. |
| FR-NCF-013 | COULD | POST-V1 | CAP.NETCONF.WRITE.RUNNING | AC-NCF-002 | Candidate가 없고 writable-running만 있으면 `lock(running)→edit-config(running)→verify/rollback→unlock` 경로만 사용하며 commit/discard-changes를 호출하지 않는다. |
| FR-NCF-014 | COULD | POST-V1 | CAP.NETCONF.WRITE.RUNNING | AC-NCF-001, AC-NCF-002, AC-SAF-001 | Writable-running은 OOB reachability, before snapshot, 승인·사전 검증된 exact rollback plan과 독립 Recovery Watchdog receipt 중 하나라도 없으면 wire 송신 전에 차단한다. |
| FR-NCF-015 | SHOULD | V1.0 | CAP.NETCONF.MOCK.SERVER | AC-NCF-004 | Mock은 hello/framing, schema-valid tree, datastore/lock, rpc reply/error/delay/notification을 제공하며 운영 agent로 사용하지 않는다. |
| FR-NCF-016 | COULD | POST-V1 | CAP.NETCONF.WRITE.CANDIDATE.REGULAR | AC-NCF-001, AC-NCF-002, AC-SAF-001 | Candidate regular commit은 OOB reachability, before snapshot, 사전 검증된 exact rollback과 독립 Recovery Watchdog receipt를 모두 요구하며 별도 고급 운영 정책 승인 전에는 구현·노출하지 않는다. |

### 11.6 FTP·TFTP

| ID | priority | target_release | capability_id | acceptance_id | 계약 |
|---|---|---|---|---|---|
| FR-FTP-001 | MUST | V1.0 | CAP.FILE.FTP.CLIENT | AC-FILE-001 | FTP client는 LIST/upload/download/rename/delete/REST resume와 multi-line reply를 지원한다. |
| FR-FTP-002 | MUST | V1.0 | CAP.FILE.FTP.CLIENT | AC-FILE-002 | Passive가 기본이며 PASV/EPSV reply address 정책과 bounded per-run port pool을 사용한다. |
| FR-FTP-003 | MUST | V1.0 | CAP.FILE.FTP.CLIENT | AC-FILE-002 | Active mode에서 FTP client는 control connection의 local/client 주소를 PORT/EPRT에 광고하고, server fixture는 그 주소가 control connection의 remote/client 주소와 같은지 검증해 제3자 FTP bounce를 거부한다. NAT rewrite는 명시적으로 승인·서명된 NAT profile에서만 허용한다. |
| FR-FTP-004 | MUST | V1.0 | CAP.FILE.FTP.CLIENT | AC-FILE-001 | Hash는 local byte stream hash이다. V1은 비고정 FTP HASH 확장에 의존하지 않으며, remote 일치는 재다운로드한 byte stream을 같은 알고리즘으로 검증한 경우에만 주장한다. |
| FR-FTP-005 | MUST | V1.0 | CAP.FILE.FTP.CLIENT | AC-FILE-002 | Upload는 temp name→크기/hash 검증→atomic publish 순서이며 실패 partial을 final name으로 노출하지 않는다. |
| FR-FTP-006 | MUST | V1.0 | CAP.FILE.FTP.CLIENT | AC-FILE-001 | ASCII/image mode, byte count, reply, duration, retry와 partial 상태를 증거화한다. |
| FR-FTP-007 | MUST | V1.0 | CAP.FILE.FTP.SERVER | AC-FILE-002 | Server는 user별 root/permission/quota/file-size/passive pool/client CIDR를 가진다. |
| FR-FTP-008 | MUST | V1.0 | CAP.FILE.FTP.SERVER | AC-FILE-002 | Canonical path와 opened handle final path가 root 아래인지 모두 확인한다. |
| FR-FTP-009 | MUST | V1.0 | CAP.FILE.FTP.SERVER | AC-FILE-002 | Reparse/junction, UNC/device path, reserved name, trailing dot/space와 ADS를 거부한다. |
| FR-FTP-010 | MUST | V1.0 | CAP.FILE.FTP.SERVER | AC-FILE-002 | Anonymous/cleartext login은 기본 off이고 legacy opt-in, expiry와 감사가 필요하다. |
| FR-FTP-011 | SHOULD | V1.0 | CAP.FILE.FTPS.EXPLICIT | AC-FILE-003 | Explicit FTPS만 optional capability로 제공하며 implicit 990은 unsupported(v1)다. |
| FR-FTP-012 | MUST | V1.0 | CAP.FILE.FTP.SERVER | AC-FILE-002 | Server control state machine은 bounded line/reply/idle limit 아래 `USER/PASS`, `SYST`, `FEAT`, `TYPE`, `PWD/CWD`, `NOOP`, `QUIT`와 command-before-auth/invalid-sequence 오류를 처리하며 user session·data transfer state를 분리한다. |
| FR-FTP-013 | MUST | V1.0 | CAP.FILE.FTP.SERVER | AC-FILE-002 | Server는 bounded passive pool의 PASV/EPSV와 명시 opt-in active PORT/EPRT를 지원한다. Active address는 control remote/client identity와 일치해야 하고 NAT profile 예외 외 제3자 FTP bounce를 거부하며 transfer당 data connection을 하나만 소비한다. |
| FR-FTP-014 | MUST | V1.0 | CAP.FILE.FTP.SERVER | AC-FILE-002 | Server는 `LIST`, `NLST`, `RETR`, `STOR`, `REST`, `RNFR/RNTO`, `DELE`의 permission/path/quota/offset 상태를 구현한다. STOR는 temp→size/hash→atomic publish이고 실패·cancel·disconnect의 partial과 passive lease를 회수한다. |
| FR-FTP-015 | MUST | V1.0 | CAP.FILE.FTP.SERVER | AC-FILE-002 | Server ledger는 control reply sequence, authenticated user reference, command, canonical/opened path, data endpoints/mode, REST offset, byte/hash, result와 cleanup을 저장하고 raw secret은 남기지 않는다. |
| FR-TFT-001 | MUST | V1.0 | CAP.FILE.TFTP.CLIENT | AC-FILE-004 | Client는 RRQ/WRQ octet mode, retransmission, timeout과 error PDU를 구현한다. RRQ 수신은 final path와 같은 volume의 temp file에 기록해 byte/hash를 검증한 뒤 atomic rename하고 실패·cancel·timeout의 temp를 회수한다. |
| FR-TFT-002 | MUST | V1.0 | CAP.FILE.TFTP.CLIENT | AC-FILE-004 | Client는 최초 요청 후 협상된 server/local TID만 허용하고 unknown TID에 protocol error를 보낸다. |
| FR-TFT-003 | MUST | V1.0 | CAP.FILE.TFTP.CLIENT | AC-FILE-004 | Client는 blksize/timeout/tsize OACK와 option fallback을 지원한다. |
| FR-TFT-004 | MUST | V1.0 | CAP.FILE.TFTP.CLIENT | AC-FILE-004 | Client는 duplicate DATA/ACK, loss, block wrap와 exact-block-size 파일의 final zero-byte block을 처리한다. |
| FR-TFT-005 | MUST | V1.0 | CAP.FILE.TFTP.SERVER | AC-FILE-005 | Server root는 FTP와 같은 Windows path hardening, overwrite/size/quota 정책을 사용한다. WRQ 수신은 final path와 같은 volume의 temp file에 기록해 size/hash를 검증한 뒤 atomic rename하고 실패·cancel·disconnect의 temp를 회수한다. |
| FR-TFT-006 | MUST | V1.0 | CAP.FILE.TFTP.CLIENT | AC-FILE-004 | Client transfer ledger는 endpoints/TID/block/retry/OACK/byte count와 local stream hash를 저장한다. WRQ의 remote hash 일치는 server의 독립 readback이나 재다운로드 byte를 같은 알고리즘으로 검증한 경우에만 주장한다. |
| FR-TFT-007 | MUST | V1.0 | CAP.FILE.TFTP.SERVER | AC-FILE-005, AC-WIN-001 | Server dynamic TID와 temporary firewall lease를 run-scoped로 회수한다. |
| FR-TFT-008 | MUST | V1.0 | CAP.FILE.TFTP.CLIENT | AC-FILE-004 | Client benchmark profile은 blksize, file-size, rate, concurrency와 duration을 독립 고정해 manifest에 저장한다. |
| FR-TFT-009 | MUST | V1.0 | CAP.FILE.TFTP.SERVER | AC-FILE-005 | Server는 RRQ/WRQ octet mode, bounded retransmission/timeout과 error PDU를 구현한다. |
| FR-TFT-010 | MUST | V1.0 | CAP.FILE.TFTP.SERVER | AC-FILE-005 | Server는 요청별 새 local TID를 할당하고 협상된 client TID만 허용하며 unknown TID에 protocol error를 보낸다. |
| FR-TFT-011 | MUST | V1.0 | CAP.FILE.TFTP.SERVER | AC-FILE-005 | Server는 blksize/timeout/tsize OACK, option fallback과 profile hard limit을 적용한다. |
| FR-TFT-012 | MUST | V1.0 | CAP.FILE.TFTP.SERVER | AC-FILE-005 | Server는 duplicate DATA/ACK, loss, block wrap와 exact-block-size 파일의 final zero-byte block을 처리한다. |
| FR-TFT-013 | MUST | V1.0 | CAP.FILE.TFTP.SERVER | AC-FILE-005 | Server transfer ledger는 client/server endpoints와 TID, block, retry, OACK, final hash, path-policy decision을 저장한다. |
| FR-TFT-014 | MUST | V1.0 | CAP.FILE.TFTP.SERVER | AC-FILE-005 | Server benchmark profile은 blksize, file-size, rate, concurrency와 duration을 독립 고정해 manifest에 저장한다. |

### 11.7 NTP

| ID | priority | target_release | capability_id | acceptance_id | 계약 |
|---|---|---|---|---|---|
| FR-NTP-001 | MUST | V1.0 | CAP.NTP.CLIENT | AC-NTP-001 | NTPv4 query는 four timestamps, offset/delay, stratum/leap/reference/root delay/dispersion과 KoD를 검증한다. |
| FR-NTP-002 | MUST | V1.0 | CAP.NTP.CLIENT | AC-NTP-001 | Originate 일치, invalid/zero timestamp, unsynchronized, era boundary를 구분한다. |
| FR-NTP-003 | MUST | V1.0 | CAP.NTP.CLIENT | AC-NTP-001 | Sample raw와 median을 저장하며 고정 timestamp unit oracle과 calibrated scheduler jitter 식을 사용한다. |
| FR-NTP-004 | MUST | V1.0 | CAP.NTP.CLIENT | AC-NTP-001 | Host clock과 W32Time 설정을 어떤 NTP test에서도 변경하지 않는다. |
| FR-NTP-005 | MUST | V1.0 | CAP.NTP.RESPONDER | AC-NTP-001 | Responder는 virtual clock으로 offset/drift/jitter/stratum/leap/KoD/delay/drop/malformed를 주입한다. |
| FR-NTP-006 | MUST | V1.0 | CAP.NTP.RESPONDER | AC-WIN-001 | UDP/123 사용은 Service 여부와 무관하며 W32Time/owner/excluded range/firewall을 preflight하고 충돌 service를 중지하지 않는다. |
| FR-NTP-007 | MUST | V1.0 | CAP.NTP.RESPONDER | AC-SAF-001 | Responder는 lab NIC/client CIDR/rate/lease를 강제해 amplification을 방지한다. |
| FR-NTP-008 | MUST | V1.0 | CAP.NTP.RESPONDER | AC-NTP-001 | NTS와 host clock discipline은 unsupported(v1)로 표시한다. |

### 11.8 TACACS+

| ID | priority | target_release | capability_id | acceptance_id | 계약 |
|---|---|---|---|---|---|
| FR-TAC-001 | MUST | V1.0 | CAP.TACACS.SERVER | AC-TAC-001 | Server는 authentication, authorization, accounting을 독립 state/action으로 처리한다. |
| FR-TAC-002 | MUST | V1.0 | CAP.TACACS.SERVER | AC-TAC-001 | V1 auth type은 ASCII, PAP와 ASCII multi-round GETUSER/GETPASS/GETDATA다. CHAP/MSCHAP/ARAP은 unsupported(v1)다. |
| FR-TAC-003 | MUST | V1.0 | CAP.TACACS.SERVER | AC-AAA-002 | TCP connection과 protocol session을 분리하고 session ID, sequence, version/flags/length를 검증한다. |
| FR-TAC-004 | MUST | V1.0 | CAP.TACACS.SERVER | AC-AAA-002 | Single-connection mode의 동시 session multiplex, continuation, idle/reconnect를 ledger에 기록한다. |
| FR-TAC-005 | MUST | V1.0 | CAP.TACACS.SERVER | AC-TAC-001 | Client별 source binding/secret와 user/group/service/privilege/command/argument ordered policy를 지원한다. |
| FR-TAC-006 | MUST | V1.0 | CAP.TACACS.SERVER | AC-TAC-001 | Authn 성공이 authz 우회가 되지 않으며 matched rule과 deterministic decision trace를 저장한다. |
| FR-TAC-007 | MUST | V1.0 | CAP.TACACS.SERVER | AC-AAA-002 | Accounting start/stop/watchdog, duplicate/missing/delay와 session correlation을 제공한다. |
| FR-TAC-008 | MUST | V1.0 | CAP.TACACS.SERVER | AC-AAA-002 | Mid-session disconnect, wrong secret/sequence/length, delay/drop/server error/fallback fixture를 제공한다. |
| FR-TAC-009 | MUST | V1.0 | CAP.TACACS.SERVER | AC-SEC-001 | Shared secret/password는 평문 저장하지 않고 TACACS+ 보호를 현대적 암호화로 표현하지 않는다. |
| FR-TAC-010 | MUST | V1.0 | CAP.TACACS.SERVER | AC-SAF-001 | AAA server는 AAA_DECISION+LEGACY_PROTOCOL+EXTERNAL_LISTENER class와 client/rate/lease를 요구한다. |
| FR-TAC-011 | SHOULD | V1.0 | CAP.TACACS.GENERATOR | AC-TAC-002 | Test client는 지원 authn/authz/acct, count/session rate와 deterministic ledger를 생성한다. |

### 11.9 RADIUS

| ID | priority | target_release | capability_id | acceptance_id | 계약 |
|---|---|---|---|---|---|
| FR-RAD-001 | MUST | V1.0 | CAP.RADIUS.SERVER | AC-RAD-001 | Access-Request/Accept/Reject/Challenge와 Accounting-Request/Response를 지원한다. |
| FR-RAD-002 | MUST | V1.0 | CAP.RADIUS.SERVER | AC-RAD-001 | Dictionary/VSA는 version/hash/provenance를 가지며 unknown AVP의 order/type/raw를 보존한다. |
| FR-RAD-003 | MUST | V1.0 | CAP.RADIUS.SERVER | AC-RAD-002 | Access-Request Request Authenticator는 random nonce이므로 길이/duplicate만 진단하고 자체 MAC처럼 검증하지 않는다. |
| FR-RAD-004 | MUST | V1.0 | CAP.RADIUS.SERVER | AC-RAD-002 | 기본 Access-Request profile은 유효한 Message-Authenticator를 필수로 검증한다. 유효한 attribute는 packet 내 위치와 무관하게 수용한다. 누락/invalid는 policy·decision·accounting 전에 조용히 폐기해 response를 보내지 않고 rate-limited redacted audit만 남긴다. 누락 허용은 서명된 legacy negative-test policy가 client CIDR, 이유와 expiry를 고정한 경우뿐이며 invalid는 예외가 아니다. |
| FR-RAD-005 | MUST | V1.0 | CAP.RADIUS.SERVER | AC-RAD-002 | Server는 Accounting-Request Request Authenticator와 request Message-Authenticator를 packet code별 알고리즘으로 검증하고, 자신이 생성하는 response의 Response Authenticator와 요구되는 Message-Authenticator를 계산한다. 수신 response 검증은 generator의 FR-RAD-016이 소유한다. |
| FR-RAD-006 | MUST | V1.0 | CAP.RADIUS.SERVER | AC-RAD-002 | Authenticator 결과는 `VALID`, `INVALID`, `NOT_PRESENT`, `NOT_REQUIRED`, `UNVERIFIABLE_BY_DESIGN`으로 구분한다. |
| FR-RAD-007 | MUST | V1.0 | CAP.RADIUS.SERVER | AC-AAA-002 | `(client, code, identifier, request-authenticator)`와 packet별 identity로 bounded duplicate cache를 유지한다. |
| FR-RAD-008 | MUST | V1.0 | CAP.RADIUS.SERVER | AC-AAA-002 | Duplicate/retry가 policy나 accounting ledger를 두 번 반영하지 않게 한다. |
| FR-RAD-009 | MUST | V1.0 | CAP.RADIUS.SERVER | AC-RAD-001 | Access-Challenge State round-trip과 PAP/CHAP 범위, EAP opaque pass-through를 명시한다. |
| FR-RAD-010 | MUST | V1.0 | CAP.RADIUS.SERVER | AC-AAA-002 | Primary/secondary delay/failover와 accounting start/interim/stop retransmit를 trace한다. |
| FR-RAD-011 | MUST | V1.0 | CAP.RADIUS.SERVER | AC-RAD-001 | Ordered policy는 client/user/NAS/service/AVP predicate와 deterministic decision trace를 가진다. |
| FR-RAD-012 | MUST | V1.0 | CAP.RADIUS.SERVER | AC-SAF-001 | Server는 client source/secret/rate/lease와 AAA_DECISION+LEGACY_PROTOCOL+EXTERNAL_LISTENER class를 요구한다. |
| FR-RAD-013 | MUST | V1.0 | CAP.RADIUS.GENERATOR | AC-RAD-001, AC-RAD-002 | Generator는 기본 Access-Request마다 유효한 Message-Authenticator를 포함하고 dictionary-aware request, seed/count/rate, duplicate/challenge/accounting ledger를 제공한다. Legacy 누락 fixture는 승인된 negative-test policy에서만 생성한다. |
| FR-RAD-014 | SHOULD | V1.0 | CAP.RADIUS.COA.ORIGINATOR | AC-RAD-003 | CoA/Disconnect originator는 요청 송신과 ACK/NAK 상관, packet별 authenticator와 replay/duplicate negative AC 통과 후에만 노출한다. Receiver 역할은 별 future capability이며 이 capability에 포함하지 않는다. |
| FR-RAD-015 | MUST | V1.0 | CAP.RADIUS.SERVER | AC-RAD-002 | O-02가 `draft-ietf-radext-deprecating-radius-10` exact snapshot/hash를 승인한 strict RADIUS/UDP profile에서 server는 모든 Access-Request 응답인 Access-Accept/Reject/Challenge/Protocol-Error에 유효한 Message-Authenticator를 첫 attribute로 넣고 그 뒤 Response Authenticator를 계산한다. |
| FR-RAD-016 | MUST | V1.0 | CAP.RADIUS.GENERATOR | AC-RAD-002 | Strict NAS generator는 원 요청·shared secret으로 Response Authenticator를 먼저 검증한 뒤 Access-Accept/Reject/Challenge/Protocol-Error의 Message-Authenticator 존재와 값을 검증한다. 어느 하나라도 missing/invalid면 조용히 폐기하고 같은 logical pending request의 identifier, attempt와 절대 retransmission deadline을 변경하지 않으며, 둘 다 유효하면 Message-Authenticator attribute 위치가 첫 번째가 아니어도 수용한다. |

### 11.10 시험용 NMS

| ID | priority | target_release | capability_id | acceptance_id | 계약 |
|---|---|---|---|---|---|
| FR-NMS-001 | MUST | V1.0 | CAP.NMS.INVENTORY | AC-NMS-001 | V1 inventory는 device/endpoint/profile/capability snapshot 조회·검색만 제공한다. |
| FR-NMS-002 | MUST | V1.0 | CAP.NMS.INVENTORY | AC-NMS-001 | Inventory bulk action은 backend가 구현한 안전 action만 capability-driven으로 노출한다. |
| FR-NMS-003 | MUST | V1.0 | CAP.NMS.STATUS | AC-NMS-002 | KPI별 source와 normalization rule을 profile에 pin한다. |
| FR-NMS-004 | MUST | V1.0 | CAP.NMS.STATUS | AC-NMS-002 | 동등성 mapping 없는 SNMP→NETCONF→SSH fallback을 금지한다. |
| FR-NMS-005 | MUST | V1.0 | CAP.NMS.STATUS | AC-NMS-002 | Source 변경은 새 health series와 audit event를 만들고 과거 값과 연속인 것처럼 연결하지 않는다. |
| FR-NMS-006 | MUST | V1.0 | CAP.NMS.STATUS | AC-NMS-002 | Poller는 run/lease 범위, interval/budget와 stale 상태를 가지며 24x7 mode는 기본 off다. |
| FR-NMS-007 | MUST | V1.0 | CAP.NMS.ALARM | AC-NMS-001 | Syslog/Trap/NETCONF notification을 device/time/source/raw linkage가 있는 alarm으로 정규화한다. |
| FR-NMS-008 | MUST | V1.0 | CAP.NMS.ALARM | AC-NMS-001 | Dedup key/window로 반복 alarm을 묶되 원본 event와 count를 보존한다. |
| FR-NMS-009 | MUST | V1.0 | CAP.NMS.ALARM | AC-NMS-001 | Alarm은 active/cleared/severity/first/last/stale을 구분하고 multi-user assign은 제공하지 않는다. |
| FR-NMS-010 | MUST | V1.0 | CAP.NMS.TIMELINE | AC-NMS-001 | 같은 `(engine_instance_id, monotonic_epoch_id)` 안에서는 receive monotonic으로 장비 상태, alarm, collector health와 run action을 정렬한다. Epoch/host가 다르면 monotonic 값을 비교하지 않고 UTC receive time+clock uncertainty와 stable tie-break sequence로 표시하며 순서 불확실성을 보존한다. |
| FR-NMS-011 | COULD | POST-V1 | CAP.NMS.TOPOLOGY | AC-NMS-003 | Topology/discovery만 이 capability의 범위이며 구현·검증 전 UI에서 완전히 숨긴다. Multi-user assign은 별 capability/FR이 승인되기 전 비목표이고 모든 UI/API에서 숨긴다. |

---

## 12. 시나리오 DSL과 실행 모델

### 12.1 요구사항

| ID | priority | target_release | capability_id | acceptance_id | 계약 |
|---|---|---|---|---|---|
| FR-SCN-001 | MUST | E1-PROTOTYPE | CAP.SCENARIO.DSL.SAFE | AC-SCN-001 | YAML canonical source와 JSON Schema의 필수 `schema_version`을 사용한다. |
| FR-SCN-002 | MUST | E1-PROTOTYPE | CAP.SCENARIO.DSL.SAFE | AC-SCN-001 | 임의 Python/shell/eval/Jinja code 실행을 금지하고 제한된 변수 경로/JMESPath subset만 허용한다. |
| FR-SCN-003 | MUST | V0.5-INTERNAL | CAP.SCENARIO.SAFETY.GATE | AC-SAF-001 | Engine이 resource/action의 safety class를 도출해 집합 합성하고 선언 누락을 validation error로 만든다. |
| FR-SCN-004 | MUST | V0.5-INTERNAL | CAP.SCENARIO.SAFETY.GATE | AC-SAF-001 | 승인 후 scenario/parameter/inventory/policy/fixture hash가 바뀌면 전체 승인을 무효화한다. |
| FR-SCN-005 | MUST | E1-PROTOTYPE | CAP.SCENARIO.RUNNER.CORE | AC-SCN-001 | setup/steps/assertions/cleanup과 sequence/parallel/event.await를 지원한다. |
| FR-SCN-006 | MUST | V0.5-INTERNAL | CAP.SCENARIO.EXECUTION.BOUNDS | AC-SCN-001 | for_each/branch/step/run timeout과 최대 개수를 schema hard limit으로 둔다. |
| FR-SCN-007 | MUST | E1-PROTOTYPE | CAP.SCENARIO.RUNNER.CORE | AC-SCN-001 | Retry는 allowlisted 오류, max attempts, backoff/jitter를 가지며 비멱등 action은 기본 no-retry다. |
| FR-SCN-008 | MUST | E1-PROTOTYPE | CAP.SCENARIO.RECOVERY.CLEANUP | AC-SCN-002 | Cancel/crash에도 durable compensation journal의 결정/원장 commit을 idempotency key별 exactly-once 처리하고 외부 부작용은 postcondition 기반으로 수렴시킨 뒤 cleanup/flush 결과와 terminal 상태를 원자 commit한다. Mandatory rollback/cleanup 실패·unknown은 PASS를 금지하며 `continue_on_error`는 후속 cleanup 실행만 계속하고 실패를 성공으로 바꾸지 않는다. |
| FR-SCN-009 | MUST | V0.5-INTERNAL | CAP.SCENARIO.EVENT.MATCHER | AC-EVD-001 | Event matcher는 source/window/collector health와 count/sequence/within을 저장한다. |
| FR-SCN-010 | MUST | V0.5-INTERNAL | CAP.SCENARIO.EXECUTION.BOUNDS | AC-SCN-001 | Regex 길이/실행시간, YAML alias/nesting과 표현식 비용을 제한한다. |
| FR-SCN-011 | MUST | V1.0 | CAP.SCENARIO.VERSION.SNAPSHOT | AC-SYS-001 | Scenario save는 immutable version/hash를 만들고 실행은 inventory/effective-config snapshot을 고정한다. |
| FR-SCN-012 | MUST | V1.0 | CAP.SCENARIO.CAPABILITY.GATE | AC-SCN-001 | Capability가 absent/unsupported면 step은 schema 정책에 따라 preflight 차단 또는 NOT_APPLICABLE이며 성공으로 합산하지 않는다. |

### 12.2 Safety class 집합

| Class | 적용 예 | 독립 precondition |
|---|---|---|
| `READ_ONLY` | SSH show, SNMP GET, NETCONF get, NTP query | target/credential/trust |
| `TEST_TRAFFIC` | Syslog/Trap/Flow/RADIUS generator | 목적지 allowlist, rate/count/lease |
| `EXTERNAL_LISTENER` | Lab NIC collector/mock | exact local IP/port, remote CIDR, firewall scope, lease |
| `LEGACY_PROTOCOL` | Telnet, SNMP v1/v2c, FTP/TFTP, TACACS+/RADIUS UDP | 조직 opt-in, warning, secret policy, lab-only |
| `CONFIGURATION_CHANGE` | SNMP SET, NETCONF write | target allowlist, before state, action별 rollback gate, approval |
| `FILE_MUTATION` | upload/overwrite/rename/delete | canonical target, before/hash/size, overwrite/cleanup |
| `AAA_DECISION` | DUT가 사용하는 mock AAA | client identity, policy diff, fail-open/closed test intent, expiry |
| `HOST_ADMIN` | Service/firewall/ACL | one-shot helper, compensation journal, UAC |

Class는 서열이 아니라 집합이다. Engine은 합집합의 모든 precondition을 만족해야 한다. 예를 들어 AAA listener는 `EXTERNAL_LISTENER + LEGACY_PROTOCOL + AAA_DECISION`, NETCONF write와 외부 collector를 함께 쓰는 scenario는 `EXTERNAL_LISTENER + CONFIGURATION_CHANGE`를 모두 요구한다.

`CONFIGURATION_CHANGE`는 모든 write에 같은 복구 기법을 강제하지 않고 선택된 action path별 계약을 적용한다.

- Candidate confirmed-commit: exact schema/fixture, target/approval, before snapshot, confirmed timer, confirm/cancel과 DUT timeout rollback 검증. §7.5의 외부 Watchdog는 필수가 아니다.
- Candidate regular-commit 및 writable-running: exact schema/fixture, target/approval, OOB reachability, before snapshot, 사전 검증된 exact rollback과 §7.5의 독립 Watchdog signed `ARMED` receipt가 모두 필수다.
- SNMP SET: OID/type/value allowlist, target/approval, before/after readback, no-auto-retry와 승인된 영향·복구 plan이 필수다. 외부 Watchdog는 조직 정책이 별도로 요구하지 않는 한 이 경로의 필수 gate가 아니다.

Engine은 실제 action plan에서 선택된 경로를 먼저 고정하고 그 경로의 gate 집합과 approval hash를 생성한다. 다른 경로의 더 약하거나 더 강한 gate를 섞어 충족으로 간주하지 않는다.

### 12.3 DSL 예시

```yaml
schema_version: "1.0"
id: syslog-loopback-evidence
name: Syslog loopback 증거 검증

parameters:
  lab_local_ip: {type: local_lab_ip, required: true}
  listener_lease_seconds: {type: integer, default: 90, minimum: 30, maximum: 600}
  message_marker: {type: string, default: "netverify-evidence"}

safety:
  classes: [EXTERNAL_LISTENER, TEST_TRAFFIC]
  allowed_device_tags: [lab]

resources:
  - id: syslog_rx
    type: syslog.listener
    config:
      bind: "${params.lab_local_ip}"
      port: 5514
      transport: udp
      allowed_clients: ["${params.lab_local_ip}"]
      lease_seconds: "${params.listener_lease_seconds}"

setup:
  - id: collector_ready
    action: resource.start
    target: syslog_rx
    require_readiness: [LOCAL_BOUND, FIREWALL_SCOPED]
    timeout: 10s

steps:
  - id: trigger
    action: syslog.generate
    target: syslog_rx
    with:
      transport: udp
      count: 1
      rate_per_second: 1
      message:
        app_name: netverify-fixture
        msg: "${params.message_marker}"
    timeout: 10s

  - id: syslog_seen
    action: event.await
    with:
      source: syslog_rx
      match:
        all:
          - {field: syslog.app_name, op: eq, value: "netverify-fixture"}
          - {field: syslog.message, op: eq, value: "${params.message_marker}"}
      require_collector_healthy: true
    timeout: 20s

cleanup:
  - id: stop_listener
    action: resource.stop
    target: syslog_rx
```

Wildcard bind는 예제와 기본 profile에 등장하지 않는다. `0.0.0.0`/`::`는 관리자 서명 policy가 local address, protocol/port, remote CIDR, rate, lease와 firewall scope를 모두 고정한 경우에만 허용한다.

`continue_on_error: true`는 cleanup 하나가 실패해도 뒤의 cleanup/compensation을 시도하라는 실행 순서 지시다. 그 실패를 무시하거나 mandatory cleanup을 성공 처리하거나 Run을 PASS로 승격하는 옵션이 아니다.

### 12.4 실행 단계

1. Parse/schema/semantic validation
2. Parameter와 capability resolution
3. Inventory·vendor pack·effective policy snapshot
4. Safety class 합성·precondition·승인
5. Windows/storage/counter/disk/resource preflight
6. Resource lease와 readiness
7. setup/step DAG/assertion
8. cleanup/compensation
9. SQLite/Parquet/artifact flush와 completeness oracle
10. 정상 실행은 manifest/hash와 terminal verdict commit; crash 재시작은 persisted enum에 추가되지 않는 내부 recovery phase에서 exactly-once compensation 후 `ABORTED_ENGINE_CRASH` 원자 commit

### 12.5 상태

Run의 persisted state 집합:

`QUEUED | PREFLIGHT | AWAITING_APPROVAL | RUNNING | CANCELLING | PASSED | FAILED | INCONCLUSIVE | ERROR | CANCELLED | ABORTED | ABORTED_ENGINE_CRASH`

Run transition은 다음 표만 허용한다.

| 현재 | event/조건 | 다음 | 필수 reason/효과 |
|---|---|---|---|
| `QUEUED` | scheduler가 immutable run snapshot 인수 | `PREFLIGHT` | `DEQUEUED` |
| `QUEUED` | 사용자 취소 | `CANCELLED` | `USER_CANCELLED_BEFORE_PREFLIGHT`; wire/resource side effect 0 |
| `QUEUED` | scheduler/원장 내부 오류 | `ERROR` | tool-owned error chain |
| `PREFLIGHT` | validation·policy·resource gate 통과, 승인 불필요 | `RUNNING` | signed preflight result commit |
| `PREFLIGHT` | gate 통과, 승인 필요 | `AWAITING_APPROVAL` | approval binding hash/expiry |
| `PREFLIGHT` | schema/config/policy/precondition 거부 | `ABORTED` | `PREFLIGHT_*`; DUT failure로 세지 않음 |
| `PREFLIGHT` | tool/parser/storage 내부 오류 | `ERROR` | tool-owned error chain |
| `PREFLIGHT` | 사용자 취소 | `CANCELLED` 또는 `CANCELLING` | resource 미취득이면 직접 `CANCELLED`, lease/side effect가 있으면 `CANCELLING` |
| `AWAITING_APPROVAL` | 유효한 hash-bound 승인 | `RUNNING` | approver/hash/expiry audit |
| `AWAITING_APPROVAL` | 승인 거부·만료·scenario/parameter/inventory/policy/fixture hash 변경 | `ABORTED` | `APPROVAL_REJECTED`, `APPROVAL_EXPIRED` 또는 `APPROVAL_CONTEXT_CHANGED`; 변경본은 새 Run 생성 |
| `AWAITING_APPROVAL` | 사용자 취소 | `CANCELLED` 또는 `CANCELLING` | resource 미취득/취득 여부에 따라 분기 |
| `RUNNING` | 사용자 취소 | `CANCELLING` | 새 action 차단, cleanup/compensation 시작 |
| `RUNNING` | action·cleanup·flush·completeness 종료 | terminal verdict | 아래 verdict 소유권/우선순위 적용 |
| `CANCELLING` | mandatory cleanup/compensation/flush 성공 | `CANCELLED` | user cancel과 완료된 cleanup evidence |
| `CANCELLING` | mandatory cleanup/rollback 실패 또는 unknown | `ABORTED` | residual resource와 recovery error |
| 모든 nonterminal | Engine/root Job crash | `ABORTED_ENGINE_CRASH` | 다음 Engine의 내부 recovery 후 exactly-once compensation과 원자 commit |

Terminal verdict 의미와 우선순위:

1. Engine/root Job crash가 terminal 원인이면 cleanup 결과와 무관하게 `ABORTED_ENGINE_CRASH`가 최우선이고 실패·unknown 및 unsafe residual은 cleanup field에 보존한다. Crash가 아닌 실행에서 mandatory rollback/cleanup/flush가 실패·unknown이거나 unsafe residual이 있으면 다른 결과보다 `ABORTED`가 우선한다.
2. Tool/worker/oracle/schema/storage 자체 fault이고 cleanup이 완료되면 `ERROR`다.
3. Required evidence/counter/clock/collector health가 불충분하고 cleanup이 완료되면 `INCONCLUSIVE`다.
4. 도구·환경·증거가 정상이고 DUT/peer가 oracle을 위반한 경우에만 `FAILED`다.
5. 모든 applicable assertion과 mandatory cleanup/completeness가 통과한 경우에만 `PASSED`다.
6. `CANCELLED`는 사용자 취소 뒤 필수 cleanup이 성공한 경우에만 사용한다. `ABORTED_ENGINE_CRASH`는 crash recovery 전용이며 다른 terminal로 재분류하지 않는다.

같은 transition command의 idempotency key 재전송은 현재 상태를 반환한다. 표에 없는 transition, terminal에서 다른 상태로의 transition, stale expected-state compare-and-set은 상태를 바꾸지 않고 `409 INVALID_STATE_TRANSITION`과 audit row를 남긴다. Recovery coordinator의 `recovery_phase`는 내부 진행 metadata일 뿐 persisted Run enum이나 API state가 아니다.

Step의 persisted state 집합:

`PENDING | READY | RUNNING | PASSED | FAILED | INCONCLUSIVE | ERROR | TIMED_OUT | SKIPPED | NOT_APPLICABLE | CANCELLED`

허용 Step transition은 `PENDING → READY|SKIPPED|NOT_APPLICABLE|CANCELLED`, `READY → RUNNING|SKIPPED|NOT_APPLICABLE|CANCELLED`, `RUNNING → PASSED|FAILED|INCONCLUSIVE|ERROR|TIMED_OUT|CANCELLED`뿐이다. `SKIPPED`와 `NOT_APPLICABLE`은 실행 전 terminal이며 `RUNNING`에서 도달할 수 없다. 모든 Step terminal은 immutable이고 invalid transition은 Run과 같은 compare-and-set 오류 규칙을 따른다.

- `SKIPPED`는 branch/condition의 평가식·입력·결과 reason을, `NOT_APPLICABLE`은 target capability와 support verdict reason을 필수 저장한다.
- `FAILED`, `INCONCLUSIVE`, `ERROR`는 Run verdict와 같은 소유권을 사용한다. `TIMED_OUT`은 `timeout_owner=DUT|TOOL|EVIDENCE`와 deadline evidence를 가져 finalizer가 각각 FAILED/ERROR/INCONCLUSIVE로 집계한다.
- Pass denominator는 실제 applicable assertion step만 포함한다. `SKIPPED`, `NOT_APPLICABLE`, `CANCELLED`을 PASS로 합산하거나 denominator를 조용히 바꾸지 않고 상태별 count와 reason을 별도 표시한다.
- Mandatory rollback/cleanup/flush가 실패하거나 결과를 알 수 없으면 terminal PASS를 금지하고 cleanup_status/residual_resources/recovery_errors를 보존한다.
- UI의 `Paused display`는 viewer render만 멈추며 수집/run 상태가 아니다. Run `PAUSED`, pause/resume API와 버튼을 만들지 않는다.

---

## 13. UI 정보구조 계약

세부 화면, 디자인 token, 밀도, light/dark/high-contrast, 접근성, wireframe과 PySide6 component 규칙은 `NETVERIFY_STUDIO_DESIGN_GUIDE.md`를 따른다.

V1 navigation은 capability-driven으로 다음 작업군만 노출한다.

1. 개요
2. 장비·세션
3. 관찰: 콘솔, Syslog, SNMP, Flow, NMS
4. 서비스 검증: NETCONF, FTP/TFTP, NTP, TACACS+/RADIUS
5. 자동화: 시나리오, 실행 모니터
6. 결과: 실행 결과, artifact

필수 제품 계약:

- NMS v1 local tabs는 `인벤토리 / 상태 / 알람 / 타임라인`만 제공한다.
- Topology는 `POST-V1`의 `CAP.NMS.TOPOLOGY`이며 구현 전 UI에 존재하지 않는다. Alarm assignment는 아직 capability/FR/target이 없는 비목표이고 별 계약 승인 전까지 UI/API에서 숨긴다.
- Run pause/resume은 제공하지 않는다. Syslog/console의 `표시 일시정지`는 수집을 멈추지 않는 viewer 상태임을 명시한다.
- 대량 data는 `QAbstractTableModel + QTableView`와 server-side pagination을 사용하며 cell별 QWidget을 만들지 않는다.
- UI thread는 DUT/listener socket, 외부 입력 parser, DB write와 대량 export를 직접 실행하지 않는다. 인증된 loopback Engine API/WebSocket I/O만 qasync로 처리한다.
- backend manifest에서 미구현인 기능을 disabled menu나 “Coming soon”으로 광고하지 않는다.
- 일반 run baseline/current 비교는 capability/FR/AC가 아직 없으므로 V1 UI/API에서 숨긴다. Assertion의 expected/actual/delta와 Flow PCAP replay의 capability-bound raw/normalized comparison은 일반 run 비교가 아니다.
- V1 내보내기는 `CAP.EVIDENCE.EXPORT.BUNDLE`의 run-scoped bundle만 노출한다. JUnit/CSV/PDF/HTML과 table/chart별 export는 별 capability·FR·AC가 승인되기 전 action/placeholder가 없다.
- 오류, empty, partial, stale, sampled, dropped, offline, cancelled와 INCONCLUSIVE 상태를 각각 표현한다.
- 디자인 가이드의 키보드, DPI, NVDA, WCAG 기반 대비/포커스 검수는 release gate다.

---

## 14. 데이터 모델과 스키마

### 14.1 식별자와 시간

- ID는 UUIDv7 문자열을 사용한다.
- 절대 시각은 UTC epoch nanoseconds, process 내 순서는 monotonic nanoseconds를 저장한다.
- `engine_instance_id`, `engine_boot_id`, `monotonic_epoch_id`가 다르면 monotonic 값을 직접 비교하지 않는다.
- source timestamp와 receive timestamp를 분리하고 추정 timezone/clock offset을 기록한다.

### 14.2 SQLite 핵심 테이블

| 테이블 | 핵심 필드 |
|---|---|
| `project` | id, name, owner, timezone, tags_json, safety_policy_json, retention_json, schema_version |
| `device` | id, project_id, name, mgmt_host, resolved_ip, vendor, product, os, release, cli_mode, tags |
| `endpoint` | id, device_id, protocol, role, host, port, transport, af, scope_id, timeout_ms, trust_policy_json, credential_ref_id |
| `credential_ref` | id, label, kind, dpapi_scope, vault_locator, metadata |
| `vendor_pack` | id, identity tuple, version, hash, signature, license_state |
| `capability` | capability_id, action_profile_id, build_id, state, target_release, profile_hash, verified_at; composite verdict key |
| `scenario_version` | id, scenario_id, schema_version, content_yaml, sha256, created_by |
| `evidence_manifest` | id, run_id unique, schema_version, build/SBOM/policy/profile hashes, inventory/config/environment/clock snapshot refs, generation, committed_at |
| `evidence_profile` | id, schema_version, profile_hash, protocol/action_profile, measurement contract |
| `evidence_stage` | profile_id, stage_id, requirement, provider/unit/filter contract, ordinal; composite key |
| `run` | id, scenario_version_id, state, state_version, terminal_reason_code, seed, manifest_id, started/ended, completeness, result_summary, cleanup_status, residual_resources_json, recovery_errors_json |
| `run_approval` | id, run_id, binding_hash, decision, approver, issued/expires_at, expected_run_state_version, policy_hash, audit_id |
| `step_run` | id, run_id, parent_id, step_key, action, state, state_version, reason_code, outcome_owner, timeout_owner, attempts, input_redacted, output_ref, error_id |
| `listener` | id, owner_kind, owner_run_nullable, owner_manual_session_nullable, protocol, worker_id/generation, bind, port, transport, lease_id, readiness_json |
| `session` | id, run_id, device_id, protocol, transport_session_id, worker_generation, state |
| `high_value_event` | id, run_id, kind, severity, received_at, monotonic, device/listener/session refs, bulk_ref, artifact_ref |
| `counter_sample` | id, run_id, evidence_profile_id, stage_id, requirement, host_id, measurement_window_id/sequence, provider, provider_version, interface_nullable/interface_reason, direction, unit, filter, interval_start/end_ns, epoch_kind/id, value_nullable, status, reason_json |
| `bulk_segment` | id, run_id_nullable, protocol, partition, path, schema_version, worker_instance_id/generation, sequence, rows, bytes, min/max time, sha256, state |
| `artifact` | id, kind, path, size, hash, encryption/redaction/provenance, state |
| `artifact_link` | artifact_id, owner_kind, owner_id, relation, segment_id_nullable, row_nullable; composite key/refcount source |
| `flow_template_generation` | complete cache key, generation, schema, first/last, withdrawal/expiry/reason |
| `alarm` | id, device_id, dedup_key, state, state_version, severity, first/last/count, stale, dedup_clock_epoch, current_source_event_id |
| `alarm_event_link` | alarm_id, event_id, occurrence_index, linked_at; composite key preserving every raw occurrence |
| `resource_lease` | id, owner_kind, owner_id, kind, exact_target, wall_deadline, monotonic_epoch/deadline, state_version, compensation_key/state |
| `retention_hold` | id, scope_kind, scope_id, reason, actor, created_at, expires_at_nullable, released_at_nullable |
| `query_lease` | id, reader_id, segment_id, acquired_at, monotonic_epoch/deadline, state |
| `compensation_journal` | idempotency_key, owner_run, exact_target, state, attempts, started/committed, result_json, recovery_error_id |
| `error` | id, category, code, safe_message, retryable, context_redacted, suggestions_json, cause_error_id |
| `audit_log` | id, actor, action, target, outcome, details_redacted, timestamp, prev_hash, entry_hash |

### 14.3 Parquet bulk schemas

모든 bulk row는 공통으로 다음을 가진다.

`event_id`, `project_id`, `run_id`, `device_id`, `listener_id`, `worker_instance_id`, `worker_generation`, `protocol`, `schema_version`, `received_at_ns`, `source_at_ns`, `monotonic_ns`, `segment_sequence`.

- Syslog projection: PRI/facility/severity/version/time inference/host/app/procid/msgid/structured data/message/parse issues/raw artifact ref.
- Flow projection: wire version/exporter identity/domain/template ID/generation/record index/start/end/src/dst/ports/protocol/packets/bytes/sampling/IE map/raw datagram ref.
- Metric projection: metric ID/source profile/value/unit/quality/stale flag/sample time.
- Counter projection: SQLite `counter_sample`과 동일한 evidence profile/stage/requirement 및 §8.4의 host/provider/version/interface/direction/unit/filter/interval/epoch/value/status/reason 전체 envelope. `known`/`unknown`/`not_applicable` discriminant invariant를 유지한다.

Schema evolution은 add-only compatible field를 우선하고, type/meaning 변경은 새 schema version과 migration을 요구한다.

### 14.4 Event envelope

```json
{
  "schema_version": "2.0",
  "event_id": "uuidv7",
  "engine": {
    "instance_id": "uuidv7",
    "boot_id": "uuidv7",
    "monotonic_epoch_id": "uuidv7"
  },
  "worker": {"instance_id": "uuidv7", "generation": 3},
  "protocol": "ipfix",
  "role": "collector",
  "kind": "data_record",
  "direction": "inbound",
  "time": {
    "received_at_ns": 0,
    "source_at_ns": null,
    "monotonic_ns": 0,
    "source_time_reason": "not_present"
  },
  "local": {
    "address": "192.0.2.10",
    "port": 4739,
    "interface_index": 7,
    "address_family": "ipv4",
    "scope_id": null
  },
  "remote": {"address": "192.0.2.20", "port": 49152},
  "transport": {"protocol": "udp", "session_id": null},
  "wire": {
    "wire_length": 1400,
    "captured_length": 1400,
    "truncated": false,
    "unknown_reason": null
  },
  "correlation": {
    "project_id": "uuidv7",
    "run_id": "uuidv7",
    "step_run_id": null,
    "listener_id": "uuidv7",
    "device_id": "uuidv7"
  },
  "parse": {"status": "ok", "issues": []},
  "bulk_ref": {"segment_id": "uuidv7", "row": 42},
  "raw_artifact_id": "uuidv7"
}
```

알 수 없는 interface, length, scope, counter는 각 field와 인접한 명시적 `null+reason`으로 저장하고 0이나 sentinel 문자열로 대체하지 않는다. JSON `counter` envelope의 `version/interface/interface_reason/interval/epoch/reason`은 SQLite의 `provider_version/interface_nullable/interface_reason/interval_start_ns+interval_end_ns/epoch_kind+epoch_id/reason_json`에 lossless하게 대응한다.

---

## 15. API·SPI·CLI

### 15.1 Local API

Engine은 loopback `/v1` REST와 WebSocket API를 제공한다.

| Method | Endpoint | 계약 |
|---|---|---|
| GET | `/v1/health` | build/mode/storage/recovery/worker 상태 |
| GET | `/v1/capabilities` | build의 state/profile/AC provenance |
| GET/POST | `/v1/projects` | project query/create |
| GET/POST/PATCH | `/v1/projects/{id}/devices` | inventory |
| POST | `/v1/projects/{id}/inventory-imports:dry-run` | mutation 없는 CSV/JSON validation과 preview hash |
| POST | `/v1/projects/{id}/inventory-imports:commit` | preview hash/expected project version이 같은 transaction만 원자 적용 |
| POST | `/v1/preflight` | Windows/storage/counter/safety preview |
| GET/POST | `/v1/sessions` | cursor query와 session create |
| GET/DELETE | `/v1/sessions/{id}` | state 조회와 lifecycle 종료 |
| POST | `/v1/listeners` | profile validation과 lease 생성 |
| POST | `/v1/listeners/{id}:start` | readiness 시작 |
| POST | `/v1/listeners/{id}:stop` | graceful stop/compensation |
| POST | `/v1/scenarios:validate` | schema/semantic/safety/capability |
| POST | `/v1/runs` | immutable snapshot으로 run 생성 |
| POST | `/v1/runs/{id}:approve` | hash-bound approval |
| POST | `/v1/runs/{id}:reject` | hash-bound approval 거부 |
| POST | `/v1/runs/{id}:cancel` | cancel만 제공; pause 없음 |
| GET | `/v1/runs` | cursor 기반 run 목록 |
| GET | `/v1/runs/{id}` | state/steps/verdict/completeness |
| GET | `/v1/events` | SQLite index+DuckDB cursor query |
| POST | `/v1/exports` | `CAP.EVIDENCE.EXPORT.BUNDLE`의 run-scoped redaction preview와 async bundle only |
| GET | `/v1/jobs/{id}` | 장기 job |
| WS | `/v1/stream` | control/status/sampled data |

규칙:

- 생성·transition·commit 명령은 `Idempotency-Key`, 모든 요청은 `request_id`를 가진다. State/project를 바꾸는 명령은 body의 `expected_state_version` 또는 `If-Match`를 필수로 받고 stale 값은 mutation 없이 `409 INVALID_STATE_TRANSITION|VERSION_CONFLICT`와 audit를 반환한다.
- list/query는 opaque cursor와 max page size 200을 사용한다.
- API 오류는 DB error의 `category/code/safe_message/retryable/context_redacted/suggestions/cause_error_id`와 정확히 대응하는 `request_id`, `details_redacted`, `suggestions`, `cause_id`를 가진다. Secret-bearing context나 traceback은 반환하지 않는다.
- raw 대용량은 JSON에 embed하지 않고 권한 있는 artifact stream으로 보낸다.
- interactive token은 process 수명, Service credential은 local policy 수명에 한정한다.
- API/DSL/schema는 독립 version과 compatibility test를 가진다.

### 15.2 Adapter SPI

```python
class ProtocolAdapter(Protocol):
    capability_ids: frozenset[str]
    async def validate_config(self, config: Mapping[str, object]) -> list[Issue]: ...
    async def execute(self, request: ActionRequest, context: ActionContext) -> ActionResult: ...
    async def shutdown(self, deadline: float) -> ShutdownResult: ...

class DeviceDriver(Protocol):
    identity: VendorPackIdentity
    async def detect(self, session: CommandSession) -> DeviceFacts: ...
    def command_template(self, ref: str, facts: DeviceFacts) -> SignedTemplate: ...
```

Plugin은 사내 승인 package/hash만 로드한다. 같은 권한으로 실행되는 plugin은 신뢰 코드로 간주하고 감사한다. 불신 plugin sandbox는 POST-V1이다.

### 15.3 CLI

```text
nvs engine health
nvs capability list
nvs project list
nvs scenario validate <file>
nvs preflight <scenario> --project <id>
nvs run <scenario> --project <id> --param key=value --wait
nvs run status <run-id>
nvs run cancel <run-id>
nvs listener start|stop <profile>
nvs export <run-id> --format bundle
nvs service status
```

Exit code: `0 PASS`, `1 FAIL`, `2 ERROR`, `3 usage/config`, `4 CANCELLED/ABORTED/ABORTED_ENGINE_CRASH`, `5 approval waiting`, `6 INCONCLUSIVE`. CLI에도 pause/resume 명령은 없다.

### 15.4 Control-surface requirements

| ID | priority | target_release | capability_id | acceptance_id | 계약 |
|---|---|---|---|---|---|
| FR-API-001 | MUST | E1-PROTOTYPE | CAP.CORE.LOCAL.API | AC-API-001 | Engine `/v1`은 loopback에만 bind하고 interactive UI/CLI에는 process-lifetime bootstrap token과 protected inherited channel을, Service에는 TLS client credential과 local ACL을 사용한다. 인증 실패는 resource 존재 여부를 노출하지 않는다. |
| FR-API-002 | MUST | E1-PROTOTYPE | CAP.CORE.LOCAL.API | AC-API-001 | 생성·transition·commit은 `Idempotency-Key`, expected state/project version CAS와 `request_id`를 강제하고 retry가 새 부작용을 만들지 않으며 stale version은 mutation 없는 409/audit다. |
| FR-API-003 | MUST | E1-PROTOTYPE | CAP.CORE.LOCAL.API | AC-API-001 | Run/session/event list와 long job은 opaque cursor/max 200을 사용하고 WebSocket은 control/error/assertion을 유실하지 않으면서 bulk update만 bounded sampling한다. |
| FR-API-004 | MUST | E1-PROTOTYPE | CAP.CORE.LOCAL.API | AC-API-001 | Run approve/reject/cancel, inventory import dry-run/commit과 listener/session lifecycle은 §12.5 및 resource ownership을 그대로 투영한다. Approval/import commit은 binding/preview hash와 CAS가 일치할 때만 적용하고 API error는 §17 error model과 lossless 대응한다. |
| FR-API-005 | MUST | V1.0 | CAP.CORE.COMMAND.CLI | AC-API-002 | CLI는 인증된 Local API만 호출하고 repository·socket·vault를 직접 열지 않는다. 문서화된 command/exit-code/idempotency/request-id를 contract test로 고정하며 pause/resume, 일반 결과 비교와 bundle 외 export command를 제공하지 않는다. |

---

## 16. 보안·비밀정보·감사

### 16.1 Vault와 DPAPI

- 사용자 interactive vault는 DPAPI `CurrentUser` 또는 승인된 Windows Credential Manager adapter를 사용한다.
- POST-V1 Service를 구현할 때만 전용 service identity와 로드된 profile의 DPAPI `CurrentUser`를 사용한다.
- 실제 DPAPI scope 명칭은 `CurrentUser`와 `LocalMachine`뿐이다. “machine-scope와 service-scope가 같은 것”처럼 표현하지 않는다.
- `LocalMachine`은 예외 fallback이며 vault file과 wrapping-key metadata를 service SID 전용 DACL로 제한한다.
- LocalService는 원격 Windows 통합 인증에서 익명 identity로 보일 수 있다. SMB/SSPI가 필요한 환경에서는 관리형/지정 service account를 사용한다.
- SSH/SNMP/NETCONF처럼 explicit protocol credential을 쓰는 연결과 Windows integrated identity를 구분한다.
- DB/YAML/log/exception/command line에는 secret 값 대신 `credential_ref`만 저장한다.

### 16.2 Secret-bearing evidence

Artifact 분류는 `INTERNAL`, `SENSITIVE`, `SECRET_BEARING`이다.

- SECRET_BEARING plaintext는 disk에 쓰지 않는다.
- 보존이 필요한 원본은 per-project AES-256-GCM data key로 암호화하고, key는 해당 identity의 DPAPI 보호 key로 wrap한다.
- Metadata에는 cipher/hash/nonce/tag/key reference와 분류만 둔다.
- 기본 export는 redacted derivative만 포함한다.
- 원본 decrypt/view/export는 별도 권한·목적·감사와 제한 시간 access token을 요구한다.
- Python object 완전 zeroization은 보장하지 않음을 문서화하고 crash dump/diagnostics에서 secret을 배제한다.

### 16.3 Trust와 legacy

- SSH host key와 TLS identity mismatch는 hard fail한다.
- SNMPv3 safe profile을 기본으로 하고 legacy protocol은 기본 off다.
- Generator target은 inventory/allowlist만 허용하며 broadcast/multicast/spoof는 거부한다.
- Wildcard listener는 서명 정책 없이는 거부한다.
- Mock AAA/NTP/file server는 운영 서비스가 아니며 lease 만료 시 자동 중지한다.

### 16.4 감사

감사 필수 항목:

- Credential reference 생성/교체/삭제와 vault scope
- Host key/certificate/algorithm 정책 승인
- Listener/generator와 external NIC/rate/lease
- Safety class, precondition, approval hash
- CLI config, SNMP SET, NETCONF write, file mutation, AAA policy decision
- Service/firewall/ACL/helper 실행과 compensation
- Scenario version/run/cancel/export/delete/retention
- Vendor pack/dependency/SBOM 변경

Audit row는 `prev_hash/entry_hash` chain을 사용한다. 이는 외부 WORM을 대체하지 않는다.

### 16.5 입력 방어

- Packet/PDU/XML/YAML/JSON/regex/archive/file에 size/depth/count/time hard limit을 둔다.
- XML DTD/entity/network fetch, path traversal, FTP bounce, archive traversal을 거부한다.
- Unknown field는 raw offset와 함께 보존하되 unbounded cardinality를 만들지 않는다.
- Parser exception/stack/secret을 remote response에 보내지 않는다.

---

## 17. 오류 모델

Category:

`CONFIGURATION`, `AUTHENTICATION`, `AUTHORIZATION`, `CONNECTION`, `TIMEOUT`, `PROTOCOL`, `ASSERTION`, `EVIDENCE`, `RESOURCE`, `SECURITY`, `CANCELLED`, `INTERNAL`.

```json
{
  "category": "RESOURCE",
  "code": "LISTENER_PORT_IN_USE",
  "safe_message": "선택한 UDP 포트를 다른 서비스가 사용 중입니다.",
  "retryable": false,
  "context": {
    "local_address": "192.0.2.10",
    "port": 123,
    "owning_service": "W32Time"
  },
  "suggestions": ["대체 포트를 선택하십시오.", "기존 서비스를 자동 중지하지 않습니다."],
  "cause_id": null
}
```

필수 code 예:

- `SSH_HOST_KEY_MISMATCH`
- `SYSLOG_FRAMING_AMBIGUOUS`
- `SNMP_NOT_IN_TIME_WINDOW`
- `FLOW_TEMPLATE_MISSING`, `FLOW_ORDER_VIOLATION`
- `NETCONF_WRITE_PRECONDITION_MISSING`
- `FTP_PATH_ESCAPE`, `TFTP_UNKNOWN_TID`
- `RADIUS_AUTHENTICATOR_INVALID`, `RADIUS_AUTHENTICATOR_UNVERIFIABLE`
- `WORKER_DEADLINE_EXCEEDED`, `WORKER_CRASH`
- `COUNTER_UNAVAILABLE`, `EVIDENCE_INCOMPLETE`
- `WORKSPACE_NOT_LOCAL_FIXED_DISK`
- `ARTIFACT_HASH_MISMATCH`

Assertion mismatch는 FAIL, 도구/parser/storage 문제는 ERROR, 필수 근거 부족은 INCONCLUSIVE다. 오류 storm은 최초/최종/개수를 집계하되 개별 raw linkage를 잃지 않는다.

### 17.1 교차 기능 요구사항

| ID | priority | target_release | capability_id | acceptance_id | 계약 |
|---|---|---|---|---|---|
| FR-TRC-001 | MUST | E1-PROTOTYPE | CAP.CORE.TRACEABILITY | AC-TRC-001 | Traceability YAML은 모든 FR의 priority/target/capability/AC와 capability의 finite action profile을 단일 원장으로 유지한다. 각 executable acceptance case는 정확히 한 `(acceptance_id, capability_id, action_profile_id)` result key와 `verifies: [FR-…]`를 선언한다. CI는 capability 하나당 정확히 한 역할·target_release, action-profile별 독립 verdict, matrix FR exact set, acceptance_id exact union, 모든 `(FR, acceptance_id, capability_id)` edge의 case coverage, FR/CAP/AC 중복·dangling 0과 §30 집계를 문서·manifest·DoD·Codex gate와 대조한다. |
| FR-TRC-002 | MUST | E1-PROTOTYPE | CAP.CORE.PROTOCOL.BASELINE | AC-TRC-002 | `docs/protocol-baseline.yaml`은 adapter별 규범 RFC/공개 errata/version/hash/적용 조항/vendor deviation/독립 oracle snapshot과 owner 승인을 고정하며 O-02 미결정 adapter를 unsupported로 유지한다. |
| FR-PLT-001 | MUST | V1.0 | CAP.PLATFORM.RUNTIME | AC-PLT-001 | UI/Engine/worker/storage/CLI를 CPython 3.12 x64 Windows process로 실행한다. V1은 Windows Service와 Recovery Watchdog를 포함하지 않는다. |
| FR-PLT-002 | MUST | V1.0 | CAP.PLATFORM.RUNTIME | AC-PLT-001 | Linux VM/WSL/container/remote Linux daemon을 제품 runtime dependency로 금지한다. |
| FR-PLT-003 | MUST | V1.0 | CAP.PLATFORM.RUNTIME | AC-PLT-001 | FreeRADIUS/tac_plus VM은 선택적 release interop oracle로만 허용한다. |
| FR-PLT-004 | MUST | V1.0 | CAP.PLATFORM.RUNTIME | AC-PLT-001 | 사용자 기준 Windows 11 x64에서 portable one-dir/ZIP의 offline 실행을 검증한다. 다른 edition은 best-effort smoke 결과를 명시한다. |
| FR-PLT-005 | MUST | V1.0 | CAP.PLATFORM.RUNTIME | AC-PLT-001 | Python/Qt/native dependency를 portable bundle에 포함하고 Windows 선택 기능을 핵심 stack으로 사용하지 않는다. |
| FR-ISO-001 | MUST | V0.5-INTERNAL | CAP.WORKER.PROCESS.ISOLATION | AC-ISO-001 | 외부 입력 parser와 고부하 collector는 bounded worker process에서 실행하고 Engine in-process에는 serialized trusted internal value만 전달한다. |
| FR-ISO-002 | MUST | V0.5-INTERNAL | CAP.WORKER.PROCESS.ISOLATION | AC-ISO-001 | Engine root Windows Job Object는 storage/protocol/CPU worker와 모든 descendant를 포함해 CPU, job committed-memory, active-process, process-tree, `KILL_ON_JOB_CLOSE`, no-breakaway를 강제한다. Handle 수는 Job limit이라 하지 않고 Supervisor threshold 초과 시 해당 protocol Job을 종료한다. |
| FR-ISO-003 | MUST | V0.5-INTERNAL | CAP.WORKER.SUPERVISION | AC-ISO-001 | Supervisor는 heartbeat/generation/restart/incomplete event와 process별 memory/handle 수·증가율을 증거화한다. |
| FR-ISO-004 | MUST | V0.5-INTERNAL | CAP.WORKER.PROCESS.ISOLATION | AC-ISO-001 | 종료 보장 없는 blocking call은 thread가 아니라 root Job에 속한 전용 process에서 실행한다. |
| FR-ISO-005 | MUST | V0.5-INTERNAL | CAP.WORKER.PROCESS.ISOLATION | AC-ISO-001 | Python thread 강제 종료를 금지하고 deadline 초과 process tree만 Job Object로 종료한다. |
| FR-ISO-006 | COULD | POST-V1 | CAP.WORKER.PRIVILEGE.BOUNDARY | AC-ISO-001 | Parser worker는 per-worker AppContainer 또는 deny-only restricted token, unique SID, low integrity와 최소 filesystem/network capability로 실행한다. Engine/UI/API pipe·workspace DB·vault·elevated-helper 및 다른 worker object의 DACL은 worker SID를 거부하고, inherited handle allowlist와 exact brokered socket만 전달한다. Job Object는 resource/lifecycle 경계일 뿐 security boundary로 간주하지 않는다. |
| FR-SEC-001 | MUST | E1-PROTOTYPE | CAP.SECURITY.REDACTION.TYPED | AC-SEC-001 | Secret field를 typed metadata로 표시해 log/serialization/export 공통 redaction을 적용한다. |
| FR-SEC-002 | MUST | V1.0 | CAP.SECURITY.VAULT.INTERACTIVE | AC-SEC-002 | Interactive vault는 DPAPI CurrentUser/승인 Credential Manager를 사용한다. |
| FR-SEC-003 | COULD | POST-V1 | CAP.SECURITY.VAULT.SERVICE | AC-SEC-002 | Service vault는 전용 identity CurrentUser를 기본으로 하고 LocalMachine fallback에 service SID DACL을 강제한다. |
| FR-SEC-004 | COULD | POST-V1 | CAP.SECURITY.VAULT.SERVICE | AC-SEC-002 | LocalService 원격 identity 한계를 preflight하고 SMB/SSPI profile을 거부한다. |
| FR-SEC-005 | MUST | V1.0 | CAP.SECURITY.EVIDENCE.PROTECTION | AC-SEC-001 | Secret-bearing raw는 AES-256-GCM과 DPAPI-wrapped data key로 암호화한다. |
| FR-SEC-006 | MUST | V1.0 | CAP.SECURITY.EVIDENCE.PROTECTION | AC-SEC-001 | Secret decrypt/view/export를 권한·목적·만료·감사에 결합한다. |
| FR-SEC-007 | MUST | V1.0 | CAP.SECURITY.EVIDENCE.PROTECTION | AC-SEC-001 | Crash/diagnostic/clipboard/default export에서 secret canary 0건을 요구한다. |
| FR-PERF-001 | MUST | V1.0 | CAP.QUALITY.PERFORMANCE | AC-PERF-001 | 모든 benchmark counter는 §8.4의 host/provider/version/interface/direction/unit/filter/interval/epoch envelope와 evidence-profile requirement를 저장하며 transport와 semantic chain을 분리한다. |
| FR-PERF-002 | MUST | V1.0 | CAP.QUALITY.PERFORMANCE | AC-PERF-001 | `U7-155H-32G-LAB` benchmark는 같은 PC의 독립 generator process로 도구 자체 수용량을 측정한다. 외부 generator host 결과는 선택 확장으로 구분하며 same-host 결과를 NIC/DUT 최대 성능으로 표현하지 않는다. |
| FR-PERF-003 | MUST | V1.0 | CAP.QUALITY.PERFORMANCE | AC-PERF-002 | Flow datagram/s와 record/s benchmark를 독립 profile로 모두 실행한다. |
| FR-PERF-004 | MUST | V1.0 | CAP.QUALITY.PERFORMANCE | AC-PERF-001 | 한 host에서는 같은 unit/filter/interval/monotonic epoch stage만 직접 대조한다. Cross-host stage는 monotonic epoch를 서로 비교하지 않고 공통 measurement window/sequence, signed phase marker와 wall offset/uncertainty가 O-04 bound 안인 구간만 대조한다. 승인 cardinality transform 없는 이종 unit 등식을 금지하며 required counter/window uncertainty만 INCONCLUSIVE, optional unknown은 경고, not_applicable은 판정에서 제외한다. |
| FR-PERF-005 | MUST | V1.0 | CAP.QUALITY.PERFORMANCE | AC-PERF-001 | Benchmark는 Windows build/power mode, 155H CPU, RAM 32 GB, SSD/NIC, message/record 크기, template mix, raw 저장·UI 상태를 manifest에 고정한다. |
| FR-PERF-006 | MUST | V1.0 | CAP.QUALITY.PERFORMANCE | AC-PERF-001 | §18의 보수 목표를 못 맞추면 원인과 실제 안정 수치를 기록하고 해당 성능 profile을 미지원으로 표시한다. 기능 성공을 위해 측정 결과를 숨기거나 loss를 0으로 간주하지 않는다. |
| FR-PERF-007 | MUST | V1.0 | CAP.QUALITY.PERFORMANCE | AC-PERF-002 | NETCONF, AAA, TFTP는 각각 rate, concurrency, duration을 독립 profile 축으로 실행하며 한 축의 통과를 다른 축이나 protocol 통과로 대체하지 않는다. |
| FR-PERF-008 | MUST | V1.0 | CAP.QUALITY.PERFORMANCE | AC-PERF-002 | Mixed soak은 §18.2의 고정 rate/message-size/template/2시간 vector로 실행하고 protocol별 drop, queue, CPU, RAM, disk와 UI 응답을 함께 판정한다. |
| FR-PKG-001 | COULD | POST-V1 | CAP.WIN.PACKAGE | AC-PKG-001 | 조직 배포가 필요할 때 code-signed main MSI와 선택 Service package를 제공한다. |
| FR-PKG-002 | COULD | POST-V1 | CAP.WIN.PACKAGE | AC-PKG-001 | Internet 없는 install/repair/run/uninstall bundle과 hash를 제공한다. |
| FR-PKG-003 | COULD | POST-V1 | CAP.WIN.PACKAGE | AC-PKG-001 | Release가 pin한 Windows edition/build의 clean/GPO/locale/IPv4/IPv6 matrix를 통과한다. |
| FR-PKG-004 | COULD | POST-V1 | CAP.WIN.PACKAGE | AC-PKG-001 | Upgrade 전 writer drain/backup/migration을 수행하고 실패 시 원본을 유지한다. |
| FR-PKG-005 | COULD | POST-V1 | CAP.WIN.PACKAGE | AC-PKG-001 | Uninstall은 app-owned service/rule만 제거하고 project/vault는 기본 보존한다. |
| FR-PKG-006 | COULD | POST-V1 | CAP.WIN.PACKAGE | AC-PKG-001 | Unsupported OS/architecture를 설치 전 명시하고 묵시적 best-effort 지원을 하지 않는다. |
| FR-LIC-001 | COULD | POST-V1 | CAP.SUPPLY.SBOM | AC-LIC-001 | 실제 배포물에서 binary/config/schema/data/driver 목록과 hash를 생성한다. |
| FR-LIC-002 | COULD | POST-V1 | CAP.SUPPLY.SBOM | AC-LIC-001 | 승인 SBOM/NOTICE/license/redistribution 목록과 실제 설치물을 byte/hash 기준 대조한다. |
| FR-LIC-003 | COULD | POST-V1 | CAP.SUPPLY.SBOM | AC-LIC-001 | Vendor MIB/YANG/dictionary와 packet driver 재배포 승인을 별도 기록한다. |
| FR-LIC-004 | COULD | POST-V1 | CAP.SUPPLY.SBOM | AC-LIC-001 | CVE 예외는 owner/expiry/mitigation을 가진다. |
| FR-UI-001 | MUST | V0.5-INTERNAL | CAP.UI.SHELL.NAVIGATION | AC-UI-001 | UI는 build capability manifest로 navigation/action을 구성한다. |
| FR-UI-002 | MUST | V1.0 | CAP.UI.SAFE.EXPOSURE | AC-UI-001 | 미구현 기능, NMS topology/assign과 Run pause/resume을 숨긴다. |
| FR-UI-003 | MUST | V0.5-INTERNAL | CAP.UI.VIEWER.STATE | AC-UI-001 | Viewer의 Paused display를 ingest/run 상태와 분리한다. |
| FR-UI-004 | MUST | V1.0 | CAP.UI.ACCESSIBILITY.GATE | AC-UI-001 | 디자인 가이드의 keyboard/DPI/theme/NVDA/contrast gate를 통과한다. |
| FR-UI-005 | MUST | V0.5-INTERNAL | CAP.UI.DATA.TABLE | AC-UI-001 | 대량 table은 model/view·pagination·sampling으로 ingest와 분리한다. |

---

## 18. 성능·규모·측정 계약

### 18.1 규모 가정

- Project당 device 권장 100대, configurable hard limit 500대
- 동시 client session 16, scenario run 4, active listener/mock 8
- UI sample 상한 200 row/s; 저장량과 별개
- 기본 retention 30일 또는 10 GB는 기능 기본값일 뿐 benchmark 저장량을 보장하지 않음

### 18.2 `U7-155H-32G-LAB` Engineering baseline

아래 값은 사용자의 Core Ultra 7 155H/RAM 32 GB Windows 11 PC에서 기능 검증과 UI를 함께 사용하는 보수적 목표다. 장비·NIC 최대 성능이나 상용 collector SLA가 아니다. AC-PERF가 실제 build에서 통과하기 전에는 “지원 성능”으로 표시하지 않는다.

| Profile | Sustained 시작점 | Burst 시작점 | 고정해야 할 입력 |
|---|---:|---:|---|
| FLOW-DATAGRAM | 2,000 datagram/s, 30분 | 5,000/s, 10초 | 평균 20 records/datagram, v5/v9/IPFIX mix, 20 templates/exporter |
| FLOW-RECORD | 40,000 record/s, 30분 | 100,000/s, 10초 | 평균 96 B normalized row 전 입력, variable IE 20%, options 5% |
| SYSLOG-UDP | 10,000 msg/s, 30분 | 25,000/s, 10초 | 평균 256 B, RFC 3164/5424 50:50 |
| SYSLOG-TCP | 5,000 msg/s, 30분 | 10,000/s, 10초 | 평균 256 B, octet/non-transparent 50:50, 4 connections |
| SYSLOG-TLS | 2,000 msg/s, 30분 | 5,000/s, 10초 | 평균 256 B, 4 connections, 고정 TLS profile |
| SNMP-v3 | 300 req/res/s, 10분 | 600/s, 10초 | 요청당 OID 10개, SHA-2/AES |
| NETCONF-RATE | 50 RPC/s, 10분 | 100 RPC/s, 10초 | read RPC, XML 평균 16 KiB |
| NETCONF-CONCURRENCY | 16 session, 10분 | 32 session, 10초 | session당 1 RPC/s |
| NETCONF-DURATION | 8 session, 2시간 | 해당 없음 | reconnect, notification, memory/handle slope |
| AAA-RATE | RADIUS 200 txn/s, TACACS+ 50 txn/s, 각 10분 | 각 2배, 10초 | policy/challenge/duplicate mix |
| AAA-CONCURRENCY | RADIUS 32 logical request, TACACS+ 16 session, 10분 | 각 2배, 10초 | state mix |
| AAA-DURATION | 위 sustained의 25%, 2시간 | 해당 없음 | accounting/duplicate/failover와 state leak |
| FTP | 300 Mbit/s, 10분 | 2 streams | 1 GiB file, passive binary mode, hash 포함 |
| TFTP-RATE | blksize 1468, 20 Mbit/s, 10분 | 40 Mbit/s, 10초 | 100 MiB file, loss 0% |
| TFTP-CONCURRENCY | 8 transfer, 10분 | 16 transfer, 10초 | RRQ/WRQ 50:50 |
| TFTP-DURATION | 4 transfer, 2시간 | 해당 없음 | retry와 handle slope |
| MIXED-SOAK | Syslog UDP 5,000 msg/s + Flow 1,000 datagram/s·20,000 record/s, 2시간 | 각 sustained의 2배, 10초 | UI live sampling 200 row/s, raw packet capture off |

FLOW-DATAGRAM과 FLOW-RECORD는 별도 시험을 모두 수행한다. NETCONF, AAA, TFTP의 RATE/CONCURRENCY/DURATION도 각 행이 독립 판정 단위다. 같은 PC generator 결과는 애플리케이션 처리 능력 검증이며 실제 네트워크 선속·DUT export 한계로 해석하지 않는다.

### 18.3 측정 조건

각 benchmark manifest는 다음을 고정한다.

- Windows build/power plan/CPU/RAM/NVMe/NIC driver/MTU/offload
- 같은 PC의 독립 generator process와 collector process topology; 외부 generator를 썼다면 양쪽 telemetry
- packet/message/record bytes와 distribution
- records/datagram, field/template cardinality, TLS/crypto
- raw/capture/index/UI 상태, warm/cold cache
- 시작/종료 monotonic point와 §8.4 counter envelope/evidence profile
- `generator_implementation_id`, `generator_binary_hash`, `generator_source_hash`, `shared_code_inventory`, `generator_provenance`
- ETW/Pktmon/driver의 provider/version, 필요한 privilege, 배포물 포함 여부, 또는 제품 밖 external measurement 경계
- 예상 산출량 2배 이상의 free disk와 retention disabled

Generator는 collector codec을 재사용하지 않는다. 공통 code가 불가피하면 고정 PCAP와 O-02 reference decoder로 generator output을 독립 검증한다. Same-host profile은 이 PC에서의 도구 수용량이고, 외부 generator profile만 NIC를 포함한 입력 수용량을 별도 보고할 수 있다.

### 18.4 판정 시작값

- Sustained: 같은 unit/filter/interval/epoch의 transport 또는 semantic chain 안에서 tool-attributable application drop 0, parser misclassification 0, unexplained loss 0.
- TCP packet↔message/transaction, datagram↔record/row처럼 unit이 다른 stage는 직접 빼거나 등치하지 않는다. 승인된 cardinality transform이 없으면 별 chain으로 판정한다.
- Evidence profile의 required OS/network counter가 없으면 loss를 0으로 쓰지 않고 `unknown`, run은 INCONCLUSIVE다. Optional unknown은 경고이고 not_applicable은 완전성 판정에서 제외한다.
- Sustained 구간은 application drop·parser misclassification·unexplained loss 0을 요구한다. Burst는 수신 socket/queue drop을 모두 계수하고 손실률 0.1% 이하이며 손실을 숨기지 않아야 한다.
- Idle control API p95 200 ms, approved mixed load p95 500 ms, cancel acknowledgement p95 1초를 engineering baseline으로 측정한다.
- Query baseline은 1,000만 bulk row, 고정 query set, result 200개, cold/warm과 concurrent ingest on/off를 각각 보고한다.
- UI responsiveness는 sample rate가 아니라 입력→API ack와 first-page latency로 측정한다.
- Mixed 2시간 soak은 전체 앱 working set 평균 8 GB 이하·peak 12 GB 이하, 전체 CPU 1분 평균 70% 이하, ingest queue 사용률 80% 이하, worker crash/orphan resource 0을 시작 기준으로 한다. 기준 초과는 기능 FAIL이 아니라 해당 성능 profile 미지원으로 기록하되 데이터 손실을 PASS로 만들지 않는다.

---

## 19. Windows 패키징·설치·운영

### 19.1 배포물

- CPython 3.12/PySide6와 runtime dependency를 포함한 PyInstaller one-dir x64 folder와 ZIP
- UI/Engine/CLI, 표준 fixture, 예제 profile, schema와 manifest verifier
- `README_FIRST.md`, 실행 파일 SHA-256, dependency/license 목록
- 사용자 데이터는 프로그램 folder 밖 `%LOCALAPPDATA%/NetVerifyStudio` 또는 사용자가 고른 local workspace에 저장

V1은 코드 서명 인증서, MSI, Windows Service, 별도 Watchdog 설치물을 요구하지 않는다. One-file bundle은 시작 지연·임시 추출·보안 제품 오탐 때문에 기본 배포가 아니다. 조직 배포가 필요해지면 `CAP.WIN.PACKAGE`를 POST-V1로 구현한다.

### 19.2 설치·preflight

1. OS build/architecture, disk type/space와 bundle SHA-256 확인
2. ZIP을 사용자 쓰기 가능한 local folder에 압축 해제
3. workspace local-fixed-disk 검사
4. API token, known-host와 credential vault 초기화
5. `/health`와 loopback Syslog smoke
6. 외부 listener 사용 시 선택 NIC/port와 firewall 상태를 preview하고 필요한 경우에만 사용자가 UAC를 승인

### 19.3 포트 기본값

| 역할 | Lab 기본 | 표준 포트 사용 정책 |
|---|---:|---|
| Syslog UDP/TCP | 5514 | 514 configurable |
| Syslog TLS | 6514 | 동일 |
| SNMP agent/notification | 1161/1162 | 161/162 preflight |
| NetFlow/IPFIX | 2055/4739 | configurable |
| NETCONF client | 830 outbound | configurable |
| FTP server/passive | 2121 / 50000-50100 | 21과 pool preflight |
| TFTP server | 1069 + dynamic TID | 69 preflight |
| NTP responder | 1123 | 123 owner/W32Time preflight |
| TACACS+ | 1049 | 49 configurable |
| RADIUS auth/acct/CoA | 11812/11813/13799 | 1812/1813/3799 configurable |

포트 번호가 권한 상승 필요 여부를 결정하지 않는다. Firewall/Service/ACL 변경만 helper를 사용한다.

### 19.4 Firewall과 제거

- Rule scope는 program+protocol+local IP/port+remote CIDR+profile+run/lease ID다.
- GPO가 local merge를 막으면 시작을 거부하거나 REMOTE_PROBE_UNVERIFIED로 남긴다.
- 앱 소유 tag가 있는 rule만 제거하고 기존 조직 rule을 수정하지 않는다.
- 정상 종료와 강제 종료 후 다음 시작의 cleanup에서 passive/TID port, temp file과 앱 소유 rule 잔여가 0이어야 한다.
- 제거는 프로그램 folder 삭제와 user data/vault 삭제를 별도 안내하며 data는 기본 보존한다.

---

## 20. 테스트 전략

### 20.1 계층

1. Unit: codec/state/matcher/redaction/path/time/counter
2. Golden/property/fuzz: BER/TLV/Flow/XML/Syslog framing/AAA length
3. Loopback integration: client↔mock, IPv4/IPv6, delay/drop/reset
4. Storage: segment commit/crash/orphan/migration/retention/DuckDB read-only
5. Scenario: safety union, retry, timeout, cleanup, INCONCLUSIVE, crash
6. UI: pytest-qt, keyboard, empty/error, DPI/theme/accessibility
7. Interop: 벤더 비종속 표준 fixture와 독립 reference implementation
8. Windows: 사용자 PC, portable offline 실행, firewall/locale/network smoke
9. Performance: 독립 process generator, datagram/record 분리, sustained/burst/2h mixed soak
10. Distribution: portable bundle SHA-256, dependency/license 목록과 clean-folder smoke

### 20.2 Reference server 정책

- Linux VM의 FreeRADIUS/`tac_plus` 등은 선택적 독립 interop oracle로만 사용한다.
- Product runtime, 일반 기능 test와 사용자 설치가 이 VM에 의존하면 실패다.
- 내부 mock 통과와 독립 reference interop 통과를 capability provenance에 구분한다.
- 실제 DUT interop는 제조사와 무관하게 가용한 Lab 장비에서 수행하고 장비 정보는 provenance로만 기록한다.

### 20.3 Fixture

- 모든 fixture는 provenance/license/schema/version/hash와 seed를 가진다.
- 실제 capture는 IP/user/community/secret scrub 검사를 통과해야 저장소에 commit한다.
- Unknown field와 malformed bytes를 제거하지 않는다.
- Standard fixture, 선택 vendor-extension fixture, negative/fuzz, performance fixture를 분리한다.
- 각 executable acceptance case는 `case_id`, 정확히 한 `acceptance_id`, 정확히 한 `capability_id`, non-empty `verifies: [FR-…]`, profile/build/fixture hash와 precondition→stimulus→oracle→evidence→cleanup을 가진다.
- `verifies`의 FR은 그 capability 소유이고 해당 acceptance_id를 참조해야 한다. 모든 `(FR, acceptance_id)` edge는 최소 한 release case가 역참조하며, 다른 capability의 case 통과로 대체할 수 없다.

### 20.4 CI·release gate

- Ruff, type checker, pytest, API/schema contract
- Traceability generator가 capability별 단일 role/target/verdict, matrix FR exact set, acceptance exact union, ID uniqueness/dangling 0, 모든 `(FR, acceptance_id, capability_id)`의 executable `verifies` coverage와 §30 count/distribution을 검증
- Case가 소유하지 않은 FR을 `verifies`에 넣거나 FR edge가 case 없이 남거나 결과 key가 둘 이상의 capability를 합치면 CI fail. Security/wire/safety FR은 happy path뿐 아니라 적어도 한 negative 또는 mutation-sensitive oracle을 요구한다.
- `docs/protocol-baseline.yaml` O-02 schema/hash/owner 승인과 adapter support marker 대조
- Core/scenario/codec line coverage 목표 90%, UI 70%, 전체 80%
- Line coverage 외 framing/auth/retry/rollback/parser bounds의 branch/mutation gate
- Flaky retry로 test를 통과시키지 않음
- Dependency vulnerability/license 목록 검사와 portable bundle hash/clean-folder offline smoke
- Signed MSI/SBOM gate는 해당 POST-V1 capability를 구현한 build에서만 실행
- Protocol별 interop marker는 실제 fixture/DUT provenance가 있어야 통과

---

## 21. Acceptance Criteria

### AC-TRC-001 추적성

**Given** release 원장과 build capability manifest가 있을 때  
**When** CI가 FR/capability/AC를 대조하면  
**Then** 각 capability의 역할·target_release·독립 verdict cardinality가 각각 1이고, matrix FR set과 실제 ownership 및 `acceptance_id union`과 실제 FR union이 양방향으로 정확히 같으며, FR/CAP/AC 중복·dangling과 §30 집계 차이가 0이다. 모든 `(FR, acceptance_id, capability_id)` edge는 동일 tuple의 executable case `verifies`에 최소 한 번 나타나고 반대 방향의 잘못된 edge는 0이다. 모든 V1 MUST capability는 code/test/doc와 연결되고 미통과 capability는 UI에 나타나지 않는다.

같은 AC를 여러 capability가 참조해도 결과 key는 `(acceptance_id, capability_id, action_profile_id, profile_hash, build_id)`이며 한 capability 또는 action profile의 통과가 sibling verdict를 승격하지 않는다. CI fixture는 의도적으로 `verifies`에서 FR 하나를 제거하거나 다른 capability FR을 삽입하거나 action-profile case result key를 병합했을 때 각각 실패해야 한다.

### AC-TRC-002 Protocol baseline

각 adapter에 대해 `docs/protocol-baseline.yaml`에서 규범 RFC, 공개 errata snapshot, version/content hash, 적용 조항, deviation, 독립 oracle image/version/hash와 owner 승인을 검증한다. 필드를 하나 제거하거나 O-02를 undecided로 바꾸면 해당 adapter capability는 unsupported이고 interop/support marker를 만들 수 없다.

### AC-PLT-001 Windows 네이티브

**Given** Linux VM/WSL/container가 없는 사용자 Windows 11 x64 PC와 clean local folder에서  
**When** portable one-dir/ZIP을 hash 확인 후 압축 해제하고 E1 및 V1 smoke를 실행하면  
**Then** 제품 기능이 정상 동작하고 외부 Linux endpoint 요청이 0이다. 선택 interop VM 부재는 제품 runtime 오류가 아니다.

### AC-SYS-001 Project 재현

`CAP.CORE.PROJECT.MODEL` case는 Project와 Device를 create→close→reopen→API round-trip해 UUIDv7, name/owner/timezone/tags, safety/retention/schema version과 device management/resolved-IP/vendor/product/OS/release/CLI-mode/tags/endpoint linkage가 byte-equivalent canonical form으로 유지되는지 검증한다. `CAP.CORE.ENDPOINT.PROFILE` case는 protocol/role/host/port/transport/address family/scope ID/timeout/trust policy/credential reference를 각각 변경하고 다른 endpoint로 값이 새지 않는지 검증한다.

`CAP.CORE.INVENTORY.IMPORT` case는 CSV와 JSON 각각에서 valid create/change, duplicate row, existing-device collision, invalid schema와 중간 transaction fault를 주입한다. Dry-run은 mutation 0 상태로 exact add/change/unchanged/conflict preview를 내고, commit은 preview hash가 같을 때만 원자 적용하며 실패 rollback 뒤 row/link count가 before와 동일해야 한다.

`CAP.SCENARIO.VERSION.SNAPSHOT` case는 save마다 immutable content/hash version을 만들고 이후 source/inventory/effective config 변경이 기존 Run snapshot을 바꾸지 않는지 검증한다. 동일 scenario/version/seed/parameter/inventory snapshot을 두 번 실행하면 action plan과 oracle hash가 같고 실제 timestamp/응답 차이만 별도 evidence로 남는다.

### AC-API-001 Local API contract

`CAP.CORE.LOCAL.API/default` case는 non-loopback bind, missing/expired/wrong-process token, Service client-certificate/ACL mismatch를 각각 주입해 인증 전 resource 정보와 mutation이 0인지 검증한다. Project/inventory/run/session/listener/event fixture에서 list cursor가 중복·누락 없이 max 200을 지키고, WebSocket slow consumer에서도 control/error/assertion은 durable query로 복원 가능하며 bulk sample만 명시적으로 dropped count를 남긴다.

Run approve/reject/cancel, listener/session lifecycle과 inventory import dry-run/commit을 같은 `Idempotency-Key`로 재전송하면 동일 response/resource ID만 반환해야 한다. `expected_state_version`/`If-Match`, approval binding hash 또는 preview hash를 하나씩 stale하게 만들면 mutation 0, `409 INVALID_STATE_TRANSITION|VERSION_CONFLICT`, request-id가 연결된 audit row를 요구한다. DB error와 API error의 category/code/safe message/retryability/redacted context/suggestions/cause chain은 lossless하고 secret canary/traceback은 0건이다.

### AC-API-002 CLI parity

`CAP.CORE.COMMAND.CLI/default` case는 문서화된 각 command를 Local API spy로 실행해 direct DB/vault/DUT/listener socket open이 0이고 request/idempotency key, body와 exit code가 API 계약과 일치하는지 검증한다. API가 각 terminal verdict, approval waiting, usage/config와 transport error를 반환할 때 exit code `0..6` mapping을 확인하고 pause/resume, 일반 결과 비교와 bundle 외 export command가 0개인지 단언한다.

### AC-SAF-001 Safety 집합

다음 parameter matrix를 각 행 독립 case로 실행한다.

| Class | 대표 action | 제거해 볼 필수 gate |
|---|---|---|
| READ_ONLY | SSH show/SNMP GET | target·credential·trust |
| TEST_TRAFFIC | Syslog/Flow generator | destination allowlist·rate/count·lease |
| EXTERNAL_LISTENER | Syslog/AAA listener | exact local IP/port·remote CIDR·firewall scope·lease |
| LEGACY_PROTOCOL | Telnet/TFTP/RADIUS UDP | signed opt-in·warning·secret policy·lab target |
| CONFIGURATION_CHANGE | Candidate confirmed-commit | target/approval·exact schema/fixture·before snapshot·confirmed timer·confirm/cancel·DUT timeout rollback |
| CONFIGURATION_CHANGE | Candidate regular-commit(POST-V1) | target/approval·exact schema/fixture·OOB·before snapshot·verified exact rollback·§7.5 independent Watchdog `ARMED` receipt |
| CONFIGURATION_CHANGE | Writable-running(POST-V1) | target/approval·exact schema/fixture·OOB·before snapshot·verified exact rollback·§7.5 independent Watchdog `ARMED` receipt |
| CONFIGURATION_CHANGE | SNMP SET | target/approval·OID/type/value allowlist·before/after readback·no-auto-retry·approved recovery plan |
| FILE_MUTATION | FTP/TFTP write/delete | canonical target·before/hash/size·overwrite/cleanup |
| AAA_DECISION | mock AAA policy | client identity·policy diff·fail mode intent·expiry |
| HOST_ADMIN | firewall/Service/ACL | one-shot helper·durable compensation journal·UAC approval |

각 case에서 **그 행의 선택 경로**에 필요한 precondition 또는 hash-bound approval 하나를 제거하면 최초 wire 송신이나 host mutation 전에 실패해야 한다. Confirmed-commit에 외부 Watchdog를 보편 요구하거나 regular-commit/writable-running에서 이를 생략하는 구현은 실패다. 대표 합성 case `EXTERNAL_LISTENER + LEGACY_PROTOCOL + AAA_DECISION + HOST_ADMIN`과 `EXTERNAL_LISTENER + CONFIGURATION_CHANGE + FILE_MUTATION`에서도 합집합의 class 하나나 선택 경로 gate 하나를 제거하면 동일하게 선행 차단하고 부분 실행하지 않는다.

### AC-WIN-001 Windows preflight/readiness

W32Time UDP/123, IPv6 wildcard, excluded port, Public profile/GPO, 다른 PID owner를 각각 구성한다. 도구는 owner/policy를 식별하고 기존 service/rule을 바꾸지 않으며 `LOCAL_BOUND/FIREWALL_SCOPED/REMOTE_PROBE_*`를 분리한다.

### AC-EVD-001 Evidence 완전성

Capability별 독립 case를 사용한다.

- `CAP.EVIDENCE.RUN.RECORD`: run/test-case ID, scenario version/hash/seed, parameter hash, inventory snapshot, actor와 §12.5의 Run/Step state·reason·state_version을 manifest/API/bundle에서 대조한다.
- `CAP.EVIDENCE.RUNTIME.CLOCK`: Engine instance/boot, worker generation, wall source/offset, monotonic epoch와 start/end tick을 저장하고 서로 다른 epoch를 직접 비교하는 변형을 거부한다.
- `CAP.EVIDENCE.COUNTER.PROFILE`: counter마다 host/window ID+sequence/실제 provider/version/nullable interface+reason/direction/unit/filter/interval/host-local epoch envelope와 stage requirement가 있고 transport/semantic chain이 분리되는지 검증한다. JSON↔SQLite round-trip은 lossless해야 한다. `known`은 numeric value와 null reason, `unknown|not_applicable`은 null value와 non-empty reason만 허용하며 0/sentinel 치환은 실패다.
- `CAP.EVIDENCE.ENVIRONMENT.SNAPSHOT`: app/Engine/worker/Watchdog 적용 build·SBOM·policy, Windows/NIC/route/firewall/GPO와 DUT/version/feature/before-after/OOB/rollback 필드를 하나씩 제거하는 mutation에서 completeness가 실패한다.
- `CAP.EVIDENCE.ARTIFACT.INDEX`: plaintext/ciphertext fixture마다 media/schema/hash/size/provenance/segment-row linkage/redaction state를 실제 byte와 대조하고 orphan/dangling linkage를 거부한다.
- `CAP.EVIDENCE.EXPORT.BUNDLE`: run-scoped ZIP의 manifest/verdict/redacted event/transcript/non-secret raw와 artifact별 `included/excluded/redacted/encrypted`+reason을 독립 verifier로 검사한다. 누락 file, 변조 hash, secret 원문 포함 또는 encrypted artifact key-reference 단절은 실패다.
- `CAP.SCENARIO.EVENT.MATCHER`: source/window/collector-health/count/sequence/within을 직교 fixture로 실행한다. 경계 timestamp, out-of-order, 중복, wrong source와 unhealthy collector를 넣어 false match 0을 요구하고 필수 collector health unknown은 INCONCLUSIVE다.
- `CAP.EVIDENCE.COMPLETENESS.VERDICT`: required stage counter, clock identity, raw linkage, segment hash 중 하나를 unknown/누락으로 만들면 기대 event가 있어도 PASS가 아닌 INCONCLUSIVE이고, optional unknown은 reason을 가진 경고, not_applicable은 분모에서 제외된다.

TCP packet↔message를 직접 등치하거나 generator 없는 client stage를 unknown/0으로 만들면 해당 case는 실패한다.

### AC-DAT-001 Hybrid storage

`CAP.STORE.INGEST.SEGMENT` case는 Syslog/Flow를 ingest하면서 SQLite metadata, Parquet rows, segment hash/count와 DuckDB read-only query 결과가 일치함을 검증한다. M1 migration은 schema-versioned canonical row serialization의 semantic digest, primary-key set, row count가 모두 동일해야 한다. Commit 각 단계에서 process를 kill해도 recovery 후 duplicate/lost committed row가 0이고 불완전 data는 quarantine/INCONCLUSIVE다.

`CAP.STORE.RETENTION.SWEEP` case는 age/size policy, legal hold와 open-run 보호를 교차해 대상 밖 artifact를 삭제하지 않는지 검증한다. §9.4의 recoverable `candidate mark → query lease drain → SQLite tombstone commit → Parquet/artifact delete → audit commit`을 각 경계에서 kill하고 재시작해 idempotent resume, reference 보호와 orphan 0을 단언한다. `CAP.STORE.ARTIFACT.SECRET` case는 secret 원본의 encrypted-at-rest와 redacted query projection을 독립 확인한다. `CAP.STORE.PORTABILITY.IMPORTEXPORT` case는 schema-compatible workspace package를 다른 clean workspace로 dry-run/import해 artifact hash와 ID를 유지하고, incompatible schema·변조 hash·duplicate ID 각각을 mutation 전에 거부하는지 검증한다.

### AC-DAT-002 Workspace locality

Local fixed disk workspace는 열리고 UNC, mapped drive, remote filesystem, OneDrive/동기화 placeholder와 redirected Documents는 생성/열기가 거부된다. 닫힌 backup ZIP만 network share로 복사된다.

### AC-CLI-001 SSH 세션

`CAP.CLI.SSH.SESSION` case는 최소 두 독립 SSH server fixture와 사용자 정의 CLI profile에서 shell/exec, prompt/paging/banner/encoding을 처리하고 raw/normalized transcript를 저장하며 secret 입력은 0건인지 검증한다. `CAP.CLI.SSH.JUMP` case는 승인된 정확히 한 단계 jump host를 통해 target host identity를 별도로 검증하고 direct fallback·두 단계 chaining을 거부하며 jump/target transcript provenance를 분리한다. 두 capability 결과 key는 독립이다.

### AC-CLI-002 SSH trust

Host key 교체, untrusted CA와 약한 KEX만 제시한 server에서 credential 전송 전에 identity/algorithm 오류를 구분해 hard fail한다.

### AC-CLI-003 Telnet stream

분할 IAC, escaped 0xFF, CR-LF/CR-NUL, echo/banner/encoding fixture를 정확히 복원하고 legacy policy가 없으면 연결을 차단한다.

### AC-CLI-004 Scripted mock

POST-V1 mock 구현 시 banner/auth/prompt/delay/close fixture와 process isolation을 통과하기 전 UI에 노출하지 않는다.

### AC-SYSLOG-001 UDP

3164/5424, NILVALUE, invalid UTF-8/BOM/control/truncation을 ingest해 정상 필드와 raw issue를 보존하고 이후 정상 message를 계속 처리한다.

### AC-SYSLOG-002 TCP framing

Prefix/body 임의 분할, 한 read 다중 frame, embedded LF, oversized length와 모호 auto fixture에서 frame 수/bytes가 정확하고 오류 connection만 격리한다.

### AC-SYSLOG-003 TLS

Expected identity, client cert, EKU, expired/untrusted/mismatch와 algorithm policy를 시험해 invalid peer를 모두 hard fail하고 negotiated profile hash를 저장한다.

### AC-SYSLOG-004 Generator/replay

같은 seed로 ledger/semantic message가 재현된다. Exact-wire는 권한 있는 암호화 원본만 허용되고 redacted semantic replay는 exact로 표시되지 않는다.

### AC-SNMP-001 Manager/SET

v1/v2c/v3 GET/WALK/BULK와 report/engine-time/auth negative를 구분한다. 독립 wire fixture는 auth OID `1.3.6.1.6.3.10.1.1.5`, privacy OID `1.3.6.1.6.3.10.1.2.4`, SHA-256으로 localize한 auth/privacy `Kul` 각 32 octet, `msgAuthenticationParameters` 24 octet, privacy `Kul` 첫 16 octet의 AES-128 key 사용과 `msgPrivacyParameters` 8 octet을 각각 단언한다. Reversible test OID의 SET은 allowlist/before/after/rollback이 있고 timeout에도 auto-retry하지 않는다.

### AC-SNMP-002 Notification receiver

v1 Trap, v2c/v3 Trap/Inform을 parse하고 Trap 무응답 의미, Inform response 송신과 duplicate/engine state를 정확히 기록한다.

### AC-SNMP-003 v1/v2c mock

`CAP.SNMP.AGENT.V1V2` case는 scalar/table GETNEXT/BULK/SET, access/error/delay/drop/wrap과 restart state가 fixture대로 동작하는지 검증한다. `CAP.SNMP.AGENT.MIB_IMPORT` case는 승인된 exact MIB revision/hash를 import해 symbol/type/index를 적용하고, module/revision/symbol conflict를 묵시적으로 덮어쓰지 않으며 source/license/provenance를 표시하는지 별도 결과 key로 검증한다.

### AC-SNMP-004 Inform 시간 의미

Receiver는 `received_at→response_sent_at` 처리지연만 기록하고 RTT 필드를 만들지 않는다. Originator는 request-id로 Response-PDU를 상관해 acknowledgement/RTT/timeout을 기록한다.

### AC-SNMP-005 TCP optional

독립 target/interop가 없으면 capability가 unsupported로 유지된다.

### AC-SNMP-006 v3 mock

Persistent engineID/boots/time, localization, USM/VACM, timeliness/restart/replay negative가 모두 통과해야 experimental에서 implemented로 승격한다.

### AC-FLOW-001 V5/V9

V5 고정 record와 V9 template/options/sequence를 독립 oracle로 decode하고 unknown field/raw를 보존한다. V5 datagram당 record 수를 1/7/30으로 바꿔 `flow_sequence`가 packet 수가 아니라 이전 누적 flow-record 수만큼 진행하고 wrap/reset을 구분하는지 단언한다.

### AC-FLOW-002 IPFIX

Variable-length/reduced-size/PEN/options, data-before-template와 eviction을 정확히 처리하고 order violation을 늦은 template로 정상화하지 않는다. Template 없는 variable-length/padding Data Set fixture에서 record boundary/count를 추측하지 않고 byte·message·Data Set·TTL bound로만 quarantine하며, template 해석 뒤에만 decoded-record count를 생성해야 한다.

### AC-FLOW-003 Cache 격리

두 exporter, 두 domain, 동일 template ID, V9+IPFIX, data/options kind, refresh/expiry/redefinition/reboot/sequence wrap을 교차해 schema 오염과 false gap이 0이다. 같은 ID의 template↔options cross-kind collision과 same-kind differing definition에서 decoder 두 개가 공존하면 실패다. V9와 IPFIX/UDP는 새 definition generation으로 이전 것을 대체하고, reliable IPFIX는 유효 withdrawal 없는 differing redefinition을 ambiguous/malformed로 격리한다. Template-only message와 message당 Data Record 수를 변화시킨 fixture에서 V9 sequence는 export packet마다, IPFIX sequence는 선행 Data Record 수만큼 진행함을 독립 ledger로 단언한다. Template 없는 variable-length/padding은 record boundary를 추측하지 않는다. V9 withdrawal fixture는 생성·해석하지 않고 IPFIX withdrawal은 O-02 승인 transport에서만 적용하며 IPFIX/UDP는 refresh/expiry로만 만료한다.

### AC-FLOW-004 Generator ledger

`CAP.FLOW.GENERATOR` case는 datagram/record count가 unit이 분리된 ledger와 collector chain에서 각각 일치하고 같은 seed로 template generation/redefinition/reorder가 재현되는지 검증한다. V9 withdrawal은 생성하지 않으며 IPFIX withdrawal은 O-02 승인 transport에서만, IPFIX/UDP는 refresh/expiry로 생성한다. `CAP.FLOW.GENERATOR.PCAP_REPLAY` case는 PCAPNG를 offline ingest해 interface/timestamp/raw packet hash를 보존하고 normalized record를 독립 reference decoder 결과와 비교하며 malformed block·unsupported link type을 전송 없이 실패시키는지 별도 결과 key로 검증한다.

### AC-FLOW-005 Vendor-private aggregation

Format별 신규 FR/fixture/interop가 없으면 capability가 unsupported이고 vendor-private aggregation 지원 문구가 UI/문서에 없다.

### AC-NCF-001 Write safety

V1 case는 candidate confirmed-commit만 대상으로 exact schema/fixture, Lab opt-in, approval, confirmed timer/confirm/cancel/DUT timeout rollback을 검증한다. Candidate regular-commit과 writable-running은 capability manifest, API와 UI에서 완전히 없어야 한다.

### AC-NCF-002 Datastore별 write

V1은 candidate/validate/confirmed-commit의 성공·실패·cancel에서 최종 `unlock(candidate)`을 실행하고, Engine 종료 후 DUT timer rollback과 before-state 복구를 확인한다. POST-V1의 `candidate.regular`과 `running.watchdog` AC는 해당 capability를 별도 승인해 착수할 때 §7.5의 kill/reboot/partition/deadline/rollback case와 함께 활성화한다.

### AC-NCF-003 Read/framing/notification

양측 hello는 base:1.1 광고 여부와 무관하게 `]]>]]>`로 끝나고, 두 hello 뒤 첫 RPC/reply부터만 chunked framing으로 전환한다. Base 1.0 delimiter와 base 1.1 chunk 분할·병합, pipelined message-id를 정확히 상관하고 incomplete XML을 publish하지 않으며 RFC 5277 stream/filter/replay capability를 기록한다.

### AC-NCF-004 Mock server

Schema tree/datastore/lock/rpc-error/notification state가 fixture대로 재현되고 운영 server로 노출되지 않는다.

### AC-FILE-001 FTP 정상 전송

Active/passive list/upload/download/resume에서 local/re-download hash와 byte count가 일치하고 remote hash 근거가 없는 경우 일치라고 표시하지 않는다.

### AC-FILE-002 파일 경계

`CAP.FILE.FTP.CLIENT` case는 product client가 control local/client 주소를 PORT/EPRT에 광고하고 독립 server fixture가 control remote/client 주소와 대조하는지 검증한다. Passive-address mismatch, partial upload와 NAT profile 유무를 교차해 final hash 일치와 client temp/rule 잔여 0을 단언한다.

`CAP.FILE.FTP.SERVER` case는 독립 FTP client로 auth/control invalid sequence, PASV/EPSV, PORT/EPRT anti-bounce, ASCII/image, LIST/NLST, RETR/STOR/REST, RNFR/RNTO와 DELE를 실행한다. 제3자 active address, passive-pool exhaustion, disconnect/kill, quota, junction/ADS/UNC/path escape를 주입해 unauthorized path 0, reply/byte/hash/offset ledger 일치, atomic final file과 temp/data socket/firewall lease 잔여 0을 검증한다. NAT rewrite는 서명된 NAT profile에서만 허용하며 client와 server capability verdict는 별도 결과 key다.

### AC-FILE-003 FTPS

Explicit TLS identity/cert/PROT policy를 통과한 profile만 노출하고 implicit FTPS는 unsupported로 표시한다.

### AC-FILE-004 TFTP client

독립 TFTP server fixture에 대해 client RRQ/WRQ, OACK/fallback, server/local TID, duplicate/loss/wrap/final-zero-block, timeout/error와 local stream hash를 검증한다. RRQ의 temp-write→size/hash→same-volume atomic rename과 kill/cancel/timeout 시 final 미노출/temp 0을 단언한다. WRQ remote hash는 독립 readback 또는 재다운로드가 없으면 `unverified`여야 한다. RATE/CONCURRENCY/DURATION profile을 각각 실행하고 client capability verdict만 기록한다.

### AC-FILE-005 TFTP server

독립 TFTP client fixture에 대해 server RRQ/WRQ, per-request TID, unknown-TID error, OACK/limit, duplicate/loss/wrap/final-zero-block, path/quota와 final hash를 검증한다. WRQ는 같은 volume의 temp→size/hash→atomic rename이고 각 write/rename 경계의 kill/cancel/disconnect에서 partial final 0, dynamic TID/firewall/temp 잔여 0이어야 한다. RATE/CONCURRENCY/DURATION profile을 각각 실행하며 server capability verdict만 기록한다.

### AC-NTP-001 Virtual time

고정 four-timestamp unit oracle가 정확하고 +500 ms loopback은 `abs(measured-500ms) ≤ max(20ms, calibrated_p99_jitter)`다. +1일/stratum16/KoD 후 host clock/W32Time diff는 0이다.

### AC-TAC-001 TACACS+ state

ASCII/PAP multi-round, command authz와 accounting에서 authn 성공이 authz를 우회하지 않으며 decision/session/sequence가 일치한다.

### AC-TAC-002 TACACS+ generator

지원 type만 생성하고 unsupported type은 명시 오류다. Seed/session-rate ledger가 재현된다.

### AC-RAD-001 RADIUS 기능

기본 generator Access-Request가 유효한 Message-Authenticator를 포함한 상태에서 Access/Challenge State/accounting/VSA와 policy를 처리하고 logical request당 decision/accounting 반영이 1회다.

### AC-RAD-002 Authenticator 의미

Access-Request nonce는 `UNVERIFIABLE_BY_DESIGN`이지만 strict profile의 Message-Authenticator는 필수로 `VALID`여야 한다. Server에 valid-first, valid-reordered, missing, invalid request를 주입하면 두 valid case만 위치와 무관하게 수용하고 missing/invalid는 policy·decision·accounting 호출과 response가 0인 silent discard여야 한다. 누락 예외는 서명된 legacy negative policy의 CIDR/expiry 안에서만 생성·수신되며 invalid에는 적용되지 않는다. Server는 Accounting-Request Request Authenticator와 자신이 생성하는 response authenticator를, generator는 수신 Response Authenticator를 packet code별로 정확히 처리한다.

O-02가 pin한 `draft-ietf-radext-deprecating-radius-10` fixture에서 product server가 Access-Accept/Reject/Challenge/Protocol-Error 각각의 첫 attribute로 유효한 Message-Authenticator를 생성하는지 독립 NAS decoder로 확인한다. Product generator에는 valid-first, valid-reordered, missing, forged Response Authenticator, invalid Message-Authenticator를 주입한다. Valid-reordered만 정상 수용하고 missing/forged/invalid는 조용히 폐기하며 같은 logical pending request의 identifier, attempt와 절대 retransmission deadline 값이 byte-for-byte 같아야 한다. Server와 generator는 capability/action-profile별 독립 결과 key를 가진다.

### AC-RAD-003 CoA

Originator가 CoA/Disconnect-Request를 송신하고 ACK/NAK를 identifier/authenticator로 상관한다. 잘못된 authenticator/replay/duplicate/timeout을 구분하며 구현 전 capability는 UI에 숨긴다. Receiver 동작이나 listener가 나타나면 실패다.

### AC-AAA-002 Stateful AAA

TACACS+ 동시 multi-round/single-connect와 RADIUS duplicate/Challenge/failover/accounting retry를 각각 실행해 policy invocation과 ledger가 논리 요청당 정확히 한 번이다.

### AC-NMS-001 V1 범위

`CAP.NMS.INVENTORY` case는 device/endpoint/profile/capability snapshot을 field/search/filter/pagination으로 조회하고 source snapshot hash를 보존한다. Bulk selection에서는 backend manifest가 구현한 안전 action만 보이며 unsupported action ID를 주입하면 요청 전 숨겨진다.

`CAP.NMS.ALARM` case는 Syslog/Trap/NETCONF notification fixture를 device/time/source/raw event로 정규화하고 dedup key/window 안 반복은 count/first/last와 모든 raw linkage를 보존한다. Window 밖/다른 device/source는 합치지 않으며 active/cleared/severity/stale 전이를 단조 state_version으로 저장한다.

`CAP.NMS.TIMELINE` case는 장비 상태, alarm, collector health와 run action을 같은 Engine monotonic epoch 안에서 receive monotonic order로 연결하고 source wall-clock 역행에도 순서를 뒤집지 않는다. Engine restart 또는 다른 host의 event에는 monotonic cross-epoch 비교를 금지하고 UTC receive time, clock uncertainty와 stable sequence를 표시하며 불확실한 order를 확정으로 표현하지 않는다. 각 항목은 raw event/run으로 drill-down된다. 세 capability 결과는 독립이고 Topology와 assign UI/API element는 0개다.

### AC-NMS-002 Status source

KPI source를 바꾸면 새 series/audit가 생성되고 동등성 mapping 없는 fallback이 발생하지 않는다. Lease 종료 후 poll이 중지되고 stale이 표시된다.

### AC-NMS-003 POST-V1 숨김

Topology capability가 unsupported인 build에서 navigation/tab/API action이 노출되지 않는다.

### AC-ISO-001 Worker 격리

Flow/XML/BER/AAA worker에 malformed flood와 강제 종료를 가해도 다른 listener와 control API가 mixed-load p95 안에 생존한다. Engine root Job에 storage/protocol/CPU worker와 descendant가 모두 속하고 no-breakaway/CPU/job-memory/active-process/KILL_ON_JOB_CLOSE가 적용된다. Handle threshold 초과 시 해당 Job이 종료되며 restart/drop/incomplete event가 증적화되고 종료 불가 thread나 descendant가 남지 않는다.

`CAP.WORKER.PRIVILEGE.BOUNDARY` case는 per-worker AppContainer 또는 deny-only restricted token의 SID/privilege/integrity/capability와 inherited handle allowlist를 검사한다. Local API token pipe, vault/DPAPI key, workspace DB/artifact root, 다른 worker object와 elevated-helper endpoint의 DACL open 및 allowlist 밖 network connect를 시도해 모두 거부되는지 검증한다. Crafted serialized value로 Engine의 generic shell/helper operation을 호출하거나 외부 byte 재parse를 유도해도 mutation 0이어야 하며, broker가 전달한 exact socket과 bounded evidence bus만 통과한다.

### AC-SEC-001 Secret 미노출

Canary credential을 사용한 V1 E2E 뒤 Engine/worker의 DB, Parquet projection, log, 기본 bundle, clipboard와 diagnostic/crash bundle에서 평문 canary가 0건이다. Interactive vault만 원문 credential을 보관하고 protocol event/transcript에는 typed redaction을 적용한다.

V1의 `CAP.SECURITY.EVIDENCE.PROTECTION` case는 secret 원본 AES-256-GCM, 암호문 commit 전 durable nonce reservation, AAD, nonce/tag/ciphertext hash, DPAPI CurrentUser-wrapped data key, 권한·목적·만료에 묶인 decrypt/view/export와 변조 거부를 검증한다. 암호화 원본 또는 복호화 평문은 기본 bundle, clipboard, log와 diagnostic에 포함되지 않아야 한다.

### AC-SEC-002 DPAPI/service identity

V1 interactive case는 로그인한 Windows 사용자만 DPAPI CurrentUser vault를 복호화할 수 있고 다른 local user fixture는 실패해야 한다. 전용 service identity/LocalMachine DACL/SMB·SSPI case는 `CAP.SECURITY.VAULT.SERVICE`를 POST-V1로 착수할 때만 활성화한다.

### AC-PERF-001 Stage counter

`U7-155H-32G-LAB`의 독립 generator process로 §18.2 sustained/burst/mixed workload를 실행하고 counter envelope, generator implementation/hash/provenance, CPU/RAM/queue/disk/UI 응답을 검증한다. Host 내부 transport/semantic chain은 같은 unit/filter/interval/epoch에서 설명하고 sustained application drop/misclassification/unexplained loss가 0이어야 한다. TCP packet↔message 등 이종 unit을 직접 등식화하면 실패다. Required counter unavailable이면 INCONCLUSIVE, optional unknown은 경고, not_applicable은 제외다. Generator가 collector codec을 재사용하면 실패한다. 외부 generator case가 추가되면 shared measurement window와 clock uncertainty를 별도 적용한다.

### AC-PERF-002 Datagram/record 분리

FLOW-DATAGRAM과 FLOW-RECORD profile을 별도 실행해 둘 다 판정하며 records/datagram과 byte/template mix가 manifest에 있다. NETCONF/AAA/TFTP는 RATE, CONCURRENCY, DURATION을 각각 독립 실행·판정한다. MIXED-SOAK은 §18.2의 고정 vector로 2시간 실행하며 전체 앱 working set 평균 8 GB·peak 12 GB, CPU 1분 평균 70%, ingest queue 80% 상한과 UI 응답 기준을 함께 판정한다.

### AC-PKG-001 POST-V1 signed package

이 AC는 `CAP.WIN.PACKAGE`를 POST-V1로 착수할 때만 활성화한다. 조직이 선택한 Windows edition/GPO matrix에서 signed MSI install/upgrade/repair/uninstall과 앱 소유 rule/temp 정리를 검증하고 user data는 기본 보존한다. V1 portable release를 이 AC 때문에 차단하지 않는다.

### AC-LIC-001 POST-V1 enterprise SBOM

이 AC는 `CAP.SUPPLY.SBOM`을 POST-V1로 착수할 때만 활성화한다. 실제 signed package에서 추출한 binary/native DLL/runtime/config/data/driver와 승인 SBOM·NOTICE·redistribution 목록이 hash 단위로 일치해야 한다. V1은 portable bundle의 파일 hash와 dependency/license 목록 일치만 `AC-PLT-001`에서 확인한다.

### AC-SCN-001 Scenario semantics

`CAP.SCENARIO.DSL.SAFE` case는 canonical YAML→JSON→canonical YAML round-trip과 필수 `schema_version`을 검증하고 missing/unknown version을 거부한다. Python tag/import, shell, eval, Jinja, unsafe YAML object/anchor payload와 허용 목록 밖 JMESPath function/path를 각각 넣어 code/process/network side effect 0과 schema error를 요구한다.

`CAP.SCENARIO.RUNNER.CORE` case는 setup→sequence/parallel/event.await→assertion→cleanup 순서, deterministic seed와 allowlisted retry/backoff/jitter를 검증한다. 비멱등 action은 명시된 idempotency/compensation 없이 한 번보다 많이 송신되지 않는다.

`CAP.SCENARIO.EXECUTION.BOUNDS` case는 for_each/branch/step/run count·timeout, regex length/time, YAML alias/nesting과 expression cost를 한계값/한계+1로 실행해 초과 입력이 wire 송신 전에 bounded error로 끝나는지 검증한다.

`CAP.SCENARIO.CAPABILITY.GATE` case는 absent/unsupported capability를 schema 정책에 따라 preflight `ABORTED` 또는 실행 전 Step `NOT_APPLICABLE`로 만들고 pass 분모에서 제외한다. Step은 `PENDING→READY|SKIPPED|NOT_APPLICABLE|CANCELLED`, `READY→RUNNING|SKIPPED|NOT_APPLICABLE|CANCELLED`, `RUNNING→PASSED|FAILED|INCONCLUSIVE|ERROR|TIMED_OUT|CANCELLED` 외 transition을 거부한다. `SKIPPED/NOT_APPLICABLE`가 RUNNING을 거치거나 reason 없이 저장되거나 PASS로 합산되면 실패다.

### AC-SCN-002 Cancel/crash

§12.5 Run transition 표의 각 행을 적어도 한 case로 실행한다. Schema/policy/precondition 실패와 approval reject/expiry/context-change는 DUT `FAILED`가 아닌 reason-specific `ABORTED`, tool fault는 `ERROR`, required evidence 부족은 `INCONCLUSIVE`, 정상 DUT oracle mismatch만 `FAILED`여야 한다. `QUEUED`, `PREFLIGHT`, `AWAITING_APPROVAL`, `RUNNING`에서 cancel을 각각 보내 resource 유무에 따른 direct `CANCELLED` 또는 `CANCELLING→CANCELLED|ABORTED`를 검증한다. Terminal transition과 stale state_version은 409/audit이며 상태가 바뀌지 않는다.

Engine을 각 nonterminal state, cleanup 실행 중, storage flush 중에 각각 kill한다. Root Job descendant는 매 case 0개이고 다음 시작의 내부 recovery phase가 durable compensation의 결정/원장 commit을 idempotency key별 exactly-once 처리하고 외부 부작용을 postcondition 기반으로 수렴시킨 뒤 cleanup_status/residual_resources/recovery errors와 함께 terminal `ABORTED_ENGINE_CRASH`를 원자 commit한다. 완성 segment/artifact hash는 유지된다. 비-crash 실행의 mandatory rollback/cleanup 실패·unknown은 `ABORTED`이다. Crash가 원인이면 cleanup 성공 여부와 무관하게 `ABORTED_ENGINE_CRASH`를 유지하고 실패·unknown은 cleanup_status/residual_resources/recovery_errors에 보존한다. `continue_on_error`는 후속 cleanup만 계속한다.

### AC-UI-001 Capability-driven UI

`CAP.UI.SHELL.NAVIGATION`과 `CAP.UI.SAFE.EXPOSURE` case는 지원/미지원 capability fixture를 바꿔 navigation/action을 대조한다. Implemented 기능만 노출되고 NMS는 네 탭만 있으며 topology/assign, 일반 result comparison, JUnit/CSV/PDF/HTML export와 Run pause/resume element는 0개다. V1에는 Candidate regular-commit/writable-running/Watchdog route, action, placeholder가 모두 0개다.

`CAP.UI.VIEWER.STATE` case는 Paused display 전후 collector/storage counter가 계속 증가하고 viewer render cursor만 멈추며 resume 시 bounded catch-up/sampling하는지 검증한다.

`CAP.UI.DATA.TABLE` case는 1,000만-row fixture에서 `QAbstractTableModel/QTableView` delegate, server cursor pagination/max 200, bounded cache와 sampled live updates를 사용하고 cell QWidget 0, GUI-thread DB/filter/export 0, ingest backpressure 변화 0을 측정한다.

`CAP.UI.ACCESSIBILITY.GATE` case는 디자인 가이드의 대표 화면/상태 fixture를 keyboard-only와 NVDA로 실행해 accessible name/role/state, table header/sort, focus order/return과 error summary를 확인한다. 100/125/150/200% DPI, light/dark/high contrast에서 clipping/overlap 0, normal text 4.5:1·large text 3:1·non-text/focus 3:1 이상과 visible focus를 측정한다.

---

## 22. V1.0 완료 기준

V1.0 release는 다음을 모두 만족해야 한다.

1. `target_release=V1.0` 이하의 모든 MUST FR과 연결 AC가 통과한다.
2. Traceability CI에서 capability별 역할·target_release·독립 verdict cardinality가 1이고 matrix FR exact set/acceptance exact union, FR/CAP/AC 중복·누락·dangling, §30 집계 차이가 모두 0이다.
3. Capability UI/API/document 상태가 동일하며 공유 AC도 `(capability_id, action_profile_id)`별 결과 key로 독립 판정되고 미통과 profile 기능은 implemented로 표시되지 않는다.
4. O-02 `docs/protocol-baseline.yaml`의 표준 문서 snapshot과 필요한 독립 reference implementation interop가 통과한다. 특정 벤더 장비 통과를 표준 capability의 필수조건으로 두지 않는다.
5. Common runtime은 Linux VM/WSL/container 없이 offline Windows에서 실행된다.
6. SQLite+Parquet+DuckDB migration gate, crash recovery, retention과 local-fixed-disk gate가 통과한다.
7. Counter envelope와 transport/semantic unit chain이 완전하고 required evidence unknown만 INCONCLUSIVE다. 이종 unit 직접 등식과 evidence 부족 PASS가 0건이다.
8. Secret canary, wildcard 기본 노출, path escape, FTP bounce와 unauthorized host mutation이 0건이다. Secret-bearing artifact의 AES-256-GCM/DPAPI 보호, AAD·nonce·ciphertext 변조 거부와 권한·목적·만료 audit가 통과한다.
9. 여덟 safety class 각각과 대표 합성 case가 parameterized AC를 통과한다. V1에 없는 NETCONF regular-commit/writable-running action, route, placeholder가 모두 0개다.
10. 같은 PC의 독립 generator process로 §18.2 sustained/burst, Flow datagram/record, NETCONF/AAA/TFTP rate·concurrency·duration과 2시간 mixed soak을 통과한다. 실제 수치와 loss/counter를 결과에 남긴다.
11. Engine root Job의 kill-on-close/no-breakaway/CPU/job-memory/active-process/tree limit이 적용되고 RUNNING/CANCELLING/cleanup/flush kill에서 descendant 0, compensation exactly-once와 원자 ABORTED_ENGINE_CRASH commit을 증명한다. Mandatory cleanup 실패 PASS와 Python thread 강제 종료가 0건이다.
12. 사용자 Windows 11 x64 PC와 clean-folder에서 portable one-dir/ZIP의 offline 실행, hash 검증, upgrade 전 데이터 backup, 프로그램 삭제 후 사용자 데이터 보존을 통과한다.
13. Portable bundle의 dependency/license 목록과 실제 포함 파일이 일치한다.
14. NMS V1은 inventory/status/alarm/timeline뿐이고 topology/assign은 UI에 없다.
15. Run 상태에 PAUSED가 없고 viewer pause가 ingest/run을 멈추지 않는다.
16. 사용자 가이드, 운영/복구 가이드, capability matrix, 알려진 제한과 디자인 가이드가 release build와 일치한다.
17. 사용자 UAT에서 각 표준 프로토콜의 정상 1건, 오류 1건, 취소/정리 1건과 통합 증적 조회를 확인한다.

---

## 23. 마일스톤·기간·인력

### 23.1 인력 가정

기준은 사용자 1명과 Codex의 순차 개발이다. Codex는 구현·테스트·문서화를 수행하고 사용자는 실제 장비 연결과 UAT를 확인한다. 동시에 여러 protocol을 벌이지 않고 milestone별 수직 slice를 완성한 뒤 다음 단계로 이동한다.

### 23.2 일정

| Milestone | 기간 제안 | 산출물 | Exit gate |
|---|---:|---|---|
| M0 기준선 | 1주 | Windows/protocol snapshot, 사용자 PC benchmark fixture, workspace/schema 확정 | O-01/02/04/10 결정 |
| M1 E1 골격 | 3주 | repo, API, UI shell, SQLite 임시 store, loopback Syslog | E1 AC; 지원 제품 아님 |
| M2 연결/수집 | 3~4주 | SSH/Telnet, Syslog TCP/TLS/generator, worker supervisor | CLI/Syslog/ISO AC |
| M3 SNMP/Flow/하이브리드 | 5~6주 | Parquet/DuckDB migration, SNMP, v5/v9/IPFIX | DAT/FLOW/SNMP gate; SQLite-only 종료 |
| M4 Scenario/증거 | 3~4주 | full DSL, safety union, manifest/export/timeline | SAF/EVD/SCN AC |
| M5a NETCONF·File·NTP | 4~5주 | NETCONF read/notification과 필수 candidate confirmed-commit write, FTP/TFTP, NTP | NCF/FILE/NTP AC |
| M5b TACACS+ | POC 2주 후 4~6주 | stateful server/generator | TAC/AAA interop AC |
| M5c RADIUS | POC 2주 후 4~6주 | stateful server/generator/optional CoA | RAD/AAA interop AC |
| M6 NMS·Portable 배포 | 3~4주 | four-tab NMS, portable one-dir/ZIP, dependency/license 목록 | NMS/PLT/UI AC |
| M7 Hardening/UAT | 2~3주 | 2h mixed soak, 사용자 PC 회귀, 문서 | V1 DoD/UAT |

사용자 1명+Codex 순차 개발 기준 총 calendar 시작 추정은 약 32~44주다. 먼저 M1~M3을 완성해 실제 생산성을 측정한 뒤 나머지를 재추정한다. 기능별 최소 수직 slice를 별도 실행 가능한 상태로 제공하므로 전체 V1 전에도 Syslog, SSH, SNMP, Flow 순으로 사용할 수 있다.

### 23.3 Milestone 규칙

- 각 milestone은 UI→API→worker→storage→evidence→AC 수직 slice를 완성한다.
- Interop 미통과를 mock 통과로 대체하지 않는다.
- M3 이전 SQLite-only E1은 허용하지만 Flow/성능 구현 완료로 계산하지 않는다.
- M5b/c 중 하나의 성공을 다른 AAA protocol 완료로 계산하지 않는다.
- 결정 gate 기한이 지나면 영향 capability는 unsupported로 남고 Codex가 값을 발명하지 않는다.

---

## 24. 주요 리스크와 대응

| 리스크 | 대응/종료 조건 |
|---|---|
| 벤더별 private 확장 차이 | 표준 기능과 extension pack 분리, unknown numeric/raw 보존 |
| Flow silent corruption | 완전 cache key, V9 refresh/expiry와 transport별 IPFIX withdrawal 분리, 독립 ledger, AC-FLOW-003 |
| SQLite/대량 JSON 병목 | M3 전 Parquet/DuckDB gate, single writer, bounded queue |
| Evidence 없는 false PASS | completeness oracle, INCONCLUSIVE, AC-EVD-001 |
| Parser/flood 전체 중단 | process/Job Object/supervisor, AC-ISO-001 |
| Windows port/GPO 충돌 | preflight/readiness 분리, 기존 service/rule 불변 |
| 과도한 권한 | standard processes+one-shot helper+compensation |
| Credential 평문 노출 | interactive DPAPI vault와 typed redaction; Service vault는 POST-V1 |
| Network/sync workspace 손상 | local fixed disk 강제, closed backup/export만 network 복사 |
| NETCONF write 단절 | V1은 candidate confirmed-commit을 필수 구현하되 Lab opt-in·DUT timeout rollback을 강제하고 regular/running 자동화는 숨김 |
| AAA 중복·state 오류 | 독립 workstream과 logical-request ledger |
| 성능 오판 | 독립 generator, stage counter, datagram/record 별도, unknown→INCONCLUSIVE |
| 라이선스/driver 배포 차단 | portable bundle dependency/license 목록과 선택 driver 분리 |
| 범위 팽창 | capability ID 밖 기능 unsupported, NMS topology/assign 숨김 |

---

## 25. 저장소·디렉터리 구조

```text
netverify-studio/
├─ pyproject.toml
├─ uv.lock
├─ README.md
├─ NETVERIFY_STUDIO_PROJECT_SPEC.md
├─ NETVERIFY_STUDIO_DESIGN_GUIDE.md
├─ docs/
│  ├─ architecture/adr/
│  ├─ requirements/traceability.yaml
│  ├─ protocol-baseline.yaml
│  ├─ threat-model.md
│  └─ protocol-capabilities.md
├─ schemas/
│  ├─ api/
│  ├─ capabilities/
│  ├─ events/
│  ├─ scenarios/
│  ├─ parquet/
│  └─ fixtures/
├─ src/netverify/
│  ├─ app/
│  │  ├─ shell/
│  │  ├─ foundations/
│  │  ├─ components/
│  │  ├─ data_views/
│  │  ├─ features/
│  │  └─ accessibility/
│  ├─ api/
│  ├─ domain/
│  ├─ engine/
│  │  ├─ lifecycle.py
│  │  ├─ supervisor.py
│  │  ├─ resource_broker.py
│  │  └─ evidence_bus.py
│  ├─ workers/
│  │  ├─ host.py
│  │  ├─ job_object.py
│  │  └─ ipc.py
│  ├─ scenario/
│  ├─ protocols/
│  │  ├─ cli/
│  │  ├─ syslog/
│  │  ├─ snmp/
│  │  ├─ flow/
│  │  ├─ netconf/
│  │  ├─ ftp/
│  │  ├─ tftp/
│  │  ├─ ntp/
│  │  ├─ tacacs/
│  │  └─ radius/
│  ├─ extensions/vendors/
│  ├─ nms/
│  ├─ persistence/
│  │  ├─ sqlite/
│  │  ├─ parquet/
│  │  ├─ duckdb_query/
│  │  ├─ artifacts/
│  │  ├─ recovery/
│  │  └─ retention/
│  ├─ security/
│  ├─ platform/windows/
│  │  ├─ preflight.py
│  │  ├─ service_post_v1.py
│  │  ├─ elevated_helper.py
│  │  └─ firewall.py
│  ├─ cli/
│  └─ diagnostics/
├─ tests/
│  ├─ unit/
│  ├─ property/
│  ├─ integration/
│  ├─ storage/
│  ├─ scenario/
│  ├─ ui/
│  ├─ windows/
│  ├─ interop/
│  └─ performance/
├─ tools/
│  ├─ manifest_verify/
│  ├─ fixture_scrubber/
│  ├─ independent_generators/
│  └─ traceability_check/
└─ packaging/
   ├─ pyinstaller/
   ├─ wix/
   ├─ signing/
   └─ sbom/
```

Protocol 폴더는 `models.py`, `codec.py`, 역할별 `client/server/collector/generator.py`, `adapter.py`, `fixtures.py`를 일관되게 사용한다.

---

## 26. 의존성 선택 계약

후보는 PySide6/qasync, AsyncSSH, FastAPI/Pydantic, PyArrow/Parquet, DuckDB, 승인 SNMP/NETCONF/FTP/RADIUS library, pywin32와 PyInstaller다. WiX/MSI는 POST-V1 후보이며 이름만으로 채택하지 않는다.

모든 dependency ADR은 다음을 포함한다.

- 정확한 version/hash/license/redistribution
- Python 3.12/Windows x64/offline POC
- cancellation과 process isolation 전략
- IPv4/IPv6/TLS/algorithm capability
- CVE patch SLA와 owner
- golden/fuzz/interop 결과
- native DLL/driver와 installer 영향

Cryptographic primitive, SSH와 TLS는 승인 library를 사용한다. 자체 구현이 필요한 TACACS+/Flow/TFTP wire codec은 state/serialization 범위와 golden/fuzz AC를 ADR에 고정한다.

---

## 27. Codex 구현 지침과 순서

### 27.1 작업 규칙

1. `AGENTS.md`, spec, design guide, traceability 원장, ADR과 dirty worktree를 먼저 읽는다.
2. 한 PR은 하나의 capability 수직 slice를 완성한다.
3. PR 설명에 FR/capability/AC와 실행한 test를 기재한다.
4. Schema/API/DSL 변경은 version/migration/contract test를 같은 PR에 넣는다.
5. Network/time/UUID/filesystem/counter를 injectable interface로 만든다.
6. Raw bytes, normalized model, evidence index의 경계를 분리한다.
7. Secret type은 공통 redaction/encryption path를 우회하지 않는다.
8. 모든 background task/process는 owner/deadline/cancel/cleanup/health를 가진다.
9. 외부 DUT/reference test는 marker와 provenance 없이는 기본 CI에서 실행하지 않는다.
10. 미결정 release blocker와 O-02 protocol baseline을 기본값으로 발명하지 않고 capability를 unsupported로 유지한다.

### 27.2 구현 순서

1. Repo/CI/traceability/schema/logging/context ID와 `docs/protocol-baseline.yaml` O-02 validator
2. Domain ID/time/error/run/capability model
3. SQLite repository와 BulkObservationStore interface
4. Vault/redaction/audit와 fake adapters
5. Engine/API/bootstrap token/worker supervisor/Job Object
6. PySide shell과 capability-driven navigation
7. E1 loopback Syslog UDP vertical slice
8. SSH/Telnet 표준 transport와 사용자 정의 prompt/command profile
9. Scenario/safety union/event.await/cleanup
10. Parquet writer/DuckDB read-only/migration/recovery
11. SNMP manager/notification/v1-v2 mock
12. Flow v5→v9→IPFIX와 cache generation
13. Full evidence manifest/export/verifier
14. Syslog TCP/TLS/generator
15. NETCONF read→RFC 5277 notification→candidate confirmed-commit write
16. FTP/TFTP와 NTP
17. TACACS+ POC/workstream
18. RADIUS POC/workstream
19. NMS four-tab 기능
20. Service/elevated helper/MSI/SBOM
21. Windows matrix/interop/performance/soak/UAT

### 27.3 금지

- UI thread의 DUT/listener socket, 외부 입력 parser, DB write, 대량 export. 인증된 loopback Engine API/WebSocket의 qasync I/O만 예외
- unbounded queue/cache/parallelism
- thread 강제 종료를 가장한 상태 처리
- wildcard bind 또는 broad firewall의 묵시적 허용
- network/sync workspace의 SQLite WAL
- NETCONF writable-running에서 commit/discard
- Access-Request nonce를 MAC처럼 valid라고 판정
- SNMP Inform receiver processing delay를 RTT라고 표시
- secret log/exception/repr
- arbitrary shell/eval
- AC 미통과 기능의 UI 노출
- 시험 결과에 맞춘 performance 기준 소급 하향

### 27.4 Codex pre-merge gate

Codex는 “구현 완료”를 보고하기 전에 다음 명령성 gate를 모두 통과시킨다.

1. Traceability 원장에서 각 capability의 `role`, `target_release` cardinality와 finite action profile을 검증하고 `(capability_id, action_profile_id)`별 `support_verdict` cardinality가 1인지 확인한 뒤 matrix FR/acceptance union을 원장에서 재생성해 수기 drift를 거부한다.
2. FR/CAP/AC duplicate·dangling, matrix extra/missing, §30 priority/target/count mismatch와 Markdown fence/table/header 이상이 0인지 검사한다.
3. 외부 byte가 Engine in-process parser에 도달하지 않고 root Job의 storage/protocol/CPU descendants, no-breakaway와 kill-on-close test가 통과하는지 확인한다.
4. RUNNING/CANCELLING/cleanup/flush crash case의 exactly-once compensation, residual/error 보존, atomic `ABORTED_ENGINE_CRASH`와 mandatory cleanup failure non-PASS를 확인한다.
5. 여덟 safety class와 대표 합성 case에서 precondition/approval 하나씩 제거한 negative test가 wire/host mutation 전에 차단되는지 확인한다.
6. Counter envelope 필드, evidence profile, same-unit chain, generator implementation provenance와 O-04 measurement boundary를 확인하고 TCP packet↔message 직접 등식을 거부한다.
7. Adapter PR은 승인 O-02 record와 oracle provenance가 없으면 capability를 `unsupported`로 유지한다.

---

## 28. 첫 Epic E1-PROTOTYPE

E1은 지원 제품이 아니라 architecture proof다.

### 28.1 범위

- Repo/CI/traceability
- PySide shell과 child Engine/loopback authenticated API
- Project/run/event/error 최소 domain
- SQLite 임시 BulkObservationStore와 atomic artifact
- Worker supervisor skeleton
- Loopback-only Syslog UDP RFC 3164/5424/malformed
- Bounded queue, generator/socket/parser/durable counter
- 최소 DSL `resource.start→event.await→assert→cleanup`
- Minimal evidence bundle/hash verifier
- Fake vault/redaction/audit

외부 NIC, wildcard, Service, firewall helper, Flow, AAA와 제품 지원 선언은 E1 범위 밖이다.

### 28.2 E1 Acceptance

1. Clean user profile에서 2분 안에 loopback listener를 시작한다.
2. 3164/5424/malformed가 UI/SQLite/artifact에서 동일 event ID로 연결된다.
3. 독립 process generator가 **한 Syslog message를 한 non-fragmented UDP datagram에 정확히 하나씩** 담아 1,000 msg/s를 5분 전송한다. 이 profile에서만 승인된 1:1 cardinality transform으로 transport chain의 datagram 수와 semantic chain의 message/row 수를 연결한다. 각 chain 내부 same-unit counter는 일치하고 app drop은 0이어야 하며 TCP packet↔message 등 다른 직접 등식으로 일반화하지 않는다.
4. Evidence profile의 required counter가 unavailable이면 E1 성능 결과는 INCONCLUSIVE이지 PASS가 아니다. Optional unknown은 경고, 적용되지 않는 generator client stage는 `not_applicable`이다.
5. Port 충돌/disk failure/worker kill에서 구조 오류와 incomplete evidence를 남긴다.
6. Scenario success/timeout/cancel/cleanup이 결정적이다.
7. Bundle hash를 독립 verifier가 검증한다.
8. Canary secret가 DB/log/default export에 0건이다.
9. E1 code는 M3 migration을 위한 BulkObservationStore 경계를 우회하지 않는다.

---

## 29. 결정 Gate

사용자가 질문한 고급 항목은 다음 의미이며 `INTERACTIVE_LAB` V1에는 필요하지 않다.

- **FIPS:** 암호 모듈이 규제기관의 검증 요건을 충족했다는 준수 체계다. 일반 기능 시험 도구는 안전한 라이브러리를 쓰되 FIPS 준수를 주장하지 않는다.
- **코드 서명:** Windows에 실행 파일 게시자를 증명하는 인증서 서명이다. 개인 PC의 portable 실행에는 필수가 아니며 조직 배포/SmartScreen 신뢰가 필요할 때 추가한다.
- **서비스 계정:** 로그아웃 뒤에도 Windows Service를 실행하기 위한 전용 계정이다. V1은 로그인한 사용자 앱이므로 만들지 않는다.
- **독립 Recovery Watchdog:** 설정 변경 중 본 앱/PC가 죽어도 다른 PC가 장비 설정을 되돌리는 안전장치다. V1에서 해당 위험 write 경로를 숨기므로 운영하지 않는다.

| ID | 결정 | Owner/기한 | 미결정 시 처리 |
|---|---|---|---|
| O-01 | 표준 protocol/role 범위와 사용자 정의 장비 profile schema | 사용자, M0 | 본 문서 범위를 기본값으로 사용 |
| O-02 | Protocol별 RFC·공개 errata·독립 fixture/oracle snapshot | Codex+사용자, 각 adapter 전 | 미고정 adapter는 unsupported |
| O-03 | 선택 vendor MIB/YANG/PEN/VSA/private IE pack | 사용자, 필요 시 | 표준 기능만 구현하고 private 값은 raw/numeric 보존 |
| O-04 | `U7-155H-32G-LAB` 성능 profile | 사용자, M3 | §18.2 값을 사용하고 실제 결과를 기록 |
| O-05 | FIPS | POST-V1 필요 시 | V1은 미적용·준수 주장 없음 |
| O-06 | 코드 서명/MSI | POST-V1 조직 배포 시 | V1 portable ZIP |
| O-07 | Windows Service/서비스 계정 | POST-V1 무인 실행 시 | V1 미구현 |
| O-08 | 독립 Recovery Watchdog | POST-V1 위험 NETCONF write 시 | regular-commit/writable-running 숨김 |
| O-10 | Retention/export | 사용자, M4 | 기본 30일 또는 10 GB, 증적 bundle만 export |

O-02와 O-04 외의 고급 결정은 V1 착수를 막지 않는다. POST-V1 항목은 Codex backlog에만 남기고 route, API, placeholder를 미리 만들지 않는다.

---

## 30. 문서 기준선과 변경 관리

이 v0.5 Lab Baseline은 정의 행 자동 집계 기준 **기능 요구사항 257개, capability 95개, acceptance criteria 59개**를 포함한다. FR priority 분포는 MUST 222개, SHOULD 9개, COULD 26개이며, FR target_release 분포는 E1-PROTOTYPE 21개, V0.5-INTERNAL 50개, V1.0 160개, POST-V1 26개다. Capability priority 분포는 MUST 75개, SHOULD 9개, COULD 11개이고 capability target_release 분포는 E1-PROTOTYPE 11개, V0.5-INTERNAL 22개, V1.0 51개, POST-V1 11개다. 이 수치는 문서의 실제 고유 ID와 일치하며 Release tag에서 CI가 다시 검증한다.

변경 절차:

1. 이유와 영향 capability/위험/target release 제시
2. FR/AC/schema/API/data migration 변경
3. 보안·성능·interop 영향 검토
4. Traceability와 디자인 가이드 영향 대조
5. Owner 승인 후 비소급 기준선 생성

성공 정의:

> 검증 엔지니어가 벤더와 무관한 표준 프로토콜 기준으로 CLI·Syslog·SNMP·Flow·NETCONF·파일·시간·AAA 기능을 실행하고, 결과를 하나의 타임라인과 증거 bundle로 재현하며, 미지원 기능·손실·불확실성을 성공으로 오인하지 않는다.
