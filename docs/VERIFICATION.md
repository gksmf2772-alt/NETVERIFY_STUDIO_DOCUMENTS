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

### Spec inventory

```powershell
uv run python tools/check_spec_counts.py
```

### Traceability structure

```powershell
uv run python -m tools.traceability check
```

- FR 257개, capability 95개, AC 59개의 정의와 matrix 양방향 집합을 대조한다.
- 현재 bootstrap 원장은 executable `(FR, AC, capability)` edge 270개가 pending인 상태로 구조 검사를 통과한다.
- release 차단 검사는 `uv run python -m tools.traceability check --release-gate`다. 270개 edge가 모두 실제 case로 연결되기 전에는 실패가 정상이다.

### O-02 protocol baseline

```powershell
uv run python -m tools.protocol_baseline
```

- RFC/errata snapshot metadata, 적용/비적용 조항, capability 소유권, 골든 픽스처 매니페스트 해시, oracle 소스 pin, 승인 gate를 검사한다.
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
  - 자동 테스트 후 `docs/PROJECT_STATE.md`에 기록한다.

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

## 3. UI 검증

- 변경 전 캡처: 해당 없음
- 변경 후 캡처: 해당 없음
- 데스크톱 확인: 해당 없음
- 모바일 확인: 데스크톱 제품
- 콘솔 에러: 해당 없음
- 네트워크 에러: 해당 없음

이번 bootstrap slice는 UI를 변경하지 않는다.

## 4. 회귀 검증

- Run/Step enum에서 임의 상태나 `PAUSED`가 생기지 않았는지 확인
- 여덟 Safety class 집합이 유지되는지 확인
- Spec의 FR/Capability/AC 수와 priority/target 분포 확인
- Traceability 원장의 정의·matrix·action profile 양방향 일치 확인
- 실행 case가 없는 edge를 release-ready로 표시하지 않는지 확인
- O-02 owner/fixture/oracle 미승인 record가 `unsupported`인지 확인
- 골든 fixture 12종이 O-02 역할 10개를 모두 덮고 exact hash와 framing 검사를 통과하는지 확인
- oracle source tag/commit/archive hash가 고정되어도 runtime 상호운용 전에는 pending인지 확인
- RFC/errata cache가 있으면 byte count와 SHA-256 재확인
- NETCONF regular/running path가 V1에서 열리지 않았는지 확인
- redaction repr/serialization에서 canary가 노출되지 않는지 확인

## 5. 검증 실패 시 처리

- 실패 로그를 `docs/PROJECT_STATE.md`에 요약한다.
- 원인이 제품 코드인지 현재 Python 3.10 호환 smoke 환경인지 구분한다.
- 실패 상태에서는 capability 완료를 주장하지 않는다.
- 수정 후 전체 명령을 다시 실행하고 재검증 결과를 기록한다.
