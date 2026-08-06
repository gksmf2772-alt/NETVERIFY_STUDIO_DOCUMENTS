# ADR-0001: V1 NETCONF 쓰기와 증적 암호화 경계

- 상태: Accepted; write 실행 상세는 ADR 0010으로 후속 구체화
- 날짜: 2026-07-30
- 결정자: 사용자, Codex
- 관련 capability:
  - `CAP.NETCONF.WRITE.CANDIDATE`
  - `CAP.SECURITY.EVIDENCE.PROTECTION`
  - `CAP.STORE.ARTIFACT.SECRET`

## 배경

NetVerify Studio는 운영 자동화 제품이 아니라 통신장비 검증 도구다. 읽기만으로는 NETCONF datastore, validation, lock, commit과 rollback 동작을 검증할 수 없으므로 V1에 실제 쓰기 경로가 필요하다.

동시에 NETCONF write 중 Engine 또는 Windows host가 사라지면 관리 경로가 끊길 수 있다. 특히 candidate regular-commit과 writable-running은 같은 PC의 cleanup만으로 안전한 자동 복구를 보장할 수 없다.

증적에는 credential, shared secret, 인증 교환 또는 보안 민감 원본이 포함될 수 있다. 이를 평문으로 저장하거나 기본 bundle에 넣으면 시험 도구 자체가 유출 경로가 된다.

## 결정

### V1 NETCONF 쓰기

`CAP.NETCONF.WRITE.CANDIDATE`를 V1 `MUST` capability로 둔다.

V1에서 지원하는 write action profile은 `candidate.confirmed` 하나다. 다음 조건을 모두 만족해야 최초 NETCONF write RPC를 보낼 수 있다.

1. 대상이 승인된 Lab allowlist에 포함된다.
2. 사용자가 Lab write를 명시적으로 opt-in한다.
3. 장비가 candidate, confirmed-commit과 cancel-commit을 광고한다.
4. 승인된 exact YANG schema 또는 exact XML fixture가 있다.
5. before snapshot이 존재한다.
6. 실행 문맥 hash와 승인 binding hash가 같고 승인이 만료되지 않았다.
7. confirmed timeout은 30~600초다.
8. 실행 결과에 RPC transcript, post-check, timeout rollback과 unlock 결과를 보존한다.

성공 경로는 다음 semantic sequence를 사용한다.

```text
lock(candidate)
→ edit-config(candidate)
→ validate(candidate) [장비 지원 시]
→ confirmed-commit
→ post-check
→ confirm-commit
→ unlock(candidate)
```

오류·취소 경로는 적용 단계에 맞춰 `cancel-commit`, `discard-changes`, `unlock`을 시도하고 결과를 증거화한다.

### V1에서 차단하는 NETCONF 쓰기

다음 자동화는 독립 Recovery Watchdog가 승인·구현되기 전까지 POST-V1이다.

- candidate regular-commit
- writable-running

이 경로는 disabled UI, enum 또는 API placeholder도 만들지 않는다.

### V1 증적 암호화

`CAP.SECURITY.EVIDENCE.PROTECTION`을 V1 `MUST` capability로 둔다.

- `SECRET_BEARING` plaintext는 disk에 쓰지 않는다.
- artifact data는 AES-256-GCM으로 암호화한다.
- 96-bit nonce는 암호문 commit 전에 저장소가 durable reservation한다.
- project/artifact/schema/classification/provenance를 canonical AAD로 인증한다.
- data key는 로그인한 사용자의 Windows DPAPI `CurrentUser`로 보호한다.
- 기본 bundle, log, exception, clipboard와 diagnostic에는 평문 원본을 넣지 않는다.
- decrypt/view와 암호화 blob 연결은 권한·목적·만료·감사에 결합한다.

## 결과

- NETCONF write 시험은 V1에서 실제 제품 기능이 된다.
- candidate/confirmed-commit을 제공하지 않는 장비의 write는 V1에서 지원하지 않는다.
- regular/running 자동화를 추가하려면 독립 Watchdog capability와 별도 acceptance가 필요하다.
- `cryptography`가 V1 런타임 의존성으로 추가된다.
- DPAPI는 Windows 사용자 identity에 결합되므로 workspace 이동만으로 key를 복호화할 수 없다. 향후 portability는 별도의 승인된 key export/import 계약이 필요하다.

## ADR 작성 당시 bootstrap에서 구현하지 않은 것

- NETCONF SSH transport와 XML wire codec
- 실제 lock/edit/commit RPC 송신
- durable nonce 저장소
- vault 파일 형식과 key rotation
- decrypt 권한 UI
- Recovery Watchdog

현재 코드는 위 계약을 강제하는 preflight와 암호 primitive의 첫 기반이며 제품 capability 완료를 주장하지 않는다.

## 후속 구현 상태

ADR 0010에서 exact XML fixture 기반 candidate confirmed-commit 전용 실행기와
성공·실패·cancel cleanup, session 종료 후 timeout rollback 로컬 검증을 구현했다.
물리 DUT, 독립 oracle, 별도 Engine process-kill과 O-02 owner 승인은 여전히
미완료이므로 capability release 완료를 주장하지 않는다.
