# ADR 0005: NETCONF session과 SSH transport 경계

- Status: Accepted implementation foundation; adapter selected by ADR 0006, localhost interop verified by ADR 0007, read builder defined by ADR 0008, O-02 interop pending
- Date: 2026-07-30
- Decision owners: Codex implementation, project owner approval for dependency selection

## Context

FR-NCF-001은 SSH port 830의 `netconf` subsystem과 양측 hello를 요구하고,
FR-NCF-004는 pipelined message-id correlation과 구조화된 rpc-error를 요구한다.
현재 저장소에는 SSH 라이브러리 선택 ADR이나 승인된 제품 의존성이 없다.

Session lifecycle을 특정 SSH 라이브러리에 결합하면 host-key, credential, 취소와
cleanup 정책이 library API에 흩어진다. 반대로 framing codec만으로는 동시 RPC,
timeout, notification과 transport 종료 시 pending request를 안전하게 관리할 수 없다.

## Decision

1. `NetconfSshTransport`는 인증과 host-key 검증을 완료한 byte channel만 제공한다.
2. `NetconfSshContext`는 endpoint, port, subsystem, fingerprint, 인증 상태와
   `credential_ref`만 전달한다. plaintext credential은 session 경계를 통과하지 않는다.
3. V1 session은 port 830과 `netconf` subsystem을 열기 전에 context를 검증한다.
4. `NetconfSession`이 hello 교환, codec feed, bounded pending RPC, message-id
   correlation, notification queue와 channel cleanup을 소유한다.
5. Generic `rpc()`는 `get`, `get-config`, `close-session`, `create-subscription`의
   정확히 한 operation만 허용한다. write RPC는 승인 hash를 소비하는 전용 executor가
   구현되기 전까지 wire 전에 차단한다.
6. rpc-reply는 원문 XML을 보존하면서 error type/tag/severity/app-tag/path/message/info를
   구조화한다.
7. timeout, caller cancellation, unknown/duplicate reply, EOF와 notification queue
   overflow는 ambiguity를 남기지 않도록 전체 session을 fail-closed로 종료한다.
8. 이 ADR의 session 구현은 scripted in-process transport로 검증한다. 구체 adapter
   선택과 보안 정책은 ADR 0006이 후속 결정하며, 실제 socket·장비 interop와 O-02
   support 승격은 별도 acceptance로 남긴다.

## Consequences

- 향후 SSH adapter는 같은 session/RPC 상태 기계를 재사용할 수 있다.
- concurrent RPC reply가 송신 순서와 달라도 message-id로 정확히 상관된다.
- 안전 preflight를 거치지 않은 edit-config/lock/commit RPC는 generic session으로 보낼 수 없다.
- 한 RPC의 결과를 확정할 수 없는 timeout/cancel 이후 같은 channel을 재사용하지 않는다.
- `CAP.NETCONF.CLIENT.READ`는 FR-NCF-001~006의 로컬 executable 근거를
  가지지만, 실제 장비·독립 oracle interop와 O-02 owner 승인이 남아 capability는
  출시 기준 부분 완료다.
- 구체 SSH 라이브러리와 dependency 결정은 사용자 승인 후 ADR 0006에 기록했다.
- 실제 localhost TCP client/server 수직 검증과 그 증거 범위는 ADR 0007에 기록했다.
- capability-aware 읽기 요청 생성과 filter 보안 경계는 ADR 0008에 기록했다.
- RFC 8525 inventory/hash/raw XML 경계는 ADR 0009에 기록했다.

## Verification

```powershell
uv run python -m unittest tests.test_netconf_session -v
uv run python -m unittest tests.test_traceability -v
uv run python -m tools.traceability check
```
