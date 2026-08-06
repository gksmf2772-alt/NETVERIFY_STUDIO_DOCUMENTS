# ADR 0011: RFC 5277 notification subscriber와 session 수명주기

- 상태: Accepted for local executable evidence; device/oracle interop pending
- 날짜: 2026-07-31
- 결정자: Codex 구현
- 관련 요구사항: `FR-NCF-007`
- 관련 capability: `CAP.NETCONF.NOTIFICATION.RFC5277`

## 배경

기존 `NetconfSession`은 `create-subscription` operation과 bounded notification
queue를 transport 수준에서 수용했지만, 호출자가 안전하고 결정적인 RFC 5277
요청을 만들거나 stream/filter/replay 선택을 증거로 남길 수 없었다. 또한 active
subscription 중 RPC 허용 범위, `replayComplete`와 `notificationComplete` 상태
전이, exact notification 보존을 담당하는 subscriber가 없었다.

RFC 5277 filter는 read filter와 같은 의미를 사용하지만 `create-subscription`
namespace 안에서는 `type` 속성을 NETCONF base namespace로 한정해야 한다. 서버가
subscription `<ok>` reply와 첫 completion marker를 한 SSH read에 합쳐 보낼 수도
있으므로, reply task가 깨어나기 전에 도착한 marker를 잃지 않는 session 상태
처리도 필요하다.

## 결정

1. RFC 5277 V1 기능은 `notifications.py`의
   `NetconfNotificationRequestBuilder`와 `NetconfRfc5277Subscriber`로 제공한다.
   RFC 8639 subscribed notifications는 별 POST-V1 capability로 유지한다.
2. 요청은 parsed peer hello의 exact capability set SHA-256에 결합한다.
   NETCONF base와 `:notification`은 필수이고, XPath와 interleave는 정확한
   capability URI가 있을 때만 기록·사용한다.
3. request builder는 다음을 결정적으로 생성하고 기록한다.
   - notification management `streams` subtree discovery와 exact reply SHA-256
   - 생략 시 default `NETCONF`, 또는 명시적 stream
   - subtree 또는 capability-gated XPath filter
   - timezone-aware RFC 3339 `startTime`과 optional `stopTime`
   - stream, filter kind, replay 여부·시간, request SHA-256, peer capability hash
4. subtree/XPath의 입력 검증과 hard limit은 read request builder의 동일 정책을
   재사용한다. RFC 5277 filter의 `type` 속성은
   `urn:ietf:params:xml:ns:netconf:base:1.0`으로 한정한다. DTD/entity/comment/PI,
   잘못된 UTF-8, XPath namespace와 구조·크기 limit은 wire 전에 거부한다.
5. `startTime`은 현재보다 미래일 수 없고 timezone이 필수다. `stopTime`은
   `startTime`과 함께 사용하며 더 늦어야 한다. 출력은 UTC `Z`로 정규화한다.
6. subscriber는 request payload SHA-256과 live peer capability snapshot을 wire
   직전에 다시 검사하고, `<ok>`만 accepted result로 처리한다. 결과에는 reply
   plaintext 대신 request/reply SHA-256과 stable error tag만 둔다.
7. 한 session에는 pending 또는 active subscription 하나만 허용한다.
   - `:interleave`가 없으면 active 기간에 `close-session`만 허용한다.
   - bounded replay는 `replayComplete` 이후 interleave 광고가 없어도 일반 RPC
     window를 연다.
   - `notificationComplete`는 bounded subscription을 종료한다.
8. subscription reply가 처리되기 전에 같은 SSH read에서 도착한 completion
   marker는 bounded backlog에 순서대로 보존하고, `<ok>` 처리 직후 session 상태에
   적용한다.
9. notification은 exact unframed XML bytes와 SHA-256을 보존한다. eventTime,
   event content cardinality, completion marker 단독성·순서를 검사하며 잘못된
   envelope 또는 marker lifecycle은 session을 fail-closed로 종료한다.
10. discovery inventory가 주어지면 선택 stream 존재 여부와 per-stream replay
    지원을 wire 전에 검사하고 inventory hash를 subscription 결과에 결합한다.
11. local scripted-peer case는 `FR-NCF-007`/`AC-NCF-003` edge에 연결하되 실제
    장비·독립 oracle·O-02 owner 승인으로 해석하지 않는다.

## 결과

- default/explicit stream, subtree/XPath와 replay/stopTime subscription을 기존
  codec/session 위에서 안전하게 실행할 수 있다.
- interleave 유무와 bounded replay completion에 따른 RPC 허용 상태가 명시적이다.
- reply와 marker가 한 read에 병합되어도 상태 전이가 유실되지 않는다.
- exact notification 원문과 hash-only subscription 결과를 함께 보존한다.
- RFC 5277 로컬 executable edge는 1/1이지만 release-ready capability 수는
  0/95를 유지한다.

## 완료되지 않는 범위

- 물리·가상 DUT와 독립 Netopeer2/libnetconf2/ncclient oracle 상호운용
- O-02 owner 승인과 release support 승격
- RFC 8639/8641 configured·dynamic subscription
- notification의 NMS alarm/event normalization과 durable encrypted repository
- UI subscription 편집·상태 표시

## 검증

```powershell
uv run python -m unittest tests.test_netconf_notifications -v
uv run python -m unittest tests.test_netconf_session tests.test_netconf_read_requests tests.test_netconf_write_executor -v
uv run python -m unittest tests.test_traceability -v
uv run python -m tools.traceability check
uvx --from ruff==0.12.7 ruff check .
uvx --from ruff==0.12.7 ruff format --check src tests tools
```
