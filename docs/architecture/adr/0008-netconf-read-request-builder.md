# ADR 0008: capability-aware NETCONF 읽기 요청 빌더

- 상태: Accepted for local executable evidence; device/oracle interop pending
- 날짜: 2026-07-30
- 결정자: Codex 구현
- 관련 요구사항: `FR-NCF-003`
- 관련 capability: `CAP.NETCONF.CLIENT.READ`

## 배경

ADR 0005~0007에서 NETCONF codec, RPC correlation, strict AsyncSSH adapter와 실제
localhost TCP 왕복을 구현했다. 하지만 제품 코드가 RFC 6241의 `get`, `get-config`,
`close-session`, subtree/XPath filter를 안전하고 결정적으로 생성하는 경계는 없었다.
테스트가 직접 작성한 XML은 연결 검증에는 충분하지만, datastore와 filter capability
검사 및 XML 의미 보존을 제품 계약으로 제공하지 않는다.

읽기 요청은 write RPC가 아니더라도 잘못된 namespace, 무제한 XML fragment, DTD/entity,
과도한 XPath와 협상되지 않은 capability를 wire에 보낼 수 있다. 특히 outer `<rpc>`가
NETCONF default namespace를 사용하므로 namespace가 없는 subtree element를 그대로
삽입하면 RFC 6241의 unqualified wildcard가 NETCONF namespace element로 바뀐다.

## 결정

1. `NetconfReadRequestBuilder`는 peer hello의 capability 집합에 결합하고
   NETCONF base:1.0 capability가 없는 peer를 거부한다.
2. 호출자가 bounded `message-id`를 명시한다. 빌더가 전역·자동 counter를 소유하지
   않으며 동일 입력은 동일한 UTF-8 XML bytes를 만든다.
3. 빌더는 RFC 6241 `get`, `get-config`, `close-session` RPC만 생성한다.
   `running`은 기본 datastore이고 `candidate`와 `startup`은 각각 정확한 capability
   URI가 광고된 경우에만 허용한다.
4. subtree filter는 self-contained XML fragment로 다룬다. 여러 최상위 element와
   빈 filter를 허용하되 DTD/entity/comment/processing instruction, 비정상 UTF-8,
   최상위 text와 malformed XML을 거부한다.
5. subtree의 element와 attribute namespace를 결정적인 `n1`, `n2`, ... prefix로
   canonicalize한다. namespace가 없는 모든 element에는 `xmlns=""`를 명시해 outer
   NETCONF default namespace에 포획되지 않도록 하고 RFC 6241 wildcard 의미를 보존한다.
6. subtree byte/node/depth/attribute/text, 전체 요청 byte에 hard limit을 적용한다.
7. XPath filter는 peer가
   `urn:ietf:params:netconf:capability:xpath:1.0`을 정확히 광고한 경우에만 빈
   `<filter type="xpath" select="..."/>`로 생성한다. prefix binding은 명시적으로
   받고 정렬하며 expression·binding count·prefix·namespace URI를 제한한다.
8. XPath는 로컬에서 평가하지 않는다. 외부 entity, schema resolver 또는 network
   lookup도 사용하지 않는다.
9. capability, filter 또는 limit 오류는 stable `NetconfReadRequestError.code`로
   `NetconfSession.rpc()` 호출 전에 실패한다. generic session의 기존 write 차단은
   변경하지 않는다.
10. 구현·테스트·fixture hash와 RFC 조항, security limit, network/device/release
    claim은 `tests/cases/netconf-read-request-profile.json`에 고정한다.

## 결과

- 제품 코드가 RFC 6241 읽기 RPC를 caller-controlled message-id로 결정적으로 만든다.
- 협상되지 않은 XPath/candidate/startup 요청은 transport write 전에 차단된다.
- subtree namespace와 wildcard 의미가 XML 문자열 삽입 과정에서 바뀌지 않는다.
- 추가 XML/XPath dependency나 network resolver를 도입하지 않는다.
- 이 근거는 `FR-NCF-003`의 로컬 executable edge를 연결하지만 실제 장비, 독립
  oracle, O-02 owner 승인 또는 전체 NETCONF capability 완료를 의미하지 않는다.

## 완료되지 않는 범위

- 물리·가상 NETCONF 장비의 get/get-config/filter/close-session 상호운용
- Netopeer2/libnetconf2/ncclient 독립 oracle 양방향 상호운용
- RFC 5277 create-subscription 전용 요청 빌더
- 승인 context hash를 소비하는 write executor

YANG Library inventory/hash/raw XML 보존은 ADR 0009에서 완료했다.

## 검증

```powershell
uv run python -m unittest tests.test_netconf_read_requests -v
uv run python -m unittest tests.test_netconf_read_requests tests.test_netconf_session tests.test_netconf_codec tests.test_traceability -v
uv run python -m tools.traceability check
```
