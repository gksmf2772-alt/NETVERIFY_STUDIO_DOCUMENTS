# ADR 0009: RFC 8525 YANG Library inventory와 raw XML 보존

- 상태: Accepted for local executable evidence; device/oracle interop pending
- 날짜: 2026-07-30
- 결정자: Codex 구현
- 관련 요구사항: `FR-NCF-006`
- 관련 capability: `CAP.NETCONF.CLIENT.READ`

## 배경

ADR 0005~0008에서 NETCONF framing, session/RPC correlation, strict AsyncSSH
transport와 읽기 요청 생성을 구현했다. 골든 fixture에는 RFC 8525
`yang-library` reply가 있었지만 module/revision/feature/deviation을 구조화하거나
쓰기 승인에 결합할 inventory hash를 만드는 제품 경계는 없었다.

YANG Library에는 서버가 이해하지 못하는 vendor augmentation이나 이후 revision의
노드가 섞일 수 있다. 알려진 필드만 다시 직렬화하면 이 정보를 잃고, 반대로 raw XML
하나만 사용하면 element 순서·공백·message-id 변화만으로 의미 inventory가 바뀐
것처럼 보인다. 두 표현을 분리해 보존해야 한다.

## 결정

1. `parse_yang_library_reply`는 exact unframed `bytes`, `NetconfMessage` 또는
   `NetconfRpcReply`를 입력으로 받고 RFC 8525 namespace의 direct
   `yang-library` container 하나만 허용한다.
2. module-set별 implemented/import-only module, revision, namespace, location,
   submodule, feature와 deviation을 immutable 구조로 inventory화한다.
3. schema의 module-set 참조와 datastore의 schema 참조, server `content-id`를
   함께 보존한다.
4. known keyed collection과 unordered leaf-list를 정렬한 canonical UTF-8 JSON의
   SHA-256을 `inventory_hash`로 사용한다. message-id와 known XML 공백·순서는
   제외하고 content-id와 unknown fragment의 path/namespace/local-name/raw
   SHA-256은 포함한다.
5. exact unframed rpc-reply와 exact `yang-library` subtree를 각각 bytes와 SHA-256으로
   보존한다.
6. `<data>` 또는 `yang-library` 안의 foreign namespace, 이후 revision의 미인식
   element와 namespaced/unqualified metadata attribute는 가장 바깥 subtree의 exact
   byte fragment, occurrence path와 SHA-256으로 보존한다.
7. UTF-8이 아닌 입력, DTD/entity, malformed envelope, rpc-error, RFC list-key
   duplicate, 잘못된 identifier/revision/namespace, cross-module-set implemented
   module 불일치, dangling deviation/schema/datastore reference와 direct/indirect
   deviation cycle을 stable error code로 거부한다.
8. reply byte/node/depth/field와 module-set/module/submodule/location/feature/
   deviation/schema/datastore/unknown fragment count 및 unknown raw bytes에 hard
   limit을 둔다.
9. deviation direct/indirect cycle은 반복형 그래프 탐색으로 검사해 허용된 긴
   module chain이 Python recursion depth에 의해 비결정적으로 실패하지 않게 한다.
10. parser는 schema URL을 가져오거나 XML entity/schema resolver 또는 network를
   사용하지 않는다.
11. source/test/public API/session/codec/request builder와 exact golden fixture/profile
    hash는 `tests/cases/netconf-yang-library-profile.json`에 고정한다.

## 결과

- RFC 8525 inventory를 기존 write preflight의 lowercase SHA-256
  `inventory_hash` 입력에 직접 결합할 수 있다.
- 의미가 같은 known inventory는 message-id·공백·순서가 달라도 같은 hash를 만든다.
- 이해하지 못하는 data는 삭제되지 않고 exact raw fragment와 전체 raw XML에서
  재검토할 수 있다.
- 이 근거로 FR-NCF-006 로컬 executable edge를 연결해 NETCONF read 필수 FR은
  로컬 기준 6/6이 된다.
- 실제 장비, 독립 oracle, O-02 owner 승인을 검증하지 않았으므로
  `CAP.NETCONF.CLIENT.READ`를 release-ready로 승격하지 않는다.

## 완료되지 않는 범위

- 물리·가상 장비의 RFC 8525 또는 legacy RFC 7895 상호운용
- schema `location` URL retrieval과 YANG source parser
- Netopeer2/libnetconf2/ncclient 독립 oracle 양방향 검증
- O-02 owner 승인과 NETCONF capability release-ready 승격
- RFC 5277 create-subscription 전용 요청 빌더

## 검증

```powershell
uv run python -m unittest tests.test_netconf_yang_library -v
uv run python -m unittest tests.test_netconf_yang_library tests.test_netconf_read_requests tests.test_netconf_session tests.test_netconf_codec tests.test_traceability -v
uv run python -m tools.traceability check
```
