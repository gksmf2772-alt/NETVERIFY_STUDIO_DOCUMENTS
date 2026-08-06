# ADR 0010: NETCONF candidate confirmed-commit 전용 실행기

- 상태: Accepted for local executable evidence; physical DUT/process-kill interop pending
- 날짜: 2026-07-31
- 결정자: Codex 구현
- 관련 요구사항: `FR-NCF-008`~`FR-NCF-012`
- 관련 capability: `CAP.NETCONF.WRITE.CANDIDATE`

## 배경

ADR 0001은 V1 쓰기 경로를 `candidate.confirmed` 하나로 제한했고, ADR 0005는
일반 `NetconfSession.rpc()`에서 쓰기를 차단했다. 기존 `write_policy.py`는 target,
Lab opt-in, exact schema/fixture, before snapshot, 승인 context와 confirmed timeout을
검사해 semantic plan을 만들었지만 실제 `lock`, `edit-config`, `commit`, cleanup을
session wire로 보낼 수 없었다.

쓰기 실행기는 일반 RPC 우회를 다시 열지 않으면서, live peer와 승인 시점 사이의
capability/target drift를 재검사하고, 실패 단계에 따라 candidate와 confirmed commit을
정리해야 한다. 증거에는 설정 원문이나 장비 reply 원문이 노출되면 안 된다.

## 결정

1. public V1 write path는 `candidate.confirmed` 하나만 노출한다.
   `candidate.regular`과 `running.watchdog` enum/API placeholder는 두지 않는다.
2. 일반 `NetconfSession.rpc()`의 read/subscription allowlist는 유지한다. 전용
   `NetconfCandidateWriteExecutor`만 session의 private single-operation write 경로를
   사용한다.
3. 실행 전 다음을 다시 검사한다.
   - open session의 endpoint ID와 승인 target 일치
   - timezone-aware approval expiry
   - immutable plan context hash와 context-bound persist ID
   - `CONFIGURATION_CHANGE` safety class
   - peer의 base:1.1, candidate, confirmed-commit:1.1, optional validate와
     rollback-on-error capability가 plan과 정확히 일치
   - exact approved configuration bytes의 SHA-256과 fixture hash 일치
4. exact XML fixture는 UTF-8만 허용하고 DTD/entity/comment/PI, malformed XML,
   top-level text, unnamespaced top-level data, NETCONF protocol element와 모든
   byte/node/depth/attribute/text limit 위반을 최초 application RPC 전에 거부한다.
5. 정상 실행 순서는 다음으로 고정한다.

```text
lock(candidate)
→ edit-config(candidate)
→ validate(candidate) [peer가 광고한 경우]
→ confirmed-commit(persist, 30~600초)
→ caller-owned post-check
→ confirm-commit(persist-id)
→ unlock(candidate)
```

6. `edit-config`의 `test-option=test-then-set`은 validate capability가 있을 때만,
   `error-option=rollback-on-error`는 해당 capability가 있을 때만 사용한다. 그렇지
   않으면 `stop-on-error`를 사용한다.
7. confirmed commit 활성 전 실패·취소는 `discard-changes`와 `unlock`, 활성 후
   실패·취소는 `cancel-commit`, `discard-changes`, `unlock`을 순서대로 시도한다.
   cleanup RPC 하나가 실패해도 이후 cleanup과 unlock 시도를 생략하지 않는다.
   confirmed-commit 요청을 보낸 뒤 reply를 받기 전에 task가 취소되어 서버 적용
   여부를 확정할 수 없으면 결과에 `confirmed_commit_outcome_unknown`을 표시하고
   cancel-commit을 시도한 뒤 session을 종료한다.
8. unlock RPC가 실패하면 session을 종료해 session-scoped lock release 경계를
   강제하고 그 방식을 별도 기록한다.
9. timeout rollback probe는 persisted confirmed commit 뒤 session을 종료하고
   confirmed timeout과 grace를 기다린 후 외부 rollback check의 observed snapshot
   hash가 승인된 before snapshot hash와 정확히 같은 경우에만 통과한다.
10. 결과에는 operation, message-id, request/reply SHA-256, outcome과 stable error
    code만 보존한다. configuration/reply plaintext는 결과, repr 또는 exception에
    넣지 않는다.
11. local scripted peer 근거는 FR-NCF-008~012의 6개 FR/AC edge에 연결하되, 실제
    장비·독립 oracle·별도 Engine process-kill·O-02 owner 승인을 대체하지 않는다.

## 결과

- 승인된 exact fixture에 한해 기존 session/codec 위에서 실제 write RPC 순서를
  실행할 수 있다.
- generic RPC를 통한 임의 `edit-config`, `lock`, `commit` 우회는 계속 차단된다.
- success, validate failure, post-check rejection, controlled cancellation,
  confirmed-commit reply 대기 중 outcome-unknown cancellation, cleanup failure,
  unlock failure와 timeout before-state 일치/불일치를 hash-only 증거로 남긴다.
- NETCONF candidate write 로컬 executable edge는 6/6이지만 release-ready
  capability 수는 0/95를 유지한다.

## 완료되지 않는 범위

- 물리·가상 DUT와 독립 Netopeer2/libnetconf2/ncclient oracle 상호운용
- 별도 Engine process를 실제 kill한 뒤 DUT timer rollback을 확인하는 acceptance
- exact YANG schema validator를 이용한 schema-only write admission
- RPC transcript의 encrypted artifact repository 저장
- O-02 owner 승인과 release support 승격
- candidate regular-commit, writable-running과 Recovery Watchdog

## 검증

```powershell
uv run python -m unittest tests.test_netconf_write_policy tests.test_netconf_write_executor tests.test_netconf_session -v
uv run python -m unittest tests.test_traceability -v
uv run python -m tools.traceability check
uvx --from ruff==0.12.7 ruff check .
uvx --from ruff==0.12.7 ruff format --check src tests tools
```
