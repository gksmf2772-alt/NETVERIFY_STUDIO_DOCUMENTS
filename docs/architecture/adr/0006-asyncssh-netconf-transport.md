# ADR 0006: AsyncSSH 기반 NETCONF 전송 계층

- 상태: Accepted; localhost socket verified by ADR 0007, device/oracle interop pending
- 날짜: 2026-07-30
- 결정자: 사용자 승인, Codex 구현
- 관련 capability:
  - `CAP.NETCONF.CLIENT.READ`
  - `CAP.NETCONF.NOTIFICATION.RFC5277`
  - `CAP.NETCONF.WRITE.CANDIDATE`

## 배경

ADR 0005는 NETCONF session과 구체 SSH 구현을 분리했다. 다음 단계에서는 이
contract를 실제 SSH 라이브러리에 연결하면서도 host-key 검증, 자격 증명 범위,
알고리즘 허용 목록과 raw subsystem I/O를 한 경계에서 강제해야 한다.

후보는 AsyncSSH와 Paramiko였다. Paramiko는 성숙한 동기식 API를 제공하지만 현재
asyncio 기반 session worker에 연결하려면 thread 경계와 취소·종료 정책이 추가된다.
AsyncSSH는 native asyncio, `encoding=None` raw byte channel, 명시적 알고리즘 목록과
known-hosts callback을 같은 connection API에서 제공한다. 사용자는 비교 결과를
검토한 뒤 AsyncSSH 도입을 승인했다.

## 결정

1. 제품 NETCONF SSH adapter는 `asyncssh==2.24.0`을 사용한다.
2. AsyncSSH 2.24.0의 실제 dependency constraint에 맞춰
   `cryptography==48.0.1`을 함께 고정한다.
3. V1 endpoint는 port 830과 `netconf` subsystem만 허용하고 subsystem은
   `encoding=None`으로 열어 NETCONF codec에 raw byte를 전달한다.
4. OpenSSH 사용자 설정은 `config=None`으로 차단한다. agent, 기본 identity,
   GSS, host-based, keyboard-interactive, compression과 trivial authentication도
   명시적으로 끈다.
5. 서버 신뢰는 canonical `SHA256:` fingerprint pin 또는 명시적 known-hosts
   source 중 하나만 허용한다. pin mode에는 truthy이면서 비어 있는 parsed
   known-hosts 객체를 전달한다. AsyncSSH에서 falsy `known_hosts`가
   `~/.ssh/known_hosts`로 fallback하는 동작을 사용하지 않는다.
6. credential resolver는 참조값으로 password 또는 private-key credential 하나를
   반환한다. plaintext를 다루는 곳은 adapter로 한정하고 성공·실패·취소 후
   adapter가 소유한 `SecretValue` buffer를 best-effort로 지운다.
7. KEX, host-key, cipher와 MAC은
   `NETCONF-SSH-V1-2026-07` exact allowlist로 고정한다. wildcard, modifier,
   SHA-1/MD5 계열, `ssh-rsa`, `ssh-dss`와 CBC cipher는 정책 생성 시 거부한다.
8. 정책의 canonical SHA-256은
   `22b51910e502d4e58c9f406e4be48ff19fae25d14861f3e6a27548c053c9b9d3`다.
9. 인증 후 server fingerprint, host-key type, 양방향 cipher/MAC과 정책 hash를
   non-secret negotiation evidence로 남긴다. 누락·불일치·backend 예외는
   안정적인 redaction-safe error code로 변환하고 연결을 닫는다.
10. generic `NetconfSession`의 write 차단은 유지한다. 이 adapter를 추가했다고 해서
    승인 hash를 소비하는 전용 write executor가 생긴 것은 아니다.

구현 계약은 `tests/cases/netconf-asyncssh-profile.json`에 고정한다.

## 결과

- 기존 NETCONF codec/session을 실제 AsyncSSH connection 및 raw subsystem API에
  연결할 수 있는 production-bounded adapter가 생긴다.
- 홈 디렉터리 SSH 설정, agent 또는 기본 identity에 따라 시험 결과가 달라지지 않는다.
- password와 private key는 명시적으로 선택한 한 authentication mode에서만 사용된다.
- AsyncSSH wheel에 포함된 EPL-2.0 license text와 배포 고지 의무는 packaging/release
  검토 대상이다. 이 ADR은 법률 검토를 대체하지 않는다.
- AsyncSSH가 내부에 만든 immutable credential copy까지 zeroize할 수는 없다.
  따라서 best-effort clear와 함께 log/exception/serialization 비노출 정책을 유지한다.

## 후속 상태와 완료되지 않는 범위

- 실제 TCP socket을 사용한 AsyncSSH client/server loopback은 ADR 0007에서 완료했다.
- 물리·가상 NETCONF 장비와의 인증 및 상호운용
- 독립 oracle 양방향 interop와 O-02 owner 승인
- 승인 context hash를 소비하는 write executor

get/get-config/close-session과 subtree/XPath request builder는 ADR 0008에서 완료했다.
YANG Library inventory/hash/raw XML 보존은 ADR 0009에서 완료했다.

ADR 0007은 FR-NCF-001의 localhost executable edge만 연결한다. 물리·가상 장비와
독립 oracle 상호운용, O-02 owner 승인이 끝나기 전에는 NETCONF capability를
release-ready로 표시하지 않는다.

## 검증

```powershell
uv run python -m unittest tests.test_netconf_asyncssh_transport -v
uv run python -m unittest tests.test_netconf_asyncssh_loopback -v
uvx --from ruff==0.12.7 ruff check src/netverify/netconf tests/test_netconf_asyncssh_transport.py
uv lock --check
```
