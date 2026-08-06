# ADR 0007: AsyncSSH localhost TCP 상호운용 근거

- 상태: Accepted for local executable evidence; device/oracle interop pending
- 날짜: 2026-07-30
- 결정자: Codex 구현
- 관련 요구사항: `FR-NCF-001`
- 관련 capability: `CAP.NETCONF.CLIENT.READ`

## 배경

ADR 0006의 adapter 단위 테스트는 AsyncSSH connector를 주입해 trust, authentication,
algorithm, secret lifecycle과 raw subsystem 계약을 결정적으로 검증했다. 하지만 실제
TCP socket에서 AsyncSSH client/server가 협상하고, 제품 adapter와 기존
`NetconfSession`이 한 channel에서 hello와 RPC를 왕복한다는 근거는 없었다.

로컬 검증은 실제 장비나 독립 oracle을 사용할 수 없는 개발 환경에서도 재현 가능해야
한다. 동시에 port 830을 직접 bind해서 관리자 권한, 병렬 실행 또는 기존 서비스와
충돌하는 시험도 피해야 한다.

## 결정

1. 실제 AsyncSSH server를 `127.0.0.1`의 OS-assigned listener port에 연다.
2. 제품 adapter에는 항상 logical endpoint `127.0.0.1:830`을 전달한다.
3. 시험 connector는 adapter가 host와 logical port 830을 요청했는지 먼저 검사한 뒤,
   해당 호출만 OS-assigned localhost listener로 전달한다. 이 translation은
   `tests/cases/netconf-asyncssh-loopback-profile.json`에 공개한다.
4. server/client Ed25519 key와 password/passphrase는 각 테스트 실행 시 메모리에서
   합성한다. 실제 credential이나 저장된 운영 key는 사용하지 않는다.
5. 정상 경로는 다음 두 authentication mode를 각각 실제 socket에서 실행한다.
   - canonical `SHA256:` host fingerprint pin + password
   - 명시적 known-hosts + passphrase로 암호화한 PKCS#8 private key
6. SSH algorithm은 adapter 정책과 겹치는 다음 한 조합으로 고정한다.
   - KEX: `curve25519-sha256`
   - host key: `ssh-ed25519`
   - cipher: `aes256-gcm@openssh.com`
   - MAC: `hmac-sha2-256`
   - compression: none
7. raw `netconf` subsystem에서 base:1.1 hello를 교환하고 실제 `get` RPC/reply를
   `NetconfSession`까지 왕복한다.
8. wrong pin은 user authentication 전에 실패해야 한다. wrong password와 rejected
   subsystem은 secret을 노출하지 않고 connection을 fail-closed로 종료해야 한다.
9. profile은 adapter/session/codec/test source, adapter profile, fixture manifest의
   SHA-256과 localhost-only network scope를 고정한다.
10. 이 근거로 `FR-NCF-001`의 localhost executable edge를 연결한다. 실제 장비,
    독립 oracle 또는 O-02 owner 승인을 의미하지 않으므로 capability 수는 0/95를
    유지한다.

## 구현 중 발견한 제품 결함

실제 private-key 연결에서 adapter가 `client_keys=(private_key,)`를 전달하면
AsyncSSH 2.24.0은 1-element tuple을 key 목록이 아니라 key/certificate pair로
해석해 연결 전에 `ValueError`를 냈다.

password mode는 `client_keys=[]`, private-key mode는 `client_keys=[private_key]`를
전달하도록 제품 코드를 수정했다. 이 형식은 connector 주입 단위 테스트와 실제
localhost 인증 테스트 양쪽에서 고정한다.

OpenSSH encrypted private-key export는 optional bcrypt KDF가 필요할 수 있으므로,
추가 제품 dependency 없이 재현하기 위해 시험 fixture는 cryptography가 제공하는
PBES2 AES-256-CBC encrypted PKCS#8을 사용한다. 이는 제품의 허용 key format을
완화하거나 운영 credential 정책을 변경하지 않는다.

## 결과

- 실제 TCP, SSH 협상, 두 authentication mode, raw subsystem, NETCONF hello/read
  RPC의 한 수직 로컬 경로가 자동 검증된다.
- wrong pin이 credential 전달 전 차단되는지 실제 server authentication counter로
  검증한다.
- test connector translation과 localhost-only side effect가 profile에 명시돼
  port 830 실장비 시험으로 오해되지 않는다.
- 실제 socket에서만 드러난 `client_keys` 컨테이너 결함이 회귀 테스트로 고정된다.

## 완료되지 않는 범위

- 물리·가상 NETCONF 장비의 실제 port 830 인증과 RPC
- Netopeer2/libnetconf2/ncclient 독립 oracle 양방향 상호운용
- O-02 owner 승인과 NETCONF capability release-ready 승격
- 승인 context hash를 소비하는 write executor

get/get-config/close-session과 subtree/XPath request builder는 ADR 0008에서 완료했다.
YANG Library inventory/hash/raw XML 보존은 ADR 0009에서 완료했다.

## 검증

```powershell
uv run python -m unittest tests.test_netconf_asyncssh_loopback -v
uv run python -m unittest tests.test_netconf_asyncssh_transport tests.test_netconf_asyncssh_loopback -v
uv run python -m unittest tests.test_traceability -v
uv run python -m tools.traceability check
```
