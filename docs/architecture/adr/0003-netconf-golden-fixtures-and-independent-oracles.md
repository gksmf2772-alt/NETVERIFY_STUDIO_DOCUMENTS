# ADR 0003: NETCONF golden fixtures and independent oracle sources

- Status: Accepted for bootstrap; external interop and owner approval pending
- Date: 2026-07-30
- Decision owners: Codex implementation, project owner approval

## Context

O-02 requires exact golden fixtures and independent implementations before a NETCONF
capability can be promoted from `unsupported`. A locally self-consistent encoder and
decoder are useful for deterministic regression testing, but they cannot prove
interoperability by agreeing with each other.

The V1 scope also includes a guarded `candidate + confirmed-commit` write path. Its
fixtures must therefore cover both framing rules and rollback-sensitive operation
sequences without turning the fixture corpus into a live network client.

## Decision

1. Commit a deterministic, hash-bound corpus under `tests/fixtures/netconf/`.
2. Cover the union of the client and mock-server O-02 roles with 12 artifacts:
   base:1.0 hello delimiters, base:1.1 chunked messages, correlated `rpc-error`,
   confirmed-commit success/cancel/timeout streams, RFC 5277 subscription and
   notification messages, YANG Library data, mock datastore/lock state, and
   transport delay/drop behavior.
3. Keep exact wire bytes in `.wire` files and disable Git text normalization for
   that extension. Human-readable profiles and the manifest remain LF-normalized.
4. Bind every fixture to its byte length, SHA-256, RFC sections, expected message
   roots/IDs/operations, and one or more O-02 roles.
5. Validate the committed corpus independently of its manifest hashes by decoding
   NETCONF 1.0/1.1 framing, parsing XML with DTD/entity declarations forbidden,
   projecting message semantics, and comparing the deterministic directory file set.
6. Select the following verification-only oracle sources:
   - Netopeer2 `v2.8.7` at
     `5be28a93e783b41d1c284c1275c9b24237d0454d` as the independent server.
   - libnetconf2 `v4.4.10` at
     `2add91c6f2e5864463922aa27293f8956ee9cbbe` as the independent native
     framing/XML implementation.
   - ncclient `v0.7.1` at
     `b213b18cf2711dc8c16aaa26a5961829bfbba78e` as the independent client.
7. Pin each official source archive by retrieval time, byte count, and SHA-256 in
   `docs/protocol-baseline.yaml`.
8. Do not add any oracle to the product runtime dependency set. Oracle binaries or
   containers must be built in a later verification environment and pinned by OCI
   image digest.
9. Keep both fixture and oracle artifact sets `pending`, both NETCONF records
   `unsupported`, and owner approval unset until external interoperability evidence
   exists.
10. Do not use the same implementation lineage as both product code and the sole
    independent oracle for a verdict. If a selected oracle later becomes the product
    implementation, add another independent oracle before approval.

## Consequences

- The repository now detects fixture byte tampering, invalid chunk lengths,
  malformed XML, DTD/entity declarations, missing O-02 roles, and manifest drift.
- Developers can build a NETCONF worker against stable test vectors without claiming
  protocol support.
- Source selection is reproducible, but it is not interoperability evidence.
- A later O-02 task must build pinned oracle runtimes, replay the corpus in both
  directions, retain result artifacts, and obtain project-owner approval.

## Verification

```powershell
uv run python -m tools.netconf_fixtures check
uv run python -m unittest tests.test_netconf_fixtures tests.test_protocol_baseline -v
uv run python -m tools.protocol_baseline
uv run python -m tools.protocol_baseline --oracle-source-dir .codex-tmp/oracle-sources
```

The approval command must still fail:

```powershell
uv run python -m tools.protocol_baseline --require-approved
```
