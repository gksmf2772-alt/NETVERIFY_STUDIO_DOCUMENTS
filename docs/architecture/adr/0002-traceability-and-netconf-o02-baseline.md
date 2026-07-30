# ADR 0002: Traceability ledger and NETCONF O-02 approval gate

- Status: Accepted for bootstrap; artifact selection continued by ADR 0003
- Date: 2026-07-30
- Decision owners: Codex implementation, project owner approval

## Context

The project specification defines 257 functional requirements, 95 capabilities, 59 acceptance criteria, and 270 distinct `(FR, acceptance, capability)` edges. It also prohibits a protocol adapter from claiming support until its normative documents, public errata, applicable clauses, golden fixtures, independent oracle, and owner approval are pinned.

The repository initially had only human-readable Markdown tables. That made silent matrix drift and premature protocol-support claims possible.

## Decision

1. Commit `docs/requirements/traceability.yaml` as the complete machine-readable FR/capability/AC ledger.
2. Serialize both ledgers as JSON-compatible YAML 1.2. JSON is a YAML 1.2 subset, so bootstrap generation and validation require no additional runtime package.
3. Pin the ledger schema and source specification by SHA-256. Regeneration is deterministic and validation compares every definition in both directions.
4. Keep executable acceptance cases separate from definitions. Until all 270 edges have real executable cases, set `ledger_status` to `bootstrap` and `release_gate_ready` to `false`.
5. Split NETCONF O-02 into `client_manager` and `server_mock` records so one role cannot promote the other.
6. Pin the exact RFC Editor TXT bytes and public errata HTML bytes for RFC 5277, 6241, 6242, and 8525, including retrieval time, byte count, SHA-256, errata IDs/statuses, and included/excluded clauses.
7. Do not invent owner approval, a golden fixture, or an independent oracle. Both records remain `pending-owner-approval` and every linked NETCONF capability remains `unsupported`.
8. Compute owner approval as a canonical SHA-256 over the exact referenced document snapshots, applicable clauses, capability ownership, vendor deviations, approved fixtures, and independent oracles. Owner approval is not valid before fixture and oracle approval.
9. Provide separate structural and release-gate commands. Structural checks can pass while truthfully reporting pending work; release-gate commands fail until all required evidence exists.

## Consequences

- Requirement and capability changes must update the Markdown contract and committed ledger together; drift fails validation.
- A case cannot verify an FR owned by another capability or an AC edge the FR does not reference.
- NETCONF implementation work can use the pinned candidate baseline, but support cannot be declared before O-02 approval and interop evidence.
- RFC/errata cache files stay ignored under `.codex-tmp/`; the committed record preserves their exact hashes without vendoring RFC copies.
- Future YAML-specific features such as anchors are intentionally unavailable unless a YAML parser is explicitly approved and added.

## Verification

```powershell
uv run python -m tools.traceability check
uv run python -m tools.protocol_baseline
uv run python -m tools.protocol_baseline --snapshot-dir .codex-tmp/protocol-baseline
```

The stricter commands intentionally fail while the project is not release-ready:

```powershell
uv run python -m tools.traceability check --release-gate
uv run python -m tools.protocol_baseline --require-approved
```

## Follow-up

ADR 0003 pins a locally validated golden corpus and three verification-only oracle
source snapshots. That evidence satisfies source selection, not external
interoperability or owner approval. The O-02 records therefore remain
`pending-owner-approval` and `unsupported`.
