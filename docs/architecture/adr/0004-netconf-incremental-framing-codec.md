# ADR 0004: Transport-agnostic incremental NETCONF framing codec

- Status: Accepted implementation foundation; SSH transport and O-02 interop pending
- Date: 2026-07-30
- Decision owners: Codex implementation, project owner approval for support promotion

## Context

AC-NCF-003 requires both hello messages to use the NETCONF 1.0 EOM delimiter,
even when both peers advertise base:1.1. Only the first message after both hellos
may switch to RFC 6242 chunked framing. Transport reads can split any delimiter,
header, chunk, or XML message and can merge or pipeline multiple messages.

The project also prohibits publishing incomplete XML and requires DTD, entity,
network resolution, and resource-exhaustion defenses. These rules must exist below
the future SSH worker so every transport read follows the same state machine.

## Decision

1. Add `NetconfFramingCodec` as a transport-agnostic incremental byte codec. It
   opens no socket, performs no authentication, and owns no thread.
2. Keep the NETCONF capability URIs
   `urn:ietf:params:netconf:base:1.0` and `...:base:1.1` separate from the
   NETCONF XML namespace `urn:ietf:params:xml:ns:netconf:base:1.0`.
3. Encode and decode both hello messages only with `]]>]]>`.
4. Negotiate chunked framing only when both parsed hello capability sets include
   base:1.1. Otherwise continue with EOM framing.
5. Accept arbitrary byte fragments and return only complete, well-formed messages.
   Preserve pipelined message order and message-id values.
6. Bound receive buffer, message, chunk, XML node count, depth, attributes per
   node, and text bytes through an immutable `NetconfLimits` profile.
7. Require strict UTF-8 decoding before scanning for and rejecting DTD/entity
   declarations, preventing alternate XML encodings from bypassing the raw-byte
   filter. Accept only NETCONF hello/rpc/rpc-reply roots in the NETCONF namespace
   and RFC 5277 notification roots in the notification namespace.
8. Require exactly one non-empty message-id on rpc and rpc-reply messages.
9. Bind the default executable profile, codec source, and golden fixture manifest
   by SHA-256 in two traceability cases for FR-NCF-002 and FR-NCF-005.
10. Keep the O-02 records `pending/unsupported`. Codec unit tests are not SSH
    interoperability evidence and do not replace Netopeer2/libnetconf2/ncclient
    oracle runs.

## Consequences

- A future SSH worker can use one deterministic codec for fragmented, merged, and
  pipelined reads.
- Invalid framing or XML fails with a stable `NetconfCodecError.code` before an
  application message is returned.
- The traceability release gate now has two executable edges and 268 pending edges.
- The codec still lacks SSH subsystem handling, RPC lifecycle management,
  structured rpc-error fields, datastore operations, and external interop evidence.

## Verification

```powershell
uv run python -m unittest tests.test_netconf_codec -v
uv run python -m unittest tests.test_traceability -v
uv run python -m tools.traceability check
```
