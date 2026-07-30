"""Generate and validate the RFC-bound NETCONF golden fixture corpus."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import textwrap
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

try:
    from tools.protocol_baseline import DEFAULT_BASELINE, load_baseline
    from tools.traceability import sha256_file
except ModuleNotFoundError:  # pragma: no cover - direct script invocation
    from protocol_baseline import DEFAULT_BASELINE, load_baseline
    from traceability import sha256_file

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_FIXTURE_DIR = ROOT / "tests" / "fixtures" / "netconf"
DEFAULT_MANIFEST = DEFAULT_FIXTURE_DIR / "manifest.yaml"
FIXTURE_SCHEMA = ROOT / "schemas" / "netconf-fixture-manifest.schema.json"

_NC = "urn:ietf:params:xml:ns:netconf:base:1.0"
_NOTIFICATION = "urn:ietf:params:xml:ns:netconf:notification:1.0"
_EOM = b"]]>]]>"
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_MANIFEST_FIELDS = {
    "schema_version",
    "serialization",
    "schema",
    "baseline_id",
    "generated_by",
    "normative_snapshots",
    "fixtures",
}
_FIXTURE_FIELDS = {
    "id",
    "path",
    "kind",
    "sha256",
    "bytes",
    "roles",
    "rfc_refs",
    "direction",
    "framing",
    "expected",
}
_EXPECTED_FIELDS = {
    "message_count",
    "xml_roots",
    "message_ids",
    "operations",
    "transport_event",
    "profile_type",
}


@dataclass(frozen=True, slots=True)
class FixtureDefinition:
    """A deterministic fixture and its normative metadata."""

    identifier: str
    path: str
    kind: str
    content: bytes
    roles: tuple[str, ...]
    rfc_refs: tuple[tuple[str, tuple[str, ...]], ...]
    direction: str
    framing: str
    expected: dict[str, Any]


@dataclass(frozen=True, slots=True)
class FixtureValidation:
    """Corpus validation errors and covered O-02 fixture roles."""

    errors: tuple[str, ...]
    covered_roles: tuple[str, ...]


def _xml(text: str) -> bytes:
    return textwrap.dedent(text).strip().encode("utf-8")


def _json_bytes(value: dict[str, Any]) -> bytes:
    return (json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode("utf-8")


def _rpc(message_id: int, body: str) -> bytes:
    return _xml(
        f"""
        <rpc xmlns="{_NC}" message-id="{message_id}">
          {body}
        </rpc>
        """
    )


def _chunked_message(payload: bytes, *, chunk_size: int = 53) -> bytes:
    if not payload:
        raise ValueError("NETCONF chunks must not be empty")
    chunks = [
        payload[offset : offset + chunk_size] for offset in range(0, len(payload), chunk_size)
    ]
    return (
        b"".join(b"\n#" + str(len(chunk)).encode("ascii") + b"\n" + chunk for chunk in chunks)
        + b"\n##\n"
    )


def _chunked_stream(messages: tuple[bytes, ...]) -> bytes:
    return b"".join(_chunked_message(message) for message in messages)


def _expected(
    *,
    roots: tuple[str, ...] = (),
    message_ids: tuple[str, ...] = (),
    operations: tuple[str, ...] = (),
    transport_event: str = "none",
    profile_type: str | None = None,
) -> dict[str, Any]:
    return {
        "message_count": len(roots),
        "xml_roots": list(roots),
        "message_ids": list(message_ids),
        "operations": list(operations),
        "transport_event": transport_event,
        "profile_type": profile_type,
    }


def _write_messages(
    *,
    start_id: int,
    include_validate: bool,
    terminal: str,
) -> tuple[bytes, ...]:
    lock = _rpc(
        start_id,
        """
        <lock>
          <target><candidate/></target>
        </lock>
        """,
    )
    edit = _rpc(
        start_id + 1,
        """
        <edit-config>
          <target><candidate/></target>
          <default-operation>merge</default-operation>
          <test-option>test-then-set</test-option>
          <error-option>rollback-on-error</error-option>
          <config>
            <system xmlns="urn:netverify:fixture:system">
              <hostname>nv-fixture</hostname>
            </system>
          </config>
        </edit-config>
        """,
    )
    messages: list[bytes] = [lock, edit]
    next_id = start_id + 2
    if include_validate:
        messages.append(
            _rpc(
                next_id,
                """
                <validate>
                  <source><candidate/></source>
                </validate>
                """,
            )
        )
        next_id += 1

    token = f"netverify-{start_id}"
    messages.append(
        _rpc(
            next_id,
            f"""
            <commit>
              <confirmed/>
              <confirm-timeout>120</confirm-timeout>
              <persist>{token}</persist>
            </commit>
            """,
        )
    )
    next_id += 1

    if terminal == "confirm":
        messages.append(
            _rpc(
                next_id,
                f"""
                <commit>
                  <persist-id>{token}</persist-id>
                </commit>
                """,
            )
        )
        next_id += 1
    elif terminal == "cancel":
        messages.append(
            _rpc(
                next_id,
                f"""
                <cancel-commit>
                  <persist-id>{token}</persist-id>
                </cancel-commit>
                """,
            )
        )
        next_id += 1
        messages.append(_rpc(next_id, "<discard-changes/>"))
        next_id += 1
    elif terminal != "disconnect":
        raise ValueError(f"unknown write fixture terminal: {terminal}")

    if terminal != "disconnect":
        messages.append(
            _rpc(
                next_id,
                """
                <unlock>
                  <target><candidate/></target>
                </unlock>
                """,
            )
        )
    return tuple(messages)


def fixture_definitions() -> tuple[FixtureDefinition, ...]:
    """Return the complete deterministic fixture source definitions."""

    client_hello = _xml(
        f"""
        <hello xmlns="{_NC}">
          <capabilities>
            <capability>urn:ietf:params:netconf:base:1.0</capability>
            <capability>urn:ietf:params:netconf:base:1.1</capability>
            <capability>urn:ietf:params:netconf:capability:candidate:1.0</capability>
            <capability>urn:ietf:params:netconf:capability:confirmed-commit:1.1</capability>
            <capability>urn:ietf:params:netconf:capability:validate:1.1</capability>
            <capability>urn:ietf:params:netconf:capability:notification:1.0</capability>
          </capabilities>
        </hello>
        """
    )
    server_hello = _xml(
        f"""
        <hello xmlns="{_NC}">
          <capabilities>
            <capability>urn:ietf:params:netconf:base:1.0</capability>
            <capability>urn:ietf:params:netconf:base:1.1</capability>
            <capability>urn:ietf:params:netconf:capability:candidate:1.0</capability>
            <capability>urn:ietf:params:netconf:capability:confirmed-commit:1.1</capability>
            <capability>urn:ietf:params:netconf:capability:validate:1.1</capability>
            <capability>urn:ietf:params:netconf:capability:notification:1.0</capability>
          </capabilities>
          <session-id>101</session-id>
        </hello>
        """
    )
    get_request = _rpc(
        101,
        """
        <get>
          <filter type="subtree">
            <interfaces xmlns="urn:ietf:params:xml:ns:yang:ietf-interfaces"/>
          </filter>
        </get>
        """,
    )
    rpc_error = _xml(
        f"""
        <rpc-reply xmlns="{_NC}" message-id="101">
          <rpc-error>
            <error-type>protocol</error-type>
            <error-tag>operation-not-supported</error-tag>
            <error-severity>error</error-severity>
            <error-app-tag>fixture-policy</error-app-tag>
            <error-path>/interfaces</error-path>
            <error-message xml:lang="en">Fixture rejection</error-message>
            <error-info><bad-element>get</bad-element></error-info>
          </rpc-error>
        </rpc-reply>
        """
    )

    success_messages = _write_messages(
        start_id=201,
        include_validate=True,
        terminal="confirm",
    )
    cancel_messages = _write_messages(
        start_id=301,
        include_validate=False,
        terminal="cancel",
    )
    timeout_messages = _write_messages(
        start_id=401,
        include_validate=False,
        terminal="disconnect",
    )

    subscription = _rpc(
        501,
        f"""
        <create-subscription xmlns="{_NOTIFICATION}">
          <stream>NETCONF</stream>
          <filter type="subtree">
            <netconf-config-change
              xmlns="urn:ietf:params:xml:ns:yang:ietf-netconf-notifications"/>
          </filter>
          <startTime>2026-07-30T00:00:00Z</startTime>
        </create-subscription>
        """,
    )
    notification = _xml(
        f"""
        <notification xmlns="{_NOTIFICATION}">
          <eventTime>2026-07-30T00:00:01Z</eventTime>
          <netconf-config-change
            xmlns="urn:ietf:params:xml:ns:yang:ietf-netconf-notifications">
            <changed-by><session-id>101</session-id></changed-by>
            <datastore>running</datastore>
            <edit>
              <target>/system/hostname</target>
              <operation>merge</operation>
            </edit>
          </netconf-config-change>
        </notification>
        """
    )
    yang_library_reply = _xml(
        f"""
        <rpc-reply xmlns="{_NC}" message-id="601">
          <data>
            <yang-library xmlns="urn:ietf:params:xml:ns:yang:ietf-yang-library">
              <module-set>
                <name>complete</name>
                <module>
                  <name>ietf-netconf</name>
                  <revision>2011-06-01</revision>
                  <namespace>urn:ietf:params:xml:ns:netconf:base:1.0</namespace>
                  <feature>candidate</feature>
                  <feature>confirmed-commit</feature>
                  <feature>validate</feature>
                </module>
              </module-set>
              <schema>
                <name>complete</name>
                <module-set>complete</module-set>
              </schema>
              <datastore>
                <name
                  xmlns:ds="urn:ietf:params:xml:ns:yang:ietf-datastores">ds:running</name>
                <schema>complete</schema>
              </datastore>
              <content-id>netverify-fixture-content-1</content-id>
            </yang-library>
          </data>
        </rpc-reply>
        """
    )

    state_profile = _json_bytes(
        {
            "schema_version": "1.0",
            "profile_type": "netconf-state",
            "capabilities": [
                "urn:ietf:params:netconf:base:1.0",
                "urn:ietf:params:netconf:base:1.1",
                "urn:ietf:params:netconf:capability:candidate:1.0",
                "urn:ietf:params:netconf:capability:confirmed-commit:1.1",
                "urn:ietf:params:netconf:capability:validate:1.1",
                "urn:ietf:params:netconf:capability:notification:1.0",
            ],
            "datastores": {
                "running": {"system": {"hostname": "nv-before"}},
                "candidate": {"system": {"hostname": "nv-before"}},
            },
            "lock_state": {
                "candidate": {"owner_session_id": None},
                "running": {"owner_session_id": None},
            },
            "confirmed_commit": {
                "timeout_seconds": 120,
                "rollback_hostname": "nv-before",
                "confirmed_hostname": "nv-fixture",
            },
        }
    )
    behavior_profile = _json_bytes(
        {
            "schema_version": "1.0",
            "profile_type": "netconf-transport-fault",
            "bounds": {
                "maximum_delay_ms": 500,
                "maximum_dropped_messages_per_session": 1,
            },
            "rules": [
                {
                    "message_id": "901",
                    "action": "delay",
                    "delay_ms": 250,
                },
                {
                    "message_id": "902",
                    "action": "drop",
                },
            ],
        }
    )

    return (
        FixtureDefinition(
            "NETCONF-FIXTURE-CLIENT-HELLO-BASE11",
            "client-hello-base11.wire",
            "wire-message",
            client_hello + _EOM,
            ("netconf-base-1.0-delimiter",),
            (
                ("RFC6241", ("8.1",)),
                ("RFC6242", ("3.1", "4.3")),
            ),
            "client-to-server",
            "eom",
            _expected(roots=("hello",), operations=("hello",)),
        ),
        FixtureDefinition(
            "NETCONF-FIXTURE-SERVER-HELLO-BASE11",
            "server-hello-base11.wire",
            "wire-message",
            server_hello + _EOM,
            ("netconf-base-1.0-delimiter",),
            (
                ("RFC6241", ("8.1",)),
                ("RFC6242", ("3.1", "4.3")),
            ),
            "server-to-client",
            "eom",
            _expected(roots=("hello",), operations=("hello",)),
        ),
        FixtureDefinition(
            "NETCONF-FIXTURE-GET-CHUNKED",
            "get-request-chunked.wire",
            "wire-message",
            _chunked_message(get_request),
            ("netconf-base-1.1-chunked-framing",),
            (
                ("RFC6241", ("4.1", "7.7")),
                ("RFC6242", ("4.1", "4.2")),
            ),
            "client-to-server",
            "chunked",
            _expected(
                roots=("rpc",),
                message_ids=("101",),
                operations=("get",),
            ),
        ),
        FixtureDefinition(
            "NETCONF-FIXTURE-RPC-ERROR-CHUNKED",
            "rpc-error-chunked.wire",
            "wire-message",
            _chunked_message(rpc_error),
            (
                "netconf-base-1.1-chunked-framing",
                "netconf-rpc-error-correlation",
                "netconf-lock-and-error",
            ),
            (
                ("RFC6241", ("4.2", "4.3", "4.5")),
                ("RFC6242", ("4.1", "4.2")),
            ),
            "server-to-client",
            "chunked",
            _expected(
                roots=("rpc-reply",),
                message_ids=("101",),
                operations=("rpc-error",),
            ),
        ),
        FixtureDefinition(
            "NETCONF-FIXTURE-CANDIDATE-CONFIRM-SUCCESS",
            "candidate-confirm-success.wire",
            "wire-stream",
            _chunked_stream(success_messages),
            (
                "netconf-candidate-confirmed-commit-rollback",
                "stateful-netconf-datastore",
                "netconf-lock-and-error",
            ),
            (
                ("RFC6241", ("7.2", "7.5", "7.6", "8.3", "8.4", "8.5", "8.6")),
                ("RFC6242", ("4.2",)),
            ),
            "client-to-server",
            "chunked",
            _expected(
                roots=("rpc",) * 6,
                message_ids=("201", "202", "203", "204", "205", "206"),
                operations=(
                    "lock",
                    "edit-config",
                    "validate",
                    "commit",
                    "commit",
                    "unlock",
                ),
            ),
        ),
        FixtureDefinition(
            "NETCONF-FIXTURE-CANDIDATE-CANCEL-ROLLBACK",
            "candidate-cancel-rollback.wire",
            "wire-stream",
            _chunked_stream(cancel_messages),
            (
                "netconf-candidate-confirmed-commit-rollback",
                "stateful-netconf-datastore",
                "netconf-lock-and-error",
            ),
            (
                ("RFC6241", ("7.2", "7.5", "7.6", "8.3", "8.4")),
                ("RFC6242", ("4.2",)),
            ),
            "client-to-server",
            "chunked",
            _expected(
                roots=("rpc",) * 6,
                message_ids=("301", "302", "303", "304", "305", "306"),
                operations=(
                    "lock",
                    "edit-config",
                    "commit",
                    "cancel-commit",
                    "discard-changes",
                    "unlock",
                ),
            ),
        ),
        FixtureDefinition(
            "NETCONF-FIXTURE-CANDIDATE-TIMEOUT-ROLLBACK",
            "candidate-timeout-rollback.wire",
            "wire-stream",
            _chunked_stream(timeout_messages),
            ("netconf-candidate-confirmed-commit-rollback",),
            (
                ("RFC6241", ("7.2", "7.5", "8.3", "8.4")),
                ("RFC6242", ("4.2", "5")),
            ),
            "client-to-server",
            "chunked",
            _expected(
                roots=("rpc",) * 3,
                message_ids=("401", "402", "403"),
                operations=("lock", "edit-config", "commit"),
                transport_event="disconnect-after-send",
            ),
        ),
        FixtureDefinition(
            "NETCONF-FIXTURE-RFC5277-SUBSCRIPTION",
            "rfc5277-subscription.wire",
            "wire-message",
            _chunked_message(subscription),
            (
                "rfc5277-stream-filter-replay",
                "rfc5277-notification-stream",
            ),
            (
                ("RFC5277", ("2.1", "3.2", "3.3", "3.6")),
                ("RFC6242", ("4.2",)),
            ),
            "client-to-server",
            "chunked",
            _expected(
                roots=("rpc",),
                message_ids=("501",),
                operations=("create-subscription",),
            ),
        ),
        FixtureDefinition(
            "NETCONF-FIXTURE-RFC5277-NOTIFICATION",
            "rfc5277-notification.wire",
            "wire-message",
            _chunked_message(notification),
            (
                "rfc5277-stream-filter-replay",
                "rfc5277-notification-stream",
            ),
            (
                ("RFC5277", ("2.2", "3.2", "3.3", "4")),
                ("RFC6242", ("4.2",)),
            ),
            "server-to-client",
            "chunked",
            _expected(roots=("notification",), operations=("notification",)),
        ),
        FixtureDefinition(
            "NETCONF-FIXTURE-YANG-LIBRARY",
            "yang-library-reply.wire",
            "wire-message",
            _chunked_message(yang_library_reply),
            ("yang-library-inventory", "stateful-netconf-datastore"),
            (
                ("RFC6241", ("4.2", "7.7")),
                ("RFC6242", ("4.2",)),
                ("RFC8525", ("3", "4")),
            ),
            "server-to-client",
            "chunked",
            _expected(
                roots=("rpc-reply",),
                message_ids=("601",),
                operations=("data",),
            ),
        ),
        FixtureDefinition(
            "NETCONF-FIXTURE-MOCK-STATE",
            "mock-state-profile.json",
            "state-profile",
            state_profile,
            ("stateful-netconf-datastore", "netconf-lock-and-error"),
            (
                ("RFC6241", ("5.1", "7.5", "7.6", "8.3", "8.4")),
                ("RFC5277", ("3.2",)),
                ("RFC8525", ("3", "4")),
            ),
            "local",
            "json",
            _expected(profile_type="netconf-state"),
        ),
        FixtureDefinition(
            "NETCONF-FIXTURE-MOCK-FAULTS",
            "mock-transport-fault-profile.json",
            "behavior-profile",
            behavior_profile,
            ("netconf-delay-and-drop",),
            (
                ("RFC6241", ("2.1", "4.5")),
                ("RFC6242", ("4.1", "5")),
            ),
            "local",
            "json",
            _expected(
                transport_event="delay-or-drop",
                profile_type="netconf-transport-fault",
            ),
        ),
    )


def _normative_snapshots(baseline: dict[str, Any]) -> list[dict[str, str]]:
    referenced_documents = {
        document_id
        for definition in fixture_definitions()
        for document_id, _ in definition.rfc_refs
    }
    snapshots: list[dict[str, str]] = []
    for document in baseline["document_snapshots"]:
        if document["id"] not in referenced_documents:
            continue
        snapshots.append(
            {
                "document_id": document["id"],
                "content_sha256": document["content"]["sha256"],
                "errata_sha256": document["errata"]["sha256"],
            }
        )
    return snapshots


def build_manifest(
    *,
    baseline_path: Path = DEFAULT_BASELINE,
) -> dict[str, Any]:
    """Build a deterministic manifest from the fixture definitions."""

    baseline = load_baseline(baseline_path)
    fixtures: list[dict[str, Any]] = []
    for definition in fixture_definitions():
        fixtures.append(
            {
                "id": definition.identifier,
                "path": definition.path,
                "kind": definition.kind,
                "sha256": hashlib.sha256(definition.content).hexdigest(),
                "bytes": len(definition.content),
                "roles": list(definition.roles),
                "rfc_refs": [
                    {
                        "document_id": document_id,
                        "sections": list(sections),
                    }
                    for document_id, sections in definition.rfc_refs
                ],
                "direction": definition.direction,
                "framing": definition.framing,
                "expected": definition.expected,
            }
        )
    return {
        "schema_version": "1.0",
        "serialization": "json-compatible-yaml-1.2",
        "schema": {
            "path": FIXTURE_SCHEMA.relative_to(ROOT).as_posix(),
            "sha256": sha256_file(FIXTURE_SCHEMA),
        },
        "baseline_id": "O-02",
        "generated_by": "tools.netconf_fixtures:1",
        "normative_snapshots": _normative_snapshots(baseline),
        "fixtures": fixtures,
    }


def write_fixture_corpus(
    output_dir: Path = DEFAULT_FIXTURE_DIR,
    *,
    baseline_path: Path = DEFAULT_BASELINE,
) -> dict[str, Any]:
    """Write exact fixture bytes and their JSON-compatible YAML manifest."""

    output_dir.mkdir(parents=True, exist_ok=True)
    for definition in fixture_definitions():
        (output_dir / definition.path).write_bytes(definition.content)
    manifest = build_manifest(baseline_path=baseline_path)
    (output_dir / "manifest.yaml").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    return manifest


def load_manifest(path: Path = DEFAULT_MANIFEST) -> dict[str, Any]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("NETCONF fixture manifest root must be an object")
    return data


def decode_chunked_stream(data: bytes) -> tuple[bytes, ...]:
    """Decode one or more complete RFC 6242 base:1.1 messages."""

    messages: list[bytes] = []
    offset = 0
    while offset < len(data):
        chunks: list[bytes] = []
        while True:
            if data.startswith(b"\n##\n", offset):
                if not chunks:
                    raise ValueError("chunked message must contain at least one chunk")
                messages.append(b"".join(chunks))
                offset += 4
                break
            if not data.startswith(b"\n#", offset):
                raise ValueError(f"invalid chunk prefix at offset {offset}")
            header_end = data.find(b"\n", offset + 2)
            if header_end < 0:
                raise ValueError("unterminated chunk header")
            size_text = data[offset + 2 : header_end]
            if not size_text.isdigit() or size_text.startswith(b"0") or len(size_text) > 10:
                raise ValueError("invalid NETCONF chunk size")
            size = int(size_text)
            if size < 1 or size > 4_294_967_295:
                raise ValueError("NETCONF chunk size is outside RFC 6242 bounds")
            chunk_start = header_end + 1
            chunk_end = chunk_start + size
            if chunk_end > len(data):
                raise ValueError("chunk length exceeds available bytes")
            chunks.append(data[chunk_start:chunk_end])
            offset = chunk_end
    if not messages:
        raise ValueError("chunked stream must contain at least one message")
    return tuple(messages)


def _decode_eom(data: bytes) -> tuple[bytes, ...]:
    if not data.endswith(_EOM):
        raise ValueError("base:1.0 message does not end with the EOM delimiter")
    parts = data.split(_EOM)
    if parts[-1] != b"" or any(not part for part in parts[:-1]):
        raise ValueError("invalid base:1.0 EOM framing")
    return tuple(parts[:-1])


def _local_name(name: str) -> str:
    return name.rsplit("}", 1)[-1]


def _xml_projection(payload: bytes) -> tuple[str, str | None, str]:
    lowered = payload.lower()
    if b"<!doctype" in lowered or b"<!entity" in lowered:
        raise ValueError("DTD and entity declarations are forbidden")
    try:
        root = ET.fromstring(payload)
    except ET.ParseError as error:
        raise ValueError(f"invalid XML: {error}") from error
    root_name = _local_name(root.tag)
    message_id = next(
        (value for name, value in root.attrib.items() if _local_name(name) == "message-id"),
        None,
    )
    children = list(root)
    if root_name in {"rpc", "rpc-reply"}:
        if not children:
            raise ValueError(f"{root_name} must contain an operation or result")
        operation = _local_name(children[0].tag)
    else:
        operation = root_name
    return root_name, message_id, operation


def _required_roles(baseline: dict[str, Any]) -> set[str]:
    return {
        role
        for record in baseline["records"]
        if record["protocol"] == "NETCONF"
        for role in record["golden_fixtures"]["required_roles"]
    }


def _field_errors(
    value: Any,
    expected_fields: set[str],
    *,
    prefix: str,
) -> list[str]:
    if not isinstance(value, dict):
        return [f"{prefix}: expected an object"]
    errors: list[str] = []
    missing = sorted(expected_fields - set(value))
    extra = sorted(set(value) - expected_fields)
    if missing:
        errors.append(f"{prefix}: missing fields: {', '.join(missing)}")
    if extra:
        errors.append(f"{prefix}: unexpected fields: {', '.join(extra)}")
    return errors


def validate_fixture_corpus(
    manifest: dict[str, Any],
    *,
    fixture_dir: Path = DEFAULT_FIXTURE_DIR,
    baseline_path: Path = DEFAULT_BASELINE,
) -> FixtureValidation:
    """Validate hashes, RFC bindings, framing, XML semantics, and role coverage."""

    errors = _field_errors(manifest, _MANIFEST_FIELDS, prefix="root")
    baseline = load_baseline(baseline_path)
    expected_manifest = build_manifest(baseline_path=baseline_path)
    if manifest != expected_manifest:
        errors.append("manifest differs from the deterministic generator")

    if manifest.get("schema") != expected_manifest["schema"]:
        errors.append("schema path/hash does not match the committed schema")
    if manifest.get("normative_snapshots") != expected_manifest["normative_snapshots"]:
        errors.append("normative RFC/errata snapshots do not match O-02")

    documents = {document["id"] for document in baseline.get("document_snapshots", [])}
    required_roles = _required_roles(baseline)
    covered_roles: set[str] = set()
    identifiers: list[str] = []
    paths: list[str] = []
    fixtures = manifest.get("fixtures")
    if not isinstance(fixtures, list):
        errors.append("fixtures: expected a list")
        fixtures = []

    for index, fixture in enumerate(fixtures):
        prefix = f"fixtures[{index}]"
        errors.extend(_field_errors(fixture, _FIXTURE_FIELDS, prefix=prefix))
        if not isinstance(fixture, dict):
            continue
        identifier = fixture.get("id")
        if isinstance(identifier, str):
            identifiers.append(identifier)
            prefix = identifier
        else:
            errors.append(f"{prefix}: id must be a string")

        relative_path = fixture.get("path")
        if not isinstance(relative_path, str):
            errors.append(f"{prefix}: path must be a string")
            continue
        paths.append(relative_path)
        pure_path = PurePosixPath(relative_path)
        if pure_path.is_absolute() or len(pure_path.parts) != 1 or ".." in pure_path.parts:
            errors.append(f"{prefix}: path must be one safe relative filename")
            continue
        artifact_path = fixture_dir / relative_path
        if not artifact_path.is_file():
            errors.append(f"{prefix}: fixture file is missing")
            continue
        content = artifact_path.read_bytes()
        if fixture.get("bytes") != len(content):
            errors.append(f"{prefix}: byte count does not match")
        digest = fixture.get("sha256")
        if not isinstance(digest, str) or not _SHA256.fullmatch(digest):
            errors.append(f"{prefix}: sha256 must be a lowercase SHA-256")
        elif digest != hashlib.sha256(content).hexdigest():
            errors.append(f"{prefix}: SHA-256 does not match")

        roles = fixture.get("roles")
        if not isinstance(roles, list) or not roles:
            errors.append(f"{prefix}: roles must be a non-empty list")
            roles = []
        else:
            covered_roles.update(role for role in roles if isinstance(role, str))
            unknown_roles = sorted(set(roles) - required_roles)
            if unknown_roles:
                errors.append(f"{prefix}: unknown O-02 roles: {unknown_roles}")

        references = fixture.get("rfc_refs")
        if not isinstance(references, list) or not references:
            errors.append(f"{prefix}: rfc_refs must be a non-empty list")
        else:
            for reference in references:
                if not isinstance(reference, dict):
                    errors.append(f"{prefix}: RFC reference must be an object")
                    continue
                if reference.get("document_id") not in documents:
                    errors.append(f"{prefix}: dangling RFC document {reference.get('document_id')}")
                sections = reference.get("sections")
                if not isinstance(sections, list) or not sections:
                    errors.append(f"{prefix}: RFC sections must be non-empty")

        expected = fixture.get("expected")
        errors.extend(_field_errors(expected, _EXPECTED_FIELDS, prefix=f"{prefix}.expected"))
        if not isinstance(expected, dict):
            continue
        framing = fixture.get("framing")
        kind = fixture.get("kind")
        if framing == "eom":
            try:
                messages = _decode_eom(content)
            except ValueError as error:
                errors.append(f"{prefix}: {error}")
                continue
        elif framing == "chunked":
            try:
                messages = decode_chunked_stream(content)
            except ValueError as error:
                errors.append(f"{prefix}: {error}")
                continue
        elif framing == "json":
            if kind not in {"state-profile", "behavior-profile"}:
                errors.append(f"{prefix}: JSON framing requires a profile kind")
            try:
                profile = json.loads(content)
            except (UnicodeDecodeError, json.JSONDecodeError) as error:
                errors.append(f"{prefix}: invalid JSON profile: {error}")
                continue
            if profile.get("profile_type") != expected.get("profile_type"):
                errors.append(f"{prefix}: profile_type does not match")
            if expected.get("message_count") != 0:
                errors.append(f"{prefix}: JSON profile message_count must be zero")
            continue
        else:
            errors.append(f"{prefix}: unsupported framing {framing!r}")
            continue

        projections: list[tuple[str, str | None, str]] = []
        for message in messages:
            try:
                projections.append(_xml_projection(message))
            except ValueError as error:
                errors.append(f"{prefix}: {error}")
        roots = [projection[0] for projection in projections]
        message_ids = [projection[1] for projection in projections if projection[1] is not None]
        operations = [projection[2] for projection in projections]
        if expected.get("message_count") != len(messages):
            errors.append(f"{prefix}: message_count does not match decoded stream")
        if expected.get("xml_roots") != roots:
            errors.append(f"{prefix}: xml_roots do not match decoded stream")
        if expected.get("message_ids") != message_ids:
            errors.append(f"{prefix}: message_ids do not match decoded stream")
        if expected.get("operations") != operations:
            errors.append(f"{prefix}: operations do not match decoded stream")

    for label, values in (("fixture IDs", identifiers), ("fixture paths", paths)):
        duplicates = sorted(value for value in set(values) if values.count(value) > 1)
        if duplicates:
            errors.append(f"duplicate {label}: {', '.join(duplicates)}")

    missing_roles = sorted(required_roles - covered_roles)
    if missing_roles:
        errors.append(f"required O-02 fixture roles are uncovered: {missing_roles}")

    expected_files = set(paths) | {"manifest.yaml"}
    actual_files = {path.name for path in fixture_dir.iterdir() if path.is_file()}
    if actual_files != expected_files:
        errors.append(
            "fixture directory file set mismatch; "
            f"missing={sorted(expected_files - actual_files)}, "
            f"extra={sorted(actual_files - expected_files)}"
        )
    return FixtureValidation(tuple(errors), tuple(sorted(covered_roles)))


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)

    generate = subparsers.add_parser("generate", help="write the deterministic corpus")
    generate.add_argument("--output-dir", type=Path, default=DEFAULT_FIXTURE_DIR)
    generate.add_argument("--baseline", type=Path, default=DEFAULT_BASELINE)

    check = subparsers.add_parser("check", help="validate the committed corpus")
    check.add_argument("--fixture-dir", type=Path, default=DEFAULT_FIXTURE_DIR)
    check.add_argument("--baseline", type=Path, default=DEFAULT_BASELINE)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    if args.command == "generate":
        manifest = write_fixture_corpus(
            args.output_dir,
            baseline_path=args.baseline,
        )
        print(f"Generated NETCONF golden fixtures: {len(manifest['fixtures'])} artifacts")
        return 0

    manifest_path = args.fixture_dir / "manifest.yaml"
    try:
        manifest = load_manifest(manifest_path)
        validation = validate_fixture_corpus(
            manifest,
            fixture_dir=args.fixture_dir,
            baseline_path=args.baseline,
        )
    except (OSError, ValueError, json.JSONDecodeError) as error:
        print(f"ERROR: cannot validate NETCONF fixtures: {error}", file=sys.stderr)
        return 1
    if validation.errors:
        for error in validation.errors:
            print(f"ERROR: {error}", file=sys.stderr)
        return 1
    print(
        "NETCONF golden fixtures OK: "
        f"{len(manifest['fixtures'])} artifacts, "
        f"{len(validation.covered_roles)} O-02 roles"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
