"""Product-facing read-only Windows listener preflight composition."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import asdict
from enum import Enum
from typing import Any

from netverify.windows import (
    AddressFamily,
    ListenerEndpointPlan,
    ListenerScope,
    PowerShellWindowsPreflightInspector,
    TransportProtocol,
    WindowsPreflightPlan,
    WindowsPreflightService,
)

from .netconf_service import WorkbenchServiceError


class WindowsPreflightWorkbenchService:
    """Validate a planned listener set and release every diagnostic socket before return."""

    def __init__(self, service: WindowsPreflightService | None = None) -> None:
        self._service = service or WindowsPreflightService(
            PowerShellWindowsPreflightInspector()
        )

    def run(self, payload: Mapping[str, Any]) -> dict[str, object]:
        if not isinstance(payload, Mapping):
            raise WorkbenchServiceError(
                "WINDOWS_PREFLIGHT_INPUT_INVALID",
                "Windows 사전점검 요청 형식이 올바르지 않습니다.",
            )
        raw_endpoints = payload.get("endpoints")
        if (
            not isinstance(raw_endpoints, list)
            or not raw_endpoints
            or len(raw_endpoints) > 32
            or any(not isinstance(item, Mapping) for item in raw_endpoints)
        ):
            raise WorkbenchServiceError(
                "WINDOWS_PREFLIGHT_ENDPOINTS_INVALID",
                "사전점검 endpoint는 1~32개 목록이어야 합니다.",
            )
        external_confirmed = payload.get("external_listener_confirmed", False)
        if not isinstance(external_confirmed, bool):
            raise WorkbenchServiceError(
                "WINDOWS_PREFLIGHT_CONFIRMATION_INVALID",
                "외부 listener 확인 값이 올바르지 않습니다.",
            )
        try:
            endpoints = tuple(self._endpoint(item) for item in raw_endpoints)
        except (TypeError, ValueError) as cause:
            raise WorkbenchServiceError(
                "WINDOWS_PREFLIGHT_ENDPOINT_INVALID",
                str(cause) or "endpoint 계획이 올바르지 않습니다.",
            ) from cause
        external = tuple(
            endpoint for endpoint in endpoints if endpoint.scope is ListenerScope.LAB_NIC
        )
        if external and not external_confirmed:
            raise WorkbenchServiceError(
                "WINDOWS_PREFLIGHT_EXTERNAL_CONFIRMATION_REQUIRED",
                "LAB NIC listener 계획을 검사하려면 외부 노출 확인이 필요합니다.",
            )
        plan = WindowsPreflightPlan(
            endpoints=endpoints,
            safety_classes=(
                frozenset({"EXTERNAL_LISTENER"}) if external else frozenset()
            ),
            require_firewall_scoped=True,
            require_remote_probe_verified=False,
        )
        lease = self._service.preflight(plan)
        try:
            report = lease.report
            return {
                "schema_version": "netverify-windows-preflight-workbench/v1",
                "ready": report.ready,
                "checked_at_ns": report.checked_at_ns,
                "endpoint_set_sha256": report.endpoint_set_sha256,
                "endpoints": [_json_value(asdict(endpoint)) for endpoint in endpoints],
                "local": _json_value(asdict(report.local)),
                "firewall": _json_value(asdict(report.firewall)),
                "remote": _json_value(asdict(report.remote)),
                "issues": [_json_value(asdict(issue)) for issue in report.issues],
                "diagnostic_socket_reserved": lease.active,
                "diagnostic_socket_released": True,
                "host_mutated": False,
                "service_actions": [],
                "firewall_actions": [],
                "remote_probe_required": False,
                "remote_probe_note": (
                    "프로토콜별 원격 경로 검증은 실제 기능 시작 단계에서 수행합니다."
                ),
            }
        finally:
            lease.close()

    @staticmethod
    def _endpoint(payload: Mapping[str, object]) -> ListenerEndpointPlan:
        scope = ListenerScope(_required_text(payload.get("scope"), "scope").upper())
        if scope is ListenerScope.WILDCARD:
            raise ValueError(
                "Wildcard listener는 검증된 서명 정책 발급 경로에서만 사용할 수 있습니다."
            )
        external = scope is ListenerScope.LAB_NIC
        remote_cidrs_value = payload.get("remote_cidrs", [])
        if not isinstance(remote_cidrs_value, list) or any(
            not isinstance(value, str) for value in remote_cidrs_value
        ):
            raise ValueError("remote_cidrs must be a text list")
        interface_index = _optional_positive_integer(
            payload.get("selected_interface_index"), "selected_interface_index"
        )
        lease_seconds = _optional_positive_integer(
            payload.get("lease_seconds"), "lease_seconds"
        )
        return ListenerEndpointPlan(
            endpoint_id=_required_text(payload.get("endpoint_id"), "endpoint_id"),
            family=AddressFamily(_required_text(payload.get("family"), "family").upper()),
            protocol=TransportProtocol(
                _required_text(payload.get("protocol"), "protocol").upper()
            ),
            address=_required_text(payload.get("address"), "address"),
            port=_positive_integer(payload.get("port"), "port"),
            scope=scope,
            dual_stack=_boolean(payload.get("dual_stack", False), "dual_stack"),
            selected_interface_index=interface_index if external else None,
            remote_cidrs=(
                tuple(value.strip() for value in remote_cidrs_value if value.strip())
                if external
                else ()
            ),
            firewall_rule_name=(
                _optional_text(payload.get("firewall_rule_name")) if external else None
            ),
            program_path=_optional_text(payload.get("program_path")) if external else None,
            lease_id=_optional_text(payload.get("lease_id")) if external else None,
            lease_seconds=lease_seconds if external else None,
            allow_dynamic_port=_boolean(
                payload.get("allow_dynamic_port", False), "allow_dynamic_port"
            ),
        )


def _json_value(value: object) -> object:
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, dict):
        return {str(key): _json_value(item) for key, item in value.items()}
    if isinstance(value, list | tuple):
        return [_json_value(item) for item in value]
    return value


def _required_text(value: object, label: str) -> str:
    if not isinstance(value, str) or not value.strip() or value != value.strip():
        raise ValueError(f"{label} must be non-empty trimmed text")
    return value


def _optional_text(value: object) -> str | None:
    if value in {None, ""}:
        return None
    if not isinstance(value, str) or value != value.strip():
        raise ValueError("optional text must be trimmed")
    return value


def _positive_integer(value: object, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ValueError(f"{label} must be a positive integer")
    return value


def _optional_positive_integer(value: object, label: str) -> int | None:
    if value in {None, 0, ""}:
        return None
    return _positive_integer(value, label)


def _boolean(value: object, label: str) -> bool:
    if not isinstance(value, bool):
        raise ValueError(f"{label} must be boolean")
    return value
