from __future__ import annotations

import base64
import hashlib
import json
import os
import socket
import subprocess
import sys
import unittest
from contextlib import contextmanager
from pathlib import Path

from netverify.engine.process_supervisor import WindowsJobLimits
from netverify.engine.worker_isolation import (
    BoundedWorkerRunner,
    WorkerIsolationError,
    WorkerOperationContract,
    WorkerRequest,
    WorkerRole,
    WorkerValueType,
)
from netverify.engine.worker_privilege import (
    PowerShellWorkerDaclInspector,
    WorkerPrivilegeError,
    WorkerPrivilegePolicy,
    ensure_worker_app_container,
    protected_object_hash,
)

_ROOT = Path(__file__).resolve().parents[1]
_WORKER = _ROOT / "tests" / "fixtures" / "bounded_worker.py"
_BOUNDARY_SID = "S-1-5-21-246813579-135792468-112233445-7"
_LIMITS = WindowsJobLimits(
    cpu_rate_percent=25,
    job_memory_bytes=256 * 1024 * 1024,
    active_process_limit=2,
)


def _powershell(script: str, environment: dict[str, str]) -> str:
    encoded = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
    completed = subprocess.run(
        ["powershell", "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded],
        check=True,
        capture_output=True,
        encoding="utf-8",
        env={**os.environ, **environment},
        timeout=30,
    )
    return completed.stdout.strip()


@contextmanager
def _temporary_boundary_acl(allow_sid: str, protected_path: Path | None = None):
    runtime_paths = tuple(
        dict.fromkeys(
            str(path.resolve())
            for path in (
                _ROOT,
                Path(sys.prefix),
                Path(sys.base_prefix),
                _ROOT / "src",
                _ROOT / "tests",
                _ROOT / "tests" / "fixtures",
                _WORKER,
            )
        )
    )
    environment = {
        "NVS_WORKER_ACL_PATHS": json.dumps(runtime_paths),
        "NVS_WORKER_BOUNDARY_SID": _BOUNDARY_SID,
        "NVS_WORKER_ALLOW_SID": allow_sid,
        "NVS_WORKER_PROTECTED_PATH": "" if protected_path is None else str(protected_path),
    }
    receipt = json.loads(
        _powershell(
            r"""
$runtimePaths = ConvertFrom-Json $env:NVS_WORKER_ACL_PATHS
$protectedPath = $env:NVS_WORKER_PROTECTED_PATH
$allowSid = [System.Security.Principal.SecurityIdentifier]::new(
    $env:NVS_WORKER_ALLOW_SID
)
$records = @()
foreach ($runtimePath in $runtimePaths) {
    $runtimeAcl = Get-Acl -LiteralPath $runtimePath
    $records += @{path=$runtimePath; sddl=$runtimeAcl.Sddl}
    $item = Get-Item -LiteralPath $runtimePath
    if ($item.PSIsContainer) {
        $inheritance = [System.Security.AccessControl.InheritanceFlags]::ContainerInherit
        $objectInherit = [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
        $inheritance = $inheritance -bor $objectInherit
    } else {
        $inheritance = [System.Security.AccessControl.InheritanceFlags]::None
    }
    $allow = [System.Security.AccessControl.FileSystemAccessRule]::new(
        $allowSid,
        [System.Security.AccessControl.FileSystemRights]::ReadAndExecute,
        $inheritance,
        [System.Security.AccessControl.PropagationFlags]::None,
        [System.Security.AccessControl.AccessControlType]::Allow
    )
    [void]$runtimeAcl.AddAccessRule($allow)
    Set-Acl -LiteralPath $runtimePath -AclObject $runtimeAcl
}
$protectedSddl = $null
if ($protectedPath) {
    $denySid = [System.Security.Principal.SecurityIdentifier]::new(
        $env:NVS_WORKER_BOUNDARY_SID
    )
    $protectedAcl = Get-Acl -LiteralPath $protectedPath
    $protectedSddl = $protectedAcl.Sddl
    $deny = [System.Security.AccessControl.FileSystemAccessRule]::new(
        $denySid,
        [System.Security.AccessControl.FileSystemRights]::Read,
        [System.Security.AccessControl.AccessControlType]::Deny
    )
    [void]$protectedAcl.AddAccessRule($deny)
    Set-Acl -LiteralPath $protectedPath -AclObject $protectedAcl
}
@{records=$records; protected_sddl=$protectedSddl} |
    ConvertTo-Json -Compress
""",
            environment,
        )
    )
    try:
        yield
    finally:
        environment["NVS_WORKER_ACL_RECORDS"] = json.dumps(receipt["records"])
        environment["NVS_WORKER_PROTECTED_SDDL"] = receipt.get("protected_sddl") or ""
        _powershell(
            r"""
$records = ConvertFrom-Json $env:NVS_WORKER_ACL_RECORDS
foreach ($record in $records) {
    $runtimeAcl = Get-Acl -LiteralPath $record.path
    $runtimeAcl.SetSecurityDescriptorSddlForm($record.sddl)
    Set-Acl -LiteralPath $record.path -AclObject $runtimeAcl
}
if ($env:NVS_WORKER_PROTECTED_PATH -and $env:NVS_WORKER_PROTECTED_SDDL) {
    $protectedAcl = Get-Acl -LiteralPath $env:NVS_WORKER_PROTECTED_PATH
    $protectedAcl.SetSecurityDescriptorSddlForm($env:NVS_WORKER_PROTECTED_SDDL)
    Set-Acl -LiteralPath $env:NVS_WORKER_PROTECTED_PATH -AclObject $protectedAcl
}
""",
            environment,
        )


@unittest.skipUnless(os.name == "nt", "Windows restricted-token boundary test")
class WorkerPrivilegeBoundaryTest(unittest.TestCase):
    def test_restricted_token_low_integrity_and_exact_handle_bus(self) -> None:
        protected_path = _ROOT / "pyproject.toml"
        policy = WorkerPrivilegePolicy(
            _BOUNDARY_SID,
            (protected_object_hash(protected_path),),
        )
        app_container_sid = ensure_worker_app_container(policy.app_container_profile)
        payload = b'{"name":"router-1"}'
        with _temporary_boundary_acl(app_container_sid, protected_path):
            execution = BoundedWorkerRunner(
                [sys.executable, str(_WORKER)],
                cwd=_ROOT,
                role=WorkerRole.PARSER,
                contracts=(
                    WorkerOperationContract(
                        "parse-json",
                        {
                            "field_count": WorkerValueType.INTEGER,
                            "payload_sha256": WorkerValueType.SHA256,
                        },
                    ),
                ),
                limits=_LIMITS,
                timeout_seconds=10.0,
                privilege_policy=policy,
                dacl_inspector=PowerShellWorkerDaclInspector((protected_path,)),
            ).execute(
                WorkerRequest("restricted-parser-1", WorkerRole.PARSER, "parse-json", payload)
            )

        self.assertEqual(execution.result.result["field_count"], 1)
        self.assertEqual(
            execution.result.result["payload_sha256"],
            hashlib.sha256(payload).hexdigest(),
        )
        privilege = execution.evidence.privilege
        self.assertIsNotNone(privilege)
        self.assertEqual(privilege.token.integrity_sid, "S-1-16-4096")
        self.assertIn(
            privilege.token.enabled_privileges,
            {(), ("SeChangeNotifyPrivilege",)},
        )
        self.assertIn(_BOUNDARY_SID, privilege.token.restricted_sids)
        self.assertEqual(
            privilege.handles.handle_kinds,
            ("REQUEST_READ", "RESPONSE_WRITE"),
        )
        self.assertFalse(privilege.job_is_security_boundary)

    def test_direct_network_probe_is_denied_by_restricted_token(self) -> None:
        protected_path = _ROOT / "pyproject.toml"
        policy = WorkerPrivilegePolicy(
            _BOUNDARY_SID,
            (protected_object_hash(protected_path),),
        )
        app_container_sid = ensure_worker_app_container(policy.app_container_profile)
        with (
            socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener,
            _temporary_boundary_acl(app_container_sid, protected_path),
        ):
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            payload = json.dumps(
                {
                    "host": "127.0.0.1",
                    "port": listener.getsockname()[1],
                    "protected_path": str(protected_path),
                }
            ).encode()
            execution = BoundedWorkerRunner(
                [sys.executable, str(_WORKER)],
                cwd=_ROOT,
                role=WorkerRole.PARSER,
                contracts=(
                    WorkerOperationContract(
                        "probe-privilege-boundary",
                        {
                            "direct_network_connected": WorkerValueType.BOOLEAN,
                            "direct_socket_created": WorkerValueType.BOOLEAN,
                            "protected_opened": WorkerValueType.BOOLEAN,
                        },
                    ),
                ),
                limits=_LIMITS,
                timeout_seconds=10.0,
                privilege_policy=policy,
                dacl_inspector=PowerShellWorkerDaclInspector((protected_path,)),
            ).execute(
                WorkerRequest(
                    "restricted-parser-2",
                    WorkerRole.PARSER,
                    "probe-privilege-boundary",
                    payload,
                )
            )
        self.assertFalse(execution.result.result["direct_network_connected"])
        self.assertFalse(execution.result.result["protected_opened"])

    def test_exact_brokered_socket_crosses_capability_free_app_container(self) -> None:
        protected_path = _ROOT / "pyproject.toml"
        policy = WorkerPrivilegePolicy(
            _BOUNDARY_SID,
            (protected_object_hash(protected_path),),
            allow_brokered_socket=True,
        )
        app_container_sid = ensure_worker_app_container(policy.app_container_profile)
        with (
            socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener,
            _temporary_boundary_acl(app_container_sid, protected_path),
        ):
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            with socket.create_connection(listener.getsockname()) as peer:
                brokered, _ = listener.accept()
                with brokered:
                    execution = BoundedWorkerRunner(
                        [sys.executable, str(_WORKER)],
                        cwd=_ROOT,
                        role=WorkerRole.PARSER,
                        contracts=(
                            WorkerOperationContract(
                                "probe-brokered-socket",
                                {"sent_bytes": WorkerValueType.INTEGER},
                            ),
                        ),
                        limits=_LIMITS,
                        timeout_seconds=10.0,
                        privilege_policy=policy,
                        dacl_inspector=PowerShellWorkerDaclInspector((protected_path,)),
                    ).execute(
                        WorkerRequest(
                            "restricted-parser-3",
                            WorkerRole.PARSER,
                            "probe-brokered-socket",
                            b"brokered",
                        ),
                        brokered_socket=brokered,
                    )
                received = peer.recv(64)
        self.assertEqual(received, b"brokered-worker-message")
        self.assertEqual(execution.result.result["sent_bytes"], len(received))
        self.assertEqual(
            execution.evidence.privilege.handles.handle_kinds,
            ("REQUEST_READ", "RESPONSE_WRITE", "BROKERED_SOCKET"),
        )

    def test_generic_shell_operation_is_rejected_before_mutation(self) -> None:
        marker = _ROOT / ".codex-tmp" / "worker-privilege-mutation-marker"
        marker.parent.mkdir(parents=True, exist_ok=True)
        if marker.exists():
            marker.unlink()
        runner = BoundedWorkerRunner(
            [sys.executable, str(_WORKER)],
            cwd=_ROOT,
            role=WorkerRole.PARSER,
            contracts=(
                WorkerOperationContract(
                    "parse-json",
                    {
                        "field_count": WorkerValueType.INTEGER,
                        "payload_sha256": WorkerValueType.SHA256,
                    },
                ),
            ),
            limits=_LIMITS,
        )
        with self.assertRaises(WorkerIsolationError) as captured:
            runner.execute(
                WorkerRequest(
                    "restricted-parser-4",
                    WorkerRole.PARSER,
                    "generic-shell",
                    str(marker).encode(),
                )
            )
        self.assertEqual(captured.exception.code, "WORKER_OPERATION_UNSUPPORTED")
        self.assertFalse(marker.exists())

    def test_missing_explicit_protected_object_deny_fails_before_launch(self) -> None:
        protected_path = _ROOT / "pyproject.toml"
        policy = WorkerPrivilegePolicy(
            _BOUNDARY_SID,
            (protected_object_hash(protected_path),),
        )
        runner = BoundedWorkerRunner(
            [sys.executable, str(_WORKER)],
            cwd=_ROOT,
            role=WorkerRole.PARSER,
            contracts=(
                WorkerOperationContract(
                    "parse-json",
                    {
                        "field_count": WorkerValueType.INTEGER,
                        "payload_sha256": WorkerValueType.SHA256,
                    },
                ),
            ),
            limits=_LIMITS,
            privilege_policy=policy,
            dacl_inspector=PowerShellWorkerDaclInspector((protected_path,)),
        )
        with self.assertRaises(WorkerPrivilegeError) as captured:
            runner.execute(
                WorkerRequest(
                    "restricted-parser-5",
                    WorkerRole.PARSER,
                    "parse-json",
                    b"{}",
                )
            )
        self.assertEqual(captured.exception.code, "WORKER_DACL_UNSAFE")


if __name__ == "__main__":
    unittest.main()
