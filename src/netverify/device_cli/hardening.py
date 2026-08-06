"""Versioned SSH algorithm and bounded prompt policies for device CLIs."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from enum import Enum

import asyncssh

from netverify.scenario.bounded_regex import (
    BoundedRegex,
    BoundedRegexError,
    compile_bounded_regex,
)

_WEAK_KEX = frozenset(
    {
        "diffie-hellman-group-exchange-sha1",
        "diffie-hellman-group1-sha1",
        "diffie-hellman-group14-sha1",
    }
)
_WEAK_HOST_KEYS = frozenset({"ssh-dss", "ssh-rsa"})
_WEAK_MACS = frozenset({"hmac-md5", "hmac-md5-96", "hmac-sha1", "hmac-sha1-96"})
_AEAD_CIPHERS = frozenset(
    {
        "aes128-gcm@openssh.com",
        "aes256-gcm@openssh.com",
        "chacha20-poly1305@openssh.com",
    }
)


class CliSshHardeningError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(message)


class CliPromptGuardError(CliSshHardeningError):
    pass


class CliSshFailureKind(str, Enum):
    PROMPT_NOT_FOUND = "prompt-not-found"
    READ_TIMEOUT = "read-timeout"
    CHANNEL_CLOSED = "channel-closed"


def _validate_algorithm_list(
    label: str,
    values: tuple[str, ...],
    *,
    weak: frozenset[str] = frozenset(),
    reject_cbc: bool = False,
) -> None:
    if not values or len(values) > 128:
        raise CliSshHardeningError(
            "CLI_SSH_ALGORITHM_POLICY_INVALID",
            f"CLI SSH {label} allowlist must contain 1 to 128 entries.",
        )
    if len(set(values)) != len(values):
        raise CliSshHardeningError(
            "CLI_SSH_ALGORITHM_POLICY_INVALID",
            f"CLI SSH {label} allowlist cannot contain duplicates.",
        )
    for value in values:
        if (
            not value
            or value != value.strip()
            or len(value) > 128
            or value.startswith(("+", "-", "^"))
            or "*" in value
            or "?" in value
        ):
            raise CliSshHardeningError(
                "CLI_SSH_ALGORITHM_POLICY_INVALID",
                f"CLI SSH {label} entries must be exact algorithm names.",
            )
        if value in weak or (reject_cbc and ("-cbc" in value or value == "3des-cbc")):
            raise CliSshHardeningError(
                "CLI_SSH_WEAK_ALGORITHM_REJECTED",
                f"Weak CLI SSH {label} algorithm is prohibited: {value}",
            )
        lowered = value.lower()
        weak_by_family = (
            (label == "KEX" and "sha1" in lowered)
            or (label == "host-key" and ("ssh-rsa" in lowered or "ssh-dss" in lowered))
            or (
                label == "cipher"
                and any(
                    token in lowered for token in ("cbc", "3des", "arcfour", "blowfish", "cast128")
                )
            )
            or (
                label == "MAC"
                and any(token in lowered for token in ("md5", "sha1", "-96", "umac-64"))
            )
        )
        if weak_by_family:
            raise CliSshHardeningError(
                "CLI_SSH_WEAK_ALGORITHM_REJECTED",
                f"Weak CLI SSH {label} algorithm family is prohibited: {value}",
            )


@dataclass(frozen=True, slots=True)
class CliSshAlgorithmPolicy:
    policy_id: str
    version: int
    kex_algorithms: tuple[str, ...]
    host_key_algorithms: tuple[str, ...]
    encryption_algorithms: tuple[str, ...]
    mac_algorithms: tuple[str, ...]

    def __post_init__(self) -> None:
        if not self.policy_id.strip() or len(self.policy_id) > 128:
            raise CliSshHardeningError(
                "CLI_SSH_ALGORITHM_POLICY_INVALID", "CLI SSH algorithm policy_id is invalid."
            )
        if isinstance(self.version, bool) or not isinstance(self.version, int) or self.version < 1:
            raise CliSshHardeningError(
                "CLI_SSH_ALGORITHM_POLICY_INVALID",
                "CLI SSH algorithm policy version must be positive.",
            )
        _validate_algorithm_list("KEX", self.kex_algorithms, weak=_WEAK_KEX)
        _validate_algorithm_list("host-key", self.host_key_algorithms, weak=_WEAK_HOST_KEYS)
        _validate_algorithm_list("cipher", self.encryption_algorithms, reject_cbc=True)
        _validate_algorithm_list("MAC", self.mac_algorithms, weak=_WEAK_MACS)
        try:
            asyncssh.SSHClientConnectionOptions(
                config=None,
                kex_algs=self.kex_algorithms,
                server_host_key_algs=self.host_key_algorithms,
                encryption_algs=self.encryption_algorithms,
                mac_algs=self.mac_algorithms,
                compression_algs=("none",),
            )
        except ValueError:
            raise CliSshHardeningError(
                "CLI_SSH_ALGORITHM_UNSUPPORTED",
                "CLI SSH algorithm policy contains an unsupported exact algorithm.",
            ) from None

    @property
    def sha256(self) -> str:
        payload = json.dumps(
            {
                "encryption_algorithms": self.encryption_algorithms,
                "host_key_algorithms": self.host_key_algorithms,
                "kex_algorithms": self.kex_algorithms,
                "mac_algorithms": self.mac_algorithms,
                "policy_id": self.policy_id,
                "version": self.version,
            },
            ensure_ascii=True,
            separators=(",", ":"),
            sort_keys=True,
        ).encode("ascii")
        return hashlib.sha256(payload).hexdigest()

    def verify_negotiated(
        self,
        *,
        host_key_algorithm: str,
        send_cipher: str,
        recv_cipher: str,
        send_mac: str,
        recv_mac: str,
    ) -> None:
        if host_key_algorithm not in self.host_key_algorithms:
            raise CliSshHardeningError(
                "CLI_SSH_HOST_KEY_ALGORITHM_VIOLATION",
                "Negotiated SSH host-key algorithm is outside the exact allowlist.",
            )
        if (
            send_cipher not in self.encryption_algorithms
            or recv_cipher not in self.encryption_algorithms
        ):
            raise CliSshHardeningError(
                "CLI_SSH_CIPHER_POLICY_VIOLATION",
                "Negotiated SSH cipher is outside the exact allowlist.",
            )
        if send_cipher not in _AEAD_CIPHERS and send_mac not in self.mac_algorithms:
            raise CliSshHardeningError(
                "CLI_SSH_MAC_POLICY_VIOLATION",
                "Negotiated SSH send MAC is outside the exact allowlist.",
            )
        if recv_cipher not in _AEAD_CIPHERS and recv_mac not in self.mac_algorithms:
            raise CliSshHardeningError(
                "CLI_SSH_MAC_POLICY_VIOLATION",
                "Negotiated SSH receive MAC is outside the exact allowlist.",
            )


DEFAULT_CLI_SSH_ALGORITHM_POLICY = CliSshAlgorithmPolicy(
    policy_id="CLI-SSH-V1-2026-08",
    version=1,
    kex_algorithms=(
        "mlkem768x25519-sha256",
        "curve25519-sha256",
        "curve25519-sha256@libssh.org",
        "ecdh-sha2-nistp256",
        "ecdh-sha2-nistp384",
        "ecdh-sha2-nistp521",
        "diffie-hellman-group18-sha512",
        "diffie-hellman-group16-sha512",
        "diffie-hellman-group14-sha256",
    ),
    host_key_algorithms=(
        "ssh-ed25519-cert-v01@openssh.com",
        "ecdsa-sha2-nistp256-cert-v01@openssh.com",
        "rsa-sha2-512-cert-v01@openssh.com",
        "rsa-sha2-256-cert-v01@openssh.com",
        "ssh-ed25519",
        "ecdsa-sha2-nistp256",
        "ecdsa-sha2-nistp384",
        "ecdsa-sha2-nistp521",
        "rsa-sha2-512",
        "rsa-sha2-256",
    ),
    encryption_algorithms=(
        "chacha20-poly1305@openssh.com",
        "aes256-gcm@openssh.com",
        "aes128-gcm@openssh.com",
        "aes256-ctr",
        "aes192-ctr",
        "aes128-ctr",
    ),
    mac_algorithms=(
        "hmac-sha2-512-etm@openssh.com",
        "hmac-sha2-256-etm@openssh.com",
        "hmac-sha2-512",
        "hmac-sha2-256",
    ),
)


@dataclass(frozen=True, slots=True)
class CliPromptGuardPolicy:
    policy_id: str = "CLI-PROMPT-V1-2026-08"
    version: int = 1
    max_pattern_length: int = 128
    max_input_length: int = 512
    max_repeat: int = 128
    max_steps: int = 16_384
    max_match_ns: int = 20_000_000

    def __post_init__(self) -> None:
        if not self.policy_id.strip() or len(self.policy_id) > 128:
            raise CliPromptGuardError(
                "CLI_PROMPT_POLICY_INVALID", "CLI prompt policy_id is invalid."
            )
        if isinstance(self.version, bool) or not isinstance(self.version, int) or self.version < 1:
            raise CliPromptGuardError(
                "CLI_PROMPT_POLICY_INVALID", "CLI prompt policy version must be positive."
            )
        for label, value, upper in (
            ("max_pattern_length", self.max_pattern_length, 512),
            ("max_input_length", self.max_input_length, 4_096),
            ("max_repeat", self.max_repeat, 4_096),
            ("max_steps", self.max_steps, 10_000_000),
            ("max_match_ns", self.max_match_ns, 1_000_000_000),
        ):
            if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= upper:
                raise CliPromptGuardError(
                    "CLI_PROMPT_POLICY_INVALID", f"CLI prompt {label} is outside its bounds."
                )

    @property
    def sha256(self) -> str:
        payload = json.dumps(
            {
                "max_input_length": self.max_input_length,
                "max_match_ns": self.max_match_ns,
                "max_pattern_length": self.max_pattern_length,
                "max_repeat": self.max_repeat,
                "max_steps": self.max_steps,
                "policy_id": self.policy_id,
                "version": self.version,
            },
            ensure_ascii=True,
            separators=(",", ":"),
            sort_keys=True,
        ).encode("ascii")
        return hashlib.sha256(payload).hexdigest()

    def compile(self, pattern: str) -> CliPromptMatcher:
        try:
            compiled = compile_bounded_regex(
                pattern,
                max_pattern_length=self.max_pattern_length,
                max_input_length=self.max_input_length,
                max_repeat=self.max_repeat,
                max_steps=self.max_steps,
                max_match_ns=self.max_match_ns,
            )
        except BoundedRegexError as error:
            raise CliPromptGuardError(
                "CLI_PROMPT_REGEX_INVALID", "CLI prompt regex violates its bounded policy."
            ) from error
        return CliPromptMatcher(policy=self, regex=compiled)


DEFAULT_CLI_PROMPT_GUARD_POLICY = CliPromptGuardPolicy()


@dataclass(frozen=True, slots=True)
class CliPromptMatcher:
    policy: CliPromptGuardPolicy
    regex: BoundedRegex

    def matches(self, value: str) -> bool:
        try:
            return self.regex.matches(value)
        except BoundedRegexError as error:
            code = (
                "CLI_PROMPT_REGEX_INPUT_LIMIT"
                if error.code == "SCENARIO_REGEX_INPUT_LIMIT"
                else "CLI_PROMPT_REGEX_EXECUTION_LIMIT"
            )
            raise CliPromptGuardError(
                code, "CLI prompt matching exceeded its hard bound."
            ) from None
