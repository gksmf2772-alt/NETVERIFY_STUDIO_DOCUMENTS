"""NETCONF credential resolvers backed by interactive or service DPAPI vaults."""

from __future__ import annotations

from netverify.security.interactive_vault import (
    CredentialKind,
    InteractiveCredentialVault,
    InteractiveVaultError,
    VaultAccessPurpose,
)
from netverify.security.service_vault import (
    ServiceCredentialVault,
    ServiceVaultError,
)

from .asyncssh_transport import NetconfPasswordCredential, NetconfPrivateKeyCredential


class InteractiveVaultNetconfCredentialResolver:
    """Resolve one owned credential for an AsyncSSH connection attempt."""

    def __init__(self, vault: InteractiveCredentialVault) -> None:
        if not isinstance(vault, InteractiveCredentialVault):
            raise TypeError("vault must be InteractiveCredentialVault")
        self._vault = vault

    async def resolve(
        self,
        credential_ref: str,
    ) -> NetconfPasswordCredential | NetconfPrivateKeyCredential:
        return _resolve_netconf_credential(self._vault, credential_ref)


class ServiceVaultNetconfCredentialResolver:
    """Resolve NETCONF credentials under an unattended service identity."""

    def __init__(self, vault: ServiceCredentialVault) -> None:
        if not isinstance(vault, ServiceCredentialVault):
            raise TypeError("vault must be ServiceCredentialVault")
        self._vault = vault

    async def resolve(
        self,
        credential_ref: str,
    ) -> NetconfPasswordCredential | NetconfPrivateKeyCredential:
        return _resolve_netconf_credential(self._vault, credential_ref)


def _resolve_netconf_credential(
    vault: InteractiveCredentialVault | ServiceCredentialVault,
    credential_ref: str,
) -> NetconfPasswordCredential | NetconfPrivateKeyCredential:
    resolved = vault.resolve(
        credential_ref,
        purpose=VaultAccessPurpose.NETCONF_AUTH,
    )
    transferred = []
    try:
        username = resolved.metadata.public_fields["username"]
        if resolved.metadata.kind is CredentialKind.NETCONF_PASSWORD:
            password = resolved.take_secret("password")
            transferred.append(password)
            credential = NetconfPasswordCredential(username, password)
            transferred.clear()
            return credential
        if resolved.metadata.kind is CredentialKind.NETCONF_PRIVATE_KEY:
            private_key = resolved.take_secret("private_key")
            transferred.append(private_key)
            passphrase = None
            if "passphrase" in resolved.metadata.secret_field_names:
                passphrase = resolved.take_secret("passphrase")
                transferred.append(passphrase)
            credential = NetconfPrivateKeyCredential(username, private_key, passphrase)
            transferred.clear()
            return credential
        if isinstance(vault, ServiceCredentialVault):
            raise ServiceVaultError(
                "SERVICE_VAULT_CREDENTIAL_KIND_MISMATCH",
                "service credential is not valid for NETCONF authentication",
            )
        raise InteractiveVaultError(
            "VAULT_CREDENTIAL_KIND_MISMATCH",
            "credential reference is not valid for NETCONF authentication",
        )
    finally:
        for secret in transferred:
            secret.clear()
        resolved.clear()
