import json
import logging
import os
import re
from datetime import UTC, datetime
from typing import Any

from cryptography import x509

from app.services.openbao import (
    OpenBaoError,
    OpenBaoPermissionError,
    openbao,
)

logger = logging.getLogger(__name__)


class CertificateServiceError(Exception):
    """Base exception for certificate service."""


class CertificateValidationError(CertificateServiceError):
    """Invalid certificate request."""


class CertificateAuthorityUnavailable(CertificateServiceError):
    """Certificate authority is unavailable."""


class CertificateService:
    """
    Certificate Authority adapter.

    Initial backend: OpenBao PKI.
    """

    def __init__(self):
        self.backend = os.getenv(
            "CA_BACKEND",
            "openbao",
        ).lower()

        if self.backend != "openbao":
            raise ValueError("Unsupported CA_BACKEND configuration")

    @staticmethod
    def _validate_identity(
        username: str,
        groups: list[str],
    ) -> str:
        """
        Determine certificate role from verified Keycloak groups.
        """

        if not username or not isinstance(username, str):
            raise CertificateValidationError("Invalid username")

        # Prevent invalid or ambiguous certificate CN values.
        if not re.fullmatch(
            r"[a-zA-Z0-9._-]{1,64}",
            username,
        ):
            raise CertificateValidationError("Invalid certificate common name")

        if not isinstance(groups, list):
            raise CertificateValidationError("Invalid user groups")

        if "vpn-admin" in groups:
            return "admin"

        if "vpn-staff" in groups:
            return "staff"

        raise CertificateValidationError("User is not authorized for VPN certificates")

    @staticmethod
    def _validate_csr(csr_pem: str):
        """Perform basic CSR input validation."""

        if not isinstance(csr_pem, str):
            raise CertificateValidationError("CSR must be a PEM string")

        csr_pem = csr_pem.strip()

        if not csr_pem:
            raise CertificateValidationError("CSR is empty")

        if len(csr_pem.encode("utf-8")) > 16384:
            raise CertificateValidationError("CSR exceeds maximum allowed size")

        if not csr_pem.startswith(
            "-----BEGIN CERTIFICATE REQUEST-----"
        ) or not csr_pem.endswith("-----END CERTIFICATE REQUEST-----"):
            raise CertificateValidationError("Invalid PEM CSR format")

        return csr_pem

    @staticmethod
    def _format_expiration(
        expiration: Any,
    ) -> str | None:
        """Convert OpenBao expiration timestamp to ISO 8601."""

        if expiration is None:
            return None

        try:
            return datetime.fromtimestamp(
                int(expiration),
                tz=UTC,
            ).isoformat()

        except (TypeError, ValueError, OverflowError):
            return None

    async def issue_certificate(
        self,
        *,
        csr_pem: str,
        username: str,
        groups: list[str],
    ) -> dict[str, Any]:
        """
        Issue a certificate using the OpenBao PKI backend.

        Identity and groups must originate from a verified
        Keycloak ID token, not from user-supplied request fields.
        """

        csr_pem = self._validate_csr(csr_pem)

        role = self._validate_identity(
            username,
            groups,
        )

        try:
            result = await openbao.request(
                "POST",
                f"pki_int/sign/{role}",
                json_body={
                    "csr": csr_pem,
                    "common_name": username,
                    "exclude_cn_from_sans": True,
                    "ttl": "12h",
                    "format": "pem",
                },
            )

        except OpenBaoPermissionError as exc:
            logger.error("OpenBao denied certificate issuance")
            raise CertificateAuthorityUnavailable(
                "Certificate authority rejected the request"
            ) from exc

        except OpenBaoError as exc:
            logger.error(
                "OpenBao certificate issuance failed: %s",
                type(exc).__name__,
            )
            raise CertificateAuthorityUnavailable(
                "Certificate authority is unavailable"
            ) from exc

        data = result.get("data")
        if not isinstance(data, dict):
            raise CertificateAuthorityUnavailable(
                "Certificate authority returned an invalid response"
            )

        certificate = data.get("certificate")
        issuing_ca = data.get("issuing_ca")
        ca_chain = data.get("ca_chain")

        if (
            not isinstance(certificate, str)
            or not certificate.strip()
            or (issuing_ca is not None and not isinstance(issuing_ca, str))
            or (ca_chain is not None and not isinstance(ca_chain, (str, list)))
            or (
                isinstance(ca_chain, list)
                and not all(isinstance(item, str) for item in ca_chain)
            )
        ):
            logger.error("OpenBao returned malformed certificate fields")
            raise CertificateAuthorityUnavailable(
                "Certificate authority returned an invalid response"
            )

        if isinstance(ca_chain, list):
            chain_pem = "\n".join(item for item in ca_chain if item)
        else:
            chain_pem = ca_chain or ""

        if not chain_pem and issuing_ca:
            chain_pem = issuing_ca

        serial_number = data.get("serial_number")

        logger.info("Certificate issued successfully for authorized user")

        return {
            "cert_pem": certificate,
            "chain_pem": chain_pem,
            "serial_number": serial_number,
            "not_after": self._format_expiration(data.get("expiration")),
            "role": role,
            "common_name": username,
        }

    async def revoke_certificate(
        self,
        serial_number: str,
    ) -> dict[str, Any]:
        """Revoke a certificate using its OpenBao serial number."""

        if (
            not isinstance(serial_number, str)
            or not serial_number.strip()
            or len(serial_number) > 128
        ):
            raise CertificateValidationError("Invalid certificate serial number")

        try:
            result = await openbao.request(
                "POST",
                "pki_int/revoke",
                json_body={
                    "serial_number": serial_number.strip(),
                },
            )

        except OpenBaoPermissionError as exc:
            raise CertificateAuthorityUnavailable(
                "Certificate revocation was denied"
            ) from exc

        except OpenBaoError as exc:
            logger.error(
                "OpenBao certificate revocation failed: %s",
                type(exc).__name__,
            )
            raise CertificateAuthorityUnavailable(
                "Certificate authority is unavailable"
            ) from exc

        logger.info("Certificate revocation request completed")

        return result.get("data") or {}

    async def get_ca_chain(self) -> str:
        """Retrieve the issuing CA certificate chain."""

        try:
            result = await openbao.request(
                "GET",
                "pki_int/ca_chain",
                expect_json=False,
            )

        except OpenBaoError as exc:
            logger.error(
                "Unable to retrieve CA chain: %s",
                type(exc).__name__,
            )
            raise CertificateAuthorityUnavailable(
                "Certificate authority is unavailable"
            ) from exc

        try:
            if isinstance(result, str) and result.lstrip().startswith("{"):
                result = json.loads(result)
            if isinstance(result, dict):
                data = result.get("data")
                result = data.get("certificate") if isinstance(data, dict) else None
            if not isinstance(result, str):
                raise ValueError
            x509.load_pem_x509_certificates(result.encode("ascii"))
        except ValueError:
            raise CertificateAuthorityUnavailable("CA chain is unavailable") from None

        return result


certificate_service = CertificateService()
