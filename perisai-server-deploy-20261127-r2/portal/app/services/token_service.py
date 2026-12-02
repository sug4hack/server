import asyncio
import logging
import time
from typing import Any

import httpx
import jwt

from app.config import settings

logger = logging.getLogger(__name__)


# ============================================================
# KEYCLOAK CONFIGURATION
# ============================================================

KEYCLOAK_INTERNAL = "http://keycloak:8080"

KEYCLOAK_JWKS_URL = f"{KEYCLOAK_INTERNAL}/realms/perisai/protocol/openid-connect/certs"

ALLOWED_ALGORITHMS = ["RS256"]

JWKS_CACHE_SECONDS = 300
TOKEN_LEEWAY_SECONDS = 30
MAX_TOKEN_SIZE = 16384


# ============================================================
# CUSTOM EXCEPTIONS
# ============================================================


class TokenValidationError(Exception):
    """Invalid or unauthorized Keycloak token."""


class KeycloakUnavailableError(Exception):
    """Keycloak JWKS endpoint is unavailable."""


# ============================================================
# OIDC TOKEN VALIDATOR
# ============================================================


class OIDCTokenValidator:
    def __init__(self):
        self._jwks: dict[str, Any] | None = None
        self._jwks_expires_at = 0.0
        self._lock = asyncio.Lock()

    # ========================================================
    # RETRIEVE AND CACHE JWKS
    # ========================================================

    async def _get_jwks(
        self,
        force_refresh: bool = False,
    ) -> dict[str, Any]:

        async with self._lock:
            if (
                not force_refresh
                and self._jwks is not None
                and time.monotonic() < self._jwks_expires_at
            ):
                return self._jwks

            try:
                async with httpx.AsyncClient(timeout=10.0) as client:
                    response = await client.get(KEYCLOAK_JWKS_URL)

                    response.raise_for_status()
                    jwks = response.json()

            except (httpx.HTTPError, ValueError) as exc:
                logger.error(
                    "Unable to retrieve Keycloak JWKS: %s",
                    type(exc).__name__,
                )

                raise KeycloakUnavailableError(
                    "Keycloak signing keys are unavailable"
                ) from exc

            if (
                not isinstance(jwks, dict)
                or not isinstance(jwks.get("keys"), list)
                or not jwks["keys"]
            ):
                raise KeycloakUnavailableError("Keycloak returned invalid JWKS")

            self._jwks = jwks

            self._jwks_expires_at = time.monotonic() + JWKS_CACHE_SECONDS

            return self._jwks

    async def check_readiness(self) -> None:
        """Verify that the configured Keycloak JWKS endpoint is available."""
        jwks = await self._get_jwks()
        if self._find_signing_key(jwks, None) is None:
            if self._jwks is jwks:
                self._jwks_expires_at = 0.0
            raise KeycloakUnavailableError("Keycloak has no usable signing key")

    # ========================================================
    # FIND SIGNING KEY
    # ========================================================

    @staticmethod
    def _find_signing_key(
        jwks: dict[str, Any],
        kid: str | None,
    ):

        for key_data in jwks["keys"]:
            if not isinstance(key_data, dict):
                continue

            if (
                not isinstance(key_data.get("kid"), str)
                or not key_data["kid"]
                or (kid is not None and key_data["kid"] != kid)
                or key_data.get("use", "sig") != "sig"
                or key_data.get("kty") != "RSA"
                or key_data.get("alg", "RS256") != "RS256"
            ):
                continue

            try:
                return jwt.PyJWK.from_dict(
                    key_data,
                    algorithm="RS256",
                ).key

            except (jwt.PyJWTError, TypeError, ValueError):
                # A public key with malformed fields must not interrupt selection.
                continue

        return None

    # ========================================================
    # VALIDATE KEYCLOAK TOKEN
    # ========================================================

    async def validate(
        self,
        token: str,
    ) -> dict[str, Any]:
        """
        Validate Keycloak ID Token and extract authorized identity.

        VPN authorization and Portal operator authorization
        are evaluated separately.
        """

        # ====================================================
        # 1. TOKEN INPUT VALIDATION
        # ====================================================

        if not isinstance(token, str) or not token.strip():
            raise TokenValidationError("Bearer token is missing")

        token = token.strip()

        if len(token) > MAX_TOKEN_SIZE:
            raise TokenValidationError("Bearer token exceeds maximum size")

        try:
            header = jwt.get_unverified_header(token)

        except jwt.PyJWTError as exc:
            raise TokenValidationError("Malformed JWT header") from exc

        # ====================================================
        # 2. SIGNATURE ALGORITHM VALIDATION
        # ====================================================

        if header.get("alg") not in ALLOWED_ALGORITHMS:
            raise TokenValidationError("Unsupported JWT signing algorithm")

        kid = header.get("kid")

        if not isinstance(kid, str) or not kid:
            raise TokenValidationError("JWT key identifier is missing")

        # ====================================================
        # 3. RETRIEVE KEYCLOAK JWKS
        # ====================================================

        jwks = await self._get_jwks()

        signing_key = self._find_signing_key(
            jwks,
            kid,
        )

        # Refresh JWKS once if the key ID is unknown.
        if signing_key is None:
            jwks = await self._get_jwks(force_refresh=True)

            signing_key = self._find_signing_key(
                jwks,
                kid,
            )

        if signing_key is None:
            raise TokenValidationError("Unknown JWT signing key")

        # ====================================================
        # 4. JWT SIGNATURE AND CLAIM VALIDATION
        # ====================================================

        try:
            claims = jwt.decode(
                token,
                signing_key,
                algorithms=ALLOWED_ALGORITHMS,
                issuer=settings.oidc_issuer,
                audience=settings.oidc_client_id,
                leeway=TOKEN_LEEWAY_SECONDS,
                options={
                    "require": [
                        "iss",
                        "sub",
                        "aud",
                        "exp",
                        "iat",
                        "typ",
                    ],
                    "verify_signature": True,
                    "verify_exp": True,
                    "verify_iss": True,
                    "verify_aud": True,
                    "verify_iat": True,
                    "verify_nbf": True,
                },
            )

        except jwt.ExpiredSignatureError as exc:
            raise TokenValidationError("JWT has expired") from exc

        except jwt.InvalidIssuerError as exc:
            raise TokenValidationError("Invalid JWT issuer") from exc

        except jwt.InvalidAudienceError as exc:
            raise TokenValidationError("Invalid JWT audience") from exc

        except jwt.PyJWTError as exc:
            raise TokenValidationError(
                "JWT signature or claims validation failed"
            ) from exc

        # ====================================================
        # 5. ID TOKEN TYPE VALIDATION
        # ====================================================

        token_type = claims.get("typ")

        if token_type != "ID":
            raise TokenValidationError("Only Keycloak ID Tokens are accepted")

        # ====================================================
        # 6. AUTHORIZED PARTY VALIDATION
        # ====================================================

        authorized_party = claims.get("azp")

        if authorized_party != settings.oidc_client_id:
            raise TokenValidationError("Invalid authorized party")

        # ====================================================
        # 7. IDENTITY CLAIM VALIDATION
        # ====================================================

        subject = claims.get("sub")
        username = claims.get("preferred_username")
        groups = claims.get("groups")

        if not isinstance(subject, str) or not subject:
            raise TokenValidationError("Invalid subject claim")

        if not isinstance(username, str) or not username:
            raise TokenValidationError("Invalid username claim")

        if len(username) > 64:
            raise TokenValidationError("Username exceeds maximum length")

        if not isinstance(groups, list) or not all(
            isinstance(group, str) for group in groups
        ):
            raise TokenValidationError("Invalid or missing groups claim")

        # Preserve only verified string-valued groups.
        verified_groups = list(set(groups))

        # ====================================================
        # 8. VPN AUTHORIZATION
        # ====================================================

        vpn_groups = [
            group for group in verified_groups if group in settings.allowed_groups
        ]

        # ====================================================
        # 9. PORTAL OPERATOR AUTHORIZATION
        # ====================================================

        is_operator = settings.operator_group in verified_groups

        # User must belong to at least one authorized group.
        if not vpn_groups and not is_operator:
            raise TokenValidationError("User is not authorized for Perisai")

        # ====================================================
        # 10. RETURN VERIFIED IDENTITY
        # ====================================================

        return {
            "sub": subject,
            "username": username,
            "groups": verified_groups,
            "vpn_groups": vpn_groups,
            "is_operator": is_operator,
            "email": claims.get("email"),
            "issuer": claims.get("iss"),
        }


# ============================================================
# VALIDATOR INSTANCE
# ============================================================

oidc_token_validator = OIDCTokenValidator()
