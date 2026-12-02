import asyncio
import logging
import time
from pathlib import Path
from typing import Any

import httpx

from app.config import settings

logger = logging.getLogger(__name__)


class OpenBaoError(Exception):
    """Base exception for OpenBao integration."""


class OpenBaoAuthenticationError(OpenBaoError):
    """AppRole authentication or token renewal failed."""


class OpenBaoPermissionError(OpenBaoError):
    """OpenBao denied the requested operation."""


class OpenBaoClient:
    def __init__(self):
        self.base_url = settings.bao_addr.rstrip("/")
        self.timeout = settings.bao_timeout

        self._http: httpx.AsyncClient | None = None

        self._token: str | None = None
        self._refresh_at = 0.0
        self._renewable = False

        self._lock = asyncio.Lock()

    async def start(self):
        """Initialize the asynchronous HTTP client."""
        if self._http is None:
            self._http = httpx.AsyncClient(
                base_url=self.base_url,
                timeout=self.timeout,
            )

            logger.info("OpenBao HTTP client initialized")

    async def close(self):
        """Close HTTP client and clear in-memory credentials."""
        if self._http is not None:
            await self._http.aclose()
            self._http = None

        self._token = None
        self._refresh_at = 0.0
        self._renewable = False

        logger.info("OpenBao HTTP client closed")

    async def _client(self) -> httpx.AsyncClient:
        if self._http is None:
            await self.start()

        return self._http

    @staticmethod
    def _read_secret(path: str) -> str:
        """Read a secret from a mounted credential file."""
        try:
            value = Path(path).read_text(encoding="utf-8").strip()

        except UnicodeError:
            raise OpenBaoAuthenticationError(
                "AppRole credential file has invalid encoding"
            ) from None

        except OSError as exc:
            raise OpenBaoAuthenticationError(
                "AppRole credential file unavailable"
            ) from exc

        if not value:
            raise OpenBaoAuthenticationError("AppRole credential file is empty")

        return value

    def _set_token_lifetime(
        self,
        lease_duration: int,
        renewable: bool,
    ):
        """Calculate the next token renewal time."""
        if type(lease_duration) is not int or not 0 < lease_duration <= 2**63 - 1:
            raise OpenBaoAuthenticationError("Invalid OpenBao token lease duration")
        if not isinstance(renewable, bool):
            raise OpenBaoAuthenticationError("Invalid OpenBao renewable flag")

        self._renewable = renewable

        # Renew after approximately 80% of the lease duration.
        refresh_seconds = max(
            1,
            int(lease_duration * 0.8),
        )

        self._refresh_at = time.monotonic() + refresh_seconds

    async def _login(self):
        """Authenticate using OpenBao AppRole."""
        client = await self._client()

        role_id = self._read_secret(settings.bao_role_id_file)

        secret_id = self._read_secret(settings.bao_secret_id_file)

        try:
            response = await client.post(
                "/v1/auth/approle/login",
                json={
                    "role_id": role_id,
                    "secret_id": secret_id,
                },
            )

            response.raise_for_status()

            auth = self._auth_envelope(response)

            token = auth.get("client_token")

            if (
                not isinstance(token, str)
                or not token.isascii()
                or not token.isprintable()
                or any(c.isspace() for c in token)
                or not token
            ):
                raise OpenBaoAuthenticationError(
                    "Invalid OpenBao authentication response"
                )

            self._set_token_lifetime(
                auth.get("lease_duration"), auth.get("renewable", False)
            )
            self._token = token

            logger.info("OpenBao AppRole authentication succeeded")

        except OpenBaoAuthenticationError:
            self._token = None
            raise

        except (httpx.HTTPError, ValueError) as exc:
            self._token = None

            logger.error(
                "OpenBao authentication failed: %s",
                type(exc).__name__,
            )

            raise OpenBaoAuthenticationError(
                "Unable to authenticate to OpenBao"
            ) from exc

    @staticmethod
    def _auth_envelope(response):
        result = response.json()
        if not isinstance(result, dict) or not isinstance(result.get("auth"), dict):
            raise OpenBaoAuthenticationError("Invalid OpenBao authentication response")
        return result["auth"]

    async def _renew(self) -> bool:
        """Renew the current token."""
        if not self._token:
            return False

        if not self._renewable:
            return False

        client = await self._client()

        try:
            response = await client.post(
                "/v1/auth/token/renew-self",
                headers={
                    "X-Vault-Token": self._token,
                },
                json={},
            )

            response.raise_for_status()

            auth = self._auth_envelope(response)
            self._set_token_lifetime(
                auth.get("lease_duration"), auth.get("renewable", self._renewable)
            )

            logger.info("OpenBao token renewal succeeded")

            return True

        except (httpx.HTTPError, ValueError, OpenBaoAuthenticationError):
            logger.warning("OpenBao token renewal failed; reauthentication required")

            return False

    async def _get_token(self) -> str:
        """Get a valid token, renewing or reauthenticating if needed."""
        async with self._lock:
            if self._token and time.monotonic() < self._refresh_at:
                return self._token

            if self._token and self._renewable and await self._renew():
                return self._token

            self._token = None
            self._refresh_at = 0.0
            self._renewable = False

            await self._login()

            if not self._token:
                raise OpenBaoAuthenticationError("OpenBao token unavailable")

            return self._token

    async def _invalidate_token(self, rejected_token: str):
        """Invalidate a rejected token without clearing a newer token."""
        async with self._lock:
            if self._token == rejected_token:
                self._token = None
                self._refresh_at = 0.0
                self._renewable = False

    async def request(
        self,
        method: str,
        path: str,
        *,
        json_body: dict[str, Any] | None = None,
        expect_json: bool = True,
    ) -> dict[str, Any] | str:
        """
        Execute an authenticated OpenBao API request.

        HTTP 401:
            Reauthenticate and retry once.

        HTTP 403:
            Raise a permission error without retrying.

        Network errors:
            Raise an error without blindly repeating the operation.
        """
        client = await self._client()

        endpoint = f"/v1/{path.lstrip('/')}"
        method = method.upper()

        for attempt in range(2):
            token = await self._get_token()

            try:
                response = await client.request(
                    method,
                    endpoint,
                    headers={
                        "X-Vault-Token": token,
                    },
                    json=json_body,
                )

                if response.status_code == 401:
                    await self._invalidate_token(token)
                    if attempt == 0:
                        logger.warning(
                            "OpenBao rejected token; reauthentication required"
                        )

                        continue

                    raise OpenBaoAuthenticationError(
                        "OpenBao authentication rejected after retry"
                    )

                if response.status_code == 403:
                    raise OpenBaoPermissionError("OpenBao permission denied")

                response.raise_for_status()

                if not expect_json:
                    result = response.text.strip()
                    if not result:
                        raise OpenBaoError("OpenBao returned an empty response")
                    return result

                try:
                    result = response.json()
                except ValueError as exc:
                    raise OpenBaoError("Invalid JSON response from OpenBao") from exc

                if not isinstance(result, dict):
                    raise OpenBaoError("Unexpected OpenBao response format")

                return result

            except (
                OpenBaoAuthenticationError,
                OpenBaoPermissionError,
                OpenBaoError,
            ):
                raise

            except httpx.HTTPStatusError as exc:
                raise OpenBaoError(
                    f"OpenBao returned HTTP {exc.response.status_code}"
                ) from exc

            except httpx.HTTPError as exc:
                logger.error(
                    "OpenBao request failed: %s",
                    type(exc).__name__,
                )

                raise OpenBaoError("OpenBao connection failed") from exc

        raise OpenBaoAuthenticationError("OpenBao authentication retry failed")


openbao = OpenBaoClient()
