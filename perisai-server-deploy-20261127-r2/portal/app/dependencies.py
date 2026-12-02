import logging
from typing import Any

from fastapi import Depends, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from app.services.token_service import (
    KeycloakUnavailableError,
    TokenValidationError,
    oidc_token_validator,
)

logger = logging.getLogger(__name__)

bearer_scheme = HTTPBearer(
    auto_error=False,
    scheme_name="Perisai Bearer Authentication",
)


async def get_current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
) -> dict[str, Any]:
    """
    Validate Bearer JWT and return verified user identity.
    """

    if credentials is None:
        raise HTTPException(
            status_code=401,
            detail="Bearer token is required",
            headers={"WWW-Authenticate": "Bearer"},
        )

    if credentials.scheme.lower() != "bearer":
        raise HTTPException(
            status_code=401,
            detail="Invalid authentication scheme",
            headers={"WWW-Authenticate": "Bearer"},
        )

    try:
        user = await oidc_token_validator.validate(credentials.credentials)

        return user

    except TokenValidationError as exc:
        logger.warning(
            "Bearer authentication rejected: %s",
            str(exc),
        )

        raise HTTPException(
            status_code=401,
            detail="Invalid or unauthorized token",
            headers={"WWW-Authenticate": "Bearer"},
        ) from None

    except KeycloakUnavailableError:
        logger.error("Keycloak unavailable during token validation")

        raise HTTPException(
            status_code=503,
            detail="Identity provider temporarily unavailable",
        ) from None


async def require_operator(
    current_user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    """
    Restrict access to Perisai Portal operators.
    """

    if current_user.get("is_operator") is not True:
        raise HTTPException(
            status_code=403,
            detail="Portal operator privileges required",
        )

    return current_user


async def require_vpn_user(
    current_user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    """
    Restrict access to users authorized for VPN.
    """

    if not current_user.get("vpn_groups"):
        raise HTTPException(
            status_code=403,
            detail="VPN authorization required",
        )

    return current_user
