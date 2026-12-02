import logging
from datetime import UTC, datetime

from authlib.integrations.base_client.errors import OAuthError
from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import RedirectResponse

from app.config import settings
from app.services.oidc import oauth

logger = logging.getLogger(__name__)

router = APIRouter(
    prefix="/auth",
    tags=["Authentication"],
)


@router.get(
    "/login",
    response_class=RedirectResponse,
    status_code=302,
    responses={
        502: {"description": "Unable to initiate Keycloak authentication"},
        503: {"description": "OIDC or session secret unavailable"},
    },
)
async def login(request: Request):
    if not settings.oidc_client_secret:
        raise HTTPException(
            status_code=503,
            detail="OIDC client secret is not configured",
        )

    if not settings.session_secret:
        raise HTTPException(
            status_code=503,
            detail="Session secret is not configured",
        )

    try:
        return await oauth.keycloak.authorize_redirect(
            request,
            settings.oidc_redirect_uri,
        )
    except Exception as exc:
        logger.error(
            "Failed to initiate Keycloak login: %s",
            type(exc).__name__,
        )
        raise HTTPException(
            status_code=502,
            detail="Unable to initiate Keycloak authentication",
        ) from None


@router.get(
    "/callback",
    name="auth_callback",
    response_class=RedirectResponse,
    status_code=303,
    responses={
        401: {"description": "Authentication or identity claims rejected"},
        403: {"description": "VPN access denied"},
    },
)
async def callback(request: Request):
    try:
        token = await oauth.keycloak.authorize_access_token(request)

    except OAuthError:
        logger.warning("OIDC provider rejected authentication")
        raise HTTPException(
            status_code=401,
            detail="Keycloak authentication failed",
        ) from None

    except Exception as exc:
        logger.error(
            "Unexpected OIDC callback error: %s",
            type(exc).__name__,
        )
        raise HTTPException(
            status_code=401,
            detail="OIDC token validation failed",
        ) from None

    # Authlib menyediakan claims OIDC melalui userinfo.
    claims = token.get("userinfo")

    if not claims:
        logger.error("OIDC claims are unavailable")
        raise HTTPException(
            status_code=401,
            detail="OIDC claims are unavailable",
        )

    # Validasi identitas.
    issuer = claims.get("iss")
    audience = claims.get("aud")
    subject = claims.get("sub")
    expiration = claims.get("exp")
    username = claims.get("preferred_username")

    if issuer != settings.oidc_issuer:
        raise HTTPException(
            status_code=401,
            detail="Invalid issuer",
        )

    audiences = audience if isinstance(audience, list) else [audience]

    if settings.oidc_client_id not in audiences:
        raise HTTPException(
            status_code=401,
            detail="Invalid audience",
        )

    if not subject or not username or expiration is None:
        raise HTTPException(
            status_code=401,
            detail="Required identity claims are missing",
        )

    try:
        expiration_timestamp = int(expiration)
    except (TypeError, ValueError, OverflowError):
        raise HTTPException(
            status_code=401,
            detail="Invalid expiration claim",
        ) from None

    current_timestamp = int(datetime.now(UTC).timestamp())

    if expiration_timestamp <= current_timestamp:
        raise HTTPException(
            status_code=401,
            detail="OIDC token expired",
        )

    # Ambil seluruh grup dari claims yang telah diproses Authlib.
    groups = claims.get("groups", [])

    if not isinstance(groups, list) or not all(
        isinstance(group, str) for group in groups
    ):
        raise HTTPException(
            status_code=403,
            detail="Invalid groups claim",
        )

    # Pisahkan otorisasi VPN dan Portal Operator.
    vpn_groups = sorted(set(groups).intersection(settings.allowed_groups))

    is_operator = settings.operator_group in groups

    # Pengguna harus memiliki setidaknya satu hak akses.
    if not vpn_groups and not is_operator:
        logger.warning("User authorization denied: no permitted group")
        raise HTTPException(
            status_code=403,
            detail="User is not authorized to access Portal",
        )

    # Simpan identitas dan hak akses ke session cookie.
    request.session.clear()
    request.session["user"] = {
        "sub": subject,
        "username": username,
        "email": claims.get("email"),
        "groups": groups,
        "vpn_groups": vpn_groups,
        "is_operator": is_operator,
    }

    logger.info(
        "OIDC authentication successful; operator=%s, vpn_groups=%s",
        is_operator,
        vpn_groups,
    )

    return RedirectResponse(
        url="/auth/me",
        status_code=303,
    )


@router.get("/me", responses={401: {"description": "Browser session required"}})
async def current_user(request: Request):
    user = request.session.get("user")

    if not user:
        raise HTTPException(
            status_code=401,
            detail="Not authenticated",
        )

    return {
        "authenticated": True,
        "user": user,
    }


@router.post("/logout")
async def logout(request: Request):
    request.session.clear()

    logger.info("Portal session cleared")

    return {
        "status": "logged_out",
    }
