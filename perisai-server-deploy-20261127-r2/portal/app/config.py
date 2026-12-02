import os
from math import isfinite
from urllib.parse import urlparse

from sqlalchemy import URL


def _numeric_setting(name, default, convert):
    try:
        return convert(os.getenv(name, default))
    except ValueError:
        raise ValueError(f"{name} must be numeric") from None


class Settings:
    app_name = "Perisai Registration Authority"
    app_version = "0.2.0"

    # ========================================================
    # POSTGRESQL
    # ========================================================

    db_user = os.getenv("PORTAL_DB_USER", "portal")
    db_password = os.getenv("PORTAL_DB_PASSWORD", "")
    db_host = os.getenv("DB_HOST", "db")
    db_port = _numeric_setting("DB_PORT", "5432", int)
    db_name = os.getenv("PORTAL_DB_NAME", "portal")

    database_url = URL.create(
        drivername="postgresql+psycopg",
        username=db_user,
        password=db_password,
        host=db_host,
        port=db_port,
        database=db_name,
    )

    # ========================================================
    # KEYCLOAK OIDC
    # ========================================================

    oidc_issuer = os.getenv(
        "KC_OIDC_ISSUER",
        "https://sso.perisai.lab/realms/perisai",
    )

    oidc_client_id = os.getenv(
        "KC_PORTAL_CLIENT_ID",
        "perisai-portal",
    )

    oidc_client_secret = os.getenv(
        "KC_PORTAL_CLIENT_SECRET",
        "",
    )

    oidc_redirect_uri = os.getenv(
        "KC_REDIRECT_URI",
        "https://portal.perisai.lab/auth/callback",
    )

    # ========================================================
    # AUTHORIZATION GROUPS
    # ========================================================

    # Groups authorized to use VPN services.
    allowed_groups = (
        "vpn-staff",
        "vpn-admin",
    )

    # Group authorized to access Portal administration.
    operator_group = os.getenv(
        "KC_OPERATOR_GROUP",
        "perisai-operator",
    )

    # ========================================================
    # SESSION
    # ========================================================

    session_secret = os.getenv(
        "SESSION_SECRET",
        "",
    )

    # ========================================================
    # OPENBAO
    # ========================================================

    bao_addr = os.getenv(
        "BAO_ADDR",
        "http://openbao:8200",
    ).rstrip("/")

    bao_role_id_file = os.getenv(
        "BAO_ROLE_ID_FILE",
        "/run/secrets/bao_role_id",
    )

    bao_secret_id_file = os.getenv(
        "BAO_SECRET_ID_FILE",
        "/run/secrets/bao_secret_id",
    )

    bao_timeout = _numeric_setting("BAO_TIMEOUT", "10", float)


settings = Settings()


def validate_runtime_settings() -> tuple[str, ...]:
    """Return non-secret configuration errors required for safe startup."""
    required = {
        "PORTAL_DB_PASSWORD": settings.db_password,
        "KC_PORTAL_CLIENT_ID": settings.oidc_client_id,
        "KC_PORTAL_CLIENT_SECRET": settings.oidc_client_secret,
        "SESSION_SECRET": settings.session_secret,
        "BAO_ROLE_ID_FILE": settings.bao_role_id_file,
        "BAO_SECRET_ID_FILE": settings.bao_secret_id_file,
    }
    errors = [
        f"{name} must be configured"
        for name, value in required.items()
        if not isinstance(value, str) or not value.strip()
    ]

    for name, value, schemes in (
        ("KC_OIDC_ISSUER", settings.oidc_issuer, ("https",)),
        ("KC_REDIRECT_URI", settings.oidc_redirect_uri, ("https",)),
        ("BAO_ADDR", settings.bao_addr, ("http", "https")),
    ):
        try:
            parsed = urlparse(value)
            valid = (
                parsed.scheme in schemes
                and parsed.hostname
                and parsed.port != 0
                and parsed.username is None
                and not parsed.fragment
                and (name == "KC_REDIRECT_URI" or not parsed.query)
                and not any(c.isspace() or ord(c) < 32 for c in value)
            )
        except ValueError:
            valid = False
        if not valid:
            errors.append(f"{name} must be an absolute {'/'.join(schemes)} URL")

    if not 1 <= settings.db_port <= 65535:
        errors.append("DB_PORT must be between 1 and 65535")

    if not isfinite(settings.bao_timeout) or settings.bao_timeout <= 0:
        errors.append("BAO_TIMEOUT must be a positive finite number")

    return tuple(errors)
