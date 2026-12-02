from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException
from fastapi.concurrency import run_in_threadpool
from pydantic import BaseModel
from sqlalchemy.exc import SQLAlchemyError
from starlette.middleware.sessions import SessionMiddleware

from app.config import settings, validate_runtime_settings
from app.database import check_database
from app.routers.admin import router as admin_router
from app.routers.agents import router as agents_router
from app.routers.auth import router as auth_router
from app.routers.certificates import router as certificates_router
from app.routers.operator_ui import router as operator_ui_router
from app.services.certificate_service import (
    CertificateAuthorityUnavailable,
    certificate_service,
)
from app.services.openbao import openbao
from app.services.secret_boundary import install_secret_boundary
from app.services.token_service import (
    KeycloakUnavailableError,
    oidc_token_validator,
)

configuration_errors = validate_runtime_settings()
if configuration_errors:
    raise RuntimeError(
        "Invalid runtime configuration: " + "; ".join(configuration_errors)
    )


@asynccontextmanager
async def lifespan(app: FastAPI):
    await openbao.start()

    try:
        yield
    finally:
        await openbao.close()


app = FastAPI(
    title=settings.app_name,
    version=settings.app_version,
    description="Backend Registration Authority untuk Secure VPN Perisai.",
    lifespan=lifespan,
)


app.add_middleware(
    SessionMiddleware,
    secret_key=settings.session_secret,
    session_cookie="perisai_session",
    max_age=3600,
    same_site="lax",
    https_only=True,
)

# Added last so it runs first, ahead of session handling and routing.
install_secret_boundary(app)


# ============================================================
# ROUTERS
# ============================================================

app.include_router(auth_router)
app.include_router(admin_router)
app.include_router(certificates_router)
app.include_router(agents_router)
app.include_router(operator_ui_router)


# ============================================================
# ROOT
# ============================================================


@app.get("/")
def root():
    return {
        "application": settings.app_name,
        "version": settings.app_version,
        "status": "running",
    }


# ============================================================
# HEALTH CHECK
# ============================================================


class DependencyFailure(BaseModel):
    detail: dict[str, str]


@app.get(
    "/health",
    responses={
        503: {"model": DependencyFailure, "description": "Database unavailable"}
    },
)
def health():
    try:
        check_database()

        return {
            "status": "healthy",
            "database": "connected",
        }

    except SQLAlchemyError as exc:
        raise HTTPException(
            status_code=503,
            detail={
                "status": "unhealthy",
                "database": "unavailable",
            },
        ) from exc


@app.get(
    "/health/ready",
    responses={
        503: {
            "model": DependencyFailure,
            "description": "A database, identity or CA dependency is unavailable",
        }
    },
)
async def readiness():
    """Check dependencies required by the certificate integration path."""
    try:
        await run_in_threadpool(check_database)
    except SQLAlchemyError as exc:
        raise HTTPException(
            status_code=503,
            detail={"status": "unhealthy", "database": "unavailable"},
        ) from exc

    try:
        await oidc_token_validator.check_readiness()
    except KeycloakUnavailableError as exc:
        raise HTTPException(
            status_code=503,
            detail={"status": "unhealthy", "identity_provider": "unavailable"},
        ) from exc

    try:
        await certificate_service.get_ca_chain()
    except CertificateAuthorityUnavailable as exc:
        raise HTTPException(
            status_code=503,
            detail={"status": "unhealthy", "certificate_authority": "unavailable"},
        ) from exc

    return {
        "status": "ready",
        "database": "connected",
        "identity_provider": "available",
        "certificate_authority": "available",
    }
