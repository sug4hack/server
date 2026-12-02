import logging

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.database import get_db
from app.dependencies import require_operator
from app.services.admin_service import (
    AdminServiceError,
    DeviceNotFoundError,
    InvalidDeviceStateError,
    admin_service,
)

logger = logging.getLogger(__name__)


# ============================================================
# ADMIN ROUTER
# ============================================================

router = APIRouter(
    prefix="/api/v1/admin",
    tags=["Portal Administration"],
    dependencies=[Depends(require_operator)],
    responses={
        401: {"description": "Missing or invalid bearer token"},
        403: {"description": "Portal operator privileges required"},
        500: {"description": "Administration operation failed"},
        503: {"description": "Identity provider unavailable"},
    },
)


# ============================================================
# LIST PENDING DEVICES
# ============================================================


@router.get("/devices/pending")
def get_pending_devices(
    db: Session = Depends(get_db),
):
    """
    Retrieve all devices waiting for administrator approval.
    """

    try:
        devices = admin_service.list_pending_devices(db)

        return {
            "status": "success",
            "total": len(devices),
            "devices": devices,
        }

    except Exception:
        logger.exception("Failed to retrieve pending devices")

        raise HTTPException(
            status_code=500,
            detail="Unable to retrieve pending devices",
        ) from None


# ============================================================
# APPROVE DEVICE
# ============================================================


@router.post(
    "/devices/{device_id}/approve",
    responses={
        404: {"description": "Device not found"},
        409: {"description": "Device state does not allow approval"},
    },
)
def approve_pending_device(
    device_id: int,
    db: Session = Depends(get_db),
    current_user: dict = Depends(require_operator),
):
    """
    Approve a pending device.

    Administrator identity is obtained from
    the verified Keycloak Bearer token.
    """

    try:
        result = admin_service.approve_device(
            db=db,
            device_id=device_id,
            actor_sub=current_user["sub"],
            actor_username=current_user["username"],
        )

        return {
            "status": "success",
            "result": result,
        }

    except DeviceNotFoundError:
        raise HTTPException(
            status_code=404,
            detail="Device not found",
        ) from None

    except InvalidDeviceStateError as exc:
        raise HTTPException(
            status_code=409,
            detail=str(exc),
        ) from None

    except AdminServiceError:
        logger.exception("Device approval failed")

        raise HTTPException(
            status_code=500,
            detail="Unable to approve device",
        ) from None
