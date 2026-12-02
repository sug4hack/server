import logging
from datetime import datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Response
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.database import get_db
from app.dependencies import require_vpn_user
from app.models.audit_log import AuditLog
from app.models.certificate import Certificate
from app.models.device import Device
from app.services.certificate_service import (
    CertificateAuthorityUnavailable,
    CertificateServiceError,
    CertificateValidationError,
    certificate_service,
)
from app.services.csr_service import (
    CSRValidationError,
    validate_csr,
)
from app.services.device_service import (
    DeviceAlreadyBlocked,
    DeviceOwnershipConflict,
    DeviceRegistrationError,
    device_service,
)

logger = logging.getLogger(__name__)

router = APIRouter(
    prefix="/api/v1",
    tags=["Perisai Certificate API"],
)


class CertificateRequest(BaseModel):
    csr_pem: str = Field(min_length=1, max_length=16384)
    device_name: str = Field(min_length=1, max_length=64)


class CertificateError(BaseModel):
    detail: str | dict[str, Any]


@router.post(
    "/certs",
    responses={
        code: {"model": CertificateError, "description": description}
        for code, description in {
            400: "Invalid CSR or rejected certificate request",
            401: "Missing or invalid authenticated identity",
            403: "VPN authorization or device policy rejected the request",
            404: "Requested resource not found",
            409: "Device or certificate state conflict",
            500: "Certificate issuance could not be completed",
            502: "Certificate service failure",
            503: "Identity provider or certificate authority unavailable",
        }.items()
    },
)
async def request_certificate(
    payload: CertificateRequest,
    response: Response,
    db: Session = Depends(get_db),
    current_user: dict[str, Any] = Depends(require_vpn_user),
):
    user_sub = current_user.get("sub")
    username = current_user.get("username")
    groups = current_user.get("groups", [])

    if not user_sub or not username:
        raise HTTPException(
            status_code=401,
            detail="Invalid authenticated identity",
        )

    # Check group authorization.
    if not any(group in groups for group in ("vpn-staff", "vpn-admin")):
        raise HTTPException(
            status_code=403,
            detail={"reason": "not_authorized"},
        )

    # Validate CSR before registration.
    try:
        csr_result = validate_csr(payload.csr_pem)

    except CSRValidationError:
        raise HTTPException(
            status_code=400,
            detail="Invalid certificate signing request",
        ) from None

    # Register or retrieve device using its public key fingerprint.
    try:
        registration = device_service.register_device(
            db,
            user_sub=user_sub,
            username=username,
            device_name=payload.device_name,
            csr_pem=payload.csr_pem,
        )

    except DeviceAlreadyBlocked:
        raise HTTPException(
            status_code=403,
            detail={"reason": "device_blocked"},
        ) from None

    except DeviceOwnershipConflict:
        raise HTTPException(
            status_code=403,
            detail={"reason": "device_ownership_conflict"},
        ) from None

    except DeviceRegistrationError:
        raise HTTPException(
            status_code=400,
            detail="Device registration rejected",
        ) from None

    device_id = registration["device_id"]
    device_status = registration["status"]
    device_code = registration["device_code"]

    # New or pending devices must wait for operator approval.
    if device_status == "pending":
        response.status_code = 202

        return {
            "status": "pending",
            "device_code": device_code,
            "message": "Device awaiting administrator approval",
        }

    if device_status == "blocked":
        raise HTTPException(
            status_code=403,
            detail={"reason": "device_blocked"},
        )

    if device_status != "approved":
        raise HTTPException(
            status_code=409,
            detail="Invalid device state",
        )

    # Lock the approved device row during issuance processing.
    device = (
        db.query(Device)
        .filter(
            Device.id == device_id,
            Device.user_sub == user_sub,
        )
        .with_for_update()
        .first()
    )

    if device is None:
        raise HTTPException(
            status_code=404,
            detail="Device not found",
        )

    if device.status != "approved":
        raise HTTPException(
            status_code=409,
            detail="Device approval state changed",
        )

    # Confirm the key remains the registered key.
    if csr_result["fingerprint"] != device.public_key_fingerprint:
        raise HTTPException(
            status_code=400,
            detail="CSR key mismatch",
        )

    # Prevent repeated issuance while an active certificate exists.
    active_certificate = (
        db.query(Certificate)
        .filter(
            Certificate.device_id == device.id,
            Certificate.status == "active",
        )
        .first()
    )

    if active_certificate:
        raise HTTPException(
            status_code=409,
            detail="Device already has an active certificate",
        )

    issued = None

    try:
        issued = await certificate_service.issue_certificate(
            csr_pem=payload.csr_pem,
            username=username,
            groups=groups,
        )

        if not issued or not issued.get("serial_number"):
            raise CertificateServiceError("Incomplete certificate issuance response")

        if not issued.get("cert_pem"):
            raise CertificateServiceError("Missing certificate")

        serial_number = issued["serial_number"]

        not_after = issued.get("not_after")

        if isinstance(not_after, str):
            not_after = datetime.fromisoformat(not_after.replace("Z", "+00:00"))

        certificate_record = Certificate(
            device_id=device.id,
            user_sub=user_sub,
            username=username,
            role=issued["role"],
            serial_number=serial_number,
            certificate_pem=issued["cert_pem"],
            chain_pem=issued.get("chain_pem"),
            status="active",
            not_after=not_after,
        )

        audit = AuditLog(
            event_type="certificate.issued",
            actor_sub=user_sub,
            actor_username=username,
            target_username=username,
            device_id=device.id,
            certificate_serial=serial_number,
            result="success",
            details={
                "device_name": device.device_name,
                "role": issued["role"],
                "fingerprint": csr_result["fingerprint"],
            },
        )

        db.add(certificate_record)
        db.add(audit)
        db.commit()
        db.refresh(certificate_record)

        logger.info(
            "Certificate issuance persisted for device_id=%s",
            device.id,
        )

        return {
            "cert_pem": certificate_record.certificate_pem,
            "chain_pem": certificate_record.chain_pem,
            "not_after": (
                certificate_record.not_after.isoformat()
                if certificate_record.not_after
                else None
            ),
        }

    except CertificateAuthorityUnavailable:
        db.rollback()

        raise HTTPException(
            status_code=503,
            detail="Certificate authority unavailable",
        ) from None

    except CertificateValidationError:
        db.rollback()

        raise HTTPException(
            status_code=400,
            detail="Certificate request rejected",
        ) from None

    except CertificateServiceError:
        db.rollback()
        logger.exception("Certificate service failure")

        raise HTTPException(
            status_code=502,
            detail="Certificate issuance failed",
        ) from None

    except Exception:
        db.rollback()

        if issued and issued.get("serial_number"):
            try:
                await certificate_service.revoke_certificate(issued["serial_number"])

            except Exception:
                logger.critical(
                    "Compensating revocation failed",
                    exc_info=True,
                )

        logger.exception("Certificate issuance persistence failure")

        raise HTTPException(
            status_code=500,
            detail="Unable to complete certificate issuance",
        ) from None
