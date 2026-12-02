import logging
from datetime import UTC, datetime

from sqlalchemy.orm import Session

from app.models.audit_log import AuditLog
from app.models.device import Device

logger = logging.getLogger(__name__)


class AdminServiceError(Exception):
    """Base administrator service error."""


class DeviceNotFoundError(AdminServiceError):
    """Device does not exist."""


class InvalidDeviceStateError(AdminServiceError):
    """Device cannot transition to the requested state."""


class AdminService:
    def list_pending_devices(
        self,
        db: Session,
    ) -> list[dict]:
        """Return devices waiting for administrator approval."""

        devices = (
            db.query(Device)
            .filter(Device.status == "pending")
            .order_by(Device.created_at.asc())
            .all()
        )

        return [
            {
                "id": device.id,
                "username": device.username,
                "device_name": device.device_name,
                "device_code": device.device_code,
                "fingerprint": device.public_key_fingerprint,
                "status": device.status,
                "created_at": (
                    device.created_at.isoformat() if device.created_at else None
                ),
            }
            for device in devices
        ]

    def approve_device(
        self,
        db: Session,
        *,
        device_id: int,
        actor_sub: str,
        actor_username: str,
    ) -> dict:
        """
        Approve a pending device and record the audit event.

        Actor identity must come from a verified Keycloak token.
        """

        if not isinstance(device_id, int) or device_id <= 0:
            raise AdminServiceError("Invalid device ID")

        if not actor_sub or len(actor_sub) > 128:
            raise AdminServiceError("Invalid administrator identity")

        if not actor_username or len(actor_username) > 64:
            raise AdminServiceError("Invalid administrator username")

        try:
            device = (
                db.query(Device)
                .filter(Device.id == device_id)
                .with_for_update()
                .first()
            )

            if device is None:
                raise DeviceNotFoundError("Device not found")

            if device.status != "pending":
                raise InvalidDeviceStateError("Only pending devices can be approved")

            previous_status = device.status

            device.status = "approved"
            device.approved_by = actor_username
            device.approved_at = datetime.now(UTC)

            audit = AuditLog(
                event_type="device.approved",
                actor_sub=actor_sub,
                actor_username=actor_username,
                target_username=device.username,
                device_id=device.id,
                result="success",
                details={
                    "previous_status": previous_status,
                    "new_status": "approved",
                    "device_name": device.device_name,
                    "fingerprint": device.public_key_fingerprint,
                },
            )

            db.add(audit)
            db.commit()
            db.refresh(device)

            logger.info(
                "Device approval completed: device_id=%s",
                device.id,
            )

            return {
                "device_id": device.id,
                "status": device.status,
                "approved_by": device.approved_by,
                "approved_at": (
                    device.approved_at.isoformat() if device.approved_at else None
                ),
            }

        except AdminServiceError:
            db.rollback()
            raise

        except Exception as exc:
            db.rollback()

            logger.exception("Device approval database operation failed")

            raise AdminServiceError("Unable to approve device") from exc


admin_service = AdminService()
