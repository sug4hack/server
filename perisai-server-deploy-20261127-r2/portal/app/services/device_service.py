import base64
import logging

from sqlalchemy.orm import Session

from app.models.device import Device
from app.services.csr_service import (
    CSRValidationError,
    validate_csr,
    validate_device_name,
)

logger = logging.getLogger(__name__)


class DeviceRegistrationError(Exception):
    """Base device registration error."""


class DeviceAlreadyBlocked(DeviceRegistrationError):
    """Device has been blocked."""


class DeviceOwnershipConflict(DeviceRegistrationError):
    """Public key is already registered to another identity."""


class DeviceService:
    @staticmethod
    def _generate_device_code(fingerprint: str) -> str:
        """
        Generate device code from SHA-256 fingerprint.

        Format: XXXX-XXXX
        """

        digest = bytes.fromhex(fingerprint)

        encoded = base64.b32encode(digest).decode("ascii").rstrip("=")

        code = encoded[:8]

        return f"{code[:4]}-{code[4:8]}"

    def register_device(
        self,
        db: Session,
        *,
        user_sub: str,
        username: str,
        device_name: str,
        csr_pem: str,
    ) -> dict:
        """
        Register a device using a validated CSR.

        New devices are saved as pending.
        Existing devices retain their current status.
        """

        if not isinstance(user_sub, str) or not user_sub:
            raise DeviceRegistrationError("Invalid user identity")

        if len(user_sub) > 128:
            raise DeviceRegistrationError("User identity exceeds maximum length")

        if not isinstance(username, str) or not username:
            raise DeviceRegistrationError("Invalid username")

        if len(username) > 64:
            raise DeviceRegistrationError("Username exceeds maximum length")

        try:
            device_name = validate_device_name(device_name)
            csr_result = validate_csr(csr_pem)

        except CSRValidationError as exc:
            raise DeviceRegistrationError(str(exc)) from exc

        fingerprint = csr_result["fingerprint"]

        existing = (
            db.query(Device)
            .filter(Device.public_key_fingerprint == fingerprint)
            .first()
        )

        if existing:
            # Do not allow a public key to be transferred
            # silently between different Keycloak identities.
            if existing.user_sub != user_sub:
                raise DeviceOwnershipConflict("This public key is already registered")

            if existing.status == "blocked":
                raise DeviceAlreadyBlocked("This device has been blocked")

            return {
                "device_id": existing.id,
                "status": existing.status,
                "device_code": existing.device_code,
                "fingerprint": existing.public_key_fingerprint,
                "is_new": False,
            }

        device_code = self._generate_device_code(fingerprint)

        # Device code has a unique database constraint.
        # Reject a collision instead of assigning an unrelated code.
        code_collision = (
            db.query(Device).filter(Device.device_code == device_code).first()
        )

        if code_collision:
            raise DeviceRegistrationError("Device verification code collision")

        device = Device(
            user_sub=user_sub,
            username=username,
            device_name=device_name,
            public_key_fingerprint=fingerprint,
            public_key_pem=csr_result["public_key_pem"],
            status="pending",
            device_code=device_code,
        )

        try:
            db.add(device)
            db.commit()
            db.refresh(device)

        except Exception:
            db.rollback()
            logger.exception("Device registration database operation failed")
            raise DeviceRegistrationError("Unable to register device") from None

        logger.info("New device registered with pending approval")

        return {
            "device_id": device.id,
            "status": device.status,
            "device_code": device.device_code,
            "fingerprint": device.public_key_fingerprint,
            "is_new": True,
        }


device_service = DeviceService()
