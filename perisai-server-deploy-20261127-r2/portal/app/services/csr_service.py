import hashlib
import re

from cryptography import x509
from cryptography.exceptions import (
    InvalidSignature,
    UnsupportedAlgorithm,
)
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

MAX_CSR_SIZE = 16384
REQUIRED_RSA_BITS = 3072
ALLOWED_HASHES = {"sha256", "sha384", "sha512"}


class CSRValidationError(Exception):
    """CSR is invalid or does not meet security requirements."""


def validate_device_name(device_name: str) -> str:
    """Validate and normalize a device display name."""

    if not isinstance(device_name, str):
        raise CSRValidationError("Invalid device name")

    device_name = device_name.strip()

    if not re.fullmatch(
        r"[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}",
        device_name,
    ):
        raise CSRValidationError("Invalid device name")

    return device_name


def validate_csr(csr_pem: str) -> dict:
    """
    Validate PEM CSR, signature and RSA public key.

    Returns the parsed CSR, public key PEM and SHA-256
    fingerprint of the SubjectPublicKeyInfo DER.
    """

    if not isinstance(csr_pem, str):
        raise CSRValidationError("CSR must be a PEM string")

    csr_pem = csr_pem.strip()

    if not csr_pem:
        raise CSRValidationError("CSR is empty")

    if len(csr_pem.encode("utf-8")) > MAX_CSR_SIZE:
        raise CSRValidationError("CSR exceeds maximum size")

    try:
        csr = x509.load_pem_x509_csr(csr_pem.encode("utf-8"))
    except (ValueError, UnsupportedAlgorithm) as exc:
        raise CSRValidationError("Invalid PEM certificate request") from exc

    # Verify proof of possession: the CSR must be signed
    # by the private key corresponding to its public key.
    try:
        if not csr.is_signature_valid:
            raise CSRValidationError("CSR signature is invalid")
    except (InvalidSignature, UnsupportedAlgorithm) as exc:
        raise CSRValidationError("Unable to verify CSR signature") from exc

    public_key = csr.public_key()

    if not isinstance(public_key, rsa.RSAPublicKey):
        raise CSRValidationError("Only RSA public keys are accepted")

    if public_key.key_size != REQUIRED_RSA_BITS:
        raise CSRValidationError("RSA public key must be 3072 bits")

    if public_key.public_numbers().e != 65537:
        raise CSRValidationError("RSA public exponent must be 65537")

    signature_hash = csr.signature_hash_algorithm

    if signature_hash is None or signature_hash.name.lower() not in ALLOWED_HASHES:
        raise CSRValidationError("CSR must use SHA-256, SHA-384 or SHA-512")

    public_key_der = public_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    public_key_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")

    fingerprint = hashlib.sha256(public_key_der).hexdigest()

    return {
        "csr": csr,
        "csr_pem": csr_pem,
        "public_key_pem": public_key_pem,
        "public_key_der": public_key_der,
        "fingerprint": fingerprint,
        "key_type": "RSA",
        "key_size": public_key.key_size,
        "signature_hash": signature_hash.name,
    }
