from dataclasses import dataclass
from math import isfinite
from typing import Any


@dataclass(frozen=True)
class ValidationResult:
    valid: bool
    errors: tuple[str, ...]


def validate_mapping(
    values: dict[str, Any],
    required: tuple[str, ...] = (),
    integer_fields: tuple[str, ...] = (),
    positive_fields: tuple[str, ...] = (),
) -> ValidationResult:
    errors: list[str] = []

    for key in required:
        value = values.get(key)

        if value is None or (isinstance(value, str) and not value.strip()):
            errors.append(f"{key}: required value is missing")

    for key in integer_fields:
        value = values.get(key)

        if value is None:
            continue

        if isinstance(value, bool):
            errors.append(f"{key}: must be an integer")
            continue

        try:
            converted = int(value)
        except (ValueError, TypeError, OverflowError):
            errors.append(f"{key}: must be an integer")
            continue

        if isinstance(value, float) and not value.is_integer():
            errors.append(f"{key}: must be an integer")

    for key in positive_fields:
        value = values.get(key)

        if value is None:
            continue

        if isinstance(value, bool):
            errors.append(f"{key}: must be numeric")
            continue

        try:
            converted = float(value)
        except (ValueError, TypeError, OverflowError):
            errors.append(f"{key}: must be numeric")
            continue

        if not isfinite(converted):
            errors.append(f"{key}: must be finite")
        elif converted <= 0:
            errors.append(f"{key}: must be greater than zero")

    return ValidationResult(
        valid=len(errors) == 0,
        errors=tuple(errors),
    )
