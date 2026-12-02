"""Portal-owned VPN connection decision boundary (contract C2, draft 0.1.0).

Implements only the semantics recorded in BP2 and BP2.1 (D03). It is not routed
and has no persistence: wire names and decision reference format (D04), the
eligibility policy, validity period and schema (D09) await their owners.

An approval here is a Portal outcome. It is not Gateway admission or tunnel
evidence. Local unlock happens in the Client and no unlock input reaches this
service.
"""

import logging
import re
from collections.abc import Callable
from dataclasses import asdict, dataclass
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from typing import Protocol

from app.services.secret_boundary import find_prohibited_material

logger = logging.getLogger(__name__)

MAX_FIELD_LENGTH = 256
_REASON_CATEGORY = re.compile(r"[a-z][a-z0-9_]{0,63}")


class Disposition(StrEnum):
    APPROVED = "approved"
    DENIED = "denied"
    # Evaluation did not complete. Permits no admission and is never stored.
    UNAVAILABLE = "unavailable"


class ConnectionDecisionError(Exception):
    """Base error. Messages are fixed and carry no request content."""


class InvalidIntent(ConnectionDecisionError):
    pass


class UnsupportedContractVersion(ConnectionDecisionError):
    pass


class IntentConflict(ConnectionDecisionError):
    pass


class DecisionExpired(ConnectionDecisionError):
    pass


class EligibilityUnavailable(Exception):
    """Raised by an evaluator that cannot reach a policy outcome."""


@dataclass(frozen=True)
class ConnectionIntent:
    operation_id: str
    contract_version: str
    identity_reference: str
    gateway_reference: str
    intent: str


@dataclass(frozen=True)
class Eligibility:
    allowed: bool
    reason: str


@dataclass(frozen=True)
class ConnectionDecision:
    subject: str
    request: ConnectionIntent
    disposition: Disposition
    decision_reference: str | None = None
    reason: str | None = None
    valid_until: datetime | None = None


class EligibilityEvaluator(Protocol):
    def evaluate(self, subject: str, request: ConnectionIntent) -> Eligibility: ...


class DecisionStore(Protocol):
    def find(self, subject: str, operation_id: str) -> ConnectionDecision | None: ...

    def add(self, decision: ConnectionDecision) -> ConnectionDecision:
        """Persist the decision and its audit record atomically.

        Must be unique per (subject, operation_id). When a record already exists,
        return that record unchanged instead of overwriting it.
        """
        ...


class ConnectionDecisionService:
    def __init__(
        self,
        *,
        evaluator: EligibilityEvaluator,
        store: DecisionStore,
        validity: timedelta,
        supported_versions: frozenset[str],
        new_reference: Callable[[], str],
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        if validity <= timedelta(0):
            raise ValueError("validity must be positive")
        if not supported_versions:
            raise ValueError("at least one contract version is required")
        self._evaluator = evaluator
        self._store = store
        self._validity = validity
        self._versions = supported_versions
        self._new_reference = new_reference
        self._clock = clock

    def decide(self, subject: str, request: ConnectionIntent) -> ConnectionDecision:
        """Evaluate or replay one operation.

        subject must come from verified authentication, never from the caller's
        request body.
        """
        self._validate(subject, request)

        existing = self._store.find(subject, request.operation_id)
        if existing is not None:
            return self._replay(existing, request)

        try:
            eligibility = self._evaluator.evaluate(subject, request)
            reason = eligibility.reason
            if not isinstance(eligibility.allowed, bool) or not (
                isinstance(reason, str) and _REASON_CATEGORY.fullmatch(reason)
            ):
                raise EligibilityUnavailable
        except Exception as exc:
            logger.warning(
                "Connection eligibility unavailable (%s)", type(exc).__name__
            )
            return ConnectionDecision(subject, request, Disposition.UNAVAILABLE)

        allowed = eligibility.allowed
        candidate = ConnectionDecision(
            subject=subject,
            request=request,
            disposition=Disposition.APPROVED if allowed else Disposition.DENIED,
            decision_reference=self._new_reference(),
            reason=reason,
            valid_until=self._clock() + self._validity if allowed else None,
        )
        stored = self._store.add(candidate)
        if stored != candidate:
            # A concurrent request for the same operation was recorded first.
            return self._replay(stored, request)
        return stored

    def _replay(
        self, existing: ConnectionDecision, request: ConnectionIntent
    ) -> ConnectionDecision:
        if existing.request != request:
            raise IntentConflict("operation already recorded with another intent")
        if existing.disposition is Disposition.APPROVED and (
            existing.valid_until is None or self._clock() >= existing.valid_until
        ):
            raise DecisionExpired("approval expired; start a new operation")
        return existing

    def _validate(self, subject: str, request: ConnectionIntent) -> None:
        values = [subject, *asdict(request).values()]
        if not all(
            isinstance(value, str) and value.strip() and len(value) <= MAX_FIELD_LENGTH
            for value in values
        ):
            raise InvalidIntent("missing or oversized connection intent field")
        if find_prohibited_material(values) is not None:
            raise InvalidIntent("connection intent contains prohibited material")
        if request.contract_version not in self._versions:
            raise UnsupportedContractVersion("unsupported contract version")


def audit_details(decision: ConnectionDecision) -> dict[str, str | None]:
    """Allow-listed audit fields. Subject belongs in the audit actor column."""
    return {
        "decision_reference": decision.decision_reference,
        "operation_id": decision.request.operation_id,
        "contract_version": decision.request.contract_version,
        "identity_reference": decision.request.identity_reference,
        "gateway_reference": decision.request.gateway_reference,
        "disposition": decision.disposition.value,
        "reason": decision.reason,
        "valid_until": (
            decision.valid_until.isoformat() if decision.valid_until else None
        ),
    }
