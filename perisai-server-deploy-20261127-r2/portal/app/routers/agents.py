"""Portal API for the constrained Gateway Agent contract.

This router persists only allow-listed work. It deliberately contains no
gateway-control, shell, VICI, or hardware execution capability.
"""

import hashlib
import hmac
import logging
import secrets
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Response, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from psycopg.errors import UniqueViolation
from pydantic import AwareDatetime, BaseModel, Field
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session

from app.config import settings
from app.database import get_db
from app.dependencies import require_operator
from app.models.agent import (
    Agent,
    AgentCommand,
    AgentCredential,
    AgentSessionReport,
    RevocationOperation,
)
from app.models.audit_log import AuditLog
from app.services.agent_service import (
    TERMINAL_STATES,
    AgentContractError,
    create_command,
    expire_command,
    transition_command,
)

router = APIRouter(prefix="/api/v1/agents", tags=["Gateway Agent Contract"])
logger = logging.getLogger(__name__)
DEFAULT_CREDENTIAL_TTL = timedelta(days=30)
DEFAULT_COMMAND_TTL = timedelta(minutes=5)
RETRY_KEY_PREFIX = "__revocation_retry__:"
agent_bearer = HTTPBearer(auto_error=False, scheme_name="GatewayAgentCredential")


class ApiError(BaseModel):
    detail: str


def errors(*codes: int) -> dict:
    descriptions = {
        401: "Missing or invalid credential",
        403: "Operator role required",
        404: "Resource missing or outside agent ownership",
        409: "Duplicate resource, idempotency conflict or invalid state transition",
        500: "Unable to persist session report",
        503: "Identity provider unavailable",
    }
    return {
        code: {"model": ApiError, "description": descriptions[code]} for code in codes
    }


class CredentialResponse(BaseModel):
    agent_id: int
    credential: str
    expires_in_seconds: int


class HeartbeatResponse(BaseModel):
    status: Literal["accepted"]


class ResourceId(BaseModel):
    id: int


CommandStatus = Literal[
    "queued", "acknowledged", "executing", "completed", "failed", "expired"
]


class CommandResponse(ResourceId):
    type: Literal["revoke_access", "refresh_status"]
    payload: dict[str, Any]
    expires_at: datetime


class CommandStatusResponse(ResourceId):
    status: CommandStatus


class RevocationResponse(BaseModel):
    operation_id: int
    command_id: int | None
    status: CommandStatus


def _credential_hash(credential: str) -> str:
    return hmac.new(
        settings.session_secret.encode(), credential.encode(), hashlib.sha256
    ).hexdigest()


def _new_credential() -> tuple[str, str]:
    credential = secrets.token_urlsafe(32)
    return credential, _credential_hash(credential)


def _audit(db: Session, event_type: str, result: str, **details: Any) -> None:
    db.add(AuditLog(event_type=event_type, result=result, details=details))


def current_agent(
    credentials: HTTPAuthorizationCredentials | None = Depends(agent_bearer),
    db: Session = Depends(get_db),
) -> Agent:
    challenge = {"WWW-Authenticate": "Bearer"}
    if credentials is None:
        raise HTTPException(401, "Agent credential required", headers=challenge)

    now = datetime.now(UTC)
    credential = (
        db.query(AgentCredential)
        .join(Agent, Agent.id == AgentCredential.agent_id)
        .filter(
            AgentCredential.credential_hash
            == _credential_hash(credentials.credentials),
            AgentCredential.status == "active",
            AgentCredential.revoked_at.is_(None),
            (AgentCredential.expires_at.is_(None)) | (AgentCredential.expires_at > now),
            Agent.status == "active",
        )
        .first()
    )
    if credential is None:
        raise HTTPException(401, "Invalid agent credential", headers=challenge)
    return db.query(Agent).filter(Agent.id == credential.agent_id).one()


class Registration(BaseModel):
    agent_identifier: str = Field(pattern=r"^[A-Za-z0-9._-]{1,64}$")
    gateway_identifier: str = Field(pattern=r"^[A-Za-z0-9._-]{1,64}$")
    display_name: str = Field(min_length=1, max_length=128)


class CommandState(BaseModel):
    status: Literal["acknowledged", "executing", "completed", "failed"]
    error_code: str | None = Field(default=None, max_length=64)
    result_metadata: dict[str, Any] | None = None


class SessionReport(BaseModel):
    session_identifier: str = Field(min_length=1, max_length=128)
    report_timestamp: AwareDatetime
    status: str = Field(pattern=r"^[A-Za-z0-9._-]{1,32}$")
    metadata: dict[str, Any] | None = None


class RevocationRequest(BaseModel):
    agent_id: int
    target_identifier: str = Field(min_length=1, max_length=128)
    target_type: str = Field(pattern=r"^(certificate|session|user)$")
    reason: str | None = Field(default=None, max_length=256)
    idempotency_key: str = Field(min_length=8, max_length=128)


def _credential_response(agent: Agent, credential: str) -> dict[str, Any]:
    return {
        "agent_id": agent.id,
        "credential": credential,
        "expires_in_seconds": int(DEFAULT_CREDENTIAL_TTL.total_seconds()),
    }


@router.post(
    "/register",
    status_code=201,
    response_model=CredentialResponse,
    responses=errors(401, 403, 409, 503),
)
def register(
    payload: Registration,
    response: Response,
    db: Session = Depends(get_db),
    operator: dict[str, Any] = Depends(require_operator),
) -> dict[str, Any]:
    existing = (
        db.query(Agent)
        .filter(
            (Agent.agent_identifier == payload.agent_identifier)
            | (Agent.gateway_identifier == payload.gateway_identifier)
        )
        .first()
    )
    if existing is not None:
        raise HTTPException(status.HTTP_409_CONFLICT, "Agent already registered")

    credential, credential_hash = _new_credential()
    now = datetime.now(UTC)
    agent = Agent(
        agent_identifier=payload.agent_identifier,
        gateway_identifier=payload.gateway_identifier,
        display_name=payload.display_name,
        status="active",
    )
    db.add(agent)
    try:
        db.flush()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(409, "Agent already registered") from exc
    db.add(
        AgentCredential(
            agent_id=agent.id,
            credential_identifier=secrets.token_hex(16),
            credential_hash=credential_hash,
            credential_type="bearer-hmac",
            expires_at=now + DEFAULT_CREDENTIAL_TTL,
            status="active",
        )
    )
    _audit(
        db,
        "agent_registered",
        "success",
        agent_id=agent.id,
        operator=operator.get("sub"),
    )
    db.commit()
    response.headers["Cache-Control"] = "no-store"
    return _credential_response(agent, credential)


@router.post(
    "/{agent_id}/credentials/rotate",
    response_model=CredentialResponse,
    responses=errors(401, 403, 404, 503),
)
def rotate_credential(
    agent_id: int,
    response: Response,
    db: Session = Depends(get_db),
    operator: dict[str, Any] = Depends(require_operator),
) -> dict[str, Any]:
    agent = (
        db.query(Agent)
        .filter(Agent.id == agent_id, Agent.status == "active")
        .with_for_update()
        .first()
    )
    if agent is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Active agent not found")
    now = datetime.now(UTC)
    db.query(AgentCredential).filter(
        AgentCredential.agent_id == agent.id,
        AgentCredential.status == "active",
    ).update({"status": "revoked", "revoked_at": now})
    credential, credential_hash = _new_credential()
    db.add(
        AgentCredential(
            agent_id=agent.id,
            credential_identifier=secrets.token_hex(16),
            credential_hash=credential_hash,
            credential_type="bearer-hmac",
            expires_at=now + DEFAULT_CREDENTIAL_TTL,
            status="active",
        )
    )
    _audit(
        db,
        "agent_credential_rotated",
        "success",
        agent_id=agent.id,
        operator=operator.get("sub"),
    )
    db.commit()
    response.headers["Cache-Control"] = "no-store"
    return _credential_response(agent, credential)


@router.post(
    "/{agent_id}/disable", status_code=204, responses=errors(401, 403, 404, 503)
)
def disable_agent(
    agent_id: int,
    db: Session = Depends(get_db),
    operator: dict[str, Any] = Depends(require_operator),
) -> None:
    agent = db.query(Agent).filter(Agent.id == agent_id).with_for_update().first()
    if agent is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Agent not found")
    now = datetime.now(UTC)
    agent.status = "disabled"
    db.query(AgentCredential).filter(AgentCredential.agent_id == agent.id).update(
        {"status": "revoked", "revoked_at": now}
    )
    _audit(
        db,
        "agent_disabled",
        "success",
        agent_id=agent.id,
        operator=operator.get("sub"),
    )
    db.commit()


@router.post("/heartbeat", response_model=HeartbeatResponse, responses=errors(401))
def heartbeat(
    agent: Agent = Depends(current_agent), db: Session = Depends(get_db)
) -> dict[str, str]:
    agent.last_heartbeat_at = datetime.now(UTC)
    db.commit()
    return {"status": "accepted"}


def _record_status(db: Session, command: AgentCommand) -> None:
    operation = db.query(RevocationOperation).filter_by(command_id=command.id).first()
    if operation is not None:
        operation.status = command.status
        operation.acknowledged_at = command.acknowledged_at
        operation.completed_at = command.completed_at
        if command.status in {"failed", "expired"}:
            operation.failure_metadata = {
                "error_code": command.error_code
                or ("command_timeout" if command.status == "expired" else None),
                "result": command.result_metadata,
            }
    _audit(
        db,
        "agent_command_status",
        "success",
        command_id=command.id,
        state=command.status,
    )


@router.get(
    "/commands",
    response_model=list[CommandResponse],
    responses=errors(401),
    description="List the agent's queued commands. The first acknowledgment wins.",
)
def commands(
    agent: Agent = Depends(current_agent), db: Session = Depends(get_db)
) -> list[dict[str, Any]]:
    now = datetime.now(UTC)
    expired = (
        db.query(AgentCommand)
        .filter(
            AgentCommand.agent_id == agent.id,
            AgentCommand.status.not_in(TERMINAL_STATES),
            AgentCommand.expires_at <= now,
        )
        .order_by(AgentCommand.id)
        .with_for_update(skip_locked=True)
        .all()
    )
    for item in expired:
        if expire_command(item, now):
            _record_status(db, item)
    db.commit()
    rows = (
        db.query(AgentCommand)
        .filter(
            AgentCommand.agent_id == agent.id,
            AgentCommand.status == "queued",
            AgentCommand.expires_at > now,
        )
        .order_by(AgentCommand.created_at, AgentCommand.id)
        .all()
    )
    return [
        {
            "id": row.id,
            "type": row.command_type,
            "payload": row.payload,
            "expires_at": row.expires_at,
        }
        for row in rows
    ]


@router.post(
    "/commands/{command_id}/status",
    response_model=CommandStatusResponse,
    responses=errors(401, 404, 409),
    description="Update an owned command. Completed revocations require evidence.",
)
def command_status(
    command_id: int,
    payload: CommandState,
    agent: Agent = Depends(current_agent),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    command = (
        db.query(AgentCommand)
        .filter(AgentCommand.id == command_id, AgentCommand.agent_id == agent.id)
        .with_for_update()
        .first()
    )
    if command is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Command not found")
    if expire_command(command, datetime.now(UTC)):
        _record_status(db, command)
        db.commit()
        raise HTTPException(409, "command has expired")
    if command.command_type == "revoke_access" and payload.status == "completed":
        evidence = payload.result_metadata or {}
        if evidence.get("revoked") is not True or any(
            key not in command.payload or evidence.get(key) != command.payload[key]
            for key in ("target_type", "target_identifier")
        ):
            raise HTTPException(409, "Revocation evidence does not match command")
    previous_status = command.status
    try:
        transition_command(command, payload.status)
    except AgentContractError as exc:
        if command.status == "expired" and previous_status != "expired":
            _record_status(db, command)
            db.commit()
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc
    command.error_code = payload.error_code
    command.result_metadata = payload.result_metadata
    _record_status(db, command)
    db.commit()
    return {"id": command.id, "status": command.status}


@router.post(
    "/sessions",
    status_code=201,
    response_model=ResourceId,
    responses=errors(401, 409, 500),
)
def report_session(
    payload: SessionReport,
    agent: Agent = Depends(current_agent),
    db: Session = Depends(get_db),
) -> dict[str, int]:
    report = AgentSessionReport(
        agent_id=agent.id,
        gateway_identifier=agent.gateway_identifier,
        session_identifier=payload.session_identifier,
        report_timestamp=payload.report_timestamp.astimezone(UTC),
        status=payload.status,
        metadata_json=payload.metadata,
    )
    db.add(report)
    try:
        db.commit()
    except SQLAlchemyError as exc:
        db.rollback()
        if (
            isinstance(exc, IntegrityError)
            and isinstance(exc.orig, UniqueViolation)
            and exc.orig.diag.constraint_name == "uq_agent_session_report"
        ):
            raise HTTPException(409, "Duplicate session report") from None
        logger.error("Session report persistence failed (%s)", type(exc).__name__)
        raise HTTPException(500, "Internal Server Error") from None
    return {"id": report.id}


@router.post(
    "/revocations",
    status_code=201,
    response_model=RevocationResponse,
    responses=errors(401, 403, 404, 409, 503),
    description="Persist a revocation request with an agent-scoped idempotency key.",
)
def request_revocation(
    payload: RevocationRequest,
    db: Session = Depends(get_db),
    operator: dict[str, Any] = Depends(require_operator),
) -> dict[str, Any]:
    if payload.idempotency_key.startswith(RETRY_KEY_PREFIX):
        raise HTTPException(409, "Idempotency key prefix is reserved")
    agent = (
        db.query(Agent)
        .filter(Agent.id == payload.agent_id, Agent.status == "active")
        .with_for_update()
        .first()
    )
    if agent is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Active agent not found")
    try:
        command = create_command(
            db,
            agent_id=agent.id,
            command_type="revoke_access",
            payload={
                "target_identifier": payload.target_identifier,
                "target_type": payload.target_type,
            },
            idempotency_key=payload.idempotency_key,
            expires_at=datetime.now(UTC) + DEFAULT_COMMAND_TTL,
        )
    except AgentContractError as exc:
        raise HTTPException(409, str(exc)) from exc
    operation = (
        db.query(RevocationOperation).filter_by(original_command_id=command.id).first()
    )
    if (
        command.command_type != "revoke_access"
        or command.payload
        != {
            "target_identifier": payload.target_identifier,
            "target_type": payload.target_type,
        }
        or (operation is not None and operation.reason != payload.reason)
    ):
        raise HTTPException(409, "Idempotency key already used for a different request")
    if operation is None:
        operation = RevocationOperation(
            target_identifier=payload.target_identifier,
            target_type=payload.target_type,
            initiating_user=str(operator.get("sub", "operator")),
            agent_id=agent.id,
            command_id=command.id,
            original_command_id=command.id,
            status=command.status,
            reason=payload.reason,
        )
        db.add(operation)
        _audit(
            db,
            "revocation_requested",
            "success",
            operation_target=payload.target_identifier,
            command_id=command.id,
        )
        db.commit()
    return _revocation_response(operation)


def _revocation_response(operation: RevocationOperation) -> dict:
    return {
        "operation_id": operation.id,
        "command_id": operation.command_id,
        "status": operation.status,
    }


@router.post(
    "/revocations/{operation_id}/reconcile",
    response_model=RevocationResponse,
    responses=errors(401, 403, 404, 503),
    description="Record timeouts and retry work that expired before acknowledgment.",
)
def reconcile_revocation(
    operation_id: int,
    db: Session = Depends(get_db),
    operator: dict[str, Any] = Depends(require_operator),
) -> dict:
    operation = db.get(RevocationOperation, operation_id)
    if operation is None:
        raise HTTPException(404, "Revocation operation not found")
    agent = db.query(Agent).filter_by(id=operation.agent_id).with_for_update().first()
    db.refresh(operation)
    command = (
        db.query(AgentCommand)
        .filter_by(id=operation.command_id)
        .with_for_update()
        .first()
    )
    if command is None:
        return _revocation_response(operation)
    db.refresh(operation)
    now = datetime.now(UTC)
    if expire_command(command, now) or operation.status != command.status:
        _record_status(db, command)
    if (
        agent is not None
        and agent.status == "active"
        and command.status == "expired"
        and command.acknowledged_at is None
        and operation.retry_count + 1 < operation.max_attempts
    ):
        attempt = operation.retry_count + 1
        retry = create_command(
            db,
            agent_id=agent.id,
            command_type=command.command_type,
            payload=command.payload,
            idempotency_key=f"{RETRY_KEY_PREFIX}{operation.id}:{attempt}",
            expires_at=now + DEFAULT_COMMAND_TTL,
        )
        operation.retry_count += 1
        operation.command_id = retry.id
        operation.status = retry.status
        operation.completed_at = None
        operation.failure_metadata = None
        _audit(
            db,
            "revocation_retried",
            "success",
            operation_id=operation.id,
            command_id=retry.id,
            previous_command_id=command.id,
            operator=operator.get("sub"),
        )
    db.commit()
    return _revocation_response(operation)
