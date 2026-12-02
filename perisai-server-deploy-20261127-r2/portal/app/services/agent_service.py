"""Portal-side gateway contract; never executes gateway commands."""

from datetime import UTC, datetime

from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.models.agent import AgentCommand

ALLOWED_COMMANDS = {"revoke_access", "refresh_status"}
TERMINAL_STATES = {"completed", "failed", "expired"}
TRANSITIONS = {
    "queued": {"acknowledged", "expired", "failed"},
    "acknowledged": {"executing", "failed", "expired"},
    "executing": {"completed", "failed"},
    "completed": set(),
    "failed": set(),
    "expired": set(),
}


class AgentContractError(ValueError):
    pass


def transition_command(command: AgentCommand, status: str) -> None:
    now = datetime.now(UTC)
    if expire_command(command, now):
        raise AgentContractError("command has expired")
    if status not in TRANSITIONS.get(command.status, set()):
        raise AgentContractError("invalid command state transition")
    command.status = status
    if status == "acknowledged":
        command.acknowledged_at = now
    elif status == "executing":
        command.started_at = now
    elif status in {"completed", "failed", "expired"}:
        command.completed_at = now


def expire_command(command: AgentCommand, now: datetime) -> bool:
    if command.status in TERMINAL_STATES or command.expires_at > now:
        return False
    command.status = "expired"
    command.completed_at = now
    command.error_code = "command_timeout"
    return True


def create_command(
    db: Session,
    *,
    agent_id: int,
    command_type: str,
    payload: dict,
    idempotency_key: str,
    expires_at: datetime,
) -> AgentCommand:
    if command_type not in ALLOWED_COMMANDS:
        raise AgentContractError("unsupported command type")
    if expires_at.tzinfo is None or expires_at <= datetime.now(UTC):
        raise AgentContractError("command expiry must be a future UTC timestamp")
    existing = (
        db.query(AgentCommand)
        .filter_by(agent_id=agent_id, idempotency_key=idempotency_key)
        .first()
    )
    if existing:
        return existing
    command = AgentCommand(
        agent_id=agent_id,
        command_type=command_type,
        payload=payload,
        idempotency_key=idempotency_key,
        expires_at=expires_at,
    )
    try:
        with db.begin_nested():
            db.add(command)
            db.flush()
    except IntegrityError:
        existing = (
            db.query(AgentCommand)
            .filter_by(agent_id=agent_id, idempotency_key=idempotency_key)
            .one_or_none()
        )
        if existing is None:
            raise
        return existing
    return command
