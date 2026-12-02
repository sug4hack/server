"""Minimal operator pages: list pending devices and approve one.

Browser counterpart of P-09 and P-10 for a Portal operator signed in through
/auth/login. The API contract is unchanged: these routes are not part of the
OpenAPI document and reuse AdminService for approval and its audit record.

Authorization is enforced on the server from the session written at login:
no session is 401, a session without the operator group is 403. The approve
action is cookie-based, so it also requires the per-session CSRF token that
the list page embeds in its form.
"""

import html
import logging
import secrets
from urllib.parse import parse_qs

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import HTMLResponse, RedirectResponse
from sqlalchemy.orm import Session

from app.database import get_db
from app.services.admin_service import (
    AdminServiceError,
    DeviceNotFoundError,
    InvalidDeviceStateError,
    admin_service,
)

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/operator", include_in_schema=False)

CSRF_FIELD = "csrf_token"
MAX_FORM_BYTES = 1024
SECURITY_HEADERS = {
    "Cache-Control": "no-store",
    "Content-Security-Policy": (
        "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; "
        "frame-ancestors 'none'; base-uri 'none'"
    ),
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
}


def _operator(request: Request) -> dict:
    user = request.session.get("user")
    if not isinstance(user, dict):
        raise HTTPException(status_code=401, detail="Not authenticated")
    if user.get("is_operator") is not True:
        raise HTTPException(
            status_code=403, detail="Portal operator privileges required"
        )
    return user


def _csrf_token(request: Request) -> str:
    token = request.session.get("csrf")
    if not isinstance(token, str) or not token:
        token = secrets.token_urlsafe(32)
        request.session["csrf"] = token
    return token


def _page(user: dict, devices: list[dict], token: str) -> str:
    rows = "".join(
        "<tr>"
        f"<td>{html.escape(str(d['username']))}</td>"
        f"<td>{html.escape(str(d['device_name']))}</td>"
        f"<td><code>{html.escape(str(d['device_code']))}</code></td>"
        f"<td><code>{html.escape(str(d['fingerprint']))}</code></td>"
        f"<td>{html.escape(str(d['created_at']))}</td>"
        f'<td><form method="post" action="/operator/devices/{int(d["id"])}/approve">'
        f'<input type="hidden" name="{CSRF_FIELD}" value="{html.escape(token)}">'
        f'<button type="submit">Approve</button></form></td>'
        "</tr>"
        for d in devices
    )
    body = (
        f"<table><thead><tr><th>User</th><th>Device</th><th>Code</th>"
        f"<th>Key fingerprint</th><th>Requested</th><th></th></tr></thead>"
        f"<tbody>{rows}</tbody></table>"
        if devices
        else "<p>No pending devices.</p>"
    )
    return (
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        "<title>Perisai Portal - Pending devices</title></head><body>"
        f"<h1>Pending devices</h1><p>Signed in as "
        f"{html.escape(str(user.get('username')))}</p>{body}</body></html>"
    )


@router.get("/devices", response_class=HTMLResponse)
def pending_devices(request: Request, db: Session = Depends(get_db)):
    user = _operator(request)
    devices = admin_service.list_pending_devices(db)
    return HTMLResponse(
        _page(user, devices, _csrf_token(request)), headers=SECURITY_HEADERS
    )


@router.post("/devices/{device_id}/approve")
async def approve_device(
    device_id: int, request: Request, db: Session = Depends(get_db)
):
    # Authorization first, so a non-operator is refused whatever it submits.
    user = _operator(request)
    body = await request.body()
    if len(body) > MAX_FORM_BYTES:
        raise HTTPException(status_code=413, detail="Form too large")
    submitted = parse_qs(body.decode("latin-1")).get(CSRF_FIELD, [""])[0]
    expected = request.session.get("csrf")
    if not isinstance(expected, str) or not secrets.compare_digest(
        submitted.encode(), expected.encode()
    ):
        raise HTTPException(status_code=403, detail="CSRF validation failed")
    try:
        await run_in_threadpool(
            admin_service.approve_device,
            db,
            device_id=device_id,
            actor_sub=user["sub"],
            actor_username=user["username"],
        )
    except DeviceNotFoundError:
        raise HTTPException(status_code=404, detail="Device not found") from None
    except InvalidDeviceStateError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from None
    except AdminServiceError:
        logger.exception("Device approval from operator page failed")
        raise HTTPException(
            status_code=500, detail="Unable to approve device"
        ) from None
    return RedirectResponse("/operator/devices", status_code=303)
