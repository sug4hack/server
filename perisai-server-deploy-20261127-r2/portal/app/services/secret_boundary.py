"""Keep Client unlock material out of the Portal.

BP2 shared security rules: the private-key passphrase is entered and the private
key unlocked only inside the Perisai VPN Client. Private key, passphrase and
unlocked key material are prohibited in every remote interface, persistence
layer, audit record and error.

This module rejects such material at the HTTP boundary and stops validation
errors from echoing submitted values. It recognizes prohibited field names and
PEM private key blocks. It cannot recognize a bare passphrase placed in an
unrelated free-text field.
"""

import json
import logging
import re
from typing import Any
from urllib.parse import parse_qsl

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

logger = logging.getLogger(__name__)

PROHIBITED_FIELD = "prohibited_field"
PRIVATE_KEY_BLOCK = "private_key_block"
UNINSPECTABLE_BODY = "uninspectable_body"
REJECTION_DETAIL = "Request contains prohibited secret material"

# Compared against field names reduced to lowercase letters and digits.
_PROHIBITED_NAMES = ("passphrase", "privatekey", "unlockedkey")
_PRIVATE_KEY_PEM = re.compile(r"-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----")
_VALIDATION_FIELDS = ("type", "loc", "msg")


def _is_prohibited_name(name: str) -> bool:
    reduced = re.sub(r"[^a-z0-9]", "", name.lower())
    return any(marker in reduced for marker in _PROHIBITED_NAMES)


def find_prohibited_material(value: Any) -> str | None:
    """Return a finding category for decoded data, never the offending content."""
    pending = [value]
    while pending:
        item = pending.pop()
        if isinstance(item, str):
            if _PRIVATE_KEY_PEM.search(item):
                return PRIVATE_KEY_BLOCK
        elif isinstance(item, dict):
            pending.extend(item.items())
        elif isinstance(item, tuple) and len(item) == 2 and isinstance(item[0], str):
            if _is_prohibited_name(item[0]):
                return PROHIBITED_FIELD
            pending.extend(item)
        elif isinstance(item, list | tuple):
            pending.extend(item)
    return None


def _inspect_body(body: bytes) -> str | None:
    if _PRIVATE_KEY_PEM.search(body.decode("latin-1")):
        return PRIVATE_KEY_BLOCK
    try:
        # Keep every pair so a repeated JSON name cannot hide an earlier value.
        decoded = json.loads(body, object_pairs_hook=list)
    except RecursionError:
        return UNINSPECTABLE_BODY
    except ValueError:
        # Not JSON. The application's own request validation handles it.
        return None
    return find_prohibited_material(decoded)


def _inspect_query(query: bytes) -> str | None:
    return find_prohibited_material(
        parse_qsl(query.decode("latin-1"), keep_blank_values=True)
    )


class SecretBoundaryMiddleware:
    """Reject prohibited material before routing, validation or persistence."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        chunks: list[bytes] = []
        more_body = True
        while more_body:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            chunks.append(message.get("body", b""))
            more_body = message.get("more_body", False)
        body = b"".join(chunks)

        finding = _inspect_query(scope.get("query_string", b""))
        if finding is None and body:
            finding = _inspect_body(body)

        if finding is not None:
            # The path and values are omitted because either may carry the secret.
            logger.warning("Rejected request at secret boundary (category=%s)", finding)
            response = JSONResponse({"detail": REJECTION_DETAIL}, status_code=400)
            await response(scope, receive, send)
            return

        replayed = False

        async def replay() -> Message:
            nonlocal replayed
            if replayed:
                return await receive()
            replayed = True
            return {"type": "http.request", "body": body, "more_body": False}

        await self.app(scope, replay, send)


async def redacted_validation_error(
    request: Request, exc: RequestValidationError
) -> JSONResponse:
    """Report where validation failed without returning what was submitted."""
    detail = [
        {key: error[key] for key in _VALIDATION_FIELDS if key in error}
        for error in exc.errors()
    ]
    return JSONResponse({"detail": detail}, status_code=422)


def install_secret_boundary(app: FastAPI) -> None:
    app.add_middleware(SecretBoundaryMiddleware)
    app.add_exception_handler(RequestValidationError, redacted_validation_error)
