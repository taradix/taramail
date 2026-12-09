"""Audit log of the API: who made each write, with its parameters and status."""

import json
import logging
import re

from fastapi import Request

from taramail.admin import READ_METHODS

logger = logging.getLogger(__name__)


def printable(value: str) -> str:
    """Value with its control characters replaced, so it cannot start a forged log line."""
    return re.sub(r"[\x00-\x1f\x7f]", "_", value)


# Names of parameters whose values are masked in the audit log: too broad is harmless, too narrow leaks.
SECRET_PARAMETER = re.compile(r"pass|secret|token|key", re.IGNORECASE)


def mask_secrets(value):
    """Value with the values of secret parameters replaced by ``*``, at any depth."""
    if isinstance(value, dict):
        return {k: "*" if SECRET_PARAMETER.search(k) else mask_secrets(v) for k, v in value.items()}
    if isinstance(value, list):
        return [mask_secrets(v) for v in value]
    return value


def audit_parameters(body: bytes) -> str:
    """Parameters of a JSON request body for the audit log, with secrets masked, or - when not JSON."""
    if not body:
        return ""

    try:
        # json.dumps escapes control characters, so parameters cannot start a forged log line.
        return " " + json.dumps(mask_secrets(json.loads(body)))
    except ValueError:
        return " -"


async def log_api_writes(request: Request, call_next):
    """Log who made each write to the API, with its parameters and status."""
    if not request.url.path.startswith("/api/") or request.method in READ_METHODS:
        return await call_next(request)

    parameters = audit_parameters(await request.body())
    status_code = 500
    try:
        response = await call_next(request)
        status_code = response.status_code
        return response
    finally:
        # "-" when no admin was authenticated, like a request refused with 401 or 403.
        admin = getattr(request.state, "admin", "-")
        logger.info(
            "%s %s %s %s%s", printable(admin), request.method, printable(request.url.path), status_code, parameters,
        )
