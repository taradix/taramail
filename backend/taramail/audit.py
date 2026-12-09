"""Audit log of the API: who made each write, with its parameters and status."""

import json
import logging
import re

logger = logging.getLogger(__name__)

# Names of parameters whose values are masked in the audit log: too broad hides values, too narrow leaks.
# A key only at the end of the name, like api_key, so key_size stays visible.
SECRET_PARAMETER = re.compile(r"pass|secret|token|key$", re.IGNORECASE)


def printable(value: str) -> str:
    """Value with its control characters replaced, so it cannot start a forged log line."""
    return re.sub(r"[\x00-\x1f\x7f]", "_", value)


def mask_secrets(value):
    """Value with the values of secret parameters replaced by ``*``, at any depth."""
    if isinstance(value, dict):
        return {k: "*" if SECRET_PARAMETER.search(k) else mask_secrets(v) for k, v in value.items()}
    if isinstance(value, list):
        return [mask_secrets(v) for v in value]
    return value


def audit_line(admin: str, method: str, path: str, status_code: int, body: bytes) -> str:
    """Line of the audit log for a request: no value in it can start a forged line.

    The parameters of a JSON body follow, with secrets masked, or ``-`` when
    the body is not JSON: never the body as is, which can hold passwords.
    """
    line = f"{printable(admin)} {method} {printable(path)} {status_code}"
    if not body:
        return line

    try:
        # json.dumps escapes control characters.
        return f"{line} {json.dumps(mask_secrets(json.loads(body)))}"
    except ValueError:
        return f"{line} -"


def log_audit(admin: str, method: str, path: str, status_code: int, body: bytes) -> None:
    """Log the line of a request to the audit log."""
    logger.info(audit_line(admin, method, path, status_code, body))
