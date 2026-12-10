import hmac
import logging

from flask import request

from canopus.api.errors import error_response
from canopus.config import Config

_audit = logging.getLogger("canopus.audit")


def _unauthorized(message: str, code: str):
    _audit.warning("auth_failed reason=%r remote=%s", message, request.remote_addr)
    return error_response(message, code, 401)


def _token_matches(token: str, expected: str) -> bool:
    return hmac.compare_digest(token.encode(), expected.encode())


def require_api_key():
    api_key = Config.API_KEY
    # create_app() only allows an empty API key with CANOPUS_DEBUG=true.
    if not api_key:
        return None

    token = request.headers.get("X-Canopus-Token", "")
    if not token:
        return _unauthorized("Missing X-Canopus-Token header", "UNAUTHORIZED")

    if not _token_matches(token, api_key):
        return _unauthorized("Invalid API key", "UNAUTHORIZED")

    return None


def require_rotate_key():
    if not Config.API_KEY:
        return None

    token = request.headers.get("X-Canopus-Rotate-Token", "")
    if not token:
        return _unauthorized("Missing X-Canopus-Rotate-Token header", "UNAUTHORIZED")

    if not _token_matches(token, Config.ROTATE_KEY):
        return _unauthorized("Invalid rotate key", "UNAUTHORIZED")

    return None
