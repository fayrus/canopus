import logging

from flask import Blueprint, g, jsonify, request

from canopus.api import limiter
from canopus.api.auth import require_api_key, require_rotate_key
from canopus.api.errors import error_response
from canopus.config import Config
from canopus.core.crypto import ciphertext_key_version, decrypt_data, encrypt_data
from canopus.core.keys import KeyStateUnavailable, revoke_key, rotate_key

bp = Blueprint("api", __name__)
bp.before_request(require_api_key)

_audit = logging.getLogger("canopus.audit")

_ERROR_STATUS_CODES = {
    "INVALID_REQUEST_BODY": 400,
    "MISSING_FIELD": 400,
    "INVALID_KEY_VERSION": 400,
    "KEY_VERSION_NOT_FOUND": 404,
    "UNSUPPORTED_TYPE": 422,
    "NESTING_TOO_DEEP": 422,
    "INVALID_CIPHERTEXT": 400,
    "ROTATION_NOT_SUPPORTED": 501,
    "ROTATION_DISABLED": 403,
    "RATE_LIMIT_EXCEEDED": 429,
    "UNAUTHORIZED": 401,
    "INTERNAL_ERROR": 500,
    "KEY_REVOKED": 403,
    "NO_ACTIVE_KEY": 503,
    "KEY_STATE_UNAVAILABLE": 503,
}


@bp.after_request
def _audit_failed_request(response):
    # Failed authentication is already audited as auth_failed.
    if response.status_code >= 400 and response.status_code != 401:
        body = response.get_json(silent=True) or {}
        _audit.warning(
            "request_failed path=%s code=%s key_version=%s remote=%s",
            request.path,
            body.get("data", {}).get("code", "INTERNAL_ERROR"),
            g.get("audit_key_version", "?"),
            request.remote_addr,
        )
    return response


def _is_key_version(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _get_json_object() -> dict | None:
    try:
        data = request.get_json(silent=True)
    except RecursionError:
        return None
    return data if isinstance(data, dict) else None


def _invalid_request_body() -> tuple:
    return error_response("Request body must be a valid JSON object", "INVALID_REQUEST_BODY", 400)


def _key_state_unavailable() -> tuple:
    return error_response(
        "The storage backend no longer matches the known key versions",
        "KEY_STATE_UNAVAILABLE",
        503,
    )


def _respond(result: dict) -> tuple:
    if result["status"] == "error":
        code = result["data"].get("code", "INTERNAL_ERROR")
        if code == "INTERNAL_ERROR":
            return error_response("Internal server error", code, 500)
        return jsonify(result), _ERROR_STATUS_CODES.get(code, 400)
    return jsonify(result), 200


@bp.route("/rotate-key", methods=["POST"])
@limiter.limit("5 per hour")
def rotate_key_route():
    if not Config.ROTATION_ENABLED:
        return error_response("Key rotation is disabled", "ROTATION_DISABLED", 403)

    auth_error = require_rotate_key()
    if auth_error:
        return auth_error

    try:
        new_version = rotate_key()
    except NotImplementedError:
        return error_response(
            "Key rotation is not supported by the configured storage backend",
            "ROTATION_NOT_SUPPORTED",
            501,
        )
    except KeyStateUnavailable:
        return _key_state_unavailable()
    _audit.info("rotate new_version=%s", new_version)
    return jsonify(
        {
            "status": "success",
            "data": {"message": "Key rotated successfully", "key_version": new_version},
        }
    ), 200


@bp.route("/revoke-key", methods=["POST"])
@limiter.limit("5 per hour")
def revoke_key_route():
    if not Config.ROTATION_ENABLED:
        return error_response("Key rotation is disabled", "ROTATION_DISABLED", 403)

    auth_error = require_rotate_key()
    if auth_error:
        return auth_error

    data = _get_json_object()
    if data is None:
        return _invalid_request_body()
    if "key_version" not in data:
        return error_response('Missing "key_version" key in request body', "MISSING_FIELD", 400)
    version = data["key_version"]
    if not _is_key_version(version):
        return error_response("Invalid key version", "INVALID_KEY_VERSION", 400)
    g.audit_key_version = version

    try:
        revoke_key(version)
    except NotImplementedError:
        return error_response(
            "Key revocation is not supported by the configured storage backend",
            "ROTATION_NOT_SUPPORTED",
            501,
        )
    except KeyStateUnavailable:
        return _key_state_unavailable()
    except KeyError:
        return error_response("Unknown key version", "KEY_VERSION_NOT_FOUND", 404)

    _audit.warning("revoke key_version=%s", version)
    return jsonify(
        {
            "status": "success",
            "data": {"message": "Key version revoked successfully", "key_version": version},
        }
    ), 200


@bp.route("/encrypt", methods=["POST"])
def encrypt():
    data = _get_json_object()
    if data is None:
        return _invalid_request_body()
    key_version = data.get("key_version")
    if key_version is not None and not _is_key_version(key_version):
        return error_response("Invalid key version", "INVALID_KEY_VERSION", 400)
    if key_version is not None:
        g.audit_key_version = key_version
    result = encrypt_data(data, key_version)
    if result["status"] == "success":
        used_version = result["data"]["ciphertext"].split(":", 2)[1]
        _audit.info("encrypt key_version=%s", used_version)
    return _respond(result)


@bp.route("/decrypt", methods=["POST"])
def decrypt():
    data = _get_json_object()
    if data is None:
        return _invalid_request_body()
    if "ciphertext" not in data:
        return error_response('Missing "ciphertext" key in request body', "MISSING_FIELD", 400)
    version = ciphertext_key_version(data["ciphertext"])
    if version is not None:
        g.audit_key_version = version
    result = decrypt_data(data["ciphertext"])
    if result["status"] == "success":
        version = data["ciphertext"].split(":", 3)[1] if ":" in data["ciphertext"] else "?"
        _audit.info("decrypt key_version=%s", version)
    return _respond(result)
