from flask import Blueprint, jsonify

from canopus.api import limiter
from canopus.api.errors import error_response
from canopus.core.keys import KeyStateUnavailable, get_trusted_keys

bp = Blueprint("health", __name__)


@bp.route("/health", methods=["GET"])
@limiter.exempt
def health():
    try:
        get_trusted_keys()
    except KeyStateUnavailable:
        return error_response(
            "Key state could not be refreshed from the storage backend",
            "KEY_STATE_UNAVAILABLE",
            503,
        )
    return jsonify({"status": "success", "data": {"status": "ok"}}), 200
