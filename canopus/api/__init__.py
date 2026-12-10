import logging
import os

from flask import Flask, request
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from limits import parse_many
from sqlalchemy.engine import make_url
from werkzeug.exceptions import HTTPException
from werkzeug.middleware.proxy_fix import ProxyFix

from canopus.api.errors import error_response
from canopus.config import Config, get_cipher_backend, get_storage_backend
from canopus.core import keys

# The Docker image creates this file, so its debug block cannot be lifted with an
# environment variable.
_PRODUCTION_IMAGE_MARKER = "/etc/canopus/production-image"
_DEVELOPMENT_BACKENDS = ("file", "sqlite", "env")

limiter = Limiter(
    key_func=get_remote_address,
    default_limits=[lambda: Config.RATE_LIMIT],
    storage_uri=Config.RATE_LIMIT_STORAGE_URI,
)

_HTTP_ERROR_CODES = {
    400: "BAD_REQUEST",
    404: "NOT_FOUND",
    405: "METHOD_NOT_ALLOWED",
}

_logger = logging.getLogger("canopus")
_audit_logger = logging.getLogger("canopus.audit")


def _configure_audit_logging() -> None:
    if _audit_logger.level == logging.NOTSET:
        _audit_logger.setLevel(logging.INFO)
    if not _audit_logger.hasHandlers():
        handler = logging.StreamHandler()
        handler.setFormatter(logging.Formatter("%(asctime)s %(name)s %(levelname)s %(message)s"))
        _audit_logger.addHandler(handler)
        _audit_logger.propagate = False


def create_app() -> Flask:
    if Config.DEBUG and os.path.exists(_PRODUCTION_IMAGE_MARKER):
        raise RuntimeError(
            "CANOPUS_DEBUG=true is not allowed in the Canopus image. Debug mode is for local "
            "development from source; see docs/getting-started.md."
        )
    if not Config.API_KEY and not Config.DEBUG:
        raise RuntimeError(
            "CANOPUS_API_KEY must be set. Refusing to start with authentication "
            "disabled outside of CANOPUS_DEBUG=true (local development)."
        )
    if Config.DEBUG and not Config.API_KEY and Config.HOST not in ("127.0.0.1", "localhost"):
        raise RuntimeError(
            f"CANOPUS_DEBUG=true with no CANOPUS_API_KEY disables authentication entirely "
            f"on every endpoint. Refusing to start bound to a non-loopback host "
            f"(CANOPUS_HOST={Config.HOST!r}) with authentication off — that combination "
            "exposes encrypt/decrypt to anyone who can reach the host. Set "
            "CANOPUS_HOST=127.0.0.1, or set CANOPUS_API_KEY."
        )
    if Config.STORAGE_BACKEND in _DEVELOPMENT_BACKENDS and not Config.DEBUG:
        raise RuntimeError(
            f"CANOPUS_STORAGE_BACKEND={Config.STORAGE_BACKEND!r} keeps keys in cleartext on "
            "local disk or in the environment, and is for development only. Refusing to "
            "start outside of CANOPUS_DEBUG=true. Use 'aws_secrets' or 'database' in "
            "production."
        )
    if (
        Config.STORAGE_BACKEND == "database"
        and not Config.DEBUG
        and Config.DATABASE_URL
        and make_url(Config.DATABASE_URL).get_backend_name() == "sqlite"
    ):
        raise RuntimeError(
            "CANOPUS_DATABASE_URL points to SQLite, which keeps keys in cleartext on local "
            "disk and is for development only. Refusing to start outside of "
            "CANOPUS_DEBUG=true. Use PostgreSQL or MySQL in production."
        )
    try:
        if not parse_many(Config.RATE_LIMIT):
            raise ValueError
    except ValueError:
        raise ValueError(
            f"CANOPUS_RATE_LIMIT={Config.RATE_LIMIT!r} is not a valid rate limit. Use a "
            "value such as '100 per minute' or '50/second'."
        ) from None
    _configure_audit_logging()
    if Config.TRUSTED_PROXY_HOPS < 0:
        raise ValueError("CANOPUS_TRUSTED_PROXY_HOPS must not be negative.")
    keys.validate_reload_config()
    if Config.ROTATION_ENABLED and Config.API_KEY and not Config.ROTATE_KEY:
        raise RuntimeError(
            "CANOPUS_ROTATE_KEY must be set when CANOPUS_ROTATION_ENABLED=true. "
            "Refusing to silently grant key-rotation access to holders of the "
            "routine CANOPUS_API_KEY."
        )
    if Config.TOKEN_MAX_AGE is not None and Config.CIPHER != "f":
        _logger.warning(
            "CANOPUS_TOKEN_MAX_AGE is set but the active cipher (%r) ignores it — only "
            "Fernet ('f') enforces ciphertext age. This setting currently has no effect.",
            Config.CIPHER,
        )

    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = 1 * 1024 * 1024

    if Config.TRUSTED_PROXY_HOPS > 0:
        app.wsgi_app = ProxyFix(
            app.wsgi_app,
            x_for=Config.TRUSTED_PROXY_HOPS,
            x_proto=Config.TRUSTED_PROXY_HOPS,
            x_host=Config.TRUSTED_PROXY_HOPS,
            x_port=Config.TRUSTED_PROXY_HOPS,
        )

    limiter.init_app(app)

    @app.errorhandler(429)
    def rate_limit_exceeded(e):
        return error_response("Rate limit exceeded", "RATE_LIMIT_EXCEEDED", 429)

    @app.errorhandler(413)
    def request_too_large(e):
        return error_response("Request body too large", "PAYLOAD_TOO_LARGE", 413)

    @app.errorhandler(HTTPException)
    def http_error(e):
        response, status = error_response(
            e.name, _HTTP_ERROR_CODES.get(e.code, "HTTP_ERROR"), e.code
        )
        response.status_code = status
        if getattr(e, "valid_methods", None):
            response.headers["Allow"] = ", ".join(e.valid_methods)
        return response

    @app.errorhandler(Exception)
    def unexpected_error(e):
        _logger.error("unhandled_exception path=%s", request.path, exc_info=e)
        return error_response("Internal server error", "INTERNAL_ERROR", 500)

    cipher = get_cipher_backend()
    keys.init(
        get_storage_backend(),
        cipher,
        allow_bootstrap=Config.DEBUG or Config.ALLOW_KEY_BOOTSTRAP,
    )
    from canopus.api.health import bp as health_bp
    from canopus.api.routes import bp

    app.register_blueprint(bp)
    app.register_blueprint(health_bp)
    return app
