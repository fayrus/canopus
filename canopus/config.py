import os


class Config:
    DEBUG = os.getenv("CANOPUS_DEBUG", "false").lower() == "true"
    HOST = os.getenv("CANOPUS_HOST", "127.0.0.1")
    PORT = int(os.getenv("CANOPUS_PORT", "2107"))
    STORAGE_BACKEND = os.getenv("CANOPUS_STORAGE_BACKEND", "file")
    KEYS_FILE = os.getenv("CANOPUS_KEYS_FILE", "keys.txt")
    SQLITE_PATH = os.getenv("CANOPUS_SQLITE_PATH", "canopus.db")
    DATABASE_URL = os.getenv("CANOPUS_DATABASE_URL", "")
    AWS_SECRET_NAME = os.getenv("CANOPUS_AWS_SECRET_NAME", "")
    AWS_REGION = os.getenv("CANOPUS_AWS_REGION", "us-east-1")
    AWS_ENDPOINT_URL = os.getenv("CANOPUS_AWS_ENDPOINT_URL", "")
    CIPHER = os.getenv("CANOPUS_CIPHER", "g")
    API_KEY = os.getenv("CANOPUS_API_KEY", "")
    ROTATE_KEY = os.getenv("CANOPUS_ROTATE_KEY", "")
    ROTATION_ENABLED = os.getenv("CANOPUS_ROTATION_ENABLED", "false").lower() == "true"
    ALLOW_KEY_BOOTSTRAP = os.getenv("CANOPUS_ALLOW_KEY_BOOTSTRAP", "false").lower() == "true"
    TOKEN_MAX_AGE = int(os.getenv("CANOPUS_TOKEN_MAX_AGE", "0")) or None
    ALLOW_REVOKED_DECRYPT = os.getenv("CANOPUS_ALLOW_REVOKED_DECRYPT", "false").lower() == "true"
    TRUSTED_PROXY_HOPS = int(os.getenv("CANOPUS_TRUSTED_PROXY_HOPS", "0"))
    RATE_LIMIT = os.getenv("CANOPUS_RATE_LIMIT", "100 per minute")
    RATE_LIMIT_STORAGE_URI = os.getenv("CANOPUS_RATE_LIMIT_STORAGE_URI", "memory://")


def get_storage_backend():
    from canopus.storage.env import EnvBackend
    from canopus.storage.local_file import LocalFileBackend
    from canopus.storage.sqlite import SQLiteBackend

    backends = {
        "file": lambda: LocalFileBackend(Config.KEYS_FILE),
        "sqlite": lambda: SQLiteBackend(Config.SQLITE_PATH),
        "env": lambda: EnvBackend(),
        "database": _build_database_backend,
        "aws_secrets": _build_aws_secrets_backend,
    }

    backend_name = Config.STORAGE_BACKEND
    if backend_name not in backends:
        raise ValueError(
            f"Unknown storage backend '{backend_name}'. Valid options: {', '.join(backends.keys())}"
        )

    return backends[backend_name]()


def get_cipher_backend():
    from canopus.cipher import get_cipher_instance

    return get_cipher_instance(Config.CIPHER)


def _build_aws_secrets_backend():
    from canopus.storage.aws_secrets import AWSSecretsBackend

    if not Config.AWS_SECRET_NAME:
        raise ValueError(
            "'CANOPUS_AWS_SECRET_NAME' is required when using the aws_secrets backend."
        )
    return AWSSecretsBackend(
        Config.AWS_SECRET_NAME, Config.AWS_REGION, Config.AWS_ENDPOINT_URL or None
    )


def _build_database_backend():
    from canopus.storage.database import DatabaseBackend

    if not Config.DATABASE_URL:
        raise ValueError(
            "'CANOPUS_DATABASE_URL' is required when using the database backend. "
            "Example: postgresql://user:pass@host/dbname"
        )
    return DatabaseBackend(Config.DATABASE_URL)
