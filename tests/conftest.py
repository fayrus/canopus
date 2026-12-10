import pytest

from canopus.cipher.fernet import FernetCipher
from canopus.core import keys
from canopus.storage.database import DatabaseBackend
from canopus.storage.local_file import LocalFileBackend


def _build_app(backend, cipher_instance):
    from flask import Flask

    from canopus.api.routes import bp

    app = Flask(__name__)
    keys.init(backend, cipher_instance)
    app.register_blueprint(bp)
    return app


@pytest.fixture(autouse=True)
def _no_consistency_delay(monkeypatch):
    monkeypatch.setattr(keys, "_CONSISTENCY_RETRY_DELAY", 0.0)


@pytest.fixture(autouse=True)
def _dispose_database_engines(monkeypatch):
    # Production keeps one backend per process; tests create many, so close their pools.
    created = []
    original_init = DatabaseBackend.__init__

    def tracking_init(self, *args, **kwargs):
        created.append(self)
        original_init(self, *args, **kwargs)

    monkeypatch.setattr(DatabaseBackend, "__init__", tracking_init)
    yield
    for backend in created:
        engine = getattr(backend, "_engine", None)
        if engine is not None:
            engine.dispose()


@pytest.fixture
def client(tmp_path):
    app = _build_app(LocalFileBackend(str(tmp_path / "keys.txt")), FernetCipher())
    app.config["TESTING"] = True
    return app.test_client()
