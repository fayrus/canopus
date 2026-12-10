import pytest

from canopus.config import Config, get_cipher_backend, get_storage_backend
from canopus.storage.database import DatabaseBackend


class TestGetStorageBackend:
    def test_unknown_backend_raises(self, monkeypatch):
        monkeypatch.setattr(Config, "STORAGE_BACKEND", "not-a-backend")
        with pytest.raises(ValueError, match="Unknown storage backend"):
            get_storage_backend()

    def test_database_backend_requires_url(self, monkeypatch):
        monkeypatch.setattr(Config, "STORAGE_BACKEND", "database")
        monkeypatch.setattr(Config, "DATABASE_URL", "")
        with pytest.raises(ValueError, match="CANOPUS_DATABASE_URL"):
            get_storage_backend()

    def test_database_backend_builds_with_url(self, monkeypatch, tmp_path):
        monkeypatch.setattr(Config, "STORAGE_BACKEND", "database")
        monkeypatch.setattr(Config, "DATABASE_URL", f"sqlite:///{tmp_path}/cfg.db")
        backend = get_storage_backend()
        assert isinstance(backend, DatabaseBackend)

    def test_aws_secrets_backend_requires_secret_name(self, monkeypatch):
        monkeypatch.setattr(Config, "STORAGE_BACKEND", "aws_secrets")
        monkeypatch.setattr(Config, "AWS_SECRET_NAME", "")
        with pytest.raises(ValueError, match="CANOPUS_AWS_SECRET_NAME"):
            get_storage_backend()

    def test_aws_secrets_backend_builds_with_secret_name(self, monkeypatch):
        monkeypatch.setattr(Config, "STORAGE_BACKEND", "aws_secrets")
        monkeypatch.setattr(Config, "AWS_SECRET_NAME", "canopus/keys/test")
        backend = get_storage_backend()
        assert backend.secret_name == "canopus/keys/test"


class TestGetCipherBackend:
    def test_unknown_cipher_raises(self, monkeypatch):
        monkeypatch.setattr(Config, "CIPHER", "z")
        with pytest.raises(ValueError, match="Unknown cipher"):
            get_cipher_backend()
