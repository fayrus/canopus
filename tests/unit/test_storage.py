import base64
import os
import sqlite3
from contextlib import closing

import pytest
from cryptography.fernet import Fernet
from moto import mock_aws
from sqlalchemy import create_engine, inspect, make_url, text

from canopus.storage.aws_secrets import AWSSecretsBackend
from canopus.storage.base import KeyRecord, KeyVersionConflict
from canopus.storage.database import DatabaseBackend
from canopus.storage.env import EnvBackend
from canopus.storage.local_file import LocalFileBackend
from canopus.storage.sqlite import SQLiteBackend

_DATABASE_URLS = [u for u in os.getenv("CANOPUS_TEST_DATABASE_URLS", "").split(",") if u]


def _drop_keys_table(url):
    engine = create_engine(url)
    with engine.begin() as conn:
        conn.execute(text("DROP TABLE IF EXISTS canopus_keys"))
    engine.dispose()


@pytest.fixture(
    params=["sqlite", *_DATABASE_URLS],
    ids=lambda url: "sqlite" if url == "sqlite" else make_url(url).get_backend_name(),
)
def database_url(request, tmp_path):
    if request.param == "sqlite":
        yield f"sqlite:///{tmp_path}/test.db"
        return
    _drop_keys_table(request.param)
    yield request.param
    _drop_keys_table(request.param)


def sample_keys():
    return {
        0: KeyRecord(Fernet.generate_key(), cipher="f"),
        1: KeyRecord(Fernet.generate_key(), cipher="f"),
    }


MALFORMED_ENTRIES = [
    pytest.param("0:{key}", id="missing-revoked-and-cipher"),
    pytest.param("0:{key}:1", id="missing-cipher"),
    pytest.param("0:{key}:1:", id="empty-cipher"),
    pytest.param("0:{key}:yes:f", id="invalid-revoked-flag"),
    pytest.param("x:{key}:0:f", id="non-numeric-version"),
    pytest.param("{key}", id="bare-key"),
]


def test_key_record_requires_a_cipher():
    with pytest.raises(TypeError):
        KeyRecord(Fernet.generate_key())


def test_key_record_repr_hides_key_material():
    key = Fernet.generate_key()
    record = KeyRecord(key, cipher="f")
    assert key.decode() not in repr(record)
    assert record == KeyRecord(key, cipher="f")
    assert record != KeyRecord(Fernet.generate_key(), cipher="f")


class TestLocalFileBackend:
    def test_save_and_load(self, tmp_path):
        backend = LocalFileBackend(str(tmp_path / "keys.txt"))
        keys = sample_keys()
        backend.save(keys)
        assert backend.load() == keys

    def test_load_empty_when_file_missing(self, tmp_path):
        backend = LocalFileBackend(str(tmp_path / "missing.txt"))
        assert backend.load() == {}

    def test_save_multiple_keys(self, tmp_path):
        backend = LocalFileBackend(str(tmp_path / "keys.txt"))
        keys = {i: KeyRecord(Fernet.generate_key(), cipher="f") for i in range(5)}
        backend.save(keys)
        assert backend.load() == keys

    def test_is_not_readonly(self, tmp_path):
        backend = LocalFileBackend(str(tmp_path / "keys.txt"))
        assert backend.readonly is False

    def test_add_key_not_implemented(self, tmp_path):
        backend = LocalFileBackend(str(tmp_path / "keys.txt"))
        with pytest.raises(NotImplementedError):
            backend.add_key(0, KeyRecord(Fernet.generate_key(), cipher="f"))

    def test_update_key_not_implemented(self, tmp_path):
        backend = LocalFileBackend(str(tmp_path / "keys.txt"))
        with pytest.raises(NotImplementedError):
            backend.update_key(0, KeyRecord(Fernet.generate_key(), cipher="f", revoked=True))

    def test_ignores_blank_lines(self, tmp_path):
        path = tmp_path / "keys.txt"
        backend = LocalFileBackend(str(path))
        keys = sample_keys()
        backend.save(keys)
        path.write_bytes(path.read_bytes() + b"\n\n")
        assert backend.load() == keys

    def test_survives_line_reorder(self, tmp_path):
        path = tmp_path / "keys.txt"
        backend = LocalFileBackend(str(path))
        keys = sample_keys()
        backend.save(keys)

        lines = path.read_bytes().splitlines()
        path.write_bytes(b"\n".join(reversed(lines)) + b"\n")

        assert backend.load() == keys

    def test_persists_revoked_flag(self, tmp_path):
        backend = LocalFileBackend(str(tmp_path / "keys.txt"))
        key = Fernet.generate_key()
        backend.save({0: KeyRecord(key, cipher="f", revoked=True)})
        assert backend.load() == {0: KeyRecord(key, cipher="f", revoked=True)}

    def test_persists_cipher_field(self, tmp_path):
        backend = LocalFileBackend(str(tmp_path / "keys.txt"))
        key = Fernet.generate_key()
        backend.save({0: KeyRecord(key, cipher="f")})
        assert backend.load() == {0: KeyRecord(key, cipher="f")}

    @pytest.mark.parametrize("entry", MALFORMED_ENTRIES)
    def test_rejects_malformed_line_without_leaking_the_key(self, tmp_path, entry):
        encoded = base64.b64encode(Fernet.generate_key()).decode()
        path = tmp_path / "keys.txt"
        path.write_text(entry.format(key=encoded) + "\n")

        with pytest.raises(ValueError, match="Malformed key entry") as exc_info:
            LocalFileBackend(str(path)).load()

        assert encoded not in str(exc_info.value)


class TestSQLiteBackend:
    def test_closes_every_connection(self, tmp_path):
        import gc
        import warnings

        gc.collect()  # Drop connections left by earlier tests before recording.
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always", ResourceWarning)
            backend = SQLiteBackend(str(tmp_path / "test.db"))
            backend.add_key(0, KeyRecord(Fernet.generate_key(), cipher="f"))
            with pytest.raises(KeyVersionConflict):
                backend.add_key(0, KeyRecord(Fernet.generate_key(), cipher="f"))
            backend.update_key(0, KeyRecord(Fernet.generate_key(), cipher="f", revoked=True))
            backend.save(sample_keys())
            backend.load()
            gc.collect()
        assert not [w for w in caught if issubclass(w.category, ResourceWarning)]

    def test_save_and_load(self, tmp_path):
        backend = SQLiteBackend(str(tmp_path / "test.db"))
        keys = sample_keys()
        backend.save(keys)
        assert backend.load() == keys

    def test_file_created_with_owner_only_permissions(self, tmp_path):
        import stat

        path = tmp_path / "test.db"
        SQLiteBackend(str(path))
        mode = stat.S_IMODE(os.stat(path).st_mode)
        assert mode == stat.S_IRUSR | stat.S_IWUSR

    def test_load_empty_on_new_db(self, tmp_path):
        backend = SQLiteBackend(str(tmp_path / "empty.db"))
        assert backend.load() == {}

    def test_save_overwrites_previous(self, tmp_path):
        backend = SQLiteBackend(str(tmp_path / "test.db"))
        backend.save(sample_keys())
        new_keys = {0: KeyRecord(Fernet.generate_key(), cipher="f")}
        backend.save(new_keys)
        assert backend.load() == new_keys

    def test_is_not_readonly(self, tmp_path):
        backend = SQLiteBackend(str(tmp_path / "test.db"))
        assert backend.readonly is False

    def test_add_key_inserts_single_version_without_touching_others(self, tmp_path):
        backend = SQLiteBackend(str(tmp_path / "test.db"))
        backend.save(sample_keys())
        new_record = KeyRecord(Fernet.generate_key(), cipher="f")

        backend.add_key(2, new_record)

        loaded = backend.load()
        assert set(loaded) == {0, 1, 2}
        assert loaded[2] == new_record

    def test_add_key_raises_on_duplicate_version(self, tmp_path):
        backend = SQLiteBackend(str(tmp_path / "test.db"))
        backend.save({0: KeyRecord(Fernet.generate_key(), cipher="f")})

        with pytest.raises(KeyVersionConflict):
            backend.add_key(0, KeyRecord(Fernet.generate_key(), cipher="f"))

    def test_update_key_marks_revoked_without_touching_others(self, tmp_path):
        backend = SQLiteBackend(str(tmp_path / "test.db"))
        keys = sample_keys()
        backend.save(keys)

        backend.update_key(0, KeyRecord(keys[0].key, cipher="f", revoked=True))

        loaded = backend.load()
        assert loaded[0] == KeyRecord(keys[0].key, cipher="f", revoked=True)
        assert loaded[1] == keys[1]

    def test_persists_cipher_field(self, tmp_path):
        backend = SQLiteBackend(str(tmp_path / "test.db"))
        key = Fernet.generate_key()
        backend.save({0: KeyRecord(key, cipher="f")})
        assert backend.load() == {0: KeyRecord(key, cipher="f")}

    def test_cipher_column_is_required(self, tmp_path):
        path = str(tmp_path / "test.db")
        SQLiteBackend(path)
        with closing(sqlite3.connect(path)) as conn, pytest.raises(sqlite3.IntegrityError):
            conn.execute("INSERT INTO canopus_keys (version, key_data) VALUES (0, 'a')")


class TestEnvBackend:
    def test_load_single_key(self, monkeypatch):
        key = Fernet.generate_key()
        monkeypatch.setenv("CANOPUS_KEYS", f"0:{base64.b64encode(key).decode()}:0:f")
        backend = EnvBackend()
        result = backend.load()
        assert result == {0: KeyRecord(key, cipher="f")}

    def test_load_multiple_keys(self, monkeypatch):
        keys = {i: Fernet.generate_key() for i in range(3)}
        monkeypatch.setenv(
            "CANOPUS_KEYS",
            ",".join(f"{v}:{base64.b64encode(k).decode()}:0:f" for v, k in keys.items()),
        )
        backend = EnvBackend()
        result = backend.load()
        assert result == {v: KeyRecord(k, cipher="f") for v, k in keys.items()}

    def test_ignores_trailing_comma(self, monkeypatch):
        key = Fernet.generate_key()
        monkeypatch.setenv("CANOPUS_KEYS", f"0:{base64.b64encode(key).decode()}:0:f,")
        backend = EnvBackend()
        assert backend.load() == {0: KeyRecord(key, cipher="f")}

    def test_load_raises_when_env_missing(self, monkeypatch):
        monkeypatch.delenv("CANOPUS_KEYS", raising=False)
        with pytest.raises(ValueError, match="CANOPUS_KEYS"):
            EnvBackend().load()

    def test_save_raises_not_implemented(self, monkeypatch):
        monkeypatch.setenv("CANOPUS_KEYS", f"0:{Fernet.generate_key().decode()}")
        with pytest.raises(NotImplementedError):
            EnvBackend().save({0: KeyRecord(Fernet.generate_key(), cipher="f")})

    def test_is_readonly(self):
        assert EnvBackend.readonly is True

    def test_reads_revoked_flag(self, monkeypatch):
        key = Fernet.generate_key()
        monkeypatch.setenv("CANOPUS_KEYS", f"0:{base64.b64encode(key).decode()}:1:f")
        assert EnvBackend().load() == {0: KeyRecord(key, cipher="f", revoked=True)}

    def test_reads_cipher_field(self, monkeypatch):
        key = Fernet.generate_key()
        monkeypatch.setenv("CANOPUS_KEYS", f"0:{base64.b64encode(key).decode()}:1:g")
        assert EnvBackend().load() == {0: KeyRecord(key, revoked=True, cipher="g")}

    @pytest.mark.parametrize("entry", MALFORMED_ENTRIES)
    def test_rejects_malformed_entry_without_leaking_the_key(self, monkeypatch, entry):
        encoded = base64.b64encode(Fernet.generate_key()).decode()
        monkeypatch.setenv("CANOPUS_KEYS", entry.format(key=encoded))

        with pytest.raises(ValueError, match="Malformed key entry") as exc_info:
            EnvBackend().load()

        assert encoded not in str(exc_info.value)


class TestDatabaseBackend:
    @pytest.mark.parametrize(
        "url, connect_args",
        [
            (
                "postgresql://u:p@127.0.0.1:1/db",
                {
                    "connect_timeout": 5,
                    "options": "-c statement_timeout=5000",
                    "tcp_user_timeout": 5000,
                    "keepalives": 1,
                    "keepalives_idle": 5,
                    "keepalives_interval": 2,
                    "keepalives_count": 2,
                },
            ),
            (
                "mysql+pymysql://u:p@127.0.0.1:1/db",
                {"connect_timeout": 5, "read_timeout": 5, "write_timeout": 5},
            ),
        ],
        ids=["postgresql", "mysql"],
    )
    def test_network_databases_get_explicit_timeouts(self, monkeypatch, url, connect_args):
        seen = {}

        def capture(url, **kwargs):
            seen.update(kwargs)
            raise RuntimeError("stop before connecting")

        monkeypatch.setattr("canopus.storage.database.create_engine", capture)
        with pytest.raises(RuntimeError):
            DatabaseBackend(url)
        assert seen["connect_args"] == connect_args
        assert seen["pool_pre_ping"] is True

    def test_version_zero_is_stored_as_zero(self, database_url):
        record = KeyRecord(Fernet.generate_key(), cipher="f")
        backend = DatabaseBackend(database_url)
        backend.add_key(0, record)
        assert backend.load() == {0: record}

    def test_save_and_load(self, database_url):
        backend = DatabaseBackend(database_url)
        keys = sample_keys()
        backend.save(keys)
        assert backend.load() == keys

    def test_load_empty_on_new_db(self, database_url):
        backend = DatabaseBackend(database_url)
        assert backend.load() == {}

    def test_save_overwrites_previous(self, database_url):
        backend = DatabaseBackend(database_url)
        backend.save(sample_keys())
        new_keys = {0: KeyRecord(Fernet.generate_key(), cipher="f")}
        backend.save(new_keys)
        assert backend.load() == new_keys

    def test_is_not_readonly(self, database_url):
        backend = DatabaseBackend(database_url)
        assert backend.readonly is False

    def test_invalid_url_raises_generic_error_without_leaking_details(self):
        with pytest.raises(RuntimeError) as exc_info:
            DatabaseBackend("not-a-valid-sqlalchemy-url")
        message = str(exc_info.value)
        assert message == "Failed to connect to database (check CANOPUS_DATABASE_URL)"
        assert "ArgumentError" not in message

    def test_add_key_inserts_single_version_without_touching_others(self, database_url):
        backend = DatabaseBackend(database_url)
        backend.save(sample_keys())
        new_record = KeyRecord(Fernet.generate_key(), cipher="f")

        backend.add_key(2, new_record)

        loaded = backend.load()
        assert set(loaded) == {0, 1, 2}
        assert loaded[2] == new_record

    def test_add_key_raises_on_duplicate_version(self, database_url):
        backend = DatabaseBackend(database_url)
        backend.save({0: KeyRecord(Fernet.generate_key(), cipher="f")})

        with pytest.raises(KeyVersionConflict):
            backend.add_key(0, KeyRecord(Fernet.generate_key(), cipher="f"))

    def test_update_key_marks_revoked_without_touching_others(self, database_url):
        backend = DatabaseBackend(database_url)
        keys = sample_keys()
        backend.save(keys)

        backend.update_key(0, KeyRecord(keys[0].key, cipher="f", revoked=True))

        loaded = backend.load()
        assert loaded[0] == KeyRecord(keys[0].key, cipher="f", revoked=True)
        assert loaded[1] == keys[1]

    def test_persists_cipher_field(self, database_url):
        backend = DatabaseBackend(database_url)
        key = Fernet.generate_key()
        backend.save({0: KeyRecord(key, cipher="f")})
        assert backend.load() == {0: KeyRecord(key, cipher="f")}

    def test_cipher_column_is_required(self, database_url):
        backend = DatabaseBackend(database_url)
        columns = {c["name"]: c for c in inspect(backend._engine).get_columns("canopus_keys")}
        assert columns["cipher"]["nullable"] is False


@mock_aws
class TestAWSSecretsBackend:
    def test_client_has_explicit_timeouts_and_retries(self):
        config = AWSSecretsBackend("canopus/keys/config", "us-east-1")._client.meta.config
        assert config.connect_timeout == 2
        assert config.read_timeout == 5
        assert config.retries["total_max_attempts"] == 2

    def test_load_empty_when_secret_does_not_exist(self):
        backend = AWSSecretsBackend("canopus/keys/missing", "us-east-1")
        assert backend.load() == {}

    def test_save_creates_secret_on_first_write(self):
        backend = AWSSecretsBackend("canopus/keys/new", "us-east-1")
        keys = sample_keys()
        backend.save(keys)
        assert backend.load() == keys

    def test_save_updates_existing_secret(self):
        backend = AWSSecretsBackend("canopus/keys/existing", "us-east-1")
        backend.save(sample_keys())
        new_keys = {0: KeyRecord(Fernet.generate_key(), cipher="f")}
        backend.save(new_keys)
        assert backend.load() == new_keys

    def test_key_order_is_preserved_across_versions(self):
        backend = AWSSecretsBackend("canopus/keys/ordered", "us-east-1")
        keys = {i: KeyRecord(Fernet.generate_key(), cipher="f") for i in range(4)}
        backend.save(keys)
        assert backend.load() == keys

    def test_is_not_readonly(self):
        backend = AWSSecretsBackend("canopus/keys/test", "us-east-1")
        assert backend.readonly is False

    def test_persists_revoked_flag(self):
        backend = AWSSecretsBackend("canopus/keys/revoked", "us-east-1")
        key = Fernet.generate_key()
        backend.save({0: KeyRecord(key, cipher="f", revoked=True)})
        assert backend.load() == {0: KeyRecord(key, cipher="f", revoked=True)}

    def test_load_raises_clear_error_on_placeholder_value(self):
        import boto3

        client = boto3.client("secretsmanager", region_name="us-east-1")
        client.create_secret(Name="canopus/keys/placeholder", SecretString="CHANGE-ME")

        backend = AWSSecretsBackend("canopus/keys/placeholder", "us-east-1")
        with pytest.raises(RuntimeError, match="does not contain valid Canopus key data"):
            backend.load()

    def test_load_raises_clear_error_on_stale_array_format(self):
        import json

        import boto3

        client = boto3.client("secretsmanager", region_name="us-east-1")
        client.create_secret(
            Name="canopus/keys/stale-format",
            SecretString=json.dumps([base64.b64encode(Fernet.generate_key()).decode()]),
        )

        backend = AWSSecretsBackend("canopus/keys/stale-format", "us-east-1")
        with pytest.raises(RuntimeError, match="does not contain valid Canopus key data"):
            backend.load()

    def test_persists_cipher_field(self):
        backend = AWSSecretsBackend("canopus/keys/cipher-field", "us-east-1")
        key = Fernet.generate_key()
        backend.save({0: KeyRecord(key, cipher="f")})
        assert backend.load() == {0: KeyRecord(key, cipher="f")}

    def test_rejects_plain_string_value(self):
        import json

        import boto3

        encoded = base64.b64encode(Fernet.generate_key()).decode()
        client = boto3.client("secretsmanager", region_name="us-east-1")
        client.create_secret(
            Name="canopus/keys/plain-string", SecretString=json.dumps({"0": encoded})
        )

        backend = AWSSecretsBackend("canopus/keys/plain-string", "us-east-1")
        with pytest.raises(RuntimeError, match="does not contain valid Canopus key data"):
            backend.load()

    def test_rejects_record_with_a_missing_or_invalid_field(self):
        import json

        import boto3

        encoded = base64.b64encode(Fernet.generate_key()).decode()
        complete = {"key": encoded, "revoked": False, "cipher": "f"}
        client = boto3.client("secretsmanager", region_name="us-east-1")
        records = [
            {k: v for k, v in complete.items() if k != "key"},
            {k: v for k, v in complete.items() if k != "revoked"},
            {k: v for k, v in complete.items() if k != "cipher"},
            {**complete, "cipher": None},
            {**complete, "revoked": "false"},
        ]
        for index, record in enumerate(records):
            name = f"canopus/keys/invalid-record-{index}"
            client.create_secret(Name=name, SecretString=json.dumps({"0": record}))
            with pytest.raises(RuntimeError, match="does not contain valid Canopus key data"):
                AWSSecretsBackend(name, "us-east-1").load()

    def test_survives_secret_value_reorder(self):
        import json

        import boto3

        backend = AWSSecretsBackend("canopus/keys/reordered", "us-east-1")
        keys = sample_keys()
        backend.save(keys)

        client = boto3.client("secretsmanager", region_name="us-east-1")
        response = client.get_secret_value(SecretId="canopus/keys/reordered")
        current = json.loads(response["SecretString"])
        reordered = dict(reversed(list(current.items())))
        client.put_secret_value(
            SecretId="canopus/keys/reordered", SecretString=json.dumps(reordered)
        )

        assert backend.load() == keys

    def test_add_key_persists_new_version(self):
        backend = AWSSecretsBackend("canopus/keys/add-key", "us-east-1")
        backend.save({0: KeyRecord(Fernet.generate_key(), cipher="f")})

        new_record = KeyRecord(Fernet.generate_key(), cipher="f")
        backend.add_key(1, new_record)

        assert backend.load()[1] == new_record

    def test_add_key_raises_conflict_if_version_already_present(self):
        backend = AWSSecretsBackend("canopus/keys/add-key-conflict", "us-east-1")
        existing = KeyRecord(Fernet.generate_key(), cipher="f")
        backend.save({0: existing})

        with pytest.raises(KeyVersionConflict):
            backend.add_key(0, KeyRecord(Fernet.generate_key(), cipher="f"))

        assert backend.load()[0] == existing

    def test_add_key_raises_conflict_when_preempted_before_cas(self, monkeypatch):
        secret_name = "canopus/keys/add-key-race"
        backend = AWSSecretsBackend(secret_name, "us-east-1")
        backend.save({0: KeyRecord(Fernet.generate_key(), cipher="f")})

        our_record = KeyRecord(Fernet.generate_key(), cipher="f")
        real_put = backend._client.put_secret_value

        def put_then_get_preempted(**kwargs):
            result = real_put(**kwargs)
            concurrent = AWSSecretsBackend(secret_name, "us-east-1")
            concurrent.add_key(1, KeyRecord(Fernet.generate_key(), cipher="f"))
            return result

        monkeypatch.setattr(backend._client, "put_secret_value", put_then_get_preempted)

        with pytest.raises(KeyVersionConflict):
            backend.add_key(1, our_record)

        assert 1 in backend.load()

    def test_update_key_persists_change(self):
        backend = AWSSecretsBackend("canopus/keys/update-key", "us-east-1")
        key = Fernet.generate_key()
        backend.save({0: KeyRecord(key, cipher="f", revoked=False)})

        backend.update_key(0, KeyRecord(key, cipher="f", revoked=True))

        assert backend.load()[0] == KeyRecord(key, cipher="f", revoked=True)

    def test_update_key_retries_through_transient_conflict(self, monkeypatch):
        secret_name = "canopus/keys/update-key-retry"
        backend = AWSSecretsBackend(secret_name, "us-east-1")
        key = Fernet.generate_key()
        backend.save({0: KeyRecord(key, cipher="f", revoked=False)})

        target = KeyRecord(key, cipher="f", revoked=True)
        real_put = backend._client.put_secret_value
        calls = {"n": 0}

        def put_with_first_call_preempted(**kwargs):
            calls["n"] += 1
            result = real_put(**kwargs)
            if calls["n"] == 1:
                concurrent = AWSSecretsBackend(secret_name, "us-east-1")
                concurrent.update_key(0, KeyRecord(key, cipher="f", revoked=False))
            return result

        monkeypatch.setattr(backend._client, "put_secret_value", put_with_first_call_preempted)

        backend.update_key(0, target)

        assert backend.load()[0] == target

    def test_add_key_uses_a_unique_pending_stage_per_attempt(self, monkeypatch):
        backend = AWSSecretsBackend("canopus/keys/unique-stage", "us-east-1")
        backend.save({0: KeyRecord(Fernet.generate_key(), cipher="f")})

        seen_stages = []
        real_put = backend._client.put_secret_value

        def capture_stage(**kwargs):
            seen_stages.append(kwargs["VersionStages"][0])
            return real_put(**kwargs)

        monkeypatch.setattr(backend._client, "put_secret_value", capture_stage)

        backend.add_key(1, KeyRecord(Fernet.generate_key(), cipher="f"))
        backend.add_key(2, KeyRecord(Fernet.generate_key(), cipher="f"))

        assert len(seen_stages) == 2
        assert seen_stages[0] != seen_stages[1]

    def test_add_key_bootstraps_when_secret_does_not_exist(self):
        backend = AWSSecretsBackend("canopus/keys/add-key-bootstrap", "us-east-1")
        record = KeyRecord(Fernet.generate_key(), cipher="f")

        backend.add_key(0, record)

        assert backend.load() == {0: record}

    def test_add_key_raises_conflict_on_concurrent_bootstrap(self, monkeypatch):
        secret_name = "canopus/keys/add-key-bootstrap-race"
        backend = AWSSecretsBackend(secret_name, "us-east-1")

        real_create = backend._client.create_secret

        def create_then_get_preempted(**kwargs):
            concurrent = AWSSecretsBackend(secret_name, "us-east-1")
            concurrent.add_key(0, KeyRecord(Fernet.generate_key(), cipher="f"))
            return real_create(**kwargs)

        monkeypatch.setattr(backend._client, "create_secret", create_then_get_preempted)

        with pytest.raises(KeyVersionConflict):
            backend.add_key(0, KeyRecord(Fernet.generate_key(), cipher="f"))

        assert 0 in backend.load()

    def test_add_key_treats_invalid_request_exception_as_conflict(self, monkeypatch):
        from botocore.exceptions import ClientError

        backend = AWSSecretsBackend("canopus/keys/invalid-request", "us-east-1")
        backend.save({0: KeyRecord(Fernet.generate_key(), cipher="f")})

        def raise_invalid_request(**kwargs):
            raise ClientError(
                {"Error": {"Code": "InvalidRequestException", "Message": "simulated"}},
                "UpdateSecretVersionStage",
            )

        monkeypatch.setattr(backend._client, "update_secret_version_stage", raise_invalid_request)

        with pytest.raises(KeyVersionConflict):
            backend.add_key(1, KeyRecord(Fernet.generate_key(), cipher="f"))

    def test_add_key_reraises_unrelated_errors(self, monkeypatch):
        from botocore.exceptions import ClientError

        backend = AWSSecretsBackend("canopus/keys/unrelated-error", "us-east-1")
        backend.save({0: KeyRecord(Fernet.generate_key(), cipher="f")})

        def raise_throttling(**kwargs):
            raise ClientError(
                {"Error": {"Code": "ThrottlingException", "Message": "simulated"}},
                "UpdateSecretVersionStage",
            )

        monkeypatch.setattr(backend._client, "update_secret_version_stage", raise_throttling)

        with pytest.raises(ClientError):
            backend.add_key(1, KeyRecord(Fernet.generate_key(), cipher="f"))

    def test_update_key_retries_with_increasing_backoff(self, monkeypatch):
        secret_name = "canopus/keys/update-key-backoff"
        backend = AWSSecretsBackend(secret_name, "us-east-1")
        key = Fernet.generate_key()
        backend.save({0: KeyRecord(key, cipher="f", revoked=False)})

        real_put = backend._client.put_secret_value
        calls = {"n": 0}

        def put_always_preempted(**kwargs):
            calls["n"] += 1
            result = real_put(**kwargs)
            if calls["n"] < 3:
                concurrent = AWSSecretsBackend(secret_name, "us-east-1")
                concurrent.update_key(0, KeyRecord(key, cipher="f", revoked=False))
            return result

        monkeypatch.setattr(backend._client, "put_secret_value", put_always_preempted)

        sleeps = []
        monkeypatch.setattr("canopus.storage.aws_secrets.time.sleep", sleeps.append)

        backend.update_key(0, KeyRecord(key, cipher="f", revoked=True))

        assert len(sleeps) == 2
        assert sleeps[0] < sleeps[1]

    def test_update_key_bootstraps_when_secret_does_not_exist(self):
        backend = AWSSecretsBackend("canopus/keys/update-key-bootstrap", "us-east-1")
        record = KeyRecord(Fernet.generate_key(), cipher="f", revoked=True)

        backend.update_key(0, record)

        assert backend.load() == {0: record}

    def test_save_recovers_from_concurrent_bootstrap_race(self, monkeypatch):
        secret_name = "canopus/keys/save-bootstrap-race"
        backend = AWSSecretsBackend(secret_name, "us-east-1")

        real_create = backend._client.create_secret

        def create_then_get_preempted(**kwargs):
            concurrent = AWSSecretsBackend(secret_name, "us-east-1")
            concurrent.save({0: KeyRecord(Fernet.generate_key(), cipher="f")})
            return real_create(**kwargs)

        monkeypatch.setattr(backend._client, "create_secret", create_then_get_preempted)

        our_keys = {0: KeyRecord(Fernet.generate_key(), cipher="f")}
        backend.save(our_keys)

        assert backend.load() == our_keys
