import base64

import pytest
from flask import abort
from moto import mock_aws

from canopus import api
from canopus.api import create_app, limiter
from canopus.cipher.aes256gcm import AES256GCMCipher
from canopus.config import Config
from canopus.core import keys


@pytest.fixture(autouse=True)
def isolate_key_storage(tmp_path, monkeypatch):
    # aws_secrets on moto stands in for a production store; file-based stores need debug.
    monkeypatch.delenv("AWS_PROFILE", raising=False)
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    monkeypatch.setattr(Config, "STORAGE_BACKEND", "aws_secrets")
    monkeypatch.setattr(Config, "AWS_SECRET_NAME", "canopus/test")
    monkeypatch.setattr(Config, "AWS_REGION", "us-east-1")
    monkeypatch.setattr(Config, "AWS_ENDPOINT_URL", "")
    monkeypatch.setattr(Config, "KEYS_FILE", str(tmp_path / "keys.txt"))
    monkeypatch.setattr(Config, "ALLOW_KEY_BOOTSTRAP", True)
    with mock_aws():
        yield


class TestKeyBootstrap:
    @pytest.fixture(autouse=True)
    def _production_mode(self, monkeypatch):
        monkeypatch.setattr(Config, "API_KEY", "test-key")
        monkeypatch.setattr(Config, "DEBUG", False)

    def test_raises_on_an_empty_store_without_the_option(self, monkeypatch):
        monkeypatch.setattr(Config, "ALLOW_KEY_BOOTSTRAP", False)
        with pytest.raises(RuntimeError, match="CANOPUS_ALLOW_KEY_BOOTSTRAP"):
            create_app()

    def test_creates_the_first_key_with_the_option(self):
        assert create_app() is not None

    def test_loads_existing_keys_without_the_option(self, monkeypatch):
        create_app()
        monkeypatch.setattr(Config, "ALLOW_KEY_BOOTSTRAP", False)
        assert create_app() is not None

    def test_debug_mode_creates_the_first_key_without_the_option(self, monkeypatch):
        monkeypatch.setattr(Config, "ALLOW_KEY_BOOTSTRAP", False)
        monkeypatch.setattr(Config, "DEBUG", True)
        assert create_app() is not None


class TestDevelopmentBackendsRequireDebug:
    @pytest.fixture(autouse=True)
    def _isolate_backends(self, tmp_path, monkeypatch):
        monkeypatch.setattr(Config, "API_KEY", "test-key")
        monkeypatch.setattr(Config, "SQLITE_PATH", str(tmp_path / "keys.db"))
        key = base64.b64encode(AES256GCMCipher().generate_key()).decode()
        monkeypatch.setenv("CANOPUS_KEYS", f"0:{key}:0:g")

    @pytest.mark.parametrize("backend", ["file", "sqlite", "env"])
    def test_raises_outside_debug(self, monkeypatch, backend):
        monkeypatch.setattr(Config, "DEBUG", False)
        monkeypatch.setattr(Config, "STORAGE_BACKEND", backend)
        with pytest.raises(RuntimeError, match="CANOPUS_STORAGE_BACKEND"):
            create_app()

    @pytest.mark.parametrize("backend", ["file", "sqlite", "env"])
    def test_succeeds_in_debug(self, monkeypatch, backend):
        monkeypatch.setattr(Config, "DEBUG", True)
        monkeypatch.setattr(Config, "STORAGE_BACKEND", backend)
        assert create_app() is not None

    @pytest.mark.parametrize("scheme", ["sqlite", "sqlite+pysqlite"])
    def test_database_backend_on_sqlite_raises_outside_debug(self, tmp_path, monkeypatch, scheme):
        monkeypatch.setattr(Config, "DEBUG", False)
        monkeypatch.setattr(Config, "STORAGE_BACKEND", "database")
        monkeypatch.setattr(Config, "DATABASE_URL", f"{scheme}:///{tmp_path}/keys.db")
        with pytest.raises(RuntimeError, match="CANOPUS_DATABASE_URL"):
            create_app()

    def test_database_backend_on_sqlite_succeeds_in_debug(self, tmp_path, monkeypatch):
        monkeypatch.setattr(Config, "DEBUG", True)
        monkeypatch.setattr(Config, "STORAGE_BACKEND", "database")
        monkeypatch.setattr(Config, "DATABASE_URL", f"sqlite:///{tmp_path}/keys.db")
        assert create_app() is not None

    def test_aws_secrets_backend_succeeds_outside_debug(self, monkeypatch):
        monkeypatch.setattr(Config, "DEBUG", False)
        assert create_app() is not None


class TestImageRefusesDebug:
    @pytest.fixture(autouse=True)
    def _marker(self, tmp_path, monkeypatch):
        marker = tmp_path / "production-image"
        monkeypatch.setattr(api, "_PRODUCTION_IMAGE_MARKER", str(marker))
        monkeypatch.setattr(Config, "API_KEY", "test-key")
        return marker

    def test_raises_in_debug_inside_the_image(self, monkeypatch, _marker):
        _marker.touch()
        monkeypatch.setattr(Config, "DEBUG", True)
        monkeypatch.setattr(Config, "STORAGE_BACKEND", "file")
        with pytest.raises(RuntimeError, match="CANOPUS_DEBUG"):
            create_app()

    def test_starts_without_debug_inside_the_image(self, monkeypatch, _marker):
        _marker.touch()
        monkeypatch.setattr(Config, "DEBUG", False)
        assert create_app() is not None

    def test_debug_works_outside_the_image(self, monkeypatch):
        monkeypatch.setattr(Config, "DEBUG", True)
        monkeypatch.setattr(Config, "STORAGE_BACKEND", "file")
        assert create_app() is not None


class TestHealth:
    @pytest.fixture
    def client(self, monkeypatch):
        monkeypatch.setattr(Config, "API_KEY", "test-key")
        monkeypatch.setattr(Config, "DEBUG", False)
        app = create_app()
        limiter.reset()
        yield app.test_client()
        limiter.reset()

    def test_returns_200_without_a_token(self, client):
        r = client.get("/health")
        assert r.status_code == 200
        assert r.get_json() == {"status": "success", "data": {"status": "ok"}}

    def test_returns_503_when_the_keyring_is_too_stale(self, client, monkeypatch):
        monkeypatch.setattr(keys, "_MAX_STALENESS", 5.0)
        monkeypatch.setattr(keys, "_last_successful_reload", 0.0)
        monkeypatch.setattr(keys, "_last_reload_attempt", 0.0)
        monkeypatch.setattr(
            keys._backend,
            "load",
            lambda: (_ for _ in ()).throw(RuntimeError("backend unavailable")),
        )
        r = client.get("/health")
        assert r.status_code == 503
        assert r.get_json()["data"]["code"] == "KEY_STATE_UNAVAILABLE"
        assert "version" not in r.get_data(as_text=True)

    def test_reloads_the_keyring_without_other_traffic(self, client, monkeypatch):
        calls = []
        real_load = keys._backend.load
        monkeypatch.setattr(keys, "_last_reload_attempt", 0.0)
        monkeypatch.setattr(keys._backend, "load", lambda: calls.append(1) or real_load())
        client.get("/health")
        assert calls == [1]

    def test_is_not_rate_limited(self, client):
        statuses = {client.get("/health").status_code for _ in range(150)}
        assert statuses == {200}

    def test_does_not_count_against_the_api_rate_limit(self, client):
        for _ in range(150):
            client.get("/health")
        r = client.post(
            "/encrypt", json={"plaintext": "x"}, headers={"X-Canopus-Token": "test-key"}
        )
        assert r.status_code == 200


class TestJsonErrors:
    HEADERS = {"X-Canopus-Token": "test-key"}

    @pytest.fixture
    def client(self, monkeypatch):
        monkeypatch.setattr(Config, "API_KEY", "test-key")
        monkeypatch.setattr(Config, "DEBUG", False)
        app = create_app()
        limiter.reset()
        yield app.test_client()
        limiter.reset()

    @staticmethod
    def assert_error(response, status, code):
        assert response.status_code == status
        assert response.content_type == "application/json"
        body = response.get_json()
        assert body["status"] == "error"
        assert body["data"]["code"] == code
        assert body["data"]["message"]

    def test_unknown_route_returns_json(self, client):
        self.assert_error(client.get("/nope"), 404, "NOT_FOUND")

    def test_wrong_method_returns_json_and_keeps_allow_header(self, client):
        response = client.get("/encrypt", headers=self.HEADERS)
        self.assert_error(response, 405, "METHOD_NOT_ALLOWED")
        assert "POST" in response.headers["Allow"]

    def test_other_http_errors_return_a_generic_code(self, client, monkeypatch):
        def fail():
            abort(418)

        monkeypatch.setattr("canopus.api.routes.rotate_key", fail)
        monkeypatch.setattr(Config, "ROTATION_ENABLED", True)
        monkeypatch.setattr(Config, "ROTATE_KEY", "rotate-key")
        response = client.post(
            "/rotate-key", headers={**self.HEADERS, "X-Canopus-Rotate-Token": "rotate-key"}
        )
        self.assert_error(response, 418, "HTTP_ERROR")

    def test_unexpected_exception_returns_json_without_details(
        self,
        client,
        monkeypatch,
        caplog,
    ):
        def fail():
            raise RuntimeError("sensitive backend detail")

        monkeypatch.setattr("canopus.api.routes.rotate_key", fail)
        monkeypatch.setattr(Config, "ROTATION_ENABLED", True)
        monkeypatch.setattr(Config, "ROTATE_KEY", "rotate-key")
        with caplog.at_level("WARNING", logger="canopus"):
            response = client.post(
                "/rotate-key",
                headers={**self.HEADERS, "X-Canopus-Rotate-Token": "rotate-key"},
            )
        self.assert_error(response, 500, "INTERNAL_ERROR")
        assert "sensitive backend detail" not in response.get_data(as_text=True)
        assert any("unhandled_exception path=/rotate-key" in r.message for r in caplog.records)
        assert any(
            "request_failed path=/rotate-key code=INTERNAL_ERROR" in r.message
            for r in caplog.records
        )

    def test_rate_limit_returns_json_and_is_audited(self, client, caplog):
        with caplog.at_level("WARNING", logger="canopus.audit"):
            responses = [client.post("/rotate-key", headers=self.HEADERS) for _ in range(6)]
        assert [r.status_code for r in responses] == [403] * 5 + [429]
        self.assert_error(responses[-1], 429, "RATE_LIMIT_EXCEEDED")
        assert any(
            "request_failed path=/rotate-key code=RATE_LIMIT_EXCEEDED" in r.message
            for r in caplog.records
        )

    def test_oversized_body_is_audited(self, client, caplog):
        with caplog.at_level("WARNING", logger="canopus.audit"):
            response = client.post(
                "/encrypt", json={"plaintext": "x" * (2 * 1024 * 1024)}, headers=self.HEADERS
            )
        self.assert_error(response, 413, "PAYLOAD_TOO_LARGE")
        assert any(
            "request_failed path=/encrypt code=PAYLOAD_TOO_LARGE" in r.message
            for r in caplog.records
        )


class TestConfigurableRateLimit:
    HEADERS = {"X-Canopus-Token": "test-key"}

    @pytest.fixture
    def make_client(self, monkeypatch):
        monkeypatch.setattr(Config, "API_KEY", "test-key")
        monkeypatch.setattr(Config, "DEBUG", False)

        def build(limit=None):
            if limit is not None:
                monkeypatch.setattr(Config, "RATE_LIMIT", limit)
            app = create_app()
            limiter.reset()
            return app.test_client()

        yield build
        limiter.reset()

    def _statuses(self, client, n):
        return [
            client.post("/encrypt", json={"plaintext": "x"}, headers=self.HEADERS).status_code
            for _ in range(n)
        ]

    def test_default_is_100_per_minute(self, make_client):
        assert Config.RATE_LIMIT == "100 per minute"
        assert self._statuses(make_client(), 101) == [200] * 100 + [429]

    def test_configured_limit_applies(self, make_client):
        assert self._statuses(make_client("3 per minute"), 4) == [200] * 3 + [429]

    def test_rotation_keeps_its_own_limit(self, make_client):
        client = make_client("1000 per minute")
        statuses = [client.post("/rotate-key", headers=self.HEADERS).status_code for _ in range(6)]
        assert statuses == [403] * 5 + [429]

    @pytest.mark.parametrize("value", ["banana", "", "100 per fortnight"])
    def test_invalid_value_stops_startup(self, make_client, value):
        with pytest.raises(ValueError, match="CANOPUS_RATE_LIMIT"):
            make_client(value)


class TestCreateAppFailsFast:
    def test_raises_without_api_key_and_debug_false(self, monkeypatch):
        monkeypatch.setattr(Config, "API_KEY", "")
        monkeypatch.setattr(Config, "DEBUG", False)
        with pytest.raises(RuntimeError, match="CANOPUS_API_KEY"):
            create_app()

    def test_succeeds_with_api_key_set(self, monkeypatch):
        monkeypatch.setattr(Config, "API_KEY", "test-key")
        monkeypatch.setattr(Config, "DEBUG", False)
        app = create_app()
        assert app is not None

    def test_succeeds_when_debug_true_without_api_key(self, monkeypatch):
        monkeypatch.setattr(Config, "API_KEY", "")
        monkeypatch.setattr(Config, "DEBUG", True)
        app = create_app()
        assert app is not None


class TestDebugModeCannotBindNonLoopback:
    def test_raises_when_debug_and_no_api_key_and_non_loopback_host(self, monkeypatch):
        monkeypatch.setattr(Config, "API_KEY", "")
        monkeypatch.setattr(Config, "DEBUG", True)
        monkeypatch.setattr(Config, "HOST", "0.0.0.0")
        with pytest.raises(RuntimeError, match="non-loopback"):
            create_app()

    def test_succeeds_when_debug_and_no_api_key_and_loopback_host(self, monkeypatch):
        monkeypatch.setattr(Config, "API_KEY", "")
        monkeypatch.setattr(Config, "DEBUG", True)
        monkeypatch.setattr(Config, "HOST", "127.0.0.1")
        app = create_app()
        assert app is not None

    def test_succeeds_when_debug_true_but_api_key_is_set_regardless_of_host(self, monkeypatch):
        monkeypatch.setattr(Config, "API_KEY", "test-key")
        monkeypatch.setattr(Config, "DEBUG", True)
        monkeypatch.setattr(Config, "HOST", "0.0.0.0")
        app = create_app()
        assert app is not None


class TestRequestSizeLimit:
    def test_oversized_body_returns_413(self, monkeypatch):
        monkeypatch.setattr(Config, "API_KEY", "test-key")
        monkeypatch.setattr(Config, "DEBUG", False)
        app = create_app()
        app.config["TESTING"] = True
        client = app.test_client()

        big_payload = {"plaintext": "x" * (2 * 1024 * 1024)}
        r = client.post("/encrypt", json=big_payload, headers={"X-Canopus-Token": "test-key"})

        assert r.status_code == 413
        assert r.get_json()["data"]["code"] == "PAYLOAD_TOO_LARGE"

    def test_normal_body_is_accepted(self, monkeypatch):
        monkeypatch.setattr(Config, "API_KEY", "test-key")
        monkeypatch.setattr(Config, "DEBUG", False)
        app = create_app()
        app.config["TESTING"] = True
        client = app.test_client()

        r = client.post(
            "/encrypt",
            json={"plaintext": "hello"},
            headers={"X-Canopus-Token": "test-key"},
        )

        assert r.status_code == 200


class TestRotateKeyFailClosed:
    def test_raises_when_rotation_enabled_without_rotate_key(self, monkeypatch):
        monkeypatch.setattr(Config, "API_KEY", "main-key")
        monkeypatch.setattr(Config, "DEBUG", False)
        monkeypatch.setattr(Config, "ROTATION_ENABLED", True)
        monkeypatch.setattr(Config, "ROTATE_KEY", "")
        with pytest.raises(RuntimeError, match="CANOPUS_ROTATE_KEY"):
            create_app()

    def test_succeeds_when_rotate_key_set(self, monkeypatch):
        monkeypatch.setattr(Config, "API_KEY", "main-key")
        monkeypatch.setattr(Config, "DEBUG", False)
        monkeypatch.setattr(Config, "ROTATION_ENABLED", True)
        monkeypatch.setattr(Config, "ROTATE_KEY", "rotate-key")
        app = create_app()
        assert app is not None

    def test_succeeds_when_rotation_disabled_without_rotate_key(self, monkeypatch):
        monkeypatch.setattr(Config, "API_KEY", "main-key")
        monkeypatch.setattr(Config, "DEBUG", False)
        monkeypatch.setattr(Config, "ROTATION_ENABLED", False)
        monkeypatch.setattr(Config, "ROTATE_KEY", "")
        app = create_app()
        assert app is not None


class TestProxyTrust:
    def test_raises_on_negative_hops(self, monkeypatch):
        monkeypatch.setattr(Config, "API_KEY", "test-key")
        monkeypatch.setattr(Config, "DEBUG", False)
        monkeypatch.setattr(Config, "TRUSTED_PROXY_HOPS", -1)
        with pytest.raises(ValueError, match="TRUSTED_PROXY_HOPS"):
            create_app()

    def test_forwarded_header_ignored_by_default(self, monkeypatch):
        monkeypatch.setattr(Config, "API_KEY", "test-key")
        monkeypatch.setattr(Config, "DEBUG", False)
        monkeypatch.setattr(Config, "TRUSTED_PROXY_HOPS", 0)
        app = create_app()
        app.config["TESTING"] = True

        from flask import request

        @app.route("/_whoami")
        def whoami():
            return {"addr": request.remote_addr}

        client = app.test_client()
        r = client.get("/_whoami", headers={"X-Forwarded-For": "203.0.113.9"})

        assert r.get_json()["addr"] != "203.0.113.9"

    def test_forwarded_header_honored_when_hops_trusted(self, monkeypatch):
        monkeypatch.setattr(Config, "API_KEY", "test-key")
        monkeypatch.setattr(Config, "DEBUG", False)
        monkeypatch.setattr(Config, "TRUSTED_PROXY_HOPS", 1)
        app = create_app()
        app.config["TESTING"] = True

        from flask import request

        @app.route("/_whoami")
        def whoami():
            return {"addr": request.remote_addr}

        client = app.test_client()
        r = client.get("/_whoami", headers={"X-Forwarded-For": "203.0.113.9"})

        assert r.get_json()["addr"] == "203.0.113.9"


class TestTokenMaxAgeWarning:
    def test_warns_when_set_with_a_cipher_that_ignores_it(self, monkeypatch, caplog):
        monkeypatch.setattr(Config, "API_KEY", "test-key")
        monkeypatch.setattr(Config, "DEBUG", False)
        monkeypatch.setattr(Config, "TOKEN_MAX_AGE", 3600)
        monkeypatch.setattr(Config, "CIPHER", "g")
        with caplog.at_level("WARNING", logger="canopus"):
            create_app()
        assert any("CANOPUS_TOKEN_MAX_AGE" in r.message for r in caplog.records)

    def test_no_warning_with_fernet_which_honors_it(self, monkeypatch, caplog):
        monkeypatch.setattr(Config, "API_KEY", "test-key")
        monkeypatch.setattr(Config, "DEBUG", False)
        monkeypatch.setattr(Config, "TOKEN_MAX_AGE", 3600)
        monkeypatch.setattr(Config, "CIPHER", "f")
        with caplog.at_level("WARNING", logger="canopus"):
            create_app()
        assert not any("CANOPUS_TOKEN_MAX_AGE" in r.message for r in caplog.records)

    def test_no_warning_when_unset(self, monkeypatch, caplog):
        monkeypatch.setattr(Config, "API_KEY", "test-key")
        monkeypatch.setattr(Config, "DEBUG", False)
        monkeypatch.setattr(Config, "TOKEN_MAX_AGE", None)
        monkeypatch.setattr(Config, "CIPHER", "g")
        with caplog.at_level("WARNING", logger="canopus"):
            create_app()
        assert not any("CANOPUS_TOKEN_MAX_AGE" in r.message for r in caplog.records)


class TestDeeplyNestedJsonGuard:
    def test_deeply_nested_encrypt_body_returns_a_clean_client_error(self, monkeypatch):
        monkeypatch.setattr(Config, "API_KEY", "test-key")
        monkeypatch.setattr(Config, "DEBUG", False)
        app = create_app()
        app.config["TESTING"] = True
        client = app.test_client()

        nested = b'{"plaintext": ' + b"[" * 500_000 + b"]" * 500_000 + b"}"
        r = client.post(
            "/encrypt",
            data=nested,
            content_type="application/json",
            headers={"X-Canopus-Token": "test-key"},
        )

        # The parser's own depth limit depends on the platform's stack size.
        assert (r.status_code, r.get_json()["data"]["code"]) in {
            (400, "INVALID_REQUEST_BODY"),
            (422, "NESTING_TOO_DEEP"),
        }

    def test_deeply_nested_decrypt_body_returns_a_clean_client_error(self, monkeypatch):
        monkeypatch.setattr(Config, "API_KEY", "test-key")
        monkeypatch.setattr(Config, "DEBUG", False)
        app = create_app()
        app.config["TESTING"] = True
        client = app.test_client()

        nested = b'{"decoy": ' + b"[" * 500_000 + b"]" * 500_000 + b"}"
        r = client.post(
            "/decrypt",
            data=nested,
            content_type="application/json",
            headers={"X-Canopus-Token": "test-key"},
        )

        assert r.status_code == 400
        assert r.get_json()["data"]["code"] in {"INVALID_REQUEST_BODY", "MISSING_FIELD"}

    def test_moderately_nested_body_still_works(self, monkeypatch):
        monkeypatch.setattr(Config, "API_KEY", "test-key")
        monkeypatch.setattr(Config, "DEBUG", False)
        app = create_app()
        app.config["TESTING"] = True
        client = app.test_client()

        nested = {"plaintext": {"a": {"b": {"c": [1, 2, 3]}}}}
        r = client.post(
            "/encrypt",
            json=nested,
            headers={"X-Canopus-Token": "test-key"},
        )

        assert r.status_code == 200


class TestKeyPropagationAcrossTasks:
    def test_decrypt_endpoint_reloads_a_version_rotated_by_another_task(
        self,
        monkeypatch,
        tmp_path,
    ):
        from canopus.cipher.aes256gcm import AES256GCMCipher
        from canopus.storage.base import KeyRecord
        from canopus.storage.sqlite import SQLiteBackend

        monkeypatch.setattr(Config, "STORAGE_BACKEND", "sqlite")
        monkeypatch.setattr(Config, "SQLITE_PATH", str(tmp_path / "shared.db"))
        monkeypatch.setattr(Config, "API_KEY", "test-key")
        monkeypatch.setattr(Config, "DEBUG", True)
        monkeypatch.setattr(Config, "CIPHER", "g")

        app = create_app()
        app.config["TESTING"] = True
        client = app.test_client()

        gcm = AES256GCMCipher()
        other_backend = SQLiteBackend(str(tmp_path / "shared.db"))
        other_key = KeyRecord(gcm.generate_key(), cipher="g")
        other_backend.add_key(1, other_key)

        token = gcm.encrypt(other_key.key, b'"from another task"', associated_data=b"v1:g")
        ciphertext = f"canopus:v1:g:{token}"

        r = client.post(
            "/decrypt",
            json={"ciphertext": ciphertext},
            headers={"X-Canopus-Token": "test-key"},
        )

        assert r.status_code == 200
        assert r.get_json()["data"]["plaintext"] == "from another task"


class TestAuditLoggingIsConfigured:
    @pytest.fixture(autouse=True)
    def _isolated_audit_logger(self):
        import logging

        audit_logger = logging.getLogger("canopus.audit")

        saved_audit_handlers = audit_logger.handlers[:]
        saved_audit_level = audit_logger.level
        saved_audit_propagate = audit_logger.propagate

        audit_logger.handlers.clear()
        audit_logger.setLevel(logging.NOTSET)
        audit_logger.propagate = True

        yield

        audit_logger.handlers[:] = saved_audit_handlers
        audit_logger.setLevel(saved_audit_level)
        audit_logger.propagate = saved_audit_propagate

    def test_audit_logger_has_a_handler_at_info_level(self, monkeypatch):
        import logging

        audit_logger = logging.getLogger("canopus.audit")
        audit_logger.propagate = False

        monkeypatch.setattr(Config, "API_KEY", "test-key")
        monkeypatch.setattr(Config, "DEBUG", False)
        create_app()

        assert audit_logger.getEffectiveLevel() <= logging.INFO
        assert len(audit_logger.handlers) >= 1

    def test_does_not_duplicate_handlers_across_repeated_create_app_calls(self, monkeypatch):
        import logging

        audit_logger = logging.getLogger("canopus.audit")
        audit_logger.propagate = False

        monkeypatch.setattr(Config, "API_KEY", "test-key")
        monkeypatch.setattr(Config, "DEBUG", False)
        create_app()
        create_app()

        assert len(audit_logger.handlers) == 1

    def test_does_not_clobber_a_handler_the_operator_already_configured(self, monkeypatch):
        import logging

        audit_logger = logging.getLogger("canopus.audit")
        own_handler = logging.NullHandler()
        audit_logger.addHandler(own_handler)

        monkeypatch.setattr(Config, "API_KEY", "test-key")
        monkeypatch.setattr(Config, "DEBUG", False)
        create_app()

        assert audit_logger.handlers == [own_handler]

    def test_respects_a_handler_reachable_only_via_root_propagation(self, monkeypatch):
        import logging

        audit_logger = logging.getLogger("canopus.audit")
        root_logger = logging.getLogger()
        root_logger.addHandler(logging.NullHandler())

        monkeypatch.setattr(Config, "API_KEY", "test-key")
        monkeypatch.setattr(Config, "DEBUG", False)
        create_app()

        assert audit_logger.handlers == []
        assert audit_logger.propagate is True

    def test_does_not_override_an_explicitly_configured_level(self, monkeypatch):
        import logging

        audit_logger = logging.getLogger("canopus.audit")
        audit_logger.setLevel(logging.WARNING)

        monkeypatch.setattr(Config, "API_KEY", "test-key")
        monkeypatch.setattr(Config, "DEBUG", False)
        create_app()

        assert audit_logger.level == logging.WARNING

    def test_encrypt_call_actually_reaches_the_configured_handler(self, monkeypatch):
        import logging

        audit_logger = logging.getLogger("canopus.audit")

        monkeypatch.setattr(Config, "API_KEY", "test-key")
        monkeypatch.setattr(Config, "DEBUG", False)
        app = create_app()
        app.config["TESTING"] = True
        client = app.test_client()

        records = []
        probe = logging.Handler()
        probe.emit = records.append
        audit_logger.addHandler(probe)

        client.post(
            "/encrypt",
            json={"plaintext": "hello"},
            headers={"X-Canopus-Token": "test-key"},
        )

        assert any("encrypt" in r.getMessage() for r in records)
