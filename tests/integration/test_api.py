import base64

import pytest
from cryptography.fernet import Fernet

from canopus.cipher.fernet import FernetCipher
from canopus.core import keys
from canopus.storage.base import KeyRecord
from canopus.storage.env import EnvBackend
from canopus.storage.local_file import LocalFileBackend
from tests.conftest import _build_app


def encrypt(client, payload, **kwargs):
    return client.post("/encrypt", json=payload, **kwargs)


def decrypt(client, ciphertext):
    return client.post("/decrypt", json={"ciphertext": ciphertext})


class TestEncryptEndpoint:
    def test_encrypt_string(self, client):
        r = encrypt(client, {"plaintext": "hello"})
        assert r.status_code == 200
        data = r.get_json()
        assert data["status"] == "success"
        assert data["data"]["ciphertext"].startswith("canopus:v0:f:")

    def test_encrypt_dict(self, client):
        r = encrypt(client, {"plaintext": {"user": "waldo"}})
        assert r.status_code == 200

    def test_encrypt_missing_plaintext_returns_400(self, client):
        r = encrypt(client, {})
        assert r.status_code == 400
        assert r.get_json()["data"]["code"] == "MISSING_FIELD"

    def test_encrypt_non_json_content_type_returns_4xx(self, client):
        r = client.post("/encrypt", data="not json", content_type="text/plain")
        assert r.status_code in (400, 415)

    def test_encrypt_invalid_json_returns_invalid_request_body(self, client):
        r = client.post("/encrypt", data="{not json", content_type="application/json")
        assert r.status_code == 400
        assert r.get_json()["data"]["code"] == "INVALID_REQUEST_BODY"

    def test_encrypt_float_roundtrips(self, client):
        ct = encrypt(client, {"plaintext": {"amount": 12.5}}).get_json()["data"]["ciphertext"]
        r = decrypt(client, ct)
        assert r.status_code == 200
        assert r.get_json()["data"]["plaintext"] == {"amount": 12.5}

    def test_encrypt_nan_returns_422(self, client):
        r = client.post("/encrypt", data='{"plaintext": NaN}', content_type="application/json")
        assert r.status_code == 422
        assert r.get_json()["data"]["code"] == "UNSUPPORTED_TYPE"

    def test_encrypt_deep_nesting_returns_422(self, client):
        r = client.post(
            "/encrypt",
            data='{"plaintext": ' + "[" * 101 + "]" * 101 + "}",
            content_type="application/json",
        )
        assert r.status_code == 422
        assert r.get_json()["data"]["code"] == "NESTING_TOO_DEEP"

    def test_encrypt_unsupported_type_returns_422(self, client):
        r = encrypt(client, {"plaintext": None})
        assert r.status_code == 422
        assert r.get_json()["data"]["code"] == "UNSUPPORTED_TYPE"

    def test_encrypt_unknown_key_version_returns_404(self, client):
        r = encrypt(client, {"plaintext": "hello", "key_version": 99})
        assert r.status_code == 404
        assert r.get_json()["data"]["code"] == "KEY_VERSION_NOT_FOUND"

    def test_encrypt_invalid_key_version_type_returns_400(self, client):
        r = encrypt(client, {"plaintext": "hello", "key_version": "latest"})
        assert r.status_code == 400
        assert r.get_json()["data"]["code"] == "INVALID_KEY_VERSION"

    @pytest.mark.parametrize("value", [True, False])
    def test_encrypt_boolean_key_version_returns_400(self, client, value):
        keys.rotate_key()
        r = encrypt(client, {"plaintext": "hello", "key_version": value})
        assert r.status_code == 400
        assert r.get_json()["data"]["code"] == "INVALID_KEY_VERSION"

    @pytest.mark.parametrize("body", [[1], "text", 1, True])
    def test_encrypt_non_object_body_returns_400(self, client, body):
        r = encrypt(client, body)
        assert r.status_code == 400
        assert r.get_json()["data"]["code"] == "INVALID_REQUEST_BODY"

    def test_encrypt_internal_error_does_not_expose_details(self, client, monkeypatch):
        def raise_internal_error():
            raise RuntimeError("sensitive backend detail")

        monkeypatch.setattr("canopus.core.crypto.get_trusted_keys", raise_internal_error)

        r = encrypt(client, {"plaintext": "hello"})

        assert r.status_code == 500
        data = r.get_json()
        assert data["data"]["code"] == "INTERNAL_ERROR"
        assert data["data"]["message"] == "Internal server error"


class TestDecryptEndpoint:
    def test_decrypt_success(self, client):
        ct = encrypt(client, {"plaintext": "hello"}).get_json()["data"]["ciphertext"]
        r = decrypt(client, ct)
        assert r.status_code == 200
        assert r.get_json()["data"]["plaintext"] == "hello"

    def test_decrypt_dict_roundtrip(self, client):
        payload = {"user": "waldo", "role": "admin"}
        ct = encrypt(client, {"plaintext": payload}).get_json()["data"]["ciphertext"]
        r = decrypt(client, ct)
        assert r.status_code == 200
        assert r.get_json()["data"]["plaintext"] == payload

    def test_decrypt_missing_ciphertext_returns_400(self, client):
        r = client.post("/decrypt", json={})
        assert r.status_code == 400
        assert r.get_json()["data"]["code"] == "MISSING_FIELD"

    def test_decrypt_invalid_ciphertext_returns_400(self, client):
        r = decrypt(client, "canopus:v0:f:invalidtoken")
        assert r.status_code == 400
        assert r.get_json()["data"]["code"] == "INVALID_CIPHERTEXT"

    def test_decrypt_unknown_version_returns_404(self, client):
        r = decrypt(client, "canopus:v99:f:sometoken")
        assert r.status_code == 404
        assert r.get_json()["data"]["code"] == "KEY_VERSION_NOT_FOUND"

    def test_decrypt_bad_format_returns_400(self, client):
        r = decrypt(client, "not-a-ciphertext")
        assert r.status_code == 400

    def test_decrypt_non_string_ciphertext_returns_400(self, client):
        r = client.post("/decrypt", json={"ciphertext": 123})
        assert r.status_code == 400
        assert r.get_json()["data"]["code"] == "INVALID_CIPHERTEXT"

    def test_decrypt_ciphertext_without_cipher_alias_returns_400(self, client):
        ct = encrypt(client, {"plaintext": "hello"}).get_json()["data"]["ciphertext"]
        prefix, version, _, token = ct.split(":", 3)
        r = decrypt(client, f"{prefix}:{version}:{token}")
        assert r.status_code == 400
        assert r.get_json()["data"]["code"] == "INVALID_CIPHERTEXT"

    @pytest.mark.parametrize("body", ["ciphertext", ["ciphertext"], 1, True])
    def test_decrypt_non_object_body_returns_400(self, client, body):
        r = client.post("/decrypt", json=body)
        assert r.status_code == 400
        assert r.get_json()["data"]["code"] == "INVALID_REQUEST_BODY"

    def test_decrypt_internal_error_does_not_expose_details(self, client, monkeypatch):
        ct = encrypt(client, {"plaintext": "hello"}).get_json()["data"]["ciphertext"]

        def raise_internal_error():
            raise RuntimeError("sensitive backend detail")

        monkeypatch.setattr("canopus.core.crypto.get_trusted_keys", raise_internal_error)

        r = decrypt(client, ct)

        assert r.status_code == 500
        data = r.get_json()
        assert data["data"]["code"] == "INTERNAL_ERROR"
        assert data["data"]["message"] == "Internal server error"


class TestAuthentication:
    def test_no_auth_when_api_key_not_configured(self, client, monkeypatch):
        monkeypatch.setattr("canopus.config.Config.API_KEY", "")
        r = encrypt(client, {"plaintext": "hello"})
        assert r.status_code == 200

    def test_missing_token_returns_401(self, client, monkeypatch):
        monkeypatch.setattr("canopus.config.Config.API_KEY", "secret-key")
        r = encrypt(client, {"plaintext": "hello"})
        assert r.status_code == 401
        assert r.get_json()["data"]["code"] == "UNAUTHORIZED"

    def test_invalid_token_returns_401(self, client, monkeypatch):
        monkeypatch.setattr("canopus.config.Config.API_KEY", "secret-key")
        r = encrypt(client, {"plaintext": "hello"}, headers={"X-Canopus-Token": "wrong-key"})
        assert r.status_code == 401

    def test_valid_token_succeeds(self, client, monkeypatch):
        monkeypatch.setattr("canopus.config.Config.API_KEY", "secret-key")
        r = encrypt(client, {"plaintext": "hello"}, headers={"X-Canopus-Token": "secret-key"})
        assert r.status_code == 200

    def test_auth_applies_to_decrypt(self, client, monkeypatch):
        monkeypatch.setattr("canopus.config.Config.API_KEY", "secret-key")
        r = client.post("/decrypt", json={"ciphertext": "canopus:v0:f:token"})
        assert r.status_code == 401

    def test_auth_applies_to_rotate_key(self, client, monkeypatch):
        monkeypatch.setattr("canopus.config.Config.API_KEY", "secret-key")
        r = client.post("/rotate-key")
        assert r.status_code == 401

    def test_missing_token_is_logged_to_audit(self, client, monkeypatch, caplog):
        monkeypatch.setattr("canopus.config.Config.API_KEY", "secret-key")
        with caplog.at_level("WARNING", logger="canopus.audit"):
            encrypt(client, {"plaintext": "hello"})
        assert any("auth_failed" in r.message for r in caplog.records)

    def test_invalid_token_is_logged_to_audit(self, client, monkeypatch, caplog):
        monkeypatch.setattr("canopus.config.Config.API_KEY", "secret-key")
        with caplog.at_level("WARNING", logger="canopus.audit"):
            encrypt(client, {"plaintext": "hello"}, headers={"X-Canopus-Token": "wrong-key"})
        assert any("auth_failed" in r.message for r in caplog.records)

    def test_submitted_token_value_is_never_logged(self, client, monkeypatch, caplog):
        monkeypatch.setattr("canopus.config.Config.API_KEY", "secret-key")
        headers = {"X-Canopus-Token": "super-secret-guess"}
        with caplog.at_level("WARNING", logger="canopus.audit"):
            encrypt(client, {"plaintext": "hello"}, headers=headers)
        assert not any("super-secret-guess" in r.message for r in caplog.records)

    def test_non_ascii_token_returns_401_and_is_logged_to_audit(
        self,
        client,
        monkeypatch,
        caplog,
    ):
        monkeypatch.setattr("canopus.config.Config.API_KEY", "secret-key")
        with caplog.at_level("WARNING", logger="canopus.audit"):
            r = client.post(
                "/encrypt",
                json={"plaintext": "hello"},
                environ_overrides={"HTTP_X_CANOPUS_TOKEN": "é"},
            )
        assert r.status_code == 401
        assert r.get_json()["data"]["code"] == "UNAUTHORIZED"
        assert any("auth_failed" in record.message for record in caplog.records)

    def test_successful_auth_is_not_logged_as_a_failure(self, client, monkeypatch, caplog):
        monkeypatch.setattr("canopus.config.Config.API_KEY", "secret-key")
        with caplog.at_level("WARNING", logger="canopus.audit"):
            encrypt(client, {"plaintext": "hello"}, headers={"X-Canopus-Token": "secret-key"})
        assert not any("auth_failed" in r.message for r in caplog.records)


class TestFailedRequestAudit:
    @staticmethod
    def failures(caplog):
        return [r.getMessage() for r in caplog.records if "request_failed" in r.getMessage()]

    def test_invalid_token_is_audited_without_the_ciphertext(self, client, caplog):
        with caplog.at_level("WARNING", logger="canopus.audit"):
            decrypt(client, "canopus:v0:f:secret-looking-token")
        [message] = self.failures(caplog)
        assert "path=/decrypt" in message
        assert "code=INVALID_CIPHERTEXT" in message
        assert "key_version=0" in message
        assert "secret-looking-token" not in message

    def test_malformed_ciphertext_is_audited_without_its_content(self, client, caplog):
        with caplog.at_level("WARNING", logger="canopus.audit"):
            decrypt(client, "not-a-ciphertext\ninjected=1")
        [message] = self.failures(caplog)
        assert "key_version=?" in message
        assert "injected" not in message

    def test_non_string_ciphertext_is_audited(self, client, caplog):
        with caplog.at_level("WARNING", logger="canopus.audit"):
            client.post("/decrypt", json={"ciphertext": 123})
        [message] = self.failures(caplog)
        assert "code=INVALID_CIPHERTEXT" in message
        assert "key_version=?" in message

    def test_decrypt_with_a_revoked_key_is_audited(self, client, monkeypatch, caplog):
        monkeypatch.setattr("canopus.config.Config.ROTATION_ENABLED", True)
        ct = encrypt(client, {"plaintext": "hello"}).get_json()["data"]["ciphertext"]
        client.post("/revoke-key", json={"key_version": 0})
        with caplog.at_level("WARNING", logger="canopus.audit"):
            decrypt(client, ct)
        [message] = self.failures(caplog)
        assert "code=KEY_REVOKED" in message
        assert "key_version=0" in message

    def test_failed_encrypt_is_audited_without_the_plaintext(self, client, caplog):
        with caplog.at_level("WARNING", logger="canopus.audit"):
            client.post(
                "/encrypt",
                data='{"plaintext": {"secret-value": NaN}, "key_version": 0}',
                content_type="application/json",
            )
        [message] = self.failures(caplog)
        assert "path=/encrypt" in message
        assert "code=UNSUPPORTED_TYPE" in message
        assert "key_version=0" in message
        assert "secret-value" not in message

    def test_invalid_body_is_audited(self, client, caplog):
        with caplog.at_level("WARNING", logger="canopus.audit"):
            encrypt(client, [1])
        [message] = self.failures(caplog)
        assert "code=INVALID_REQUEST_BODY" in message
        assert "key_version=?" in message

    def test_failed_revocation_is_audited(self, client, monkeypatch, caplog):
        monkeypatch.setattr("canopus.config.Config.ROTATION_ENABLED", True)
        with caplog.at_level("WARNING", logger="canopus.audit"):
            client.post("/revoke-key", json={"key_version": 99})
        [message] = self.failures(caplog)
        assert "path=/revoke-key" in message
        assert "code=KEY_VERSION_NOT_FOUND" in message
        assert "key_version=99" in message

    def test_disabled_rotation_is_audited(self, client, caplog):
        with caplog.at_level("WARNING", logger="canopus.audit"):
            client.post("/rotate-key")
        [message] = self.failures(caplog)
        assert "path=/rotate-key" in message
        assert "code=ROTATION_DISABLED" in message

    def test_unhandled_rotation_failure_is_audited(self, client, monkeypatch, caplog):
        def fail():
            raise RuntimeError("sensitive backend detail")

        monkeypatch.setattr("canopus.config.Config.ROTATION_ENABLED", True)
        monkeypatch.setattr("canopus.api.routes.rotate_key", fail)
        client.application.config.update(TESTING=False, PROPAGATE_EXCEPTIONS=False)
        with caplog.at_level("WARNING", logger="canopus.audit"):
            r = client.post("/rotate-key")
        assert r.status_code == 500
        [message] = self.failures(caplog)
        assert "code=INTERNAL_ERROR" in message
        assert "sensitive backend detail" not in message

    def test_failed_authentication_is_not_audited_twice(self, client, monkeypatch, caplog):
        monkeypatch.setattr("canopus.config.Config.API_KEY", "secret-key")
        with caplog.at_level("WARNING", logger="canopus.audit"):
            encrypt(client, {"plaintext": "hello"})
        assert self.failures(caplog) == []

    def test_successful_requests_are_not_audited_as_failures(self, client, caplog):
        with caplog.at_level("WARNING", logger="canopus.audit"):
            ct = encrypt(client, {"plaintext": "hello"}).get_json()["data"]["ciphertext"]
            decrypt(client, ct)
        assert self.failures(caplog) == []


class TestRotationDisabledByDefault:
    def test_rotate_key_returns_403_when_disabled(self, client):
        r = client.post("/rotate-key")
        assert r.status_code == 403
        assert r.get_json()["data"]["code"] == "ROTATION_DISABLED"


class TestRotateKeyAuthentication:
    @pytest.fixture(autouse=True)
    def _enable_rotation(self, monkeypatch):
        monkeypatch.setattr("canopus.config.Config.ROTATION_ENABLED", True)

    def test_missing_rotate_token_returns_401(self, client, monkeypatch):
        monkeypatch.setattr("canopus.config.Config.API_KEY", "main-key")
        monkeypatch.setattr("canopus.config.Config.ROTATE_KEY", "rotate-key")
        r = client.post("/rotate-key", headers={"X-Canopus-Token": "main-key"})
        assert r.status_code == 401
        assert r.get_json()["data"]["code"] == "UNAUTHORIZED"

    def test_invalid_rotate_token_returns_401(self, client, monkeypatch):
        monkeypatch.setattr("canopus.config.Config.API_KEY", "main-key")
        monkeypatch.setattr("canopus.config.Config.ROTATE_KEY", "rotate-key")
        r = client.post(
            "/rotate-key",
            headers={"X-Canopus-Token": "main-key", "X-Canopus-Rotate-Token": "wrong-key"},
        )
        assert r.status_code == 401
        assert r.get_json()["data"]["code"] == "UNAUTHORIZED"

    def test_valid_rotate_token_succeeds(self, client, monkeypatch):
        monkeypatch.setattr("canopus.config.Config.API_KEY", "main-key")
        monkeypatch.setattr("canopus.config.Config.ROTATE_KEY", "rotate-key")
        r = client.post(
            "/rotate-key",
            headers={"X-Canopus-Token": "main-key", "X-Canopus-Rotate-Token": "rotate-key"},
        )
        assert r.status_code == 200

    def test_non_ascii_rotate_token_returns_401_and_is_logged_to_audit(
        self,
        client,
        monkeypatch,
        caplog,
    ):
        monkeypatch.setattr("canopus.config.Config.API_KEY", "main-key")
        monkeypatch.setattr("canopus.config.Config.ROTATE_KEY", "rotate-key")
        with caplog.at_level("WARNING", logger="canopus.audit"):
            r = client.post(
                "/rotate-key",
                headers={"X-Canopus-Token": "main-key"},
                environ_overrides={"HTTP_X_CANOPUS_ROTATE_TOKEN": "é"},
            )
        assert r.status_code == 401
        assert r.get_json()["data"]["code"] == "UNAUTHORIZED"
        assert any("auth_failed" in record.message for record in caplog.records)

    def test_rejects_all_tokens_when_rotate_key_unset(self, client, monkeypatch):
        monkeypatch.setattr("canopus.config.Config.API_KEY", "main-key")
        monkeypatch.setattr("canopus.config.Config.ROTATE_KEY", "")
        r = client.post(
            "/rotate-key",
            headers={"X-Canopus-Token": "main-key", "X-Canopus-Rotate-Token": "main-key"},
        )
        assert r.status_code == 401


class TestRotateKeyEndpoint:
    @pytest.fixture(autouse=True)
    def _enable_rotation(self, monkeypatch):
        monkeypatch.setattr("canopus.config.Config.ROTATION_ENABLED", True)

    def test_rotate_increments_version(self, client):
        r = client.post("/rotate-key")
        assert r.status_code == 200
        data = r.get_json()
        assert data["status"] == "success"
        assert data["data"]["key_version"] == 1

    def test_encrypt_uses_new_version_after_rotate(self, client):
        client.post("/rotate-key")
        ct = encrypt(client, {"plaintext": "after rotate"}).get_json()["data"]["ciphertext"]
        assert ":v1:" in ct

    def test_old_ciphertext_still_decryptable_after_rotate(self, client):
        ct = encrypt(client, {"plaintext": "before rotate"}).get_json()["data"]["ciphertext"]
        client.post("/rotate-key")
        r = decrypt(client, ct)
        assert r.status_code == 200
        assert r.get_json()["data"]["plaintext"] == "before rotate"

    def test_rotate_reports_the_real_version_with_gaps_in_the_keyring(self, tmp_path, caplog):
        backend = LocalFileBackend(str(tmp_path / "sparse.txt"))
        backend.save(
            {
                0: KeyRecord(Fernet.generate_key(), cipher="f"),
                5: KeyRecord(Fernet.generate_key(), cipher="f"),
            }
        )
        app = _build_app(backend, FernetCipher())
        app.config["TESTING"] = True

        with caplog.at_level("INFO", logger="canopus.audit"):
            r = app.test_client().post("/rotate-key")

        assert r.status_code == 200
        assert r.get_json()["data"]["key_version"] == 6
        assert set(backend.load()) == {0, 5, 6}
        assert any("rotate new_version=6" in record.message for record in caplog.records)

    def test_rotate_returns_503_when_the_store_lost_a_version(self, client, monkeypatch):
        monkeypatch.setattr(keys._backend, "load", lambda: {})
        r = client.post("/rotate-key")
        assert r.status_code == 503
        assert r.get_json()["data"]["code"] == "KEY_STATE_UNAVAILABLE"

    def test_rotate_readonly_backend_returns_501(self, tmp_path, monkeypatch):
        monkeypatch.setenv(
            "CANOPUS_KEYS", f"0:{base64.b64encode(Fernet.generate_key()).decode()}:0:f"
        )
        app = _build_app(EnvBackend(), FernetCipher())
        app.config["TESTING"] = True
        r = app.test_client().post("/rotate-key")
        assert r.status_code == 501
        assert r.get_json()["data"]["code"] == "ROTATION_NOT_SUPPORTED"


class TestRevokeKeyEndpoint:
    @pytest.fixture(autouse=True)
    def _enable_rotation(self, monkeypatch):
        monkeypatch.setattr("canopus.config.Config.ROTATION_ENABLED", True)

    def test_revoke_returns_403_when_disabled(self, client, monkeypatch):
        monkeypatch.setattr("canopus.config.Config.ROTATION_ENABLED", False)
        r = client.post("/revoke-key", json={"key_version": 0})
        assert r.status_code == 403
        assert r.get_json()["data"]["code"] == "ROTATION_DISABLED"

    def test_revoke_requires_rotate_auth(self, client, monkeypatch):
        monkeypatch.setattr("canopus.config.Config.API_KEY", "main-key")
        monkeypatch.setattr("canopus.config.Config.ROTATE_KEY", "rotate-key")
        r = client.post(
            "/revoke-key",
            json={"key_version": 0},
            headers={"X-Canopus-Token": "main-key"},
        )
        assert r.status_code == 401

    def test_revoke_invalid_key_version_type_returns_400(self, client):
        r = client.post("/revoke-key", json={"key_version": "latest"})
        assert r.status_code == 400
        assert r.get_json()["data"]["code"] == "INVALID_KEY_VERSION"

    @pytest.mark.parametrize("value", [True, False])
    def test_revoke_boolean_key_version_returns_400(self, client, value):
        keys.rotate_key()
        r = client.post("/revoke-key", json={"key_version": value})
        assert r.status_code == 400
        assert r.get_json()["data"]["code"] == "INVALID_KEY_VERSION"
        assert not any(record.revoked for record in keys.get_keys().values())

    @pytest.mark.parametrize("body", [[1], "text", 1, True])
    def test_revoke_non_object_body_returns_400(self, client, body):
        r = client.post("/revoke-key", json=body)
        assert r.status_code == 400
        assert r.get_json()["data"]["code"] == "INVALID_REQUEST_BODY"

    def test_revoke_missing_key_version_returns_400(self, client):
        r = client.post("/revoke-key", json={})
        assert r.status_code == 400
        assert r.get_json()["data"]["code"] == "MISSING_FIELD"

    def test_revoke_unknown_version_returns_404(self, client):
        r = client.post("/revoke-key", json={"key_version": 99})
        assert r.status_code == 404
        assert r.get_json()["data"]["code"] == "KEY_VERSION_NOT_FOUND"

    def test_revoke_marks_key_revoked(self, client):
        r = client.post("/revoke-key", json={"key_version": 0})
        assert r.status_code == 200
        data = r.get_json()
        assert data["status"] == "success"
        assert data["data"]["key_version"] == 0

    def test_revoke_returns_503_when_the_store_lost_a_version(self, client, monkeypatch):
        monkeypatch.setattr(keys._backend, "load", lambda: {})
        r = client.post("/revoke-key", json={"key_version": 0})
        assert r.status_code == 503
        assert r.get_json()["data"]["code"] == "KEY_STATE_UNAVAILABLE"

    def test_revoke_readonly_backend_returns_501(self, monkeypatch):
        monkeypatch.setenv(
            "CANOPUS_KEYS", f"0:{base64.b64encode(Fernet.generate_key()).decode()}:0:f"
        )
        app = _build_app(EnvBackend(), FernetCipher())
        app.config["TESTING"] = True
        r = app.test_client().post("/revoke-key", json={"key_version": 0})
        assert r.status_code == 501
        assert r.get_json()["data"]["code"] == "ROTATION_NOT_SUPPORTED"


class TestKeyRevocationEnforcement:
    @pytest.fixture(autouse=True)
    def _enable_rotation(self, monkeypatch):
        monkeypatch.setattr("canopus.config.Config.ROTATION_ENABLED", True)

    def test_encrypt_rejects_explicit_revoked_version(self, client):
        client.post("/revoke-key", json={"key_version": 0})
        r = encrypt(client, {"plaintext": "hello", "key_version": 0})
        assert r.status_code == 403
        assert r.get_json()["data"]["code"] == "KEY_REVOKED"

    def test_encrypt_skips_revoked_version_for_latest(self, client):
        client.post("/rotate-key")
        client.post("/revoke-key", json={"key_version": 1})
        r = encrypt(client, {"plaintext": "hello"})
        assert r.status_code == 200
        assert ":v0:" in r.get_json()["data"]["ciphertext"]

    def test_encrypt_returns_503_when_all_keys_revoked(self, client):
        client.post("/revoke-key", json={"key_version": 0})
        r = encrypt(client, {"plaintext": "hello"})
        assert r.status_code == 503
        assert r.get_json()["data"]["code"] == "NO_ACTIVE_KEY"

    def test_decrypt_rejects_revoked_version_by_default(self, client):
        ct = encrypt(client, {"plaintext": "hello"}).get_json()["data"]["ciphertext"]
        client.post("/revoke-key", json={"key_version": 0})

        r = decrypt(client, ct)

        assert r.status_code == 403
        assert r.get_json()["data"]["code"] == "KEY_REVOKED"

    def test_decrypt_allows_revoked_version_with_bypass_enabled(self, client, monkeypatch):
        ct = encrypt(client, {"plaintext": "hello"}).get_json()["data"]["ciphertext"]
        client.post("/revoke-key", json={"key_version": 0})
        monkeypatch.setattr("canopus.config.Config.ALLOW_REVOKED_DECRYPT", True)

        r = decrypt(client, ct)

        assert r.status_code == 200
        assert r.get_json()["data"]["plaintext"] == "hello"


class TestKeyStateUnavailableRecovery:
    def test_encrypt_returns_503_while_backend_is_down_then_recovers_on_its_own(
        self,
        client,
        monkeypatch,
    ):
        monkeypatch.setattr(keys, "_MAX_STALENESS", 5.0)
        monkeypatch.setattr(keys, "_last_successful_reload", 0.0)
        original_load = keys._backend.load
        keys._backend.load = lambda: (_ for _ in ()).throw(RuntimeError("backend unavailable"))

        down = encrypt(client, {"plaintext": "hello"})
        assert down.status_code == 503
        assert down.get_json()["data"]["code"] == "KEY_STATE_UNAVAILABLE"

        keys._backend.load = original_load
        keys._last_reload_attempt = 0.0

        recovered = encrypt(client, {"plaintext": "hello"})
        assert recovered.status_code == 200

    def test_decrypt_returns_503_while_backend_is_down_then_recovers_on_its_own(
        self,
        client,
        monkeypatch,
    ):
        ct = encrypt(client, {"plaintext": "hello"}).get_json()["data"]["ciphertext"]

        monkeypatch.setattr(keys, "_MAX_STALENESS", 5.0)
        monkeypatch.setattr(keys, "_last_successful_reload", 0.0)
        original_load = keys._backend.load
        keys._backend.load = lambda: (_ for _ in ()).throw(RuntimeError("backend unavailable"))
        keys._last_reload_attempt = 0.0

        down = decrypt(client, ct)
        assert down.status_code == 503
        assert down.get_json()["data"]["code"] == "KEY_STATE_UNAVAILABLE"

        keys._backend.load = original_load
        keys._last_reload_attempt = 0.0

        recovered = decrypt(client, ct)
        assert recovered.status_code == 200
        assert recovered.get_json()["data"]["plaintext"] == "hello"


class _FakeClock:
    def __init__(self, start: float = 1_000.0):
        self._now = start

    def __call__(self) -> float:
        return self._now

    def advance(self, seconds: float) -> None:
        self._now += seconds


class TestKeyStateUnavailableRecoveryTiming:
    def test_stays_blocked_within_cooldown_then_recovers_once_it_elapses(
        self,
        tmp_path,
        monkeypatch,
    ):
        clock = _FakeClock()
        monkeypatch.setattr(keys.time, "monotonic", clock)

        app = _build_app(LocalFileBackend(str(tmp_path / "keys.txt")), FernetCipher())
        app.config["TESTING"] = True
        local_client = app.test_client()

        ct = encrypt(local_client, {"plaintext": "hello"}).get_json()["data"]["ciphertext"]

        monkeypatch.setattr(keys, "_RELOAD_MIN_INTERVAL", 5.0)
        monkeypatch.setattr(keys, "_MAX_STALENESS", 10.0)
        original_load = keys._backend.load
        keys._backend.load = lambda: (_ for _ in ()).throw(RuntimeError("backend down"))

        clock.advance(11.0)
        down = decrypt(local_client, ct)
        assert down.status_code == 503
        assert down.get_json()["data"]["code"] == "KEY_STATE_UNAVAILABLE"

        keys._backend.load = original_load

        clock.advance(2.0)
        still_within_cooldown = decrypt(local_client, ct)
        assert still_within_cooldown.status_code == 503

        clock.advance(4.0)
        recovered = decrypt(local_client, ct)
        assert recovered.status_code == 200
        assert recovered.get_json()["data"]["plaintext"] == "hello"
