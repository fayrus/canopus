import pytest

from canopus.cipher.aes256cbc import AES256CBCCipher
from canopus.cipher.aes256gcm import AES256GCMCipher
from canopus.cipher.fernet import FernetCipher
from canopus.core import crypto, keys
from canopus.storage.base import KeyRecord
from canopus.storage.local_file import LocalFileBackend
from canopus.storage.sqlite import SQLiteBackend


@pytest.fixture(autouse=True)
def setup_context(tmp_path):
    cipher = FernetCipher()
    backend = LocalFileBackend(str(tmp_path / "keys.txt"))
    keys.init(backend, cipher)


class TestEncryptData:
    def test_encrypt_string(self):
        result = crypto.encrypt_data({"plaintext": "hello"})
        assert result["status"] == "success"
        assert result["data"]["ciphertext"].startswith("canopus:v0:f:")

    def test_encrypt_integer(self):
        result = crypto.encrypt_data({"plaintext": 42})
        assert result["status"] == "success"

    def test_encrypt_dict(self):
        result = crypto.encrypt_data({"plaintext": {"user": "waldo"}})
        assert result["status"] == "success"

    def test_encrypt_list(self):
        result = crypto.encrypt_data({"plaintext": [1, 2, 3]})
        assert result["status"] == "success"

    def test_encrypt_missing_plaintext(self):
        result = crypto.encrypt_data({})
        assert result["status"] == "error"
        assert result["data"]["code"] == "MISSING_FIELD"

    def test_encrypt_and_decrypt_a_float(self):
        ct = crypto.encrypt_data({"plaintext": 3.14})["data"]["ciphertext"]
        assert crypto.decrypt_data(ct)["data"]["plaintext"] == 3.14

    @pytest.mark.parametrize(
        "plaintext",
        [float("nan"), float("inf"), float("-inf"), {"nested": [1, float("nan")]}],
        ids=["nan", "inf", "-inf", "nested-nan"],
    )
    def test_encrypt_rejects_non_finite_numbers(self, plaintext):
        result = crypto.encrypt_data({"plaintext": plaintext})
        assert result["status"] == "error"
        assert result["data"]["code"] == "UNSUPPORTED_TYPE"

    @staticmethod
    def nested(kind, depth):
        value = [] if kind == "list" else {}
        for _ in range(depth - 1):
            value = [value] if kind == "list" else {"a": value}
        return value

    @pytest.mark.parametrize("kind", ["list", "object"])
    def test_encrypt_accepts_100_levels(self, kind):
        assert crypto.encrypt_data({"plaintext": self.nested(kind, 100)})["status"] == "success"

    @pytest.mark.parametrize("kind", ["list", "object"])
    def test_encrypt_rejects_101_levels_before_encrypting(self, kind, monkeypatch):
        monkeypatch.setattr(crypto, "_get_cipher_for", lambda alias: pytest.fail("encrypted"))
        result = crypto.encrypt_data({"plaintext": self.nested(kind, 101)})
        assert result["data"]["code"] == "NESTING_TOO_DEEP"

    def test_encrypt_rejects_deep_nesting_inside_a_wide_value(self):
        value = {"wide": list(range(500)), "deep": self.nested("list", 101)}
        assert crypto.encrypt_data({"plaintext": value})["data"]["code"] == "NESTING_TOO_DEEP"

    def test_brackets_inside_strings_do_not_count_as_nesting(self):
        result = crypto.encrypt_data({"plaintext": ["[" * 1000, "{" * 1000]})
        assert result["status"] == "success"

    def test_encrypt_unsupported_type(self):
        result = crypto.encrypt_data({"plaintext": None})
        assert result["status"] == "error"
        assert result["data"]["code"] == "UNSUPPORTED_TYPE"

    def test_encrypt_invalid_key_version(self):
        result = crypto.encrypt_data({"plaintext": "hello"}, key_version=99)
        assert result["status"] == "error"
        assert result["data"]["code"] == "KEY_VERSION_NOT_FOUND"

    def test_encrypt_negative_key_version(self):
        result = crypto.encrypt_data({"plaintext": "hello"}, key_version=-1)
        assert result["status"] == "error"
        assert result["data"]["code"] == "KEY_VERSION_NOT_FOUND"

    def test_encrypt_with_explicit_key_version(self):
        result = crypto.encrypt_data({"plaintext": "hello"}, key_version=0)
        assert result["status"] == "success"
        assert ":v0:" in result["data"]["ciphertext"]


class TestDecryptData:
    def test_decrypt_string(self):
        ct = crypto.encrypt_data({"plaintext": "hello"})["data"]["ciphertext"]
        result = crypto.decrypt_data(ct)
        assert result["status"] == "success"
        assert result["data"]["plaintext"] == "hello"

    def test_decrypt_dict(self):
        ct = crypto.encrypt_data({"plaintext": {"k": "v"}})["data"]["ciphertext"]
        result = crypto.decrypt_data(ct)
        assert result["status"] == "success"
        assert result["data"]["plaintext"] == {"k": "v"}

    def test_decrypt_integer(self):
        ct = crypto.encrypt_data({"plaintext": 99})["data"]["ciphertext"]
        result = crypto.decrypt_data(ct)
        assert result["status"] == "success"
        assert result["data"]["plaintext"] == 99

    def test_decrypt_non_string_ciphertext_returns_invalid_ciphertext(self):
        result = crypto.decrypt_data(123)
        assert result["status"] == "error"
        assert result["data"]["code"] == "INVALID_CIPHERTEXT"

    def test_decrypt_none_ciphertext_returns_invalid_ciphertext(self):
        result = crypto.decrypt_data(None)
        assert result["status"] == "error"
        assert result["data"]["code"] == "INVALID_CIPHERTEXT"

    def test_decrypt_invalid_ciphertext(self):
        result = crypto.decrypt_data("canopus:v0:f:notvalidtoken")
        assert result["status"] == "error"
        assert result["data"]["code"] == "INVALID_CIPHERTEXT"

    def test_decrypt_bad_format(self):
        result = crypto.decrypt_data("not-a-canopus-ciphertext")
        assert result["status"] == "error"
        assert result["data"]["code"] == "INVALID_CIPHERTEXT"

    def test_decrypt_unknown_cipher_alias(self):
        result = crypto.decrypt_data("canopus:v0:z:sometoken")
        assert result["status"] == "error"
        assert result["data"]["code"] == "INVALID_CIPHERTEXT"

    def test_decrypt_empty_cipher_alias(self):
        result = crypto.decrypt_data("canopus:v0::sometoken")
        assert result["status"] == "error"
        assert result["data"]["code"] == "INVALID_CIPHERTEXT"

    def test_decrypt_key_version_out_of_range(self):
        result = crypto.decrypt_data("canopus:v99:f:sometoken")
        assert result["status"] == "error"
        assert result["data"]["code"] == "KEY_VERSION_NOT_FOUND"

    def test_decrypt_negative_key_version(self):
        result = crypto.decrypt_data("canopus:v-1:f:sometoken")
        assert result["status"] == "error"
        assert result["data"]["code"] == "KEY_VERSION_NOT_FOUND"

    def test_decrypt_ciphertext_missing_alias_and_token_returns_invalid(self):
        result = crypto.decrypt_data("canopus:v0")
        assert result["status"] == "error"
        assert result["data"]["code"] == "INVALID_CIPHERTEXT"

    def test_decrypt_rejects_ciphertext_without_cipher_alias(self):
        ct = crypto.encrypt_data({"plaintext": "hello"})["data"]["ciphertext"]
        prefix, version, _, token = ct.split(":", 3)
        result = crypto.decrypt_data(f"{prefix}:{version}:{token}")
        assert result["status"] == "error"
        assert result["data"]["code"] == "INVALID_CIPHERTEXT"

    def test_decrypt_non_numeric_version_returns_invalid_ciphertext(self):
        result = crypto.decrypt_data("canopus:vabc:f:sometoken")
        assert result["status"] == "error"
        assert result["data"]["code"] == "INVALID_CIPHERTEXT"

    @pytest.mark.parametrize("payload", [b"not-json-at-all", b"\xff\xfe"], ids=["text", "binary"])
    def test_decrypt_rejects_a_token_not_produced_by_the_api(self, payload):
        token = FernetCipher().encrypt(keys.get_keys()[0].key, payload)
        result = crypto.decrypt_data(f"canopus:v0:f:{token}")
        assert result["status"] == "error"
        assert result["data"]["code"] == "INVALID_CIPHERTEXT"

    def test_decrypt_unexpected_error_returns_internal_error(self, monkeypatch):
        ct = crypto.encrypt_data({"plaintext": "hello"})["data"]["ciphertext"]

        class BrokenCipher:
            def decrypt(self, *args, **kwargs):
                raise RuntimeError("unexpected failure")

        monkeypatch.setattr(crypto, "_get_cipher_for", lambda alias: BrokenCipher())

        result = crypto.decrypt_data(ct)
        assert result["status"] == "error"
        assert result["data"]["code"] == "INTERNAL_ERROR"
        assert result["data"]["message"] == "Internal server error"

    def test_get_cipher_for_reuses_instances(self):
        assert crypto._get_cipher_for("g") is crypto._get_cipher_for("g")


class TestPerVersionCipherEncryption:
    def test_encrypt_explicit_version_uses_that_versions_own_cipher(self, tmp_path):
        fernet = FernetCipher()
        gcm = AES256GCMCipher()
        backend = LocalFileBackend(str(tmp_path / "keys.txt"))
        backend.save(
            {
                0: KeyRecord(fernet.generate_key(), cipher="f"),
                1: KeyRecord(gcm.generate_key(), cipher="g"),
            }
        )
        keys.init(backend, fernet)

        result = crypto.encrypt_data({"plaintext": "hello"}, key_version=1)
        assert result["status"] == "success"
        ciphertext = result["data"]["ciphertext"]
        assert ciphertext.startswith("canopus:v1:g:")

        decrypted = crypto.decrypt_data(ciphertext)
        assert decrypted["status"] == "success"
        assert decrypted["data"]["plaintext"] == "hello"

    def test_rotate_then_encrypt_latest_uses_new_versions_stamped_cipher(self, tmp_path):
        cipher = AES256GCMCipher()
        backend = LocalFileBackend(str(tmp_path / "keys.txt"))
        keys.init(backend, cipher)
        keys.rotate_key()

        result = crypto.encrypt_data({"plaintext": "hello"})
        assert result["data"]["ciphertext"].startswith("canopus:v1:g:")


@pytest.mark.parametrize("cipher_class", [FernetCipher, AES256GCMCipher, AES256CBCCipher])
class TestEncryptDecryptPerCipher:
    def test_roundtrip(self, cipher_class, tmp_path):
        cipher = cipher_class()
        backend = LocalFileBackend(str(tmp_path / f"keys_{cipher.alias}.txt"))
        keys.init(backend, cipher)

        ct = crypto.encrypt_data({"plaintext": {"cipher": cipher.alias}})["data"]["ciphertext"]
        assert f":v0:{cipher.alias}:" in ct

        result = crypto.decrypt_data(ct)
        assert result["status"] == "success"
        assert result["data"]["plaintext"] == {"cipher": cipher.alias}


@pytest.mark.parametrize("cipher_class", [AES256GCMCipher, AES256CBCCipher])
class TestEnvelopeBinding:
    def test_relabeling_envelope_with_shared_key_material_is_rejected(self, cipher_class, tmp_path):
        cipher = cipher_class()
        shared_key = cipher.generate_key()
        backend = LocalFileBackend(str(tmp_path / f"keys_{cipher.alias}.txt"))
        shared_keys = {
            0: KeyRecord(shared_key, cipher=cipher.alias),
            1: KeyRecord(shared_key, cipher=cipher.alias),
        }
        backend.save(shared_keys)

        keys._backend = backend
        keys._cipher = cipher
        keys._keys = shared_keys

        ct = crypto.encrypt_data({"plaintext": "secret"}, key_version=1)["data"]["ciphertext"]
        parts = ct.split(":", 3)
        relabeled = f"{parts[0]}:v0:{parts[2]}:{parts[3]}"

        result = crypto.decrypt_data(relabeled)
        assert result["status"] == "error"
        assert result["data"]["code"] == "INVALID_CIPHERTEXT"

    def test_rejects_token_without_envelope_binding(self, cipher_class, tmp_path):
        cipher = cipher_class()
        backend = LocalFileBackend(str(tmp_path / f"keys_{cipher.alias}.txt"))
        keys.init(backend, cipher)

        unbound = cipher.encrypt(keys.get_keys()[0].key, b'"secret"')
        result = crypto.decrypt_data(f"canopus:v0:{cipher.alias}:{unbound}")

        assert result["status"] == "error"
        assert result["data"]["code"] == "INVALID_CIPHERTEXT"

    def test_new_ciphertext_roundtrips(self, cipher_class, tmp_path):
        cipher = cipher_class()
        backend = LocalFileBackend(str(tmp_path / f"keys_{cipher.alias}.txt"))
        keys.init(backend, cipher)

        ct = crypto.encrypt_data({"plaintext": "hello"})["data"]["ciphertext"]
        result = crypto.decrypt_data(ct)

        assert result["status"] == "success"
        assert result["data"]["plaintext"] == "hello"


class TestDecryptReloadsOnMiss:
    def test_decrypt_reloads_a_version_rotated_by_another_replica(self, tmp_path):
        cipher = AES256GCMCipher()
        path = str(tmp_path / "test.db")
        backend = SQLiteBackend(path)
        keys.init(backend, cipher)

        other_backend = SQLiteBackend(path)
        other_key = KeyRecord(cipher.generate_key(), cipher=cipher.alias)
        other_backend.add_key(1, other_key)

        token = cipher.encrypt(other_key.key, b'"from another replica"', associated_data=b"v1:g")
        ct = f"canopus:v1:g:{token}"

        assert 1 not in keys._keys
        result = crypto.decrypt_data(ct)

        assert result["status"] == "success"
        assert result["data"]["plaintext"] == "from another replica"

    def test_decrypt_still_rejects_a_version_that_truly_does_not_exist(self, tmp_path):
        cipher = AES256GCMCipher()
        backend = LocalFileBackend(str(tmp_path / "keys.txt"))
        keys.init(backend, cipher)

        result = crypto.decrypt_data("canopus:v99:g:sometoken")

        assert result["status"] == "error"
        assert result["data"]["code"] == "KEY_VERSION_NOT_FOUND"

    def test_decrypt_finds_a_new_version_within_the_reload_cooldown(self, tmp_path, monkeypatch):
        cipher = AES256GCMCipher()
        path = str(tmp_path / "test.db")
        keys.init(SQLiteBackend(path), cipher)
        monkeypatch.setattr(keys, "_RELOAD_MIN_INTERVAL", 60.0)
        keys.get_keys()

        other_key = KeyRecord(cipher.generate_key(), cipher=cipher.alias)
        SQLiteBackend(path).add_key(1, other_key)
        token = cipher.encrypt(other_key.key, b'"new"', associated_data=b"v1:g")

        result = crypto.decrypt_data(f"canopus:v1:g:{token}")

        assert result["status"] == "success"
        assert result["data"]["plaintext"] == "new"

    def test_encrypt_finds_a_new_version_within_the_reload_cooldown(self, tmp_path, monkeypatch):
        cipher = AES256GCMCipher()
        path = str(tmp_path / "test.db")
        keys.init(SQLiteBackend(path), cipher)
        monkeypatch.setattr(keys, "_RELOAD_MIN_INTERVAL", 60.0)
        keys.get_keys()
        SQLiteBackend(path).add_key(1, KeyRecord(cipher.generate_key(), cipher=cipher.alias))

        result = crypto.encrypt_data({"plaintext": "new"}, key_version=1)

        assert result["status"] == "success"
        assert result["data"]["ciphertext"].startswith("canopus:v1:g:")

    def test_unknown_versions_cannot_flood_the_backend(self, tmp_path, monkeypatch):
        backend = LocalFileBackend(str(tmp_path / "keys.txt"))
        keys.init(backend, AES256GCMCipher())
        monkeypatch.setattr(keys, "_RELOAD_MIN_INTERVAL", 60.0)
        keys.get_keys()

        calls = []
        real_load = backend.load
        monkeypatch.setattr(backend, "load", lambda: calls.append(1) or real_load())

        for version in range(100, 105):
            crypto.decrypt_data(f"canopus:v{version}:g:sometoken")

        assert len(calls) == keys._CONSISTENCY_ATTEMPTS

    def test_unknown_version_can_reload_again_after_its_interval(self, tmp_path, monkeypatch):
        backend = LocalFileBackend(str(tmp_path / "keys.txt"))
        keys.init(backend, AES256GCMCipher())
        monkeypatch.setattr(keys, "_RELOAD_MIN_INTERVAL", 60.0)
        monkeypatch.setattr(keys, "_UNKNOWN_VERSION_RELOAD_MIN_INTERVAL", 0.0)
        keys.get_keys()

        calls = []
        real_load = backend.load
        monkeypatch.setattr(backend, "load", lambda: calls.append(1) or real_load())

        crypto.decrypt_data("canopus:v99:g:sometoken")
        crypto.decrypt_data("canopus:v99:g:sometoken")

        assert len(calls) == 2 * keys._CONSISTENCY_ATTEMPTS


class TestAliasMustMatchDeclaredCipher:
    def test_rejects_a_ciphertext_whose_alias_does_not_match_the_versions_cipher(self, tmp_path):
        cipher = AES256GCMCipher()
        backend = LocalFileBackend(str(tmp_path / "keys.txt"))
        keys.init(backend, cipher)

        ct = crypto.encrypt_data({"plaintext": "hello"})["data"]["ciphertext"]
        parts = ct.split(":", 3)
        relabeled_alias = f"{parts[0]}:{parts[1]}:c:{parts[3]}"

        result = crypto.decrypt_data(relabeled_alias)

        assert result["status"] == "error"
        assert result["data"]["code"] == "INVALID_CIPHERTEXT"


class TestKeyStateUnavailable:
    def test_encrypt_fails_closed_when_backend_is_unreachable(self, monkeypatch):
        monkeypatch.setattr(keys, "_last_successful_reload", 0.0)
        monkeypatch.setattr(keys, "_MAX_STALENESS", 0.0)
        monkeypatch.setattr(
            keys._backend,
            "load",
            lambda: (_ for _ in ()).throw(RuntimeError("backend unavailable")),
        )

        result = crypto.encrypt_data({"plaintext": "hello"})

        assert result["status"] == "error"
        assert result["data"]["code"] == "KEY_STATE_UNAVAILABLE"

    def test_decrypt_fails_closed_when_backend_is_unreachable(self, monkeypatch):
        ct = crypto.encrypt_data({"plaintext": "hello"})["data"]["ciphertext"]
        monkeypatch.setattr(keys, "_last_successful_reload", 0.0)
        monkeypatch.setattr(keys, "_MAX_STALENESS", 0.0)
        monkeypatch.setattr(
            keys._backend,
            "load",
            lambda: (_ for _ in ()).throw(RuntimeError("backend unavailable")),
        )

        result = crypto.decrypt_data(ct)

        assert result["status"] == "error"
        assert result["data"]["code"] == "KEY_STATE_UNAVAILABLE"

    def test_encrypt_recovers_automatically_once_the_backend_answers_again(
        self,
        monkeypatch,
    ):
        monkeypatch.setattr(keys, "_last_successful_reload", 0.0)
        monkeypatch.setattr(keys, "_MAX_STALENESS", 5.0)

        result = crypto.encrypt_data({"plaintext": "hello"})

        assert result["status"] == "success"
        assert keys.is_stale_beyond_max() is False

    def test_decrypt_recovers_automatically_once_the_backend_answers_again(
        self,
        monkeypatch,
    ):
        ct = crypto.encrypt_data({"plaintext": "hello"})["data"]["ciphertext"]
        monkeypatch.setattr(keys, "_last_successful_reload", 0.0)
        monkeypatch.setattr(keys, "_MAX_STALENESS", 5.0)
        monkeypatch.setattr(keys, "_last_reload_attempt", 0.0)

        result = crypto.decrypt_data(ct)

        assert result["status"] == "success"
        assert keys.is_stale_beyond_max() is False

    def test_fails_closed_when_the_keyring_disappears_then_recovers(self, monkeypatch):
        ct = crypto.encrypt_data({"plaintext": "hello"})["data"]["ciphertext"]
        real_load = keys._backend.load
        monkeypatch.setattr(keys, "_MAX_STALENESS", 5.0)
        monkeypatch.setattr(keys, "_last_successful_reload", 0.0)
        monkeypatch.setattr(keys, "_last_reload_attempt", 0.0)
        monkeypatch.setattr(keys._backend, "load", lambda: {})

        assert crypto.decrypt_data(ct)["data"]["code"] == "KEY_STATE_UNAVAILABLE"

        monkeypatch.setattr(keys._backend, "load", real_load)
        monkeypatch.setattr(keys, "_last_reload_attempt", 0.0)

        assert crypto.decrypt_data(ct)["data"]["plaintext"] == "hello"

    def test_encrypt_unaffected_when_within_staleness_budget(self, monkeypatch):
        monkeypatch.setattr(keys, "_MAX_STALENESS", 3600.0)

        result = crypto.encrypt_data({"plaintext": "hello"})

        assert result["status"] == "success"

    def test_readonly_backend_never_trips_the_staleness_check(self, monkeypatch, tmp_path):
        import base64

        from cryptography.fernet import Fernet

        from canopus.storage.env import EnvBackend

        cipher = FernetCipher()
        key = Fernet.generate_key()
        monkeypatch.setenv("CANOPUS_KEYS", f"0:{base64.b64encode(key).decode()}:0:f")
        keys.init(EnvBackend(), cipher)
        monkeypatch.setattr(keys, "_last_successful_reload", 0.0)
        monkeypatch.setattr(keys, "_MAX_STALENESS", 0.0)

        result = crypto.encrypt_data({"plaintext": "hello"})

        assert result["status"] == "success"
