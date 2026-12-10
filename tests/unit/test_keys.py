import base64
import threading
import time
from dataclasses import replace

import pytest
from cryptography.fernet import Fernet

from canopus.cipher.aes256cbc import AES256CBCCipher
from canopus.cipher.aes256gcm import AES256GCMCipher
from canopus.cipher.fernet import FernetCipher
from canopus.core import keys
from canopus.storage.base import KeyRecord, KeyVersionConflict
from canopus.storage.local_file import LocalFileBackend
from canopus.storage.sqlite import SQLiteBackend


class TestInit:
    def test_generates_first_key_when_store_is_empty(self, tmp_path):
        cipher = AES256GCMCipher()
        backend = LocalFileBackend(str(tmp_path / "keys.txt"))
        keys.init(backend, cipher)
        loaded = keys.get_keys()
        assert list(loaded) == [0]
        assert len(loaded[0].key) == cipher.key_size
        assert loaded[0].revoked is False

    def test_reuses_existing_keys_matching_the_active_cipher(self, tmp_path):
        cipher = AES256GCMCipher()
        backend = LocalFileBackend(str(tmp_path / "keys.txt"))
        backend.save(
            {
                0: KeyRecord(cipher.generate_key(), cipher=cipher.alias),
                1: KeyRecord(cipher.generate_key(), cipher=cipher.alias),
            }
        )

        keys.init(backend, cipher)

        assert set(keys.get_keys()) == {0, 1}

    def test_raises_naming_the_offending_version(self, tmp_path):
        backend = LocalFileBackend(str(tmp_path / "keys.txt"))
        backend.save(
            {
                0: KeyRecord(AES256CBCCipher().generate_key(), cipher="c"),
                1: KeyRecord(Fernet.generate_key(), cipher="c"),
            }
        )

        with pytest.raises(RuntimeError, match=r"version 1 \(cipher 'c'"):
            keys.init(backend, AES256CBCCipher())

    def test_refuses_to_create_a_key_when_bootstrap_is_not_allowed(self, tmp_path):
        backend = LocalFileBackend(str(tmp_path / "keys.txt"))

        with pytest.raises(RuntimeError, match="CANOPUS_ALLOW_KEY_BOOTSTRAP"):
            keys.init(backend, AES256GCMCipher(), allow_bootstrap=False)

        assert backend.load() == {}

    def test_loads_existing_keys_when_bootstrap_is_not_allowed(self, tmp_path):
        cipher = AES256GCMCipher()
        backend = LocalFileBackend(str(tmp_path / "keys.txt"))
        stored = {0: KeyRecord(cipher.generate_key(), cipher=cipher.alias)}
        backend.save(stored)

        keys.init(backend, cipher, allow_bootstrap=False)

        assert keys._keys == stored

    def test_creating_the_first_key_is_audited(self, tmp_path, caplog):
        backend = LocalFileBackend(str(tmp_path / "keys.txt"))

        with caplog.at_level("WARNING", logger="canopus.audit"):
            keys.init(backend, AES256GCMCipher())

        assert any("key_bootstrap version=0" in r.message for r in caplog.records)

    def test_raises_on_duplicate_key_material_across_versions(self, tmp_path):
        cipher = AES256GCMCipher()
        shared_key = cipher.generate_key()
        backend = LocalFileBackend(str(tmp_path / "keys.txt"))
        backend.save(
            {
                0: KeyRecord(shared_key, cipher=cipher.alias),
                1: KeyRecord(shared_key, cipher=cipher.alias),
            }
        )

        with pytest.raises(RuntimeError, match="share identical key material"):
            keys.init(backend, cipher)


class TestInitBootstrapAtomicity:
    def test_uses_add_key_for_bootstrap_on_a_capable_backend(self, tmp_path, monkeypatch):
        cipher = AES256GCMCipher()
        backend = SQLiteBackend(str(tmp_path / "test.db"))

        calls = []
        real_add_key = backend.add_key

        def tracking_add_key(version, record):
            calls.append(version)
            return real_add_key(version, record)

        monkeypatch.setattr(backend, "add_key", tracking_add_key)

        keys.init(backend, cipher)

        assert calls == [0]

    def test_discards_local_candidate_and_adopts_the_winner_on_bootstrap_conflict(
        self,
        tmp_path,
        monkeypatch,
    ):
        cipher = AES256GCMCipher()
        db_path = str(tmp_path / "test.db")
        backend = SQLiteBackend(db_path)
        winner_key = KeyRecord(cipher.generate_key(), cipher=cipher.alias)

        def losing_add_key(version, record):
            SQLiteBackend(db_path).add_key(version, winner_key)
            raise KeyVersionConflict("simulated: lost the bootstrap race")

        monkeypatch.setattr(backend, "add_key", losing_add_key)

        keys.init(backend, cipher)

        assert keys.get_keys() == {0: winner_key}

    def test_falls_back_to_save_when_backend_has_no_add_key(self, tmp_path):
        cipher = AES256GCMCipher()
        backend = LocalFileBackend(str(tmp_path / "keys.txt"))

        keys.init(backend, cipher)

        assert set(keys.get_keys()) == {0}
        assert backend.load() == keys.get_keys()


class TestPerVersionCipher:
    def test_mixed_cipher_keyring_does_not_raise(self, tmp_path):
        backend = LocalFileBackend(str(tmp_path / "keys.txt"))
        backend.save(
            {
                0: KeyRecord(Fernet.generate_key(), cipher="f"),
                1: KeyRecord(AES256GCMCipher().generate_key(), cipher="g"),
            }
        )

        keys.init(backend, AES256GCMCipher())

        assert set(keys.get_keys()) == {0, 1}

    def test_raises_on_corrupted_store_when_declared_cipher_mismatches_key_size(self, tmp_path):
        backend = LocalFileBackend(str(tmp_path / "keys.txt"))
        backend.save({0: KeyRecord(Fernet.generate_key(), cipher="g")})

        with pytest.raises(RuntimeError, match="Corrupted key store"):
            keys.init(backend, AES256GCMCipher())

    def test_rotate_stamps_new_key_with_active_cipher(self, tmp_path):
        cipher = AES256GCMCipher()
        backend = LocalFileBackend(str(tmp_path / "keys.txt"))
        keys.init(backend, cipher)

        keys.rotate_key()

        assert keys.get_keys()[1].cipher == "g"

    def test_revoke_preserves_cipher_field(self, tmp_path):
        backend = LocalFileBackend(str(tmp_path / "keys.txt"))
        backend.save({0: KeyRecord(Fernet.generate_key(), cipher="f")})
        keys.init(backend, FernetCipher())

        keys.revoke_key(0)

        assert keys.get_keys()[0] == KeyRecord(keys.get_keys()[0].key, revoked=True, cipher="f")


class TestGetKeys:
    def test_returns_a_copy_not_the_internal_dict(self, tmp_path):
        cipher = AES256GCMCipher()
        backend = LocalFileBackend(str(tmp_path / "keys.txt"))
        keys.init(backend, cipher)

        snapshot = keys.get_keys()
        snapshot[99] = KeyRecord(b"tampered", cipher="g")

        assert 99 not in keys.get_keys()


class TestRotateKey:
    def test_rotate_assigns_next_sequential_version(self, tmp_path):
        cipher = AES256GCMCipher()
        backend = LocalFileBackend(str(tmp_path / "keys.txt"))
        keys.init(backend, cipher)

        keys.rotate_key()

        assert set(keys.get_keys()) == {0, 1}

    def test_rotate_returns_the_version_it_wrote(self, tmp_path):
        backend = LocalFileBackend(str(tmp_path / "keys.txt"))
        keys.init(backend, AES256GCMCipher())

        assert keys.rotate_key() == 1
        assert keys.rotate_key() == 2

    def test_rotate_persists_before_and_after_match(self, tmp_path):
        cipher = AES256GCMCipher()
        path = tmp_path / "keys.txt"
        backend = LocalFileBackend(str(path))
        keys.init(backend, cipher)

        keys.rotate_key()

        assert backend.load() == keys.get_keys()

    def test_rotate_raises_on_readonly_backend(self, monkeypatch):
        from canopus.storage.env import EnvBackend

        key = Fernet.generate_key()
        monkeypatch.setenv("CANOPUS_KEYS", f"0:{base64.b64encode(key).decode()}:0:f")
        cipher = FernetCipher()
        keys.init(EnvBackend(), cipher)

        with pytest.raises(NotImplementedError):
            keys.rotate_key()

    def test_rotate_does_not_write_when_the_store_lost_a_version(self, tmp_path, monkeypatch):
        backend = LocalFileBackend(str(tmp_path / "keys.txt"))
        keys.init(backend, AES256GCMCipher())
        monkeypatch.setattr(backend, "load", lambda: {})
        monkeypatch.setattr(backend, "save", lambda *a: pytest.fail("must not write"))

        with pytest.raises(keys.KeyStateUnavailable):
            keys.rotate_key()

    def test_rotate_recovers_from_concurrent_version_conflict(self, tmp_path):
        cipher = AES256GCMCipher()
        backend = SQLiteBackend(str(tmp_path / "test.db"))
        keys.init(backend, cipher)

        backend.add_key(1, KeyRecord(cipher.generate_key(), cipher=cipher.alias))

        keys.rotate_key()

        assert set(keys.get_keys()) == {0, 1, 2}
        assert backend.load() == keys.get_keys()

    def test_rotate_raises_after_exhausting_retries(self, tmp_path, monkeypatch):
        cipher = AES256GCMCipher()
        backend = SQLiteBackend(str(tmp_path / "test.db"))
        keys.init(backend, cipher)

        def always_conflict(version, record):
            raise KeyVersionConflict("simulated")

        monkeypatch.setattr(backend, "add_key", always_conflict)

        with pytest.raises(keys.KeyStateUnavailable):
            keys.rotate_key()

    def test_concurrent_rotate_on_backend_without_add_key_does_not_lose_a_key(self, tmp_path):
        cipher = AES256GCMCipher()
        backend = LocalFileBackend(str(tmp_path / "keys.txt"))
        keys.init(backend, cipher)

        threads = [threading.Thread(target=keys.rotate_key) for _ in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        final = keys.get_keys()
        assert set(final) == set(range(9))
        assert backend.load() == final


class TestRevokeKey:
    def test_revoke_marks_version_revoked(self, tmp_path):
        cipher = AES256GCMCipher()
        backend = LocalFileBackend(str(tmp_path / "keys.txt"))
        keys.init(backend, cipher)
        keys.rotate_key()

        keys.revoke_key(0)

        loaded = keys.get_keys()
        assert loaded[0].revoked is True
        assert loaded[1].revoked is False

    def test_revoke_persists(self, tmp_path):
        cipher = AES256GCMCipher()
        path = tmp_path / "keys.txt"
        backend = LocalFileBackend(str(path))
        keys.init(backend, cipher)

        keys.revoke_key(0)

        assert backend.load() == keys.get_keys()

    def test_revoke_is_idempotent(self, tmp_path):
        cipher = AES256GCMCipher()
        backend = LocalFileBackend(str(tmp_path / "keys.txt"))
        keys.init(backend, cipher)

        keys.revoke_key(0)
        keys.revoke_key(0)

        assert keys.get_keys()[0].revoked is True

    def test_revoke_forces_a_reload_for_a_version_this_replica_has_not_seen(self, tmp_path):
        cipher = AES256GCMCipher()
        path = str(tmp_path / "test.db")
        backend = SQLiteBackend(path)
        keys.init(backend, cipher)

        other = SQLiteBackend(path)
        other.add_key(1, KeyRecord(cipher.generate_key(), cipher=cipher.alias))

        assert 1 not in keys._keys

        keys.revoke_key(1)

        assert keys.get_keys()[1].revoked is True

    def test_revoke_does_not_write_when_the_store_lost_a_version(self, tmp_path, monkeypatch):
        backend = LocalFileBackend(str(tmp_path / "keys.txt"))
        keys.init(backend, AES256GCMCipher())
        monkeypatch.setattr(backend, "load", lambda: {})
        monkeypatch.setattr(backend, "save", lambda *a: pytest.fail("must not write"))

        with pytest.raises(keys.KeyStateUnavailable):
            keys.revoke_key(0)

    def test_revoke_unknown_version_raises_key_error(self, tmp_path):
        cipher = AES256GCMCipher()
        backend = LocalFileBackend(str(tmp_path / "keys.txt"))
        keys.init(backend, cipher)

        with pytest.raises(KeyError):
            keys.revoke_key(99)

    def test_revoke_raises_on_readonly_backend(self, monkeypatch):
        from canopus.storage.env import EnvBackend

        key = Fernet.generate_key()
        monkeypatch.setenv("CANOPUS_KEYS", f"0:{base64.b64encode(key).decode()}:0:f")
        keys.init(EnvBackend(), FernetCipher())

        with pytest.raises(NotImplementedError):
            keys.revoke_key(0)

    def test_revoke_uses_update_key_when_backend_supports_it(self, tmp_path, monkeypatch):
        cipher = AES256GCMCipher()
        backend = SQLiteBackend(str(tmp_path / "test.db"))
        keys.init(backend, cipher)

        monkeypatch.setattr(
            backend,
            "save",
            lambda *a, **kw: (_ for _ in ()).throw(
                AssertionError("revoke_key() should not fall back to save() here")
            ),
        )

        keys.revoke_key(0)

        assert backend.load()[0].revoked is True


class TestRefreshIfStale:
    def test_readonly_backend_never_attempts_refresh(self, monkeypatch):
        from canopus.storage.env import EnvBackend

        key = Fernet.generate_key()
        monkeypatch.setenv("CANOPUS_KEYS", f"0:{base64.b64encode(key).decode()}:0:f")
        backend = EnvBackend()
        keys.init(backend, FernetCipher())

        monkeypatch.setattr(
            backend,
            "load",
            lambda: (_ for _ in ()).throw(AssertionError("must not refresh a readonly backend")),
        )

        assert keys.refresh_if_stale() is False

    @pytest.mark.parametrize("surviving", [[], [1]], ids=["empty", "partial"])
    def test_reload_missing_a_cached_version_counts_as_failed(
        self,
        tmp_path,
        monkeypatch,
        caplog,
        surviving,
    ):
        backend = LocalFileBackend(str(tmp_path / "keys.txt"))
        keys.init(backend, AES256GCMCipher())
        keys.rotate_key()
        cached = dict(keys._keys)
        last_success = keys._last_successful_reload
        monkeypatch.setattr(backend, "load", lambda: {v: cached[v] for v in surviving})

        with caplog.at_level("WARNING", logger="canopus.audit"):
            assert keys.refresh_if_stale() is False

        assert keys._keys == cached
        assert keys._last_successful_reload == last_success
        assert any("key_refresh_missing_versions" in r.message for r in caplog.records)

    @pytest.mark.parametrize(
        "change",
        [
            {"key": b"k" * 32},
            {"cipher": "c"},
            {"revoked": False},
        ],
        ids=["key", "cipher", "un-revoked"],
    )
    def test_reload_that_rewrites_a_known_version_counts_as_failed(
        self,
        tmp_path,
        monkeypatch,
        caplog,
        change,
    ):
        cipher = AES256GCMCipher()
        backend = LocalFileBackend(str(tmp_path / "keys.txt"))
        cached = KeyRecord(cipher.generate_key(), cipher=cipher.alias, revoked=True)
        backend.save({0: cached})
        keys.init(backend, cipher)
        last_success = keys._last_successful_reload
        monkeypatch.setattr(backend, "load", lambda: {0: replace(cached, **change)})

        with caplog.at_level("WARNING", logger="canopus.audit"):
            assert keys.refresh_if_stale() is False

        assert keys._keys == {0: cached}
        assert keys._last_successful_reload == last_success
        assert any("key_refresh_changed_versions" in r.message for r in caplog.records)

    def test_reload_that_revokes_a_known_version_succeeds(self, tmp_path, monkeypatch):
        cipher = AES256GCMCipher()
        backend = LocalFileBackend(str(tmp_path / "keys.txt"))
        keys.init(backend, cipher)
        revoked = replace(keys._keys[0], revoked=True)
        monkeypatch.setattr(backend, "load", lambda: {0: revoked})

        assert keys.refresh_if_stale() is True
        assert keys._keys == {0: revoked}

    def test_slow_reload_does_not_block_other_requests(self, tmp_path, monkeypatch):
        backend = LocalFileBackend(str(tmp_path / "keys.txt"))
        keys.init(backend, AES256GCMCipher())
        monkeypatch.setattr(keys, "_RELOAD_MIN_INTERVAL", 0.0)
        started, release = threading.Event(), threading.Event()
        real_load = backend.load

        def blocked_load():
            started.set()
            release.wait(timeout=10)
            return real_load()

        monkeypatch.setattr(backend, "load", blocked_load)
        slow = threading.Thread(target=keys.refresh_if_stale)
        slow.start()
        assert started.wait(timeout=5)

        other = threading.Thread(target=keys.get_keys)
        other.start()
        other.join(timeout=2)
        blocked = other.is_alive()

        release.set()
        slow.join()
        other.join()
        assert not blocked

    def test_unknown_version_reload_waits_for_a_reload_in_progress(self, tmp_path, monkeypatch):
        backend = LocalFileBackend(str(tmp_path / "keys.txt"))
        keys.init(backend, AES256GCMCipher())
        monkeypatch.setattr(keys, "_RELOAD_MIN_INTERVAL", 0.0)
        started, release = threading.Event(), threading.Event()
        real_load = backend.load

        def blocked_load():
            started.set()
            release.wait(timeout=10)
            return real_load()

        monkeypatch.setattr(backend, "load", blocked_load)
        slow = threading.Thread(target=keys.refresh_if_stale)
        slow.start()
        assert started.wait(timeout=5)

        waiting = threading.Thread(target=keys.refresh_for_unknown_version, args=(99,))
        waiting.start()
        waiting.join(timeout=0.3)
        assert waiting.is_alive()

        release.set()
        slow.join()
        waiting.join(timeout=5)
        assert not waiting.is_alive()

    @pytest.fixture
    def hung_backend(self, tmp_path, monkeypatch):
        backend = LocalFileBackend(str(tmp_path / "keys.txt"))
        keys.init(backend, AES256GCMCipher())
        monkeypatch.setattr(keys, "_RELOAD_MIN_INTERVAL", 0.0)
        monkeypatch.setattr(keys, "_LOAD_TIMEOUT", 0.2)
        release = threading.Event()
        calls = []
        real_load = backend.load

        def hung_load():
            calls.append(1)
            release.wait(timeout=10)
            return real_load()

        monkeypatch.setattr(backend, "load", hung_load)
        yield backend, release, calls
        release.set()

    def test_reload_gives_up_after_the_load_timeout(self, hung_backend, caplog):
        _, _, calls = hung_backend
        start = time.monotonic()
        with caplog.at_level("WARNING", logger="canopus.audit"):
            assert keys.refresh_if_stale() is False
        assert time.monotonic() - start < 2
        assert any("key_refresh_timeout" in r.message for r in caplog.records)

    def test_a_hung_load_does_not_start_another(self, hung_backend):
        _, _, calls = hung_backend
        keys.refresh_if_stale()
        start = time.monotonic()
        assert keys.refresh_if_stale() is False
        assert time.monotonic() - start < 0.2
        assert calls == [1]

    def test_reloads_again_once_the_hung_load_finishes(self, hung_backend):
        _, release, _ = hung_backend
        keys.refresh_if_stale()
        release.set()
        keys._pending_load.join(timeout=5)
        assert keys.refresh_if_stale() is True

    def test_rotate_fails_closed_on_a_hung_load(self, hung_backend):
        start = time.monotonic()
        with pytest.raises(keys.KeyStateUnavailable):
            keys.rotate_key()
        assert time.monotonic() - start < 2

    def test_backend_error_during_refresh_returns_false_without_raising(
        self,
        tmp_path,
        monkeypatch,
    ):
        cipher = AES256GCMCipher()
        backend = LocalFileBackend(str(tmp_path / "keys.txt"))
        keys.init(backend, cipher)

        monkeypatch.setattr(
            backend, "load", lambda: (_ for _ in ()).throw(RuntimeError("backend unavailable"))
        )

        assert keys.refresh_if_stale() is False

    def test_respects_cooldown_between_refresh_attempts(self, tmp_path, monkeypatch):
        cipher = AES256GCMCipher()
        path = str(tmp_path / "test.db")
        backend = SQLiteBackend(path)
        keys.init(backend, cipher)
        monkeypatch.setattr(keys, "_RELOAD_MIN_INTERVAL", 60.0)

        calls = {"n": 0}
        real_load = backend.load

        def counting_load():
            calls["n"] += 1
            return real_load()

        monkeypatch.setattr(backend, "load", counting_load)

        assert keys.refresh_if_stale() is True
        assert calls["n"] == 1

        assert keys.refresh_if_stale() is False
        assert calls["n"] == 1


class TestReloadValidatesNewVersions:
    @pytest.fixture
    def store(self, tmp_path, caplog):
        backend = LocalFileBackend(str(tmp_path / "keys.txt"))
        keys.init(backend, AES256GCMCipher())
        caplog.set_level("WARNING", logger="canopus.audit")
        return backend

    @pytest.fixture(
        params=[
            pytest.param(lambda v0: KeyRecord(b"x" * 5, cipher="g"), id="wrong-key-length"),
            pytest.param(lambda v0: KeyRecord(b"x" * 32, cipher="z"), id="unknown-cipher"),
            pytest.param(lambda v0: KeyRecord(v0.key, cipher="g"), id="duplicate-key"),
        ]
    )
    def corrupted(self, request, store):
        store.save({**store.load(), 1: request.param(store.load()[0])})
        return store

    def test_reload_is_rejected_and_audited(self, corrupted, caplog):
        cached = dict(keys._keys)
        last_success = keys._last_successful_reload

        assert keys.refresh_if_stale() is False

        assert keys._keys == cached
        assert keys._last_successful_reload == last_success
        events = [r.message for r in caplog.records]
        assert any("key_refresh_invalid_versions versions=[1]" in m for m in events)
        assert not any(base64.b64encode(cached[0].key).decode() in m for m in events)

    def test_encrypt_keeps_using_the_valid_cache(self, corrupted):
        keys.refresh_if_stale()
        assert keys.get_keys().keys() == {0}

    def test_rotate_refuses_to_write(self, corrupted, monkeypatch):
        monkeypatch.setattr(corrupted, "save", lambda *a: pytest.fail("must not write"))
        with pytest.raises(keys.KeyStateUnavailable):
            keys.rotate_key()


class TestEventuallyConsistentStore:
    """AWS Secrets Manager can return the previous value for about half a second after a
    write, as measured on real AWS (R-020)."""

    @pytest.fixture
    def lagging_backend(self, tmp_path, monkeypatch):
        backend = LocalFileBackend(str(tmp_path / "keys.txt"))
        keys.init(backend, AES256GCMCipher())
        real_load = backend.load
        stale = {"reads": 0, "snapshot": real_load()}

        def lagging_load():
            if stale["reads"] > 0:
                stale["reads"] -= 1
                return stale["snapshot"]
            return real_load()

        monkeypatch.setattr(backend, "load", lagging_load)
        return backend, stale

    def test_unknown_version_reload_retries_a_stale_read(self, lagging_backend):
        backend, stale = lagging_backend
        other = LocalFileBackend(backend.path)
        other.save({**other.load(), 1: KeyRecord(AES256GCMCipher().generate_key(), cipher="g")})
        stale["reads"] = 2

        keys.refresh_for_unknown_version(1)

        assert 1 in keys.get_keys()

    def test_unknown_version_reload_gives_up_on_an_invented_version(self, lagging_backend):
        backend, _ = lagging_backend
        calls = []
        real_load = backend.load
        backend.load = lambda: calls.append(1) or real_load()

        keys.refresh_for_unknown_version(99)

        assert 99 not in keys.get_keys()
        assert len(calls) == keys._CONSISTENCY_ATTEMPTS

    def test_rotate_retries_a_read_that_lags_its_own_write(self, lagging_backend):
        _, stale = lagging_backend
        keys.rotate_key()
        stale["reads"] = 2

        assert keys.rotate_key() == 2

    def test_rotate_still_fails_closed_on_a_lost_store(self, lagging_backend, monkeypatch):
        backend, _ = lagging_backend
        monkeypatch.setattr(backend, "load", lambda: {})

        with pytest.raises(keys.KeyStateUnavailable):
            keys.rotate_key()

    @pytest.mark.parametrize("operation", ["rotate", "revoke"])
    def test_backend_error_before_a_write_is_unavailable(self, tmp_path, monkeypatch, operation):
        backend = LocalFileBackend(str(tmp_path / "keys.txt"))
        keys.init(backend, AES256GCMCipher())
        monkeypatch.setattr(
            backend, "load", lambda: (_ for _ in ()).throw(RuntimeError("marked for deletion"))
        )

        with pytest.raises(keys.KeyStateUnavailable):
            keys.rotate_key() if operation == "rotate" else keys.revoke_key(0)


class TestGetKeysStaysFresh:
    def test_picks_up_a_version_rotated_by_another_replica(self, tmp_path):
        cipher = AES256GCMCipher()
        path = str(tmp_path / "test.db")
        backend = SQLiteBackend(path)
        keys.init(backend, cipher)

        other = SQLiteBackend(path)
        other.add_key(1, KeyRecord(cipher.generate_key(), cipher=cipher.alias))

        assert 1 not in keys._keys
        assert 1 in keys.get_keys()

    def test_picks_up_a_revocation_made_by_another_replica(self, tmp_path):
        cipher = AES256GCMCipher()
        path = str(tmp_path / "test.db")
        backend = SQLiteBackend(path)
        keys.init(backend, cipher)

        assert keys.get_keys()[0].revoked is False

        other = SQLiteBackend(path)
        other.update_key(0, KeyRecord(keys.get_keys()[0].key, revoked=True, cipher=cipher.alias))
        keys._last_reload_attempt = 0.0

        assert keys._keys[0].revoked is False
        assert keys.get_keys()[0].revoked is True

    def test_does_not_hit_the_backend_within_the_cooldown(self, tmp_path, monkeypatch):
        cipher = AES256GCMCipher()
        backend = LocalFileBackend(str(tmp_path / "keys.txt"))
        keys.init(backend, cipher)
        monkeypatch.setattr(keys, "_RELOAD_MIN_INTERVAL", 60.0)

        keys.get_keys()

        monkeypatch.setattr(
            backend,
            "load",
            lambda: (_ for _ in ()).throw(
                AssertionError("must not hit the backend again within the cooldown")
            ),
        )

        keys.get_keys()


class TestIsStaleBeyondMax:
    def test_false_immediately_after_init(self, tmp_path):
        cipher = AES256GCMCipher()
        backend = LocalFileBackend(str(tmp_path / "keys.txt"))
        keys.init(backend, cipher)

        assert keys.is_stale_beyond_max() is False

    def test_false_for_a_readonly_backend(self, monkeypatch):
        from canopus.storage.env import EnvBackend

        key = Fernet.generate_key()
        monkeypatch.setenv("CANOPUS_KEYS", f"0:{base64.b64encode(key).decode()}:0:f")
        keys.init(EnvBackend(), FernetCipher())
        monkeypatch.setattr(keys, "_last_successful_reload", 0.0)

        assert keys.is_stale_beyond_max() is False

    def test_true_once_max_staleness_elapsed_since_last_success(self, tmp_path, monkeypatch):
        cipher = AES256GCMCipher()
        backend = LocalFileBackend(str(tmp_path / "keys.txt"))
        keys.init(backend, cipher)
        monkeypatch.setattr(keys, "_MAX_STALENESS", 30.0)
        monkeypatch.setattr(keys, "_last_successful_reload", keys._last_successful_reload - 31.0)

        assert keys.is_stale_beyond_max() is True

    def test_a_failing_refresh_does_not_reset_the_staleness_clock(self, tmp_path, monkeypatch):
        cipher = AES256GCMCipher()
        backend = LocalFileBackend(str(tmp_path / "keys.txt"))
        keys.init(backend, cipher)
        monkeypatch.setattr(keys, "_MAX_STALENESS", 30.0)
        monkeypatch.setattr(keys, "_RELOAD_MIN_INTERVAL", 0.0)
        monkeypatch.setattr(keys, "_last_successful_reload", keys._last_successful_reload - 31.0)
        monkeypatch.setattr(
            backend, "load", lambda: (_ for _ in ()).throw(RuntimeError("backend unavailable"))
        )

        assert keys.refresh_if_stale() is False
        assert keys.is_stale_beyond_max() is True

    def test_a_successful_refresh_resets_the_staleness_clock(self, tmp_path, monkeypatch):
        cipher = AES256GCMCipher()
        backend = LocalFileBackend(str(tmp_path / "keys.txt"))
        keys.init(backend, cipher)
        monkeypatch.setattr(keys, "_MAX_STALENESS", 30.0)
        monkeypatch.setattr(keys, "_RELOAD_MIN_INTERVAL", 0.0)
        monkeypatch.setattr(keys, "_last_successful_reload", keys._last_successful_reload - 31.0)

        assert keys.is_stale_beyond_max() is True
        assert keys.refresh_if_stale() is True
        assert keys.is_stale_beyond_max() is False


class TestValidateReloadConfig:
    def test_rejects_non_positive_reload_interval(self, monkeypatch):
        monkeypatch.setattr(keys, "_RELOAD_MIN_INTERVAL", 0.0)
        with pytest.raises(ValueError, match="CANOPUS_KEY_RELOAD_MIN_INTERVAL"):
            keys.validate_reload_config()

    def test_rejects_reload_interval_above_one_hour(self, monkeypatch):
        monkeypatch.setattr(keys, "_RELOAD_MIN_INTERVAL", 3601.0)
        with pytest.raises(ValueError, match="CANOPUS_KEY_RELOAD_MIN_INTERVAL"):
            keys.validate_reload_config()

    def test_rejects_max_staleness_not_above_reload_interval(self, monkeypatch):
        monkeypatch.setattr(keys, "_RELOAD_MIN_INTERVAL", 5.0)
        monkeypatch.setattr(keys, "_MAX_STALENESS", 5.0)
        with pytest.raises(ValueError, match="CANOPUS_KEY_MAX_STALENESS"):
            keys.validate_reload_config()

    def test_accepts_sane_defaults(self, monkeypatch):
        monkeypatch.setattr(keys, "_RELOAD_MIN_INTERVAL", 5.0)
        monkeypatch.setattr(keys, "_MAX_STALENESS", 60.0)
        keys.validate_reload_config()
