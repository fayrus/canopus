import base64

import pytest

from canopus.cipher import get_cipher_class, get_cipher_instance
from canopus.cipher.aes256cbc import AES256CBCCipher
from canopus.cipher.aes256gcm import AES256GCMCipher
from canopus.cipher.fernet import FernetCipher


@pytest.mark.parametrize("cipher_class", [FernetCipher, AES256GCMCipher, AES256CBCCipher])
class TestCipherRoundtrip:
    def test_encrypt_decrypt_string(self, cipher_class):
        cipher = cipher_class()
        key = cipher.generate_key()
        data = b"hello canopus"
        assert cipher.decrypt(key, cipher.encrypt(key, data)) == data

    def test_encrypt_decrypt_json(self, cipher_class):
        cipher = cipher_class()
        key = cipher.generate_key()
        data = b'{"user": "waldo", "role": "admin"}'
        assert cipher.decrypt(key, cipher.encrypt(key, data)) == data

    def test_encrypt_produces_different_tokens(self, cipher_class):
        cipher = cipher_class()
        key = cipher.generate_key()
        data = b"same plaintext"
        assert cipher.encrypt(key, data) != cipher.encrypt(key, data)

    def test_decrypt_with_wrong_key_raises(self, cipher_class):
        cipher = cipher_class()
        key1 = cipher.generate_key()
        key2 = cipher.generate_key()
        token = cipher.encrypt(key1, b"secret")
        with pytest.raises((ValueError, Exception)):
            cipher.decrypt(key2, token)

    def test_generate_key_returns_bytes(self, cipher_class):
        cipher = cipher_class()
        key = cipher.generate_key()
        assert isinstance(key, bytes)
        assert len(key) > 0


@pytest.mark.parametrize("cipher_class", [AES256GCMCipher, AES256CBCCipher])
class TestAssociatedData:
    def test_matching_associated_data_roundtrips(self, cipher_class):
        cipher = cipher_class()
        key = cipher.generate_key()
        token = cipher.encrypt(key, b"secret", associated_data=b"v0:g")
        assert cipher.decrypt(key, token, associated_data=b"v0:g") == b"secret"

    def test_mismatched_associated_data_is_rejected(self, cipher_class):
        cipher = cipher_class()
        key = cipher.generate_key()
        token = cipher.encrypt(key, b"secret", associated_data=b"v0:g")
        with pytest.raises(ValueError):
            cipher.decrypt(key, token, associated_data=b"v1:g")

    def test_decrypting_bound_token_without_associated_data_is_rejected(self, cipher_class):
        cipher = cipher_class()
        key = cipher.generate_key()
        token = cipher.encrypt(key, b"secret", associated_data=b"v0:g")
        with pytest.raises(ValueError):
            cipher.decrypt(key, token)

    def test_none_and_empty_bytes_are_equivalent(self, cipher_class):
        cipher = cipher_class()
        key = cipher.generate_key()
        token = cipher.encrypt(key, b"secret", associated_data=None)
        assert cipher.decrypt(key, token, associated_data=b"") == b"secret"

    def test_no_associated_data_still_roundtrips(self, cipher_class):
        cipher = cipher_class()
        key = cipher.generate_key()
        token = cipher.encrypt(key, b"secret")
        assert cipher.decrypt(key, token) == b"secret"


def test_fernet_accepts_but_ignores_associated_data():
    cipher = FernetCipher()
    key = cipher.generate_key()
    token = cipher.encrypt(key, b"secret", associated_data=b"v0:f")
    assert cipher.decrypt(key, token, associated_data=b"whatever") == b"secret"
    assert cipher.decrypt(key, token) == b"secret"


class TestCipherAliases:
    def test_aliases_are_unique(self):
        aliases = {FernetCipher().alias, AES256GCMCipher().alias, AES256CBCCipher().alias}
        assert len(aliases) == 3

    def test_aliases_are_single_char(self):
        for cipher_class in [FernetCipher, AES256GCMCipher, AES256CBCCipher]:
            assert len(cipher_class().alias) == 1


class TestAES256CBCMinLength:
    def test_decrypt_rejects_token_shorter_than_iv_plus_mac(self):
        cipher = AES256CBCCipher()
        key = cipher.generate_key()
        short_token = base64.urlsafe_b64encode(b"\x00" * 32).decode()
        with pytest.raises(ValueError):
            cipher.decrypt(key, short_token)

    def test_decrypt_accepts_minimum_valid_length(self):
        cipher = AES256CBCCipher()
        key = cipher.generate_key()
        token = cipher.encrypt(key, b"")
        assert cipher.decrypt(key, token) == b""

    def test_decrypt_wraps_unexpected_internal_errors(self):
        cipher = AES256CBCCipher()
        token = cipher.encrypt(cipher.generate_key(), b"secret")
        with pytest.raises(ValueError, match="Decryption failed"):
            cipher.decrypt(None, token)


class TestKeySizes:
    def test_fernet_key_size(self):
        key = FernetCipher().generate_key()
        assert len(key) == 44

    def test_aes256gcm_key_size(self):
        key = AES256GCMCipher().generate_key()
        assert len(key) == 32

    def test_aes256cbc_key_size(self):
        key = AES256CBCCipher().generate_key()
        assert len(key) == 64


class TestCipherRegistry:
    def test_get_cipher_class_resolves_each_alias(self):
        assert get_cipher_class("f") is FernetCipher
        assert get_cipher_class("g") is AES256GCMCipher
        assert get_cipher_class("c") is AES256CBCCipher

    def test_get_cipher_class_raises_on_unknown_alias(self):
        with pytest.raises(ValueError, match="Unknown cipher"):
            get_cipher_class("z")

    def test_get_cipher_instance_resolves_correct_type(self):
        assert isinstance(get_cipher_instance("f"), FernetCipher)
        assert isinstance(get_cipher_instance("g"), AES256GCMCipher)
        assert isinstance(get_cipher_instance("c"), AES256CBCCipher)

    def test_get_cipher_instance_reuses_the_same_object(self):
        assert get_cipher_instance("g") is get_cipher_instance("g")

    def test_get_cipher_instance_raises_on_unknown_alias(self):
        with pytest.raises(ValueError, match="Unknown cipher"):
            get_cipher_instance("z")
