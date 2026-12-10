import base64
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from canopus.cipher.base import CipherBackend


class AES256GCMCipher(CipherBackend):
    alias = "g"
    key_size = 32

    def generate_key(self) -> bytes:
        return os.urandom(32)

    def encrypt(self, key: bytes, data: bytes, associated_data: bytes | None = None) -> str:
        nonce = os.urandom(12)
        ciphertext = AESGCM(key).encrypt(nonce, data, associated_data)
        return base64.urlsafe_b64encode(nonce + ciphertext).decode()

    def decrypt(
        self,
        key: bytes,
        token: str,
        max_age: int | None = None,
        associated_data: bytes | None = None,
    ) -> bytes:
        try:
            raw = base64.urlsafe_b64decode(token)
            nonce, ciphertext = raw[:12], raw[12:]
            return AESGCM(key).decrypt(nonce, ciphertext, associated_data)
        except Exception:
            raise ValueError("Decryption failed")
