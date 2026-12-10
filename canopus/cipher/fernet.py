from cryptography.fernet import Fernet, InvalidToken

from canopus.cipher.base import CipherBackend


class FernetCipher(CipherBackend):
    alias = "f"
    key_size = 44

    def generate_key(self) -> bytes:
        return Fernet.generate_key()

    def encrypt(self, key: bytes, data: bytes, associated_data: bytes | None = None) -> str:
        return Fernet(key).encrypt(data).decode()

    def decrypt(
        self,
        key: bytes,
        token: str,
        max_age: int | None = None,
        associated_data: bytes | None = None,
    ) -> bytes:
        try:
            return Fernet(key).decrypt(token.encode(), ttl=max_age)
        except InvalidToken:
            raise ValueError("Decryption failed")
