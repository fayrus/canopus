from abc import ABC, abstractmethod


class CipherBackend(ABC):
    alias: str
    key_size: int

    @abstractmethod
    def generate_key(self) -> bytes: ...

    @abstractmethod
    def encrypt(self, key: bytes, data: bytes, associated_data: bytes | None = None) -> str:
        """associated_data is authenticated, not encrypted. Ciphers without a field for it
        ignore it."""

    @abstractmethod
    def decrypt(
        self,
        key: bytes,
        token: str,
        max_age: int | None = None,
        associated_data: bytes | None = None,
    ) -> bytes:
        """max_age is in seconds. Ciphers without token expiry ignore it."""
