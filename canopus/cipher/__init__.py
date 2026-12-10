from functools import cache

from canopus.cipher.aes256cbc import AES256CBCCipher
from canopus.cipher.aes256gcm import AES256GCMCipher
from canopus.cipher.base import CipherBackend
from canopus.cipher.fernet import FernetCipher

CIPHER_CLASSES: dict[str, type[CipherBackend]] = {
    "f": FernetCipher,
    "g": AES256GCMCipher,
    "c": AES256CBCCipher,
}


def get_cipher_class(alias: str) -> type[CipherBackend]:
    if alias not in CIPHER_CLASSES:
        raise ValueError(f"Unknown cipher '{alias}'. Valid options: {', '.join(CIPHER_CLASSES)}")
    return CIPHER_CLASSES[alias]


@cache
def get_cipher_instance(alias: str) -> CipherBackend:
    return get_cipher_class(alias)()
