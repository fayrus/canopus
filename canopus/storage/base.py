import base64
from abc import ABC, abstractmethod
from dataclasses import dataclass, field


class KeyVersionConflict(RuntimeError):
    pass


@dataclass(frozen=True)
class KeyRecord:
    key: bytes = field(repr=False)
    cipher: str
    revoked: bool = False


def parse_key_entry(entry: str) -> tuple[int, KeyRecord]:
    try:
        version, encoded, revoked, cipher = entry.split(":")
        if revoked not in ("0", "1") or not cipher:
            raise ValueError
        return int(version), KeyRecord(base64.b64decode(encoded), cipher, revoked == "1")
    except ValueError:
        # The entry holds key material, so it must not reach the message or the traceback.
        raise ValueError(
            "Malformed key entry: expected '{version}:{base64key}:{revoked}:{cipher}'."
        ) from None


class KeyStorageBackend(ABC):
    readonly: bool = False

    @abstractmethod
    def load(self) -> dict[int, KeyRecord]: ...

    @abstractmethod
    def save(self, keys: dict[int, KeyRecord]) -> None: ...

    def add_key(self, version: int, record: KeyRecord) -> None:
        """Raises KeyVersionConflict if the version exists. NotImplementedError makes callers
        fall back to save()."""
        raise NotImplementedError

    def update_key(self, version: int, record: KeyRecord) -> None:
        """NotImplementedError makes callers fall back to save()."""
        raise NotImplementedError
