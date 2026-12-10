import os

from canopus.storage.base import KeyRecord, KeyStorageBackend, parse_key_entry

_ENV_VAR = "CANOPUS_KEYS"


class EnvBackend(KeyStorageBackend):
    readonly = True

    def load(self) -> dict[int, KeyRecord]:
        raw = os.getenv(_ENV_VAR, "").strip()
        if not raw:
            raise ValueError(
                f"'{_ENV_VAR}' environment variable is not set or empty. "
                "Provide at least one '{version}:{base64key}:{revoked}:{cipher}' entry."
            )
        entries = (item.strip() for item in raw.split(","))
        return dict(parse_key_entry(entry) for entry in entries if entry)

    def save(self, keys: dict[int, KeyRecord]) -> None:
        raise NotImplementedError("EnvBackend is read-only. Key rotation is not supported.")
