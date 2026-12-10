import base64
import os
import stat
import tempfile

from canopus.storage.base import KeyRecord, KeyStorageBackend, parse_key_entry


class LocalFileBackend(KeyStorageBackend):
    def __init__(self, path: str):
        self.path = path

    def load(self) -> dict[int, KeyRecord]:
        if not os.path.exists(self.path):
            return {}
        with open(self.path, encoding="utf-8") as f:
            return dict(parse_key_entry(line.strip()) for line in f if line.strip())

    def save(self, keys: dict[int, KeyRecord]) -> None:
        dir_ = os.path.dirname(os.path.abspath(self.path)) or "."
        with tempfile.NamedTemporaryFile("wb", dir=dir_, delete=False) as tmp:
            for version, record in keys.items():
                flag = b"1" if record.revoked else b"0"
                tmp.write(
                    f"{version}:".encode()
                    + base64.b64encode(record.key)
                    + b":"
                    + flag
                    + b":"
                    + record.cipher.encode()
                    + b"\n"
                )
            tmp_path = tmp.name
        os.chmod(tmp_path, stat.S_IRUSR | stat.S_IWUSR)
        os.replace(tmp_path, self.path)
