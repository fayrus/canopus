import base64
import os
import sqlite3
import stat
from collections.abc import Iterator
from contextlib import closing, contextmanager

from canopus.storage.base import KeyRecord, KeyStorageBackend, KeyVersionConflict


class SQLiteBackend(KeyStorageBackend):
    def __init__(self, path: str):
        self.path = path
        self._init_db()
        os.chmod(self.path, stat.S_IRUSR | stat.S_IWUSR)

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS canopus_keys (
                    version     INTEGER PRIMARY KEY,
                    key_data    TEXT NOT NULL,
                    revoked     INTEGER NOT NULL DEFAULT 0,
                    cipher      TEXT NOT NULL,
                    created_at  DATETIME DEFAULT CURRENT_TIMESTAMP
                )
            """)

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        """Commits or rolls back, then closes; sqlite3's own context manager never closes."""
        with closing(sqlite3.connect(self.path)) as conn, conn:
            yield conn

    def load(self) -> dict[int, KeyRecord]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT version, key_data, revoked, cipher FROM canopus_keys ORDER BY version ASC"
            ).fetchall()
        return {
            version: KeyRecord(base64.b64decode(key_data), cipher, bool(revoked))
            for version, key_data, revoked, cipher in rows
        }

    def save(self, keys: dict[int, KeyRecord]) -> None:
        with self._connect() as conn:
            conn.execute("DELETE FROM canopus_keys")
            conn.executemany(
                "INSERT INTO canopus_keys (version, key_data, revoked, cipher) VALUES (?, ?, ?, ?)",
                [
                    (
                        version,
                        base64.b64encode(record.key).decode(),
                        int(record.revoked),
                        record.cipher,
                    )
                    for version, record in keys.items()
                ],
            )

    def add_key(self, version: int, record: KeyRecord) -> None:
        try:
            with self._connect() as conn:
                conn.execute(
                    "INSERT INTO canopus_keys (version, key_data, revoked, cipher) "
                    "VALUES (?, ?, ?, ?)",
                    (
                        version,
                        base64.b64encode(record.key).decode(),
                        int(record.revoked),
                        record.cipher,
                    ),
                )
        except sqlite3.IntegrityError:
            raise KeyVersionConflict(
                f"Key version {version} already exists — concurrent rotation detected."
            ) from None

    def update_key(self, version: int, record: KeyRecord) -> None:
        with self._connect() as conn:
            conn.execute(
                "UPDATE canopus_keys SET revoked = ?, cipher = ? WHERE version = ?",
                (int(record.revoked), record.cipher, version),
            )
