import base64

from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    Integer,
    MetaData,
    Table,
    Text,
    create_engine,
    delete,
    func,
    insert,
    make_url,
    select,
    update,
)
from sqlalchemy.exc import IntegrityError

from canopus.storage.base import KeyRecord, KeyStorageBackend, KeyVersionConflict

_CONNECT_ARGS = {
    "postgresql": {
        "connect_timeout": 5,
        "options": "-c statement_timeout=5000",
        "tcp_user_timeout": 5000,
        "keepalives": 1,
        "keepalives_idle": 5,
        "keepalives_interval": 2,
        "keepalives_count": 2,
    },
    "mysql": {"connect_timeout": 5, "read_timeout": 5, "write_timeout": 5},
}


class DatabaseBackend(KeyStorageBackend):
    def __init__(self, url: str):
        try:
            connect_args = _CONNECT_ARGS.get(make_url(url).get_backend_name(), {})
            self._engine = create_engine(url, connect_args=connect_args, pool_pre_ping=True)
            self._meta = MetaData()
            self._table = Table(
                "canopus_keys",
                self._meta,
                Column("version", Integer, primary_key=True, autoincrement=False),
                Column("key_data", Text, nullable=False),
                Column("revoked", Boolean, nullable=False, server_default="0"),
                Column("cipher", Text, nullable=False),
                Column("created_at", DateTime, server_default=func.now()),
            )
            self._meta.create_all(self._engine)
        except Exception:
            raise RuntimeError(
                "Failed to connect to database (check CANOPUS_DATABASE_URL)"
            ) from None

    def load(self) -> dict[int, KeyRecord]:
        with self._engine.connect() as conn:
            rows = conn.execute(
                select(
                    self._table.c.version,
                    self._table.c.key_data,
                    self._table.c.revoked,
                    self._table.c.cipher,
                ).order_by(self._table.c.version)
            ).fetchall()
        return {
            version: KeyRecord(base64.b64decode(key_data), cipher, bool(revoked))
            for version, key_data, revoked, cipher in rows
        }

    def save(self, keys: dict[int, KeyRecord]) -> None:
        with self._engine.begin() as conn:
            conn.execute(delete(self._table))
            if keys:
                conn.execute(
                    insert(self._table),
                    [
                        {
                            "version": version,
                            "key_data": base64.b64encode(record.key).decode(),
                            "revoked": record.revoked,
                            "cipher": record.cipher,
                        }
                        for version, record in keys.items()
                    ],
                )

    def add_key(self, version: int, record: KeyRecord) -> None:
        try:
            with self._engine.begin() as conn:
                conn.execute(
                    insert(self._table),
                    {
                        "version": version,
                        "key_data": base64.b64encode(record.key).decode(),
                        "revoked": record.revoked,
                        "cipher": record.cipher,
                    },
                )
        except IntegrityError:
            raise KeyVersionConflict(
                f"Key version {version} already exists — concurrent rotation detected."
            ) from None

    def update_key(self, version: int, record: KeyRecord) -> None:
        with self._engine.begin() as conn:
            conn.execute(
                update(self._table)
                .where(self._table.c.version == version)
                .values(revoked=record.revoked, cipher=record.cipher)
            )
