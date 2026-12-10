import base64
import json
import random
import time
import uuid

import boto3
from botocore.config import Config as BotoConfig

from canopus.storage.base import KeyRecord, KeyStorageBackend, KeyVersionConflict

_CLIENT_CONFIG = BotoConfig(
    connect_timeout=2,
    read_timeout=5,
    retries={"total_max_attempts": 2, "mode": "standard"},
)
_PENDING_STAGE_PREFIX = "CANOPUS_PENDING"
_UPDATE_MAX_RETRIES = 5
_UPDATE_RETRY_BASE_DELAY = 0.05
# PutSecretValue has no conditional write, so writers stage a pending version and then move
# AWSCURRENT away from the version they read. These codes mean another writer moved it first.
_CAS_CONFLICT_ERROR_CODES = frozenset({"InvalidParameterException", "InvalidRequestException"})


class AWSSecretsBackend(KeyStorageBackend):
    def __init__(self, secret_name: str, region: str, endpoint_url: str | None = None):
        self.secret_name = secret_name
        self.region = region
        self._client = boto3.client(
            "secretsmanager", region_name=region, endpoint_url=endpoint_url, config=_CLIENT_CONFIG
        )

    @staticmethod
    def _parse(raw_secret_string: str, secret_name: str) -> dict[int, KeyRecord]:
        try:
            raw = json.loads(raw_secret_string)
            keys: dict[int, KeyRecord] = {}
            for version, value in raw.items():
                revoked, cipher = value["revoked"], value["cipher"]
                if not isinstance(revoked, bool) or not isinstance(cipher, str):
                    raise TypeError
                keys[int(version)] = KeyRecord(base64.b64decode(value["key"]), cipher, revoked)
            return keys
        except json.JSONDecodeError, AttributeError, ValueError, TypeError, KeyError:
            raise RuntimeError(
                f"Secret '{secret_name}' exists but does not contain valid Canopus "
                'key data (expected a JSON object of {"version": {"key": "base64key", '
                '"revoked": false, "cipher": "g"}}). This '
                "commonly happens with a Terraform/Terragrunt placeholder (e.g. "
                '"CHANGE-ME") that hasn\'t been replaced yet. Delete the secret and start '
                "with CANOPUS_ALLOW_KEY_BOOTSTRAP=true to let Canopus create it, or verify "
                "CANOPUS_AWS_SECRET_NAME."
            ) from None

    @staticmethod
    def _serialize(keys: dict[int, KeyRecord]) -> str:
        return json.dumps(
            {
                str(version): {
                    "key": base64.b64encode(record.key).decode(),
                    "revoked": record.revoked,
                    "cipher": record.cipher,
                }
                for version, record in keys.items()
            }
        )

    def _get_current(self) -> tuple[dict[int, KeyRecord], str | None]:
        try:
            response = self._client.get_secret_value(
                SecretId=self.secret_name, VersionStage="AWSCURRENT"
            )
        except self._client.exceptions.ResourceNotFoundException:
            return {}, None
        return self._parse(response["SecretString"], self.secret_name), response["VersionId"]

    def _discard_pending(self, stage: str, version_id: str) -> None:
        try:
            self._client.update_secret_version_stage(
                SecretId=self.secret_name,
                VersionStage=stage,
                RemoveFromVersionId=version_id,
            )
        except Exception:
            pass

    def _is_cas_conflict(self, exc: Exception) -> bool:
        code = getattr(exc, "response", {}).get("Error", {}).get("Code")
        return code in _CAS_CONFLICT_ERROR_CODES

    def _compare_and_swap(self, merged: str, base_version_id: str) -> bool:
        pending_stage = f"{_PENDING_STAGE_PREFIX}-{uuid.uuid4().hex}"
        pending_id = self._client.put_secret_value(
            SecretId=self.secret_name,
            SecretString=merged,
            VersionStages=[pending_stage],
        )["VersionId"]
        try:
            self._client.update_secret_version_stage(
                SecretId=self.secret_name,
                VersionStage="AWSCURRENT",
                MoveToVersionId=pending_id,
                RemoveFromVersionId=base_version_id,
            )
        except Exception as exc:
            if not self._is_cas_conflict(exc):
                raise
            return False
        finally:
            self._discard_pending(pending_stage, pending_id)
        return True

    def _bootstrap(self, merged: str) -> None:
        try:
            self._client.create_secret(Name=self.secret_name, SecretString=merged)
        except self._client.exceptions.ResourceExistsException:
            raise KeyVersionConflict(
                f"Secret '{self.secret_name}' was created concurrently — retry required."
            ) from None

    def load(self) -> dict[int, KeyRecord]:
        return self._get_current()[0]

    def save(self, keys: dict[int, KeyRecord]) -> None:
        value = self._serialize(keys)
        try:
            self._client.put_secret_value(SecretId=self.secret_name, SecretString=value)
        except self._client.exceptions.ResourceNotFoundException:
            try:
                self._client.create_secret(Name=self.secret_name, SecretString=value)
            except self._client.exceptions.ResourceExistsException:
                self._client.put_secret_value(SecretId=self.secret_name, SecretString=value)

    def add_key(self, version: int, record: KeyRecord) -> None:
        current, base_version_id = self._get_current()
        if version in current:
            raise KeyVersionConflict(
                f"Key version {version} already exists — concurrent rotation detected."
            )

        merged = self._serialize({**current, version: record})

        if base_version_id is None:
            self._bootstrap(merged)
            return

        if not self._compare_and_swap(merged, base_version_id):
            raise KeyVersionConflict(
                f"Key version {version} lost to a concurrent rotation — retry required."
            )

    def update_key(self, version: int, record: KeyRecord) -> None:
        for attempt in range(_UPDATE_MAX_RETRIES):
            if attempt > 0:
                delay = _UPDATE_RETRY_BASE_DELAY * (2 ** (attempt - 1))
                time.sleep(delay + random.uniform(0, _UPDATE_RETRY_BASE_DELAY))

            current, base_version_id = self._get_current()
            merged = self._serialize({**current, version: record})

            if base_version_id is None:
                self._bootstrap(merged)
                return

            if self._compare_and_swap(merged, base_version_id):
                return

        raise RuntimeError(
            f"Failed to update key version {version} after repeated concurrent write conflicts."
        )
