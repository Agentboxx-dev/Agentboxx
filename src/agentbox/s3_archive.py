"""Optional S3 Object Lock adapter. The host supplies a configured S3 client."""
import base64
import hashlib
from contextlib import closing
from datetime import datetime, timezone
from uuid import UUID

from .archive import MAX_ARCHIVE_BYTES, ArchiveError, _name


def _version(value: str | None) -> str:
    if not isinstance(value, str) or not value or value == "null":
        raise ArchiveError("A pinned S3 version is required")
    return value


class S3ObjectLockStore:
    """Use bucket-default compliance retention. Without a minimum date, read only."""

    def __init__(self, client, bucket: str, *, retain_until: datetime | None = None):
        self.client = client
        self.bucket = bucket
        self.retain_until = retain_until

    def put_if_absent(self, object_id: UUID, data: bytes) -> str:
        if self.retain_until is None or self.retain_until <= datetime.now(timezone.utc):
            raise ArchiveError("Supply a future retention minimum")
        target = {"Bucket": self.bucket, "Key": "evidence/" + _name(object_id)}
        try:
            result = self.client.put_object(
                **target, Body=data, IfNoneMatch="*",
                ChecksumSHA256=base64.b64encode(hashlib.sha256(data).digest()).decode("ascii"),
            )
        except Exception as exc:
            # A lost acknowledgement can leave a complete object. A conflict
            # still requires retention checks and an exact versioned read-back.
            if getattr(exc, "response", {}).get("ResponseMetadata", {}).get("HTTPStatusCode") != 412:
                raise
        else:
            target["VersionId"] = _version(result.get("VersionId"))

        head = self.client.head_object(**target)
        version = _version(head.get("VersionId"))
        if (version != target.get("VersionId", version)
                or head.get("ObjectLockMode") != "COMPLIANCE"
                or head.get("ObjectLockRetainUntilDate") is None
                or head["ObjectLockRetainUntilDate"] < self.retain_until):
            raise ArchiveError("Required version retention was not confirmed")
        return version

    def read(self, object_id: UUID, version: str | None) -> bytes:
        response = self.client.get_object(
            Bucket=self.bucket, Key="evidence/" + _name(object_id), VersionId=_version(version),
        )
        with closing(response["Body"]) as stream:
            size = response["ContentLength"]
            if response.get("VersionId") != version or not 0 < size <= MAX_ARCHIVE_BYTES:
                raise ArchiveError("Unexpected S3 object")
            data = stream.read(size + 1)
            if len(data) != size:
                raise ArchiveError("Incomplete S3 object")
            return data
