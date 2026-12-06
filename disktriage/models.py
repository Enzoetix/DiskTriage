from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
import hashlib


class AnalysisCancelled(Exception):
    """A user requested cancellation; the engine still finalizes integrity."""


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def timestamp(value):
    try:
        value = float(value)
        return datetime.fromtimestamp(value, timezone.utc).isoformat() if value > 0 else None
    except (ValueError, TypeError, OverflowError, OSError):
        return None


def sha256_file(path, check=None):
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for block in iter(lambda: stream.read(4 * 1024 * 1024), b""):
            if check:
                check()
            digest.update(block)
    return digest.hexdigest()


@dataclass
class Partition:
    offset: int
    description: str
    filesystem: str = ""
    sectors: int = 0


@dataclass
class FileEntry:
    id: str
    partition: int
    inode: str
    path: str
    size: int
    deleted: bool = False
    reallocated: bool = False
    mode: str = ""
    accessed: str | None = None
    modified: str | None = None
    changed: str | None = None
    created: str | None = None
    sha256: str | None = None
    entropy: float | None = None
    detected_type: str | None = None
    content_status: str = "not_scanned"
    recovered_path: str | None = None
    recovery_status: str | None = None
    bytes_read: int = 0
    score: int = 0
    ml_features: dict | None = None
    ml_probability: float | None = None
    artifact_status: str | None = None

    @property
    def is_file(self):
        # The first bodyfile type may be '-' for deleted names; the second
        # describes the metadata object. NTFS also lists $FILE_NAME attributes,
        # which must not be mistaken for a file's $DATA stream.
        metadata_type = self.mode.split("/", 1)[-1][:1]
        attributes = self.inode.split("-")
        if len(attributes) > 1 and attributes[1] != "128":
            return False
        system_names = {"$MFT", "$MFTMirr", "$LogFile", "$Volume", "$AttrDef", "$Bitmap",
                        "$Boot", "$BadClus", "$Secure", "$UpCase", "$Extend"}
        first = self.path.lstrip("/").split("/", 1)[0].split(":", 1)[0]
        if first in system_names:
            return False
        if first == "$OrphanFiles" and int(attributes[0]) < 24:
            return False  # Reserved NTFS MFT slots are not user evidence.
        return metadata_type == "r"


@dataclass
class Finding:
    file_id: str
    rule: str
    score: int
    explanation: str
    evidence: dict = field(default_factory=dict)


@dataclass
class Event:
    time: str | None
    kind: str
    source_id: str
    detail: str
    data: dict = field(default_factory=dict)


def serialize(value):
    return asdict(value)
