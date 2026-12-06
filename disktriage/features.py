"""Versioned, bounded byte features. No rule results or labels are inputs."""
from pathlib import PurePosixPath
import math
import statistics

from .rules import entropy, image_end

SCHEMA = "content-v3"
BASE_FEATURES = ["log_size", "entropy", "header_entropy", "window_entropy_std",
            "zero_fraction", "printable_fraction", "byte_diversity", "deleted",
            "type_executable", "type_image", "type_archive", "type_document", "type_database",
            "extension_executable", "extension_image", "extension_archive", "extension_document"]
FEATURES = BASE_FEATURES + ["tail_entropy", "tail_printable_fraction", "log_trailing_image_bytes"]


def extract_features(entry, data):
    sample = data[:65536]
    size = len(sample) or 1
    windows = [entropy(sample[i:i + 4096]) for i in range(0, len(sample), 4096)]
    kind = entry.detected_type
    extension = PurePosixPath(entry.path).suffix.lower().lstrip(".")
    values = [math.log1p(len(data)), entropy(sample), entropy(sample[:256]),
              statistics.pstdev(windows) if windows else 0,
              sample.count(0) / size, sum(32 <= b <= 126 or b in (9, 10, 13) for b in sample) / size,
              len(set(sample)) / 256, int(entry.deleted),
              int(kind in {"pe", "elf"}), int(kind in {"png", "jpeg", "gif"}),
              int(kind in {"zip", "7z", "rar", "gzip"}),
              int(kind in {"pdf", "word", "excel", "powerpoint", "ole"}), int(kind == "sqlite"),
              int(extension in {"exe", "dll", "sys", "elf", "so"}),
              int(extension in {"png", "jpg", "jpeg", "gif"}),
              int(extension in {"zip", "7z", "rar", "gz"}),
              int(extension in {"pdf", "docx", "xlsx", "pptx", "doc", "xls", "ppt", "txt", "csv", "md"})]
    tail = data[-65536:]
    end = image_end(data, kind)
    values += [entropy(tail), sum(32 <= b <= 126 or b in (9, 10, 13) for b in tail) / (len(tail) or 1),
               math.log1p(len(data) - end) if end is not None else 0]
    return {"schema": SCHEMA, "revision": 1, "values": [round(v, 8) for v in values], "sample_bytes": len(sample), "tail_sample_bytes": len(tail)}


def vector(entry, schema=SCHEMA):
    record = entry if isinstance(entry, dict) else vars(entry)
    values = record.get("ml_features")
    if not isinstance(values, dict) or values.get("schema") not in ("content-v2", SCHEMA):
        raise ValueError("Case lacks versioned content features; re-analyze its image with this version")
    if schema == SCHEMA and values["schema"] != SCHEMA:
        raise ValueError("Case lacks content-v3 features; re-analyze its image with this version")
    if values["schema"] == SCHEMA and values.get("revision") != 1:
        raise ValueError("Unsupported content-v3 revision; re-analyze the image")
    result = values.get("values")
    expected = len(BASE_FEATURES) if values["schema"] == "content-v2" else len(FEATURES)
    if not isinstance(result, list) or len(result) != expected:
        raise ValueError("Invalid content feature dimensions")
    if schema == "content-v2":
        result = result[:len(BASE_FEATURES)]
    elif schema != SCHEMA:
        raise ValueError("Unsupported feature schema")
    if any(type(v) not in (int, float) or not math.isfinite(v) for v in result):
        raise ValueError("Content features must be finite numbers")
    if not 0 <= result[0] <= 64 or any(not 0 <= result[i] <= 8 for i in (1, 2, 3)):
        raise ValueError("Content feature values outside their bounds")
    if any(not 0 <= v <= 1 for v in result[4:17]):
        raise ValueError("Content feature ratios must lie between zero and one")
    if schema == SCHEMA and (not 0 <= result[17] <= 8 or not 0 <= result[18] <= 1 or not 0 <= result[19] <= 64):
        raise ValueError("Invalid tail/structure feature values")
    return result
