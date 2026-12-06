"""Small, explainable heuristics. A finding is a lead, never a verdict."""
from collections import Counter
from io import BytesIO
import math
from pathlib import PurePosixPath
import re
import struct
import zipfile

from .models import Finding

DEFAULT_KEYWORDS = ("password", "passwords", "wipe", "wiper", "crack", "exfil", "confidential", "secret")


def keyword_matches(text, keywords):
    return sorted({word for word in keywords if re.search(r"(?<![^\W_])" + re.escape(word) + r"(?![^\W_])", text, re.I)})


def entropy(data):
    if not data:
        return 0.0
    counts = Counter(data)
    size = len(data)
    return -sum((count / size) * math.log2(count / size) for count in counts.values())


def identify(data):
    if data.startswith(b"MZ") and len(data) >= 64:
        offset = int.from_bytes(data[60:64], "little")
        if offset <= len(data) - 4 and data[offset:offset + 4] == b"PE\0\0":
            return "pe", {"exe", "dll", "pyd", "sys", "scr", "ocx", "cpl", "com"}
    signatures = [
        (b"%PDF-", "pdf", {"pdf"}),
        (b"\x89PNG\r\n\x1a\n", "png", {"png"}),
        (b"\xff\xd8\xff", "jpeg", {"jpg", "jpeg", "jpe"}),
        (b"GIF8", "gif", {"gif"}),
        (b"7z\xbc\xaf\x27\x1c", "7z", {"7z"}),
        (b"Rar!\x1a\x07", "rar", {"rar"}),
        (b"\x1f\x8b", "gzip", {"gz", "tgz"}),
        (b"SQLite format 3\0", "sqlite", {"db", "sqlite", "sqlite3"}),
        (b"\x7fELF", "elf", {"elf", "so", "bin"}),
        (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "ole", {"doc", "xls", "ppt", "msg", "msi"}),
    ]
    for magic, kind, extensions in signatures:
        if data.startswith(magic):
            return kind, extensions
    if data.startswith((b"PK\x03\x04", b"PK\x05\x06")):
        try:
            with zipfile.ZipFile(BytesIO(data)) as archive:
                names = set(archive.namelist())
                if "[Content_Types].xml" in names:
                    for prefix, kind, exts in (
                        ("word/", "word", {"docx", "docm", "dotx", "dotm"}),
                        ("xl/", "excel", {"xlsx", "xlsm", "xltx", "xltm"}),
                        ("ppt/", "powerpoint", {"pptx", "pptm", "potx", "ppsx"}),
                    ):
                        if any(name.startswith(prefix) for name in names):
                            return kind, exts
        except (zipfile.BadZipFile, ValueError):
            pass
        return "zip", {"zip", "jar", "apk", "epub", "odt", "ods", "odp", "vsix"}
    return "unknown", set()


def image_end(data, kind):
    """Parse format structure; do not mistake a marker inside metadata for EOF."""
    if kind == "png":
        pos = 8
        while pos + 12 <= len(data):
            length = int.from_bytes(data[pos:pos + 4], "big")
            end = pos + 12 + length
            if end > len(data):
                return None
            if data[pos + 4:pos + 8] == b"IEND":
                return end if length == 0 else None
            pos = end
    elif kind == "jpeg":
        pos = 2
        while pos < len(data):
            if data[pos] != 0xFF:
                return None
            while pos < len(data) and data[pos] == 0xFF:
                pos += 1
            if pos >= len(data):
                return None
            marker = data[pos]
            pos += 1
            if marker == 0xD9:
                return pos
            if marker in (0xD8, 0x01) or 0xD0 <= marker <= 0xD7:
                continue
            if pos + 2 > len(data):
                return None
            length = int.from_bytes(data[pos:pos + 2], "big")
            if length < 2 or pos + length > len(data):
                return None
            pos += length
            if marker == 0xDA:
                while pos < len(data) - 1:
                    if data[pos] == 0xFF:
                        if data[pos + 1] == 0 or 0xD0 <= data[pos + 1] <= 0xD7:
                            pos += 2
                            continue
                        break
                    pos += 1
    return None


def metadata_findings(entry, keywords):
    findings = []
    if entry.deleted:
        findings.append(Finding(entry.id, "deleted_file", 20, "Filesystem metadata marks this entry as deleted; recovery may be partial or overwritten."))
    matches = keyword_matches(entry.path, keywords)
    if matches:
        findings.append(Finding(entry.id, "filename_keyword", 20, "Filename/path contains configured keywords.", {"keywords": matches}))
    if ":" in PurePosixPath(entry.path).name and not entry.path.endswith(":Zone.Identifier"):
        findings.append(Finding(entry.id, "alternate_stream", 25, "Named NTFS data stream; review its purpose. Alternate streams also have legitimate uses."))
    return findings


def content_findings(entry, data, entropy_threshold=7.8):
    findings = []
    kind, extensions = identify(data)
    entry.detected_type = kind
    # Deterministic first-MiB sample; the report records the sample size.
    sample = data[:1024 * 1024]
    entry.entropy = round(entropy(sample), 5)
    extension = PurePosixPath(entry.path).suffix.lower().lstrip(".")
    if extensions and extension and extension not in extensions:
        findings.append(Finding(entry.id, "extension_mismatch", 80,
                                "Recognized content signature does not match the filename extension.",
                                {"extension": extension, "content_type": kind}))
    compressed = kind in {"zip", "word", "excel", "powerpoint", "7z", "rar", "gzip", "png", "jpeg", "gif"}
    if len(sample) >= 4096 and entry.entropy >= entropy_threshold:
        findings.append(Finding(entry.id, "high_entropy", 10 if compressed else 35,
                                "High byte entropy can indicate compression, packing, or encryption; it does not prove concealment.",
                                {"bits_per_byte": entry.entropy, "sample_bytes": len(sample), "known_compressed_format": compressed}))
    end = image_end(data, kind)
    if end is not None and end < len(data):
        findings.append(Finding(entry.id, "appended_image_data", 65,
                                "Bytes follow the parsed image end marker; review for appended content. This does not detect all steganography.",
                                {"image_end_offset": end, "trailing_bytes": len(data) - end}))
    # Very generous raw-pixel bound avoids labelling normal compressed photos.
    dimensions = None
    if kind == "png" and len(data) >= 33:
        width, height = struct.unpack(">II", data[16:24])
        dimensions = (width, height)
    elif kind == "jpeg":
        from PIL import Image
        try:
            with Image.open(BytesIO(data)) as image:
                dimensions = image.size
        except (OSError, ValueError, Image.DecompressionBombError):
            pass
    if dimensions:
        width, height = dimensions
        limit = width * height * 8 + 1024 * 1024
        if width and height and len(data) > limit:
            findings.append(Finding(entry.id, "oversized_image", 25,
                                    "Image is unusually large relative to its pixel dimensions; metadata or appended data may explain it.",
                                    {"width": width, "height": height, "size": len(data), "threshold_bytes": limit}))
    return findings
