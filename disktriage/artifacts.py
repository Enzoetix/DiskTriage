"""Browser SQLite and Windows Shell Link parsers; extracted content is never executed."""
from datetime import datetime, timedelta, timezone
from pathlib import PurePosixPath
import sqlite3
import struct
import time
from urllib.parse import quote

from .models import Event, timestamp


def artifact_kind(path):
    name = PurePosixPath(path).name.lower()
    if name == "history":
        return "chrome"
    if name == "places.sqlite":
        return "firefox"
    if name.endswith(".lnk"):
        return "shortcut"
    if name in {"history-wal", "history-shm", "places.sqlite-wal", "places.sqlite-shm"}:
        return "sidecar"
    return None


def windows_time(value):
    try:
        return (datetime(1601, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=value)).isoformat() if value > 0 else None
    except (OverflowError, TypeError):
        return None


def browser_history(path, kind, source_id, limit=10000, timeout=10):
    # Query a disposable extracted copy in read-only mode; WAL siblings are retained.
    uri = "file:" + quote(path.resolve().as_posix(), safe="/:") + "?mode=ro"
    connection = sqlite3.connect(uri, uri=True, timeout=1)
    deadline = time.monotonic() + timeout
    connection.set_progress_handler(lambda: int(time.monotonic() > deadline), 1000)
    events = []
    try:
        connection.execute("PRAGMA trusted_schema=OFF")
        connection.execute("PRAGMA query_only=ON")
        if kind == "chrome":
            query = "SELECT v.visit_time, u.url, u.title FROM visits v JOIN urls u ON u.id=v.url ORDER BY v.visit_time LIMIT ?"
        else:
            query = "SELECT v.visit_date, p.url, p.title FROM moz_historyvisits v JOIN moz_places p ON p.id=v.place_id ORDER BY v.visit_date LIMIT ?"
        rows = connection.execute(query, (limit + 1,)).fetchall()
        truncated = len(rows) > limit
        for value, url, title in rows[:limit]:
            instant = windows_time(value) if kind == "chrome" else timestamp(value / 1_000_000 if value else 0)
            events.append(Event(instant, "browser_visit", source_id, str(url or "")[:8192],
                                {"browser": kind, "title": str(title or "")[:2048]}))
        return events, truncated
    finally:
        connection.close()


def shortcut(data, source_id):
    """Read LinkInfo and StringData from MS-SHLLINK, with strict bounds checks."""
    if len(data) < 76 or data[:4] != b"L\0\0\0" or data[4:20] != bytes.fromhex("0114020000000000c000000000000046"):
        raise ValueError("Not a valid Shell Link header")

    def u32(pos):
        if pos < 0 or pos + 4 > len(data):
            raise ValueError("Truncated Shell Link integer")
        return struct.unpack_from("<I", data, pos)[0]

    def string_at(start, end, wide=False):
        if start < 0 or start >= end or end > len(data):
            raise ValueError("Invalid Shell Link string offset")
        step = 2 if wide else 1
        stop = start
        while stop + step <= end and data[stop:stop + step] != b"\0" * step:
            stop += step
        return data[start:stop].decode("utf-16le" if wide else "cp1252", "replace")

    flags = u32(20)
    pos = 76
    # Shell Link stores FILETIME in 100-ns ticks; Chrome stores microseconds.
    result = {"created": windows_time(struct.unpack_from("<Q", data, 28)[0] // 10),
              "accessed": windows_time(struct.unpack_from("<Q", data, 36)[0] // 10),
              "modified": windows_time(struct.unpack_from("<Q", data, 44)[0] // 10)}
    if flags & 1:
        if pos + 2 > len(data):
            raise ValueError("Missing IDList length")
        pos += 2 + struct.unpack_from("<H", data, pos)[0]
    if flags & 2:
        start = pos
        length = u32(start)
        header_size = u32(start + 4)
        if length < 28 or start + length > len(data) or header_size < 28 or header_size > length:
            raise ValueError("Invalid LinkInfo size")
        link_flags = u32(start + 8)
        base = suffix = ""
        if link_flags & 1:
            local = u32(start + 28) if header_size >= 36 else 0
            local = local or u32(start + 16)
            if local:
                base = string_at(start + local, start + length, header_size >= 36 and u32(start + 28) != 0)
        if link_flags & 2 and not base:
            network = start + u32(start + 20)
            if network < start + header_size or network + 20 > start + length:
                raise ValueError("Invalid network link offset")
            network_size = u32(network)
            if network_size < 20 or network + network_size > start + length:
                raise ValueError("Invalid network link size")
            name_offset = u32(network + 8)
            wide_offset = u32(network + 20) if name_offset > 20 and network_size >= 28 else 0
            base = string_at(network + (wide_offset or name_offset), network + network_size, bool(wide_offset))
        tail = u32(start + 32) if header_size >= 36 else 0
        wide = bool(tail)
        tail = tail or u32(start + 24)
        if tail:
            suffix = string_at(start + tail, start + length, wide)
        result["target"] = base if not suffix or base.lower().endswith(suffix.lower()) else base.rstrip("\\") + "\\" + suffix
        pos = start + length
    for flag, name in ((4, "description"), (8, "relative_path"), (16, "working_directory"), (32, "arguments"), (64, "icon")):
        if not flags & flag:
            continue
        if pos + 2 > len(data):
            raise ValueError("Truncated StringData")
        count = struct.unpack_from("<H", data, pos)[0]
        pos += 2
        length = count * (2 if flags & 128 else 1)
        if pos + length > len(data):
            raise ValueError("Truncated StringData text")
        result[name] = data[pos:pos + length].decode("utf-16le" if flags & 128 else "cp1252", "replace")
        pos += length
    target = result.get("target") or result.get("relative_path") or "Target stored only in unsupported IDList/ExtraData"
    # Header times refer to the target, not necessarily the time the shortcut was used.
    return Event(result.get("modified"), "recent_shortcut", source_id, target, result)
