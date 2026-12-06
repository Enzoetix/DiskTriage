import sqlite3
import struct

import pytest

from disktriage.artifacts import browser_history, shortcut, windows_time
from scripts.create_demo import lnk


def test_committed_browser_wal_is_included_and_limit_reported(tmp_path):
    database = tmp_path / "History"
    connection = sqlite3.connect(database)
    connection.execute("PRAGMA journal_mode=WAL")
    connection.executescript("CREATE TABLE urls(id INTEGER PRIMARY KEY,url TEXT,title TEXT); CREATE TABLE visits(id INTEGER PRIMARY KEY,url INTEGER,visit_time INTEGER);")
    connection.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    connection.execute("INSERT INTO urls VALUES(1,'https://example.test/wipe','WAL only')")
    connection.executemany("INSERT INTO visits VALUES(?,1,13406558400000000)", [(1,), (2,)])
    connection.commit()
    snapshot = tmp_path / "snapshot"
    snapshot.mkdir()
    (snapshot / "History").write_bytes(database.read_bytes())
    (snapshot / "History-wal").write_bytes((tmp_path / "History-wal").read_bytes())
    connection.close()
    events, limited = browser_history(snapshot / "History", "chrome", "test", limit=1)
    assert len(events) == 1 and limited
    assert events[0].detail == "https://example.test/wipe"
    assert events[0].time.startswith("2025-")


def test_firefox_microseconds(tmp_path):
    database = tmp_path / "places.sqlite"
    with sqlite3.connect(database) as connection:
        connection.executescript("CREATE TABLE moz_places(id INTEGER PRIMARY KEY,url TEXT,title TEXT); CREATE TABLE moz_historyvisits(place_id INTEGER,visit_date INTEGER);")
        connection.execute("INSERT INTO moz_places VALUES(1,'https://example.test','Test')")
        connection.execute("INSERT INTO moz_historyvisits VALUES(1,1000000)")
    events, limited = browser_history(database, "firefox", "id")
    assert events[0].time == "1970-01-01T00:00:01+00:00"
    assert not limited


def test_shortcut_unicode_and_bounds():
    data = bytearray(lnk("C:\\Users\\Alex\\secret-\u00e9-\U0001f4c4.txt"))
    struct.pack_into("<Q", data, 44, 116444736010000000)  # Unix epoch plus one second.
    event = shortcut(bytes(data), "id")
    assert event.detail == "C:\\Users\\Alex\\secret-\u00e9-\U0001f4c4.txt"
    assert event.data["modified"] == "1970-01-01T00:00:01+00:00"
    with pytest.raises(ValueError):
        shortcut(lnk("test")[:-7], "id")
    assert windows_time(0) is None
    assert windows_time(2 ** 64) is None


def test_shortcut_local_linkinfo():
    header = bytearray(lnk(""))[:76]
    struct.pack_into("<I", header, 20, 2)
    base = b"C:\\Docs\\report.txt\0"
    suffix = b"report.txt\0"
    info = struct.pack("<7I", 28 + len(base) + len(suffix), 28, 1, 0, 28, 0, 28 + len(base)) + base + suffix
    assert shortcut(bytes(header) + info, "id").detail == r"C:\Docs\report.txt"
