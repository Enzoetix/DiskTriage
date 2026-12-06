#!/usr/bin/env python3
"""Create NEW disposable NTFS evidence images. Run on Linux/WSL as root.

Never pass an existing evidence image to this script. Only files under a new
output directory are formatted or mounted. Analysis itself never mounts images.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import random
import shutil
import sqlite3
import struct
import subprocess
import tempfile
import zlib


def png():
    def chunk(kind, data):
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data) & 0xffffffff)
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", 8, 8, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress((b"\0" + b"\x50\xa0\xff" * 8) * 8)) + chunk(b"IEND", b""))


def lnk(target):
    header = bytearray(76)
    struct.pack_into("<I", header, 0, 76)
    header[4:20] = bytes.fromhex("0114020000000000c000000000000046")
    struct.pack_into("<I", header, 20, 128 | 8)
    for offset in (28, 36, 44):
        struct.pack_into("<Q", header, offset, 134065584000000000)
    text = target.encode("utf-16le")
    return bytes(header) + struct.pack("<H", len(text) // 2) + text + b"\0" * 4


def create(output):
    if os.name != "posix" or os.geteuid() != 0:
        raise SystemExit("Run with sudo on Linux/WSL. The script mounts only its own newly created image.")
    for name in ("mkntfs", "ntfs-3g", "umount"):
        if not shutil.which(name):
            raise SystemExit(f"Missing {name}; install ntfs-3g first")
    output = Path(output).resolve()
    if output.exists():
        raise SystemExit("Choose a new output directory; existing directories are never formatted or overwritten")
    output.mkdir(parents=True)
    volume = output / "volume.img"
    with volume.open("xb") as stream:
        stream.truncate(64 * 1024 * 1024)
    subprocess.run(["mkntfs", "-F", "-Q", "-L", "DiskTriageDemo", str(volume)], check=True, capture_output=True)
    evidence, clean, labels = [], [], []
    with tempfile.TemporaryDirectory(prefix="disktriage-demo-") as scratch:
        scratch = Path(scratch)
        source = scratch / "source"
        source.mkdir()

        def plant(name, data, rules=()):
            file = source / name
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_bytes(data)
            path = "/" + name
            labels.append({"path": path, "label": int(bool(rules))})
            if rules:
                evidence.append({"path": path, "rules": list(rules)})
            else:
                clean.append(path)

        user = "Users/Alex"
        documents = user + "/Documents/"
        image = png()
        pe = bytearray(256)
        pe[:2] = b"MZ"
        pe[60:64] = (128).to_bytes(4, "little")
        pe[128:132] = b"PE\0\0"  # Inert signature fixture; no executable instructions.
        plant(documents + "invoice.pdf", bytes(pe), ["extension_mismatch"])
        plant(documents + "photo.png", image + b"DEMO HIDDEN CONTENT\n", ["appended_image_data"])
        plant(documents + "payload.dat", random.Random(42).randbytes(65536), ["high_entropy"])
        plant(documents + "passwords.txt", b"Training-only placeholder credentials.\n", ["filename_keyword"])
        plant(documents + "picture.txt", image, ["extension_mismatch"])
        plant(documents + "manual.jpg", b"%PDF-1.4\n% Training signature fixture\n%%EOF\n", ["extension_mismatch"])
        plant(documents + "normal.png", image)
        plant(documents + "readme.txt", b"Ordinary project meeting notes.\n")
        plant(documents + "budget.csv", b"month,total\nJanuary,100\n")
        plant(documents + "todo.md", b"# Tasks\n- Review schedule\n")
        plant(documents + "settings.json", b'{"theme":"dark"}\n')
        plant(documents + "agenda.txt", b"Weekly agenda: planning and review.\n")
        plant(user + "/AppData/Roaming/Microsoft/Windows/Recent/review.lnk", lnk(r"C:\Users\Alex\Documents\secret.txt"), ["activity_keyword"])

        chrome_path = user + "/AppData/Local/Google/Chrome/User Data/Default/History"
        chrome = source / chrome_path
        chrome.parent.mkdir(parents=True)
        connection = sqlite3.connect(chrome)
        connection.execute("PRAGMA journal_mode=WAL")
        connection.executescript("CREATE TABLE urls(id INTEGER PRIMARY KEY,url TEXT,title TEXT); CREATE TABLE visits(id INTEGER PRIMARY KEY,url INTEGER,visit_time INTEGER);")
        connection.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        connection.execute("INSERT INTO urls VALUES(1,'https://example.test/wipe','Training history')")
        connection.execute("INSERT INTO visits VALUES(1,1,13406558400000000)")
        connection.commit()
        # Freeze a committed WAL snapshot while the connection is still alive.
        wal = chrome.with_name("History-wal").read_bytes()
        db_bytes = chrome.read_bytes()
        connection.close()
        chrome.write_bytes(db_bytes)
        chrome.with_name("History-wal").write_bytes(wal)
        evidence.append({"path": "/" + chrome_path, "rules": ["activity_keyword"]})
        firefox_path = user + "/AppData/Roaming/Mozilla/Firefox/Profiles/demo/places.sqlite"
        firefox = source / firefox_path
        firefox.parent.mkdir(parents=True)
        with sqlite3.connect(firefox) as connection:
            connection.executescript("CREATE TABLE moz_places(id INTEGER PRIMARY KEY,url TEXT,title TEXT); CREATE TABLE moz_historyvisits(id INTEGER PRIMARY KEY,place_id INTEGER,visit_date INTEGER);")
            connection.execute("INSERT INTO moz_places VALUES(1,'https://example.test/crack','Training visit')")
            connection.execute("INSERT INTO moz_historyvisits VALUES(1,1,1761398400000000)")
        evidence.append({"path": "/" + firefox_path, "rules": ["activity_keyword"]})

        mount = scratch / "mount"
        mount.mkdir()
        mounted = False
        deleted_bytes = b"Deleted training evidence: sample export records.\n"
        try:
            subprocess.run(["ntfs-3g", str(volume), str(mount), "-o", "windows_names"], check=True, capture_output=True, timeout=30)
            mounted = True
            shutil.copytree(source, mount, dirs_exist_ok=True)
            deleted = mount / documents / "deleted-export.txt"
            deleted.write_bytes(deleted_bytes)
            os.sync()
            deleted.unlink()
            os.sync()
        finally:
            if mounted:
                subprocess.run(["umount", str(mount)], check=True, timeout=30)
    evidence.append({"path": "/" + documents + "deleted-export.txt", "deleted": True,
                     "rules": ["deleted_file"], "sha256": hashlib.sha256(deleted_bytes).hexdigest()})
    # Also provide an MBR disk image to exercise partition discovery.
    start = 2048
    sectors = volume.stat().st_size // 512
    mbr = bytearray(512)
    mbr[446:462] = struct.pack("<B3sB3sII", 0, b"\0\x02\0", 7, b"\xfe\xff\xff", start, sectors)
    mbr[510:512] = b"\x55\xaa"
    with (output / "disk.img").open("xb") as stream:
        stream.write(mbr)
        stream.seek(start * 512)
        with volume.open("rb") as source:
            shutil.copyfileobj(source, stream)
    for name, data in (("truth.json", {"evidence": evidence, "clean": clean}), ("labels.json", {"labels": labels})):
        (output / name).write_text(json.dumps(data, indent=2), encoding="utf-8")
    print(f"Created {output / 'disk.img'} and {output / 'volume.img'}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", required=True)
    create(parser.parse_args().out)
