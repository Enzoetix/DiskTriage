"""Create independent synthetic NTFS train/validation/test images (Linux/WSL root).

Labels describe planting scenarios, and are written before any analysis runs.
No labels are assigned by the detector. These are fixtures, not real malware.
"""
import argparse
from io import BytesIO
import hashlib
import json
import os
from pathlib import Path
import random
import shutil
import struct
import subprocess
import tempfile
import zipfile
import zlib


def image_bytes(seed):
    rng = random.Random(seed)
    width = 12 + seed % 13
    def chunk(kind, payload):
        return struct.pack(">I", len(payload)) + kind + payload + struct.pack(">I", zlib.crc32(kind + payload) & 0xffffffff)
    pixels = b"".join(b"\0" + rng.randbytes(width * 3) for _ in range(width))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", width, width, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(pixels)) + chunk(b"IEND", b""))


def executable_bytes(seed):
    data = bytearray(random.Random(seed).randbytes(512 + seed % 128))
    data[:2], data[60:64], data[128:132] = b"MZ", (128).to_bytes(4, "little"), b"PE\0\0"
    return bytes(data)  # Signature specimen only; never executed or supplied as a real binary.


def scenarios(seed):
    rng = random.Random(seed)
    rows = []
    def add(name, data, label, reason, deleted=False):
        rows.append({"name": name, "data": data, "label": label, "reason": reason, "deleted": deleted})
    for i in range(3):
        add(f"invoice-{i}.pdf", executable_bytes(seed * 100 + i), 1, "Planted executable-signature specimen disguised as a document")
        add(f"photo-{i}.png", image_bytes(seed * 100 + 10 + i) + rng.randbytes(300 + i * 237), 1, "Image deliberately carries an appended export payload")
        add(f"transfer-{i}.dat", rng.randbytes(6000 + i * 1901 + seed % 100), 1, "Scenario records this opaque blob as a concealed export")
        add(f"deleted-export-{i}.csv", (f"Planted export {seed}-{i}\naccount,amount\n" + "sample,100\n" * (20 + i)).encode(), 1,
            "Scenario export was intentionally deleted to conceal its presence", True)
    for i in range(4):
        add(f"quarter-{i}.csv", (f"Internal records {seed}-{i}\naccount,amount\n" + "sample,100\n" * (25 + i)).encode(), 1,
            "Ordinary-format document is known planted stolen data; no disguise required")
    for i in range(4):
        add(f"meeting-{i}.txt", (f"Project {seed}-{i}: ordinary meeting notes.\n" * (10 + i)).encode(), 0, "Ordinary benign working document")
    for i in range(2):
        add(f"wallpaper-{i}.png", image_bytes(seed * 100 + 30 + i), 0, "Ordinary intact image")
        buffer = BytesIO()
        with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
            info = zipfile.ZipInfo(f"backup-{seed}-{i}.bin", date_time=(2020, 1, 1, 0, 0, 0))
            archive.writestr(info, rng.randbytes(10000 + i * 1031), compress_type=zipfile.ZIP_DEFLATED)
        add(f"backup-{i}.zip", buffer.getvalue(), 0, "Authorized compressed backup with naturally high entropy")
        add(f"application-{i}.exe", executable_bytes(seed * 100 + 50 + i), 0, "Benign executable-signature specimen with its correct extension")
        add(f"encrypted-backup-{i}.bin", rng.randbytes(7100 + i * 1237 + seed % 113), 0,
            "Authorized opaque backup; byte statistics alone cannot establish purpose")
        add(f"deleted-draft-{i}.txt", (f"Discarded meeting draft {seed}-{i}\n" * (13 + i)).encode(), 0, "Routine deletion of a benign draft", True)
    add("password-policy.md", f"Training policy {seed}: use secure authentication.\n".encode(), 0, "Security policy filename is a benign keyword match")
    add("wipe-procedure.txt", f"Approved device disposal procedure {seed}.\n".encode(), 0, "Authorized maintenance documentation is a benign keyword match")
    return rows


def create(output):
    if os.name != "posix" or os.geteuid() != 0:
        raise SystemExit("Run as root on Linux/WSL with ntfs-3g and FUSE installed")
    for tool in ("mkntfs", "ntfs-3g", "umount"):
        if not shutil.which(tool):
            raise SystemExit(f"Missing {tool}")
    output = Path(output).resolve()
    if output.exists():
        raise SystemExit("Choose a NEW output directory; existing images are never modified")
    (output / "images").mkdir(parents=True)
    (output / "labels").mkdir()
    manifest = {"schema": "disktriage-dataset-v2", "description": "Synthetic concealment/data-theft scenarios with hard benign controls; four independent NTFS images.", "cases": []}
    for group, split, seed in (("train-a", "train", 101), ("train-b", "train", 307),
                               ("validation", "validation", 509), ("test", "test", 907)):
        image = output / "images" / f"{group}.img"
        with image.open("xb") as stream:
            stream.truncate(64 * 1024 * 1024)
        subprocess.run(["mkntfs", "-F", "-Q", "-L", group, str(image)], check=True, capture_output=True, timeout=60)
        rows = scenarios(seed)
        labels = {"labels": [{"path": "/" + r["name"], "label": r["label"], "reason": r["reason"],
                              "deleted": r["deleted"], "sha256": hashlib.sha256(r["data"]).hexdigest()} for r in rows]}
        (output / "labels" / f"{group}.json").write_text(json.dumps(labels, indent=2), encoding="utf-8")
        with tempfile.TemporaryDirectory(prefix="disktriage-validation-") as mount:
            subprocess.run(["ntfs-3g", str(image), mount, "-o", "windows_names"], check=True, capture_output=True, timeout=30)
            try:
                for row in rows:
                    (Path(mount) / row["name"]).write_bytes(row["data"])
                os.sync()
                for row in rows:
                    if row["deleted"]:
                        (Path(mount) / row["name"]).unlink()
                os.sync()
            finally:
                subprocess.run(["umount", mount], check=True, timeout=30)
        manifest["cases"].append({"group": group, "split": split, "image": f"images/{group}.img",
                                  "case": f"analysis/{group}/case.json", "labels": f"labels/{group}.json"})
        print(f"Created {group}: {len(rows)} independently assigned scenario labels", flush=True)
    (output / "dataset.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", required=True)
    create(parser.parse_args().out)
