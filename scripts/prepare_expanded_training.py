"""Prepare a locked study using downloaded controls and known planted changes.

Never execute the binaries. Public controls are not universal malware labels.
Canon and SQLite controls are reserved for test before any model is fitted.
"""
import argparse
from collections import Counter
from io import BytesIO
import hashlib
import json
from pathlib import Path
import random
import subprocess
import sys
import urllib.request
import zipfile

from PIL import Image

from disktriage.backend import SleuthKit
from disktriage.engine import Config, run
from disktriage.models import sha256_file


def acquire(root):
    lock = json.loads((Path(__file__).parent / "data/expanded-training-sources.json").read_text(encoding="utf-8"))
    for item in lock:
        target = root / "sources" / item["file"]
        target.parent.mkdir(parents=True, exist_ok=True)
        if not target.exists():
            with urllib.request.urlopen(item["url"], timeout=60) as response, target.open("xb") as output:
                total = 0
                while True:
                    chunk = response.read(1024 * 1024)
                    if not chunk: break
                    total += len(chunk)
                    if total > 100 * 1024 * 1024: raise ValueError("Source download exceeds budget")
                    output.write(chunk)
        if target.stat().st_size != item["bytes"] or sha256_file(target) != item["sha256"]:
            raise ValueError(f"Source checksum mismatch: {item['file']}")
    (root / "sources/sources.json").write_text(json.dumps(lock, indent=2), encoding="utf-8")


def linux_path(path):
    path = Path(path).resolve()
    if sys.platform == "win32":
        return "/mnt/" + path.drive[0].lower() + path.as_posix()[2:]
    return str(path)


def convert(root):
    (root / "raw").mkdir(exist_ok=True)
    converted = []
    for source, stem, reference, kind in (
        ("ntfs-gen2.E01", "ntfs-storage", "27a9053e35aac74608493e755353cb95", "md5"),
        ("canon-gen6.E01", "canon-card", "4742c325f10583dab1eb4c55d0d45ab3beb99eb3", "sha1")):
        target = root / "raw" / (stem + ".raw")
        if not target.exists():
            command = ["ewfexport", "-u", "-q", "-f", "raw", "-S", "2000000000", "-l", linux_path(root / "raw" / (stem + ".log")),
                       "-t", linux_path(target.with_suffix("")), linux_path(root / "sources" / source)]
            if sys.platform == "win32": command = ["wsl", "-d", "Ubuntu-24.04", "--"] + command
            subprocess.run(command, check=True)
        digest = hashlib.new(kind)
        with target.open("rb") as stream:
            for chunk in iter(lambda: stream.read(4 * 1024 * 1024), b""): digest.update(chunk)
        if digest.hexdigest() != reference:
            raise ValueError("Converted raw image does not match its published/embedded reference")
        converted.append({"image": target.name, "sha256": sha256_file(target), "reference_algorithm": kind, "reference": reference})
    (root / "raw/references.json").write_text(json.dumps(converted, indent=2), encoding="utf-8")


def prepare(root):
    root = Path(root).resolve()
    root.mkdir(parents=True, exist_ok=True)
    if (root / "plan.json").exists():
        raise ValueError("The study plan is already frozen; use a new study directory")
    acquire(root)
    convert(root)
    pool = root / "pool"; pool.mkdir(exist_ok=True)
    samples, skipped, seen = [], [], set()

    def add(data, name, origin, split, family=None):
        digest = hashlib.sha256(data).hexdigest()
        if digest in seen: return
        if len(data) > 32 * 1024 * 1024:
            skipped.append({"name": name, "reason": "Source exceeds 32 MiB per-file curation limit"}); return
        if Path(name).suffix.lower() in {".png", ".jpg", ".jpeg"}:
            try:
                with Image.open(BytesIO(data)) as image:
                    if image.width * image.height > 10_000_000: raise ValueError("Image pixel budget exceeded")
                    image.load()
                    # Equivalent PNG encodings stay together even if their file hashes differ.
                    if origin == "pngsuite":
                        pixels = image.convert("RGB")
                        family = "pngsuite:" + hashlib.sha256(str(pixels.size).encode() + pixels.tobytes()).hexdigest()
                        bucket = int(hashlib.sha256(family.encode()).hexdigest()[:8], 16) % 10
                        split = "train" if bucket < 6 else "validation" if bucket < 8 else "test"
            except (OSError, ValueError) as exc:
                skipped.append({"name": name, "reason": str(exc)}); return
        seen.add(digest)
        blob = pool / (digest + ".blob")
        blob.write_bytes(data)
        samples.append({"blob": blob.relative_to(root).as_posix(), "sha256": digest, "name": name,
                        "origin": origin, "split": split, "family": family or origin + ":" + digest})

    # Two whole software distributions are never used for training.
    for archive, origin, split in (("python-3.13.5-embed-amd64.zip", "python", "train"),
                                   ("coreinfo.zip", "microsoft-coreinfo", "validation"),
                                   ("sqlite-tools.zip", "sqlite", "test"), ("canon-files.zip", "canon", "test")):
        with zipfile.ZipFile(root / "sources" / archive) as bundle:
            for item in bundle.infolist():
                extension = Path(item.filename).suffix.lower()
                if not item.is_dir() and extension in {".exe", ".dll", ".pyd", ".jpg", ".jpeg", ".png", ".zip"}:
                    add(bundle.read(item), Path(item.filename).name, origin, split,
                        family=origin + ":distribution" if origin != "canon" else "canon:camera-sequence")
    for folder, split in (("pngsuite", "train"), ("jpeg-tests", "train")):
        for path in sorted((root / "sources" / folder).glob("*")):
            add(path.read_bytes(), path.name, folder, split, "jpeg-tests:reference-photo" if folder == "jpeg-tests" else None)

    # Only the author's RAW public documents/images; never label EFS ciphertext as clean plaintext.
    raw = root / "raw/ntfs-storage.raw"
    case_path = root / "source-analysis/ntfs"
    if not (case_path / "case.json").exists(): run(Config(str(raw), str(case_path)))
    backend = SleuthKit(raw)
    count = 0
    for partition in backend.partitions():
        for entry in backend.entries(partition):
            if entry.path.startswith("/RAW/") and entry.is_file and Path(entry.path).suffix.lower() in {".pdf", ".jpg"}:
                destination = pool / "extract.tmp"
                backend.extract(entry, destination, 32 * 1024 * 1024)
                split = ("train", "validation", "test")[count % 3]; count += 1
                add(destination.read_bytes(), Path(entry.path).name, "nps-ntfs", split)
                destination.unlink()

    # Families are the split boundary; every planted derivative follows its untouched source.
    labels = {s: [] for s in ("train", "validation", "test")}
    for sample in samples:
        data = (root / sample["blob"]).read_bytes()
        token = sample["sha256"][:18]
        extension = Path(sample["name"]).suffix.lower()
        family = sample["family"]
        def plant(name, content, label, reason):
            digest = hashlib.sha256(content).hexdigest()
            blob = pool / (digest + ".blob")
            if not blob.exists(): blob.write_bytes(content)
            labels[sample["split"]].append({"path": "/" + name, "blob": blob.relative_to(root).as_posix(), "label": label,
                                            "reason": reason, "family": family, "sha256": digest,
                                            "origin": sample["origin"], "source_sha256": sample["sha256"]})
        plant("control-" + token + extension, data, 0, "Unmodified public format/storage-test control; no concealment introduced")
        wrong = ".png" if extension in {".pdf", ".zip"} else ".pdf"
        plant("disguised-" + token + wrong, data, 1, "Known intervention: deliberately misleading extension on downloaded source bytes")
        if extension in {".png", ".jpg", ".jpeg"}:
            payload = ("PLANTED-EXPORT-" + token).encode() + random.Random(token).randbytes(2048)
            plant("appended-" + token + extension, data + payload, 1, "Known intervention: export payload appended after an intact image")
    # Do not disguise the byte-only model's fundamental contextual ambiguity.
    for split, seed in (("train", 13001), ("validation", 23001), ("test", 33001)):
        rng = random.Random(seed)
        for i in range(8):
            for label in (0, 1):
                data = rng.randbytes(8000 + i * 977)
                digest = hashlib.sha256(data).hexdigest()
                (pool / (digest + ".blob")).write_bytes(data)
                labels[split].append({"path": f"/opaque-{i}-{label}.bin", "blob": f"pool/{digest}.blob", "sha256": digest,
                                      "label": label, "reason": "Context-only synthetic " + ("known concealed export" if label else "authorized opaque backup"),
                                      "family": f"opaque:{split}:{i}", "origin": "context-only-challenge"})
    for split in labels:
        counts = Counter(r["label"] for r in labels[split])
        if min(counts.values()) < 4: raise ValueError("Not enough independent controls in a split")
    plan = {"schema": "disktriage-expanded-plan-v1", "seed": 13001,
            "description": "Downloaded public format/storage controls, independently planted concealment, and explicit context-only challenges. Not universal malware ground truth.",
            "sources_lock_sha256": sha256_file(root / "sources/sources.json"), "samples": samples,
            "labels": labels, "skipped": skipped, "protocol": {"validation_fpr_budget": .05,
            "models": ["frozen original content-v2", "expanded data content-v2", "expanded data and structure content-v3"],
            "selection": "Choose before test by validation recall under the FPR budget; test must not affect selection"}}
    (root / "plan.json").write_text(json.dumps(plan, indent=2), encoding="utf-8")
    print(json.dumps({s: dict(Counter(r["label"] for r in rows)) for s, rows in labels.items()}, indent=2))
    print("Frozen plan SHA-256:", sha256_file(root / "plan.json"))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", default="demo/expanded-training")
    prepare(parser.parse_args().out)
