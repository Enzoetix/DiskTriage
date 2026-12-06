"""Put the frozen study plan into NEW NTFS images; run in Linux/WSL as root."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile


def create(root):
    if os.name != "posix" or os.geteuid() != 0: raise SystemExit("Run as root on Linux/WSL with ntfs-3g")
    root = Path(root).resolve()
    plan = json.loads((root / "plan.json").read_text())
    images = root / "study-images"; images.mkdir(exist_ok=False)
    label_dir = root / "study-labels"; label_dir.mkdir(exist_ok=False)
    manifest = {"schema": "disktriage-dataset-v2", "description": plan["description"], "cases": []}
    for split, rows in plan["labels"].items():
        image = images / (split + ".img")
        capacity = max(128 * 1024 * 1024, sum((root / r["blob"]).stat().st_size for r in rows) * 2)
        capacity = ((capacity + 1024 * 1024 - 1) // (1024 * 1024)) * 1024 * 1024
        with image.open("xb") as stream: stream.truncate(capacity)
        subprocess.run(["mkntfs", "-F", "-Q", "-L", "study-" + split, str(image)], check=True, capture_output=True)
        with tempfile.TemporaryDirectory(prefix="disktriage-study-") as mount:
            subprocess.run(["ntfs-3g", str(image), mount, "-o", "windows_names"], check=True, capture_output=True)
            try:
                for row in rows:
                    source = (root / row["blob"]).resolve(strict=True)
                    if not source.is_relative_to(root): raise ValueError("Plan source escapes its study folder")
                    data = source.read_bytes()
                    if hashlib.sha256(data).hexdigest() != row["sha256"]: raise ValueError("Frozen source bytes changed")
                    name = row["path"].lstrip("/")
                    if "/" in name or "\\" in name or name in {".", ".."}: raise ValueError("Invalid plan destination")
                    (Path(mount) / name).write_bytes(data)
                os.sync()
            finally: subprocess.run(["umount", mount], check=True)
        labels = [{k: v for k, v in row.items() if k != "blob"} for row in rows]
        (label_dir / (split + ".json")).write_text(json.dumps({"labels": labels}, indent=2), encoding="utf-8")
        manifest["cases"].append({"group": "public-" + split, "split": split,
                                  "image": f"study-images/{split}.img", "case": f"study-analysis/{split}/case.json",
                                  "labels": f"study-labels/{split}.json"})
        print(split, len(rows), "labels", capacity, "bytes", flush=True)
    (root / "dataset.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__); parser.add_argument("root")
    create(parser.parse_args().root)
