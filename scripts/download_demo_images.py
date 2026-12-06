"""Fetch pinned public DFTT fixtures, retaining licenses and source documentation."""
import argparse
import hashlib
from io import BytesIO
import json
from pathlib import Path, PurePosixPath
import stat
import urllib.request
import zipfile

COMMIT = "abcb05bd7f01313115d213dcd83826989fe93535"
BASE = f"https://raw.githubusercontent.com/sleuthkit/sleuthkit_test_data/{COMMIT}/from_brian/"
PACKS = [
    {"archive": "8-jpeg-search.zip", "sha256": "fdc681ae976291e47fdd3db3b7958493cbcc8879e867a0fc372e7190de153bdb", "test": 8,
     "description": "JPEG signatures, renamed files, deleted images and alternate data streams.",
     "limitations": "Embedded pictures inside documents/archives and raw carving are outside DiskTriage's scope."},
    {"archive": "10b-ntfs-autodetect.zip", "sha256": "dfdad02b3d7e2e51e75ce42e612814816b1b47e184e5983f18e8856412bf650b", "test": 10,
     "description": "NTFS filesystem and partition autodetection cases, including whole-disk and standalone partition variants.",
     "limitations": "Some variants intentionally challenge filesystem recognition. Check the included author notes and each saved validation result."},
    {"archive": "3-kwsrch-ntfs.zip", "sha256": "42f228db231e922c03cf4babe8bd492c22056655bb1948ee963f71d5e48e4bd0", "test": 3,
     "description": "NTFS inventory and file-type triage on a public keyword-search test filesystem.",
     "limitations": "DiskTriage checks filename/activity keywords; full-content keyword search and compressed/encrypted text search are not implemented."},
]


def extract_archive(payload, destination):
    destination = Path(destination).resolve()
    with zipfile.ZipFile(BytesIO(payload)) as archive:
        if sum(item.file_size for item in archive.infolist()) > 400 * 1024 * 1024:
            raise ValueError("Archive exceeds the extraction budget")
        for item in archive.infolist():
            path = PurePosixPath(item.filename)
            if (path.is_absolute() or any(p in {"..", "."} for p in path.parts) or "\\" in item.filename
                    or ":" in item.filename or stat.S_ISLNK(item.external_attr >> 16)):
                raise ValueError("Unsafe archive member")
            if not (destination / item.filename).resolve().is_relative_to(destination):
                raise ValueError("Archive member escapes its destination")
        archive.extractall(destination)


def download(output, cache=None):
    output = Path(output).resolve()
    if output.exists():
        raise ValueError("Choose a new library folder; existing libraries are never overwritten")
    output.mkdir(parents=True)
    catalog = {"schema": "disktriage-demo-library-v1", "author": "Brian Carrier / Digital Forensics Tool Testing",
               "repository_commit": COMMIT, "images": [], "archives": []}
    for pack in PACKS:
        cached = Path(cache) / pack["archive"] if cache else None
        if cached and cached.is_file():
            payload = cached.read_bytes()
        else:
            with urllib.request.urlopen(BASE + pack["archive"], timeout=60) as response:
                payload = response.read(20 * 1024 * 1024 + 1)
        if len(payload) > 20 * 1024 * 1024 or hashlib.sha256(payload).hexdigest() != pack["sha256"]:
            raise ValueError(f"Archive checksum mismatch: {pack['archive']}")
        extract_archive(payload, output)
        catalog["archives"].append({"url": BASE + pack["archive"], "sha256": pack["sha256"]})
        prefix = pack["archive"].split("-", 1)[0].rstrip("b") + "-"
        for image in sorted(output.glob(prefix + "*/*.dd")):
            relative = image.relative_to(output).as_posix()
            digest = hashlib.sha256()
            with image.open("rb") as stream:
                for chunk in iter(lambda: stream.read(4 * 1024 * 1024), b""): digest.update(chunk)
            catalog["images"].append({"name": image.stem, "image": relative, "filesystem": "NTFS",
                                      "sha256": digest.hexdigest(), "size": image.stat().st_size,
                                      "description": pack["description"], "limitations": pack["limitations"],
                                      "source": f"https://www.dftt.org/test{pack['test']}/", "license": "GNU GPL; included COPYING-GNU.txt",
                                      "author": "Brian Carrier", "test": pack["test"]})
            if pack["test"] == 10:
                catalog["images"][-1]["filesystem_hint"] = "ntfs"
                catalog["images"][-1]["limitations"] = "This deliberately contains TWO valid filesystem views. Auto detection correctly refuses the ambiguity. The library selects an explicit NTFS view for demonstration; this does not analyze the other filesystem."
        print(f"Downloaded and hash-verified {pack['archive']}", flush=True)
    (output / "catalog.json").write_text(json.dumps(catalog, indent=2), encoding="utf-8")
    notes = ["# Public DiskTriage demonstration library", "", "These public DFTT test images are attributed to Brian Carrier. Upstream license and README/index files are retained alongside each image.", "",
             "Archive downloads are pinned to an official Sleuth Kit test-data commit and checked with SHA-256. Per-image SHA-256 values are in catalog.json.", "",
             "No evidence content is executed. DiskTriage's analysis is read-only. This library has no suspiciousness ground truth for ML training.", ""]
    for item in catalog["images"]:
        notes.extend([f"## {item['name']}", item["description"], "", item["limitations"], "", f"Author documentation: {item['source']}", ""])
    (output / "README.md").write_text("\n".join(notes), encoding="utf-8")
    return catalog


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", default="demo/public-library")
    parser.add_argument("--cache", help="Optional folder of already downloaded, checksum-verified archives")
    args = parser.parse_args()
    catalog = download(args.out, args.cache)
    print(f"Ready: {len(catalog['images'])} images in {Path(args.out).resolve()}")
