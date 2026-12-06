"""Case output checks; the manifest itself still requires an external trust anchor."""
import json
from pathlib import Path, PurePosixPath
import re

from .models import sha256_file


def write_manifest(directory):
    directory = Path(directory)
    records = {p.relative_to(directory).as_posix(): sha256_file(p)
               for p in sorted(directory.rglob("*")) if p.is_file() and p.name != "manifest.json"}
    (directory / "manifest.json").write_text(json.dumps({"algorithm": "sha256", "files": records}, indent=2), encoding="utf-8")


def verify_outputs(directory):
    directory = Path(directory).resolve(strict=True)
    manifest = json.loads((directory / "manifest.json").read_text(encoding="utf-8"))
    records = manifest.get("files")
    if manifest.get("algorithm") != "sha256" or not isinstance(records, dict) or not records:
        raise ValueError("Manifest must declare SHA-256 and a nonempty file mapping")
    required = ({"case.json", "files.json", "findings.json", "events.json", "timeline.csv", "audit.jsonl", "report.html"}
                if "case.json" in records else {"benchmark.json", "report.html"})
    failures = sorted(required - records.keys())
    for name, digest in records.items():
        if (not isinstance(name, str) or "\\" in name or ":" in name
                or PurePosixPath(name).is_absolute() or any(p in {".", ".."} for p in name.split("/"))
                or not isinstance(digest, str) or not re.fullmatch(r"[a-f0-9]{64}", digest)):
            failures.append(str(name))
            continue
        path = directory / name
        resolved = path.resolve()
        if (not resolved.is_relative_to(directory) or path.is_symlink() or not path.is_file()
                or sha256_file(path) != digest):
            failures.append(name)
    actual = {p.relative_to(directory).as_posix() for p in directory.rglob("*") if p.is_file() and p.name != "manifest.json"}
    unexpected = sorted(actual - records.keys())
    return {"verified": not failures and not unexpected, "checked": len(records),
            "failures": sorted(set(failures)), "unexpected_files": unexpected}
