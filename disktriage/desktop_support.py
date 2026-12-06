"""Desktop state, input validation and process worker; no GUI dependency here."""
from dataclasses import asdict
from datetime import datetime
import json
import math
import multiprocessing
import os
from pathlib import Path
import re
import sys
import traceback
import webbrowser

from .engine import Config, run
from .rules import DEFAULT_KEYWORDS


def project_root():
    if not getattr(sys, "frozen", False):
        return Path(__file__).resolve().parents[1]
    for path in list(Path(sys.executable).resolve().parents)[:5]:
        if (path / "pyproject.toml").is_file() and (path / "disktriage").is_dir():
            return path
    return Path(sys.executable).resolve().parent


def user_data_dir():
    if os.name == "nt":
        return Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData/Local")) / "DiskTriage"
    return Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config")) / "disktriage"


def default_cases():
    if not getattr(sys, "frozen", False):
        return project_root() / "cases"
    return Path.home() / "Documents" / "DiskTriage" / "Cases"


def new_case_name():
    return "case-" + datetime.now().strftime("%Y%m%d-%H%M%S")


class StateStore:
    def __init__(self, directory=None):
        self.directory = Path(directory) if directory else user_data_dir()
        self.path = self.directory / "desktop.json"

    def load(self):
        try:
            if self.path.stat().st_size > 1024 * 1024:
                return {}
            result = json.loads(self.path.read_text(encoding="utf-8"))
            if not isinstance(result, dict): return {}
            clean = {key: result[key] for key in ("parent", "library") if isinstance(result.get(key), str)}
            clean["theme"] = result.get("theme") if result.get("theme") in ("light", "dark") else "light"
            recent = result.get("recent", [])
            clean["recent"] = [{"folder": row["folder"], "image": row.get("image", ""), "status": row.get("status", "unknown")}
                               for row in recent if isinstance(row, dict) and isinstance(row.get("folder"), str)
                               and isinstance(row.get("image", ""), str) and isinstance(row.get("status", "unknown"), str)][:20] if isinstance(recent, list) else []
            return clean
        except (OSError, ValueError):
            return {}

    def save(self, state):
        self.directory.mkdir(parents=True, exist_ok=True)
        temporary = self.path.with_suffix(f".{os.getpid()}.tmp")
        temporary.write_text(json.dumps(state, indent=2), encoding="utf-8")
        temporary.replace(self.path)


def build_config(values):
    image = Path(values.get("image", "")).expanduser()
    if not values.get("image") or not image.is_file():
        raise ValueError("Choose an existing raw disk image first.")
    name = values.get("name", "").strip()
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._ -]{0,79}", name) or name.endswith((".", " ")):
        raise ValueError("Use a case name of 1–80 letters, numbers, spaces, dots, hyphens or underscores.")
    parent_text = values.get("parent", "").strip()
    if not parent_text:
        raise ValueError("Choose a folder to save your cases.")
    parent = Path(parent_text).expanduser().resolve()
    if parent.exists() and not parent.is_dir():
        raise ValueError("The case location must be a folder.")
    output = (parent / name).resolve()
    if output.parent != parent or output.exists():
        raise ValueError("That case folder already exists or is invalid. Choose a new case name.")
    if image.suffix.lower() not in {".img", ".dd", ".raw", ".ima", ".bin", ""}:
        raise ValueError("Select a single raw image (.img, .dd, .raw, .ima or .bin). Export E01/VHD/VMDK to raw first.")
    integers = {"max_file_mb": 64, "max_total_mb": 2048, "timeout": 120,
                "sector_size": 512, "max_files": 100000, "max_entries": 250000, "max_history": 10000}
    parsed = {}
    for key, default in integers.items():
        try:
            parsed[key] = int(str(values.get(key, default)).strip())
        except ValueError as exc:
            raise ValueError(f"{key.replace('_', ' ').capitalize()} must be a whole number.") from exc
    offset = str(values.get("offset", "")).strip()
    try:
        offset = int(offset) if offset else None
    except ValueError as exc:
        raise ValueError("Partition offset must be a whole number of sectors, or blank for automatic detection.") from exc
    model = str(values.get("model", "")).strip() or None
    if model:
        from .ml import load_model
        load_model(model)
    keywords = tuple(w.strip().lower() for w in values.get("keywords", ",".join(DEFAULT_KEYWORDS)).split(",") if w.strip())
    config = Config(str(image.resolve()), str(output), tsk_bin=str(values.get("tsk_bin", "")).strip() or None,
                    offset=offset, keywords=keywords, model=model,
                    filesystem=values.get("filesystem") if values.get("filesystem") not in (None, "auto") else None, **parsed)
    config.validate()
    return config


def analysis_worker(config, events, cancellation):
    try:
        result = run(Config(**config), progress=lambda text: events.put({"event": "progress", "text": text}),
                     cancel=cancellation.is_set)
        events.put({"event": "done", "result": {key: result.get(key) for key in
                   ("status", "summary", "integrity", "warnings", "error", "duration_seconds", "image", "started_at")},
                    "output": config["output"]})
    except BaseException as exc:
        events.put({"event": "error", "text": f"{type(exc).__name__}: {exc}", "traceback": traceback.format_exc()})


class AnalysisJob:
    def __init__(self, config):
        context = multiprocessing.get_context("spawn")
        self.events = context.Queue()
        self.cancellation = context.Event()
        self.process = context.Process(target=analysis_worker, args=(asdict(config), self.events, self.cancellation))

    def start(self):
        self.process.start()

    def cancel(self):
        self.cancellation.set()

    def close(self):
        self.process.join(timeout=.2)
        if not self.process.is_alive():
            self.events.close()
            self.events.join_thread()


def load_library(folder):
    root = Path(folder).expanduser().resolve(strict=True)
    catalog = json.loads((root / "catalog.json").read_text(encoding="utf-8"))
    if catalog.get("schema") != "disktriage-demo-library-v1" or not isinstance(catalog.get("images"), list):
        raise ValueError("This is not a DiskTriage demonstration library.")
    entries = []
    for item in catalog["images"]:
        image = (root / item["image"]).resolve(strict=True)
        if not image.is_relative_to(root) or not image.is_file():
            raise ValueError("Library contains an image outside its folder.")
        entries.append({**item, "path": str(image), "size": image.stat().st_size})
    return entries


def case_overview(folder):
    path = Path(folder) / "case.json"
    if path.stat().st_size > 256 * 1024 * 1024:
        raise ValueError("This case JSON exceeds the desktop viewer's 256 MiB limit. Open its HTML report directly.")
    result = json.loads(path.read_text(encoding="utf-8"))
    if (not isinstance(result, dict) or not isinstance(result.get("status"), str) or result.get("status") not in
            {"completed", "completed_with_warnings", "interrupted", "failed", "integrity_failed"}
            or not isinstance(result.get("summary"), dict) or not isinstance(result.get("integrity"), dict)
            or not isinstance(result.get("image"), str)):
        raise ValueError("This folder does not contain a valid completed or partial DiskTriage case.")
    for key in ("regular_files", "flagged_files", "recovered_files"):
        count = result["summary"].get(key)
        if type(count) is not int or count < 0:
            raise ValueError("The saved case has invalid summary counts.")
    warnings = result.get("warnings", [])
    if not isinstance(warnings, list) or any(not isinstance(w, str) for w in warnings):
        raise ValueError("The saved case has malformed warnings.")
    duration = result.get("duration_seconds", 0)
    if type(duration) not in (int, float) or not math.isfinite(duration) or duration < 0:
        raise ValueError("The saved case has an invalid duration.")
    integrity = result["integrity"]
    if type(integrity.get("verified")) is not bool:
        raise ValueError("The saved case has an invalid integrity result.")
    if integrity["verified"] and (not isinstance(integrity.get("before"), str)
                                  or not re.fullmatch(r"[a-f0-9]{64}", integrity["before"])
                                  or integrity["before"] != integrity.get("after")):
        raise ValueError("The saved case claims integrity verification with inconsistent hashes.")
    return {key: result.get(key) for key in ("status", "summary", "integrity", "warnings", "error", "duration_seconds", "image", "started_at")}


def open_path(path, browser=False):
    path = Path(path).resolve(strict=True)
    if browser:
        return webbrowser.open(path.as_uri())
    if os.name == "nt":
        os.startfile(str(path))
    else:
        import subprocess
        subprocess.Popen(["open" if sys.platform == "darwin" else "xdg-open", str(path)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
