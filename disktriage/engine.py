from collections import Counter, defaultdict
from dataclasses import asdict, dataclass
from pathlib import Path, PurePosixPath
import csv
import json
import shutil
import tempfile
import time
from urllib.parse import unquote

from . import __version__
from .artifacts import artifact_kind, browser_history, shortcut
from .backend import BackendError, SleuthKit
from .features import extract_features
from .integrity import write_manifest
from .models import AnalysisCancelled, Event, Finding, sha256_file, utc_now
from .report import write_report
from .rules import DEFAULT_KEYWORDS, content_findings, keyword_matches, metadata_findings


@dataclass
class Config:
    image: str
    output: str
    tsk_bin: str | None = None
    offset: int | None = None
    sector_size: int = 512
    max_file_mb: int = 64
    max_total_mb: int = 2048
    max_files: int = 100000
    max_history: int = 10000
    timeout: int = 120
    entropy_threshold: float = 7.8
    keywords: tuple = DEFAULT_KEYWORDS
    model: str | None = None
    max_entries: int = 250000
    max_listing_mb: int = 64
    filesystem: str | None = None

    def validate(self):
        for name in ("max_file_mb", "max_total_mb", "max_files", "max_history", "timeout", "max_entries", "max_listing_mb"):
            if type(getattr(self, name)) is not int or getattr(self, name) <= 0:
                raise ValueError(f"{name} must be a positive integer")
        if self.offset is not None and (type(self.offset) is not int or self.offset < 0):
            raise ValueError("offset must be a nonnegative integer")
        if self.sector_size not in (512, 1024, 2048, 4096):
            raise ValueError("sector_size must be 512, 1024, 2048 or 4096 bytes")
        if self.filesystem not in (None, "ntfs", "ext2", "ext3", "ext4", "fat12", "fat16", "fat32", "exfat", "ufs1", "ufs2"):
            raise ValueError("Unsupported filesystem override")
        if not 0 < self.entropy_threshold <= 8:
            raise ValueError("Entropy threshold must be greater than 0 and at most 8")
        if len(self.keywords) > 100 or any(not isinstance(w, str) or not w or len(w) > 128 for w in self.keywords):
            raise ValueError("Use at most 100 nonempty keywords, each at most 128 characters")


def write_json(path, value):
    Path(path).write_text(json.dumps(value, indent=2, ensure_ascii=True, allow_nan=False), encoding="utf-8")


def run(config, progress=print, cancel=None):
    def check_cancel():
        if cancel is not None and cancel():
            raise AnalysisCancelled("Analysis cancelled by the user")
    config.validate()
    image = Path(config.image).resolve(strict=True)
    if not image.is_file():
        raise ValueError("Input must be a regular raw image file, not a device or directory")
    if image.suffix.lower() not in {".img", ".dd", ".raw", ".ima", ".bin", ""}:
        raise ValueError("Use a single raw image with extension .img, .dd, .raw, .ima or .bin. Export container/split images to raw first.")
    output = Path(config.output).resolve()
    if output.exists():
        raise ValueError("Output already exists. Choose a new case directory to preserve earlier results.")
    backend = SleuthKit(image, config.tsk_bin, config.sector_size, config.timeout)
    backend.max_listing_bytes = config.max_listing_mb * 1024 * 1024
    backend.cancel_check = check_cancel
    backend.filesystem = config.filesystem
    tool_version = backend.version()
    model = None
    if config.model:
        from .ml import load_model
        model = load_model(config.model)
    output.mkdir(parents=True)
    (output / "recovered").mkdir()
    started = time.monotonic()
    result = {"version": __version__, "started_at": utc_now(), "image": str(image),
              "config": asdict(config), "tool_version": tool_version, "status": "running",
              "partitions": [], "files": [], "findings": [], "events": [], "warnings": [],
              "integrity": {"before": None, "after": None, "verified": False}}
    if model:
        result["ml"] = {"model_sha256": model["sha256"], "format": model["format"],
                        "threshold": model["threshold"], "feature_schema": model["feature_schema"],
                        "role": "experimental content triage; probabilities are uncalibrated", "predictions": 0}
    entries, findings, events = [], [], []
    total = 0
    audit_path = output / "audit.jsonl"

    def audit(action, **details):
        with audit_path.open("a", encoding="utf-8") as stream:
            stream.write(json.dumps({"time": utc_now(), "action": action, **details}) + "\n")

    backend.audit = audit
    audit("case_started", image=str(image), version=__version__, config=asdict(config))
    if config.filesystem:
        result["warnings"].append(f"Explicit {config.filesystem.upper()} filesystem override selected. Other valid filesystem views may exist; automatic detection was bypassed.")
    original_stat = image.stat()
    try:
        progress("Hashing source image before analysis...")
        result["integrity"]["before"] = sha256_file(image, check_cancel)
        audit("source_hash_before", sha256=result["integrity"]["before"])
        partitions = backend.partitions(config.offset)
        result["partitions"] = [asdict(p) for p in partitions]
        for partition in partitions:
            if len(entries) >= config.max_entries:
                result["warnings"].append("Inventory entry limit reached; additional partitions were not inventoried.")
                break
            backend.max_entries = config.max_entries - len(entries)
            progress(f"Listing {partition.filesystem} at sector {partition.offset}...")
            entries.extend(backend.entries(partition))
        regular_count = sum(entry.is_file for entry in entries)
        if regular_count > config.max_files:
            result["warnings"].append(f"Inventory contains {regular_count} regular files; content analysis is limited to the first {config.max_files} regular files.")
        budget = config.max_total_mb * 1024 * 1024
        cap = config.max_file_mb * 1024 * 1024
        total = scanned = 0
        for entry in entries:
            if not entry.is_file:
                entry.content_status = "metadata_only"
        with tempfile.TemporaryDirectory(prefix="disktriage-") as scratch:
            scratch = Path(scratch)
            staged = {}
            for index, entry in enumerate(entries):
                check_cancel()
                if not entry.is_file:
                    entry.content_status = "metadata_only"
                    continue
                if artifact_kind(entry.path) in {"chrome", "firefox", "shortcut"}:
                    entry.artifact_status = "not_parsed"
                findings.extend(metadata_findings(entry, config.keywords))
                for name in ("created", "modified", "accessed", "changed"):
                    value = getattr(entry, name)
                    if value:
                        events.append(Event(value, "file_" + name, entry.id, entry.path))
                if entry.reallocated:
                    entry.content_status = "reallocated_not_read"
                    entry.recovery_status = "reallocated_not_recovered"
                    continue
                if scanned >= config.max_files:
                    entry.content_status = "file_limit"
                    continue
                scanned += 1
                if entry.size > cap:
                    entry.content_status = "size_limit"
                    if entry.deleted:
                        entry.recovery_status = "size_limit"
                    continue
                if total + entry.size > budget:
                    entry.content_status = "total_byte_limit"
                    if entry.deleted:
                        entry.recovery_status = "total_byte_limit"
                    continue
                if scanned == 1 or scanned % 25 == 0:
                    progress(f"Reading file {scanned}: {entry.path}")
                extracted = scratch / f"file-{index}.bin"
                audit("file_read_started", file_id=entry.id, path=entry.path, size=entry.size)
                try:
                    entry.bytes_read = backend.extract(entry, extracted, min(cap, budget - total))
                    total += entry.bytes_read
                    entry.sha256 = sha256_file(extracted)
                    complete = entry.bytes_read == entry.size
                    entry.content_status = "complete" if complete else "size_mismatch"
                    if not complete:
                        result["warnings"].append(f"{entry.id}: expected {entry.size} bytes, extracted {entry.bytes_read}; content analysis skipped.")
                    if entry.deleted:
                        # Never preserve an executable extension or trust a source pathname.
                        relative = f"recovered/p{entry.partition}-{entry.inode}-{index}.bin"
                        shutil.copyfile(extracted, output / relative)
                        entry.recovered_path = relative
                        entry.recovery_status = "bytes_recovered_unverified" if complete else "partial"
                    if complete:
                        data = extracted.read_bytes()
                        findings.extend(content_findings(entry, data, config.entropy_threshold))
                        entry.ml_features = extract_features(entry, data)
                        if artifact_kind(entry.path):
                            staged[entry.id] = extracted
                        if artifact_kind(entry.path) == "shortcut":
                            try:
                                events.append(shortcut(data, entry.id))
                                entry.artifact_status = "complete"
                            except (ValueError, OverflowError) as exc:
                                entry.artifact_status = "error"
                                result["warnings"].append(f"Shortcut {entry.path}: {exc}")
                    audit("file_read_finished", file_id=entry.id, bytes=entry.bytes_read, sha256=entry.sha256, status=entry.content_status)
                except (BackendError, OSError) as exc:
                    total += getattr(exc, "bytes_read", 0)
                    entry.content_status = "read_error"
                    if entry.deleted:
                        entry.recovery_status = "failed"
                    result["warnings"].append(f"{entry.id} {entry.path}: {exc}")
                    audit("file_read_failed", file_id=entry.id, error=str(exc))
                finally:
                    if entry.id not in staged:
                        extracted.unlink(missing_ok=True)
            companions_by_path = defaultdict(list)
            for candidate in entries:
                if not candidate.deleted and artifact_kind(candidate.path) == "sidecar":
                    companions_by_path[(candidate.partition, candidate.path.lower())].append(candidate)
            for db_index, entry in enumerate(entries):
                check_cancel()
                kind = artifact_kind(entry.path)
                if kind not in {"chrome", "firefox"} or entry.id not in staged:
                    continue
                db_dir = scratch / f"db-{db_index}"
                db_dir.mkdir()
                base = "History" if kind == "chrome" else "places.sqlite"
                db = db_dir / base
                shutil.copyfile(staged[entry.id], db)
                if entry.deleted:
                    entry.artifact_status = "incomplete"
                    result["warnings"].append(f"Deleted browser database {entry.path}: WAL sidecars are not paired because generation cannot be verified.")
                else:
                    parent = PurePosixPath(entry.path).parent
                    for suffix in ("-wal", "-shm"):
                        companions = companions_by_path[(entry.partition, str(parent / (base + suffix)).lower())]
                        if len(companions) == 1 and companions[0].id in staged:
                            shutil.copyfile(staged[companions[0].id], db_dir / (base + suffix))
                        elif companions:
                            entry.artifact_status = "incomplete"
                            result["warnings"].append(f"{entry.path}: {suffix} unavailable or ambiguous; browser history may be incomplete.")
                try:
                    history, truncated = browser_history(db, kind, entry.id, config.max_history)
                    events.extend(history)
                    entry.artifact_status = "truncated" if truncated else entry.artifact_status if entry.artifact_status == "incomplete" else "complete"
                    if truncated:
                        result["warnings"].append(f"{entry.path}: browser visits limited to {config.max_history} earliest records.")
                    audit("browser_extracted", file_id=entry.id, visits=len(history), truncated=truncated)
                except Exception as exc:
                    entry.artifact_status = "error"
                    result["warnings"].append(f"Browser database {entry.path}: {exc}")
            for event in events:
                if event.kind not in {"browser_visit", "recent_shortcut"}:
                    continue
                matches = keyword_matches(unquote(event.detail) + " " + json.dumps(event.data), config.keywords)
                if matches:
                    findings.append(Finding(event.source_id, "activity_keyword", 35,
                                            "User-activity artifact contains configured keywords.",
                                            {"keywords": matches, "time": event.time, "detail": event.detail}))
        if model:
            from .ml import predict
            model_digest = model["sha256"]
            development_images = {c["image_sha256"] for c in model.get("training", {}).get("cases", [])}
            if result["integrity"]["before"] in development_images:
                result["warnings"].append("ML model was developed on this image. Its predictions here are in-sample, not independent evaluation.")
            indexed_findings = defaultdict(list)
            for finding in findings:
                indexed_findings[finding.file_id].append(finding)
            for entry in entries:
                if entry.content_status != "complete":
                    continue
                probability = predict(model, entry, indexed_findings[entry.id])
                entry.ml_probability = round(probability, 8)
                result["ml"]["predictions"] += 1
                if probability >= model["threshold"]:
                    findings.append(Finding(entry.id, "ml_classifier", 30,
                                            "Experimental content classifier suggests review. Its uncalibrated output is not evidence of wrongdoing.",
                                            {"probability": round(probability, 5), "model_sha256": model_digest}))
        result["status"] = "completed"
    except (KeyboardInterrupt, AnalysisCancelled):
        result["status"] = "interrupted"
        result["error"] = "Analysis interrupted by the user; report contains partial results."
        audit("analysis_interrupted")
    except Exception as exc:
        result["status"] = "failed"
        result["error"] = f"{type(exc).__name__}: {exc}"
        audit("analysis_failed", error=result["error"])
    finally:
        progress("Hashing source image after analysis...")
        try:
            result["integrity"]["after"] = sha256_file(image)
            final_stat = image.stat()
            result["integrity"]["metadata_unchanged"] = (original_stat.st_size, original_stat.st_mtime_ns) == (final_stat.st_size, final_stat.st_mtime_ns)
            result["integrity"]["verified"] = bool(result["integrity"]["before"]) and result["integrity"]["before"] == result["integrity"]["after"]
            if not result["integrity"]["verified"] and (result["integrity"]["before"] is not None or result["status"] != "interrupted"):
                result["status"] = "integrity_failed"
            elif not result["integrity"]["metadata_unchanged"]:
                result["warnings"].append("Source modification time changed even though the before/after hashes match.")
        except OSError as exc:
            result["status"] = "integrity_failed"
            result["warnings"].append(f"Post-analysis hash failed: {exc}")
        result["warnings"].extend(backend.warnings)
        scores = Counter()
        by_file = defaultdict(dict)
        for finding in findings:
            weights = by_file[finding.file_id]
            weights[finding.rule] = max(weights.get(finding.rule, 0), finding.score)
        # Repeated browser visits do not artificially multiply the same rule's weight.
        for entry in entries:
            entry.score = min(100, sum(by_file[entry.id].values()))
            scores[entry.content_status] += 1
        result["files"] = [asdict(e) for e in entries]
        result["findings"] = [asdict(f) for f in findings]
        result["events"] = [asdict(e) for e in sorted(events, key=lambda e: (e.time or "9999", e.source_id, e.kind))]
        result["finished_at"] = utc_now()
        result["duration_seconds"] = round(time.monotonic() - started, 3)
        result["summary"] = {"files": len(entries), "regular_files": sum(e.is_file for e in entries),
                             "flagged_files": sum(e.score > 0 for e in entries), "findings": len(findings),
                             "deleted_entries": sum(e.deleted and e.is_file for e in entries),
                             "recovered_files": sum(bool(e.recovered_path) for e in entries),
                             "events": len(events), "content_coverage": dict(scores),
                             "bytes_extracted": sum(e.bytes_read for e in entries)}
        result["summary"]["read_budget_bytes"] = total
        result["summary"]["artifact_coverage"] = dict(Counter(e.artifact_status for e in entries if e.artifact_status))
        if result["status"] == "completed" and (result["warnings"] or any(e.is_file and e.content_status != "complete" for e in entries)):
            result["status"] = "completed_with_warnings"
        audit("case_finished", status=result["status"], integrity=result["integrity"], summary=result["summary"])
        write_json(output / "case.json", result)
        for name in ("files", "findings", "events"):
            write_json(output / (name + ".json"), result[name])
        with (output / "timeline.csv").open("w", newline="", encoding="utf-8") as stream:
            writer = csv.writer(stream)
            writer.writerow(["time_utc", "kind", "source_id", "detail", "data"])
            for event in result["events"]:
                # Prevent formula evaluation when opened in spreadsheet software.
                cells = [event["time"] or "", event["kind"], event["source_id"], event["detail"], json.dumps(event["data"])]
                writer.writerow(["'" + c if c.startswith(("=", "+", "-", "@", "\t", "\r", "\n")) else c for c in cells])
        write_report(output, result)
        write_manifest(output)
    return result
