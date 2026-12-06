from pathlib import Path
import base64
import hashlib
import json
import re

import pytest

from disktriage.cli import verify_case
from disktriage.engine import Config, run
from disktriage.evaluate import evaluate
from disktriage.models import FileEntry, Partition


class FakeBackend:
    audit = None
    warnings = []

    def __init__(self, image, *args):
        self.image = Path(image)

    def version(self):
        return "test"

    def partitions(self, *args):
        return [Partition(0, "test", "NTFS")]

    def entries(self, partition):
        return [FileEntry("p0:1:0", 0, "1-128-2", "/<script>alert(1)</script>.txt", 4, True, mode="-/r")]

    def extract(self, entry, path, max_bytes):
        path.write_bytes(b"test")
        return 4


def test_integrity_recovery_escaping_and_manifest(monkeypatch, tmp_path):
    monkeypatch.setattr("disktriage.engine.SleuthKit", FakeBackend)
    image = tmp_path / "image.img"
    image.write_bytes(b"source bytes")
    out = tmp_path / "case"
    case = run(Config(str(image), str(out)), progress=lambda *args: None)
    assert case["integrity"]["verified"]
    assert case["summary"]["recovered_files"] == 1
    html = (out / "report.html").read_text(encoding="utf-8")
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;" in html
    # The only executable content is the fixed, hash-authorized theme controller.
    scripts = re.findall(r"<script>(.*?)</script>", html, re.DOTALL)
    assert len(scripts) == 1
    digest = base64.b64encode(hashlib.sha256(scripts[0].encode("utf-8")).digest()).decode("ascii")
    assert f"script-src 'sha256-{digest}'" in html
    assert "alert(1)" not in scripts[0]
    assert verify_case(out) == 0
    (out / case["files"][0]["recovered_path"]).write_bytes(b"tamper")
    assert verify_case(out) == 1
    with pytest.raises(ValueError, match="already exists"):
        run(Config(str(image), str(out)))


def test_external_source_mutation_is_reported(monkeypatch, tmp_path):
    class MutatingBackend(FakeBackend):
        def entries(self, partition):
            self.image.write_bytes(b"changed externally")
            return []
    monkeypatch.setattr("disktriage.engine.SleuthKit", MutatingBackend)
    image = tmp_path / "image.img"
    image.write_bytes(b"original")
    case = run(Config(str(image), str(tmp_path / "case")), progress=lambda *args: None)
    assert not case["integrity"]["verified"]
    assert case["status"] == "integrity_failed"


def test_failed_analysis_still_hashes_and_reports(monkeypatch, tmp_path):
    class FailingBackend(FakeBackend):
        def partitions(self, *args):
            raise ValueError("bad image")
    monkeypatch.setattr("disktriage.engine.SleuthKit", FailingBackend)
    image = tmp_path / "image.img"
    image.write_bytes(b"bad")
    case = run(Config(str(image), str(tmp_path / "case")), progress=lambda *args: None)
    assert case["status"] == "failed"
    assert case["integrity"]["verified"]
    assert "bad image" in case["error"]


def test_real_ntfs_disk_end_to_end(tmp_path):
    root = Path(__file__).resolve().parents[1]
    image = root / "demo" / "disk.img"
    if not image.exists():
        pytest.skip("Generate the NTFS demo with scripts/create_demo.py for real-image integration tests")
    from disktriage.backend import BackendError, find_tools
    try:
        find_tools()
    except BackendError:
        pytest.skip("Sleuth Kit is required for integration tests")
    out = tmp_path / "real-case"
    result = run(Config(str(image), str(out)), progress=lambda *args: None)
    evaluation = evaluate(out / "case.json", root / "demo" / "truth.json")
    assert result["partitions"][0]["offset"] == 2048
    assert result["status"] == "completed"
    assert evaluation["detection_rate"] == 1
    assert evaluation["hash_verified_recoveries"] == 1
    assert evaluation["false_positive_files"] == 0
    assert result["integrity"]["verified"]
    assert len([event for event in result["events"] if event["kind"] == "browser_visit"]) == 2
    assert verify_case(out) == 0
