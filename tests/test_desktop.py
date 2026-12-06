from io import BytesIO
import json
from pathlib import Path
import time
import sys
import zipfile

import pytest

from disktriage.backend import SleuthKit
from disktriage.desktop_support import AnalysisJob, StateStore, build_config, case_overview, load_library
from disktriage.engine import Config, run
from disktriage.models import AnalysisCancelled
from scripts.download_demo_images import extract_archive
from test_engine import FakeBackend


def form(tmp_path):
    image = tmp_path / "sample.img"
    image.write_bytes(b"evidence")
    return {"image": str(image), "parent": str(tmp_path / "cases"), "name": "case-one"}


def test_form_creates_only_configuration(tmp_path):
    values = form(tmp_path)
    config = build_config(values)
    assert config.max_file_mb == 64
    assert config.filesystem is None
    assert not Path(config.output).exists()
    config = build_config({**values, "offset": "2048", "filesystem": "ntfs", "keywords": ""})
    assert config.offset == 2048 and config.filesystem == "ntfs" and not config.keywords


@pytest.mark.parametrize("change", [{"name": "../escape"}, {"name": ""}, {"offset": "two"}, {"max_file_mb": "-1"},
                                    {"filesystem": "other"}, {"image": "missing.img"}, {"sector_size": "333"}])
def test_invalid_form_cannot_start(tmp_path, change):
    with pytest.raises((ValueError, OSError)):
        build_config({**form(tmp_path), **change})


def test_existing_case_is_never_overwritten(tmp_path):
    values = form(tmp_path)
    (tmp_path / "cases/case-one").mkdir(parents=True)
    with pytest.raises(ValueError, match="already exists"):
        build_config(values)


def test_state_recovers_from_corruption(tmp_path):
    store = StateStore(tmp_path)
    store.save({"theme": "dark", "recent": [{"folder": "case", "image": "sample.img", "status": "completed"}]})
    assert store.load()["theme"] == "dark"
    store.path.write_text("broken")
    assert store.load() == {}
    store.path.write_text(json.dumps({"theme": "arbitrary", "recent": "bad"}))
    assert store.load()["theme"] == "light" and store.load()["recent"] == []


def test_library_rejects_path_escape(tmp_path):
    root = tmp_path / "library"; root.mkdir()
    (tmp_path / "outside.img").write_bytes(b"source")
    (root / "catalog.json").write_text(json.dumps({"schema": "disktriage-demo-library-v1", "images": [{"image": "../outside.img"}]}))
    with pytest.raises(ValueError, match="outside"):
        load_library(root)


def test_download_archive_cannot_escape(tmp_path):
    buffer = BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive: archive.writestr("../escape.img", b"bad")
    with pytest.raises(ValueError, match="Unsafe"):
        extract_archive(buffer.getvalue(), tmp_path / "library")
    assert not (tmp_path / "escape.img").exists()


def test_cancel_during_first_hash_saves_unverified_partial_case(monkeypatch, tmp_path):
    monkeypatch.setattr("disktriage.engine.SleuthKit", FakeBackend)
    image = tmp_path / "source.img"; image.write_bytes(b"unchanged")
    result = run(Config(str(image), str(tmp_path / "case")), progress=lambda t: None, cancel=lambda: True)
    assert result["status"] == "interrupted"
    assert not result["integrity"]["verified"]
    assert (tmp_path / "case/report.html").is_file()
    assert image.read_bytes() == b"unchanged"


def test_native_cancellation_stops_blocked_process():
    backend = object.__new__(SleuthKit); backend.timeout = 10
    def cancelled(): raise AnalysisCancelled()
    backend.cancel_check = cancelled
    start = time.monotonic()
    with pytest.raises(AnalysisCancelled):
        backend._copy_process([sys.executable, "-c", "import time;time.sleep(10)"], BytesIO(), 100)
    assert time.monotonic() - start < 5


def test_filesystem_override_is_explicit_and_not_applied_to_partition_parser():
    backend = object.__new__(SleuthKit)
    backend.filesystem = "ntfs"; backend.image = "sample.img"; backend.sector_size = 512
    backend.tools = {name: name for name in ("mmls", "fsstat", "icat")}
    assert "-f" not in backend.command("mmls")
    assert backend.command("fsstat")[5:7] == ["-f", "ntfs"]


@pytest.mark.parametrize("data", [{"summary": "bad", "integrity": {}},
    {"status": "completed", "image": "source.img", "summary": {"regular_files": 1, "flagged_files": 0, "recovered_files": 0}, "integrity": {"verified": True, "before": "0" * 64, "after": "1" * 64}},
    {"status": ["malformed"], "summary": {}, "integrity": {}}])
def test_imported_case_metadata_is_validated(tmp_path, data):
    (tmp_path / "case.json").write_text(json.dumps(data))
    with pytest.raises(ValueError):
        case_overview(tmp_path)


def test_real_background_analysis_job(tmp_path):
    image = Path(__file__).resolve().parents[1] / "demo/disk.img"
    if not image.is_file(): pytest.skip("Requires the local NTFS fixture")
    job = AnalysisJob(Config(str(image), str(tmp_path / "background-case")))
    job.start()
    deadline = time.monotonic() + 45
    result = None
    try:
        while time.monotonic() < deadline:
            message = job.events.get(timeout=30)
            if message["event"] == "error": pytest.fail(message["text"])
            if message["event"] == "done": result = message["result"]; break
        assert result is not None and result["status"] == "completed"
        assert result["integrity"]["verified"]
        job.process.join(timeout=5)
        assert not job.process.is_alive()
    finally:
        if job.process.is_alive(): job.process.terminate(); job.process.join(timeout=5)
        job.close()
