from io import BytesIO
import json
import sys

import pytest

from disktriage.backend import ExtractionError, SleuthKit
from disktriage.engine import Config, run
from disktriage.integrity import verify_outputs
from disktriage.models import FileEntry, Partition
from test_engine import FakeBackend


def test_metadata_stdout_limit_and_failed_byte_count():
    backend = object.__new__(SleuthKit)
    backend.timeout = 2
    with pytest.raises(ExtractionError) as error:
        backend._copy_process([sys.executable, "-c", "import sys;sys.stdout.buffer.write(b'a'*1000)"], BytesIO(), 100)
    assert error.value.bytes_read == 101


def test_inventory_limit_records_incomplete_coverage():
    backend = object.__new__(SleuthKit)
    backend.max_entries = 1
    backend.warnings = []
    backend.run = lambda *args: "0|/a|30|r/r|0|0|2|1|2|3|4\n0|/b|31|r/r|0|0|3|1|2|3|4"
    assert len(backend.entries(Partition(0, "test"))) == 1
    assert "incomplete" in backend.warnings[0]


@pytest.mark.parametrize("settings", [{"max_files": 0}, {"max_listing_mb": -1}, {"offset": -1}, {"sector_size": 333}, {"entropy_threshold": float('nan')}])
def test_programmatic_config_rejects_bad_limits(settings):
    with pytest.raises(ValueError):
        Config("unused.img", "unused", **settings).validate()


def test_failed_reads_consume_budget(monkeypatch, tmp_path):
    class Failed(FakeBackend):
        def entries(self, partition):
            return [FileEntry(str(i), 0, str(30 + i), f"/{i}.txt", 10, mode="r/r") for i in range(2)]
        def extract(self, *args):
            raise ExtractionError("Native command failed", 1024 * 1024)
    monkeypatch.setattr("disktriage.engine.SleuthKit", Failed)
    image = tmp_path / "image.img"
    image.write_bytes(b"source")
    result = run(Config(str(image), str(tmp_path / "case"), max_total_mb=1), progress=lambda *a: None)
    assert [f["content_status"] for f in result["files"]] == ["read_error", "total_byte_limit"]
    assert result["summary"]["read_budget_bytes"] == 1024 * 1024


def test_manifest_rejects_empty_and_escaping_records(tmp_path):
    manifest = tmp_path / "manifest.json"
    manifest.write_text(json.dumps({"algorithm": "sha256", "files": {}}))
    with pytest.raises(ValueError, match="nonempty"):
        verify_outputs(tmp_path)
    manifest.write_text(json.dumps({"algorithm": "sha256", "files": {"../outside": "0" * 64}}))
    assert not verify_outputs(tmp_path)["verified"]


def test_manifest_rejects_unexpected_outputs(monkeypatch, tmp_path):
    monkeypatch.setattr("disktriage.engine.SleuthKit", FakeBackend)
    image = tmp_path / "image.img"
    image.write_bytes(b"source")
    output = tmp_path / "case"
    run(Config(str(image), str(output)), progress=lambda *a: None)
    (output / "unexpected.txt").write_text("new file")
    assert verify_outputs(output)["unexpected_files"] == ["unexpected.txt"]
