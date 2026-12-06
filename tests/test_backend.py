import sys

import pytest

from disktriage.backend import BackendError, SleuthKit
from disktriage.models import FileEntry


def backend():
    obj = object.__new__(SleuthKit)
    obj.warnings = []
    obj.audit = lambda *args, **kwargs: None
    obj.timeout = 2
    return obj


def test_deleted_files_and_ntfs_metadata_are_classified_correctly():
    obj = backend()
    obj.run = lambda *args: (
        "0|/folder/a|b.txt (deleted)|97-128-2|-/rrwx------|0|0|12|1|2|3|4\n"
        "0|/folder/a.txt ($FILE_NAME)|97-48-3|r/rrwx------|0|0|80|1|2|3|4\n"
        "0|/folder/reused.txt (deleted-realloc)|98-128-2|r/rrwx------|0|0|10|1|2|3|4\n"
        "0|/$notes.txt|99-128-2|r/rrwx------|0|0|10|1|2|3|4\n"
    )
    from disktriage.models import Partition
    files = obj.entries(Partition(2048, "NTFS"))
    assert files[0].path == "/folder/a|b.txt"
    assert files[0].deleted and files[0].is_file
    assert not files[1].is_file
    assert files[2].reallocated
    assert files[3].is_file


def test_extraction_bounds_failure_and_timeout(tmp_path):
    obj = backend()
    item = FileEntry("x", 0, "1", "/x", 10, mode="r/r")
    obj.command = lambda *args: [sys.executable, "-c", "import sys; sys.stdout.buffer.write(b'x'*20)"]
    with pytest.raises(BackendError, match="exceeds"):
        obj.extract(item, tmp_path / "too-large", 10)
    assert not (tmp_path / "too-large").exists()
    obj.command = lambda *args: [sys.executable, "-c", "import sys; print('bad',file=sys.stderr); sys.exit(1)"]
    with pytest.raises(BackendError):
        obj.extract(item, tmp_path / "error", 10)
    assert not (tmp_path / "error").exists()
    obj.timeout = 0.1
    obj.command = lambda *args: [sys.executable, "-c", "import time; time.sleep(10)"]
    with pytest.raises(BackendError):
        obj.extract(item, tmp_path / "timeout", 10)
    assert not (tmp_path / "timeout").exists()
