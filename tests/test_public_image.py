"""Published MD5 values are benchmark references, not integrity algorithms."""
import hashlib
from pathlib import Path

import pytest

from disktriage.backend import BackendError, find_tools
from disktriage.engine import Config, run

EXPECTED = {
    "res1.dat": "9036637712b491904cd0bfbdbe648453",
    "sing1.dat": "59b20779f69ff9f0ac5fcd2c38835a79",
    "mult1.dat": "ffd27bd782bdce67750b6b9ee069d2ef",
    "mult1.dat:ADS": "ba1b9eedb1c091ddca253d35dde8f616",
    "frag1.dat": "7a3bc5b763bef201202108f4ba128149",
    "frag2.dat": "0e80ab84ef0087e60dfc67b88a1cf13e",
    "mult2.dat": "59cf0e9cd107bc1e75afb7374f6e05bb",
    "frag3.dat": "21121699487f3fbbdb9a4b3391b6d3e0",
    "sing2.dat": "c229626f6a71b167ad7e50c4f2fccdb1",
}


def test_public_ntfs_reference_recoveries(tmp_path):
    root = Path(__file__).resolve().parents[1]
    image = root / "demo/public/7-undel-ntfs/7-ntfs-undel.dd"
    if not image.exists():
        pytest.skip("Run scripts/fetch_public_demo.py to include the public recovery benchmark")
    try:
        find_tools()
    except BackendError:
        pytest.skip("Sleuth Kit required")
    assert hashlib.md5(image.read_bytes()).hexdigest() == "e7dbb96759d9cd62b729463ebfe61dab"
    output = tmp_path / "public"
    result = run(Config(str(image), str(output)), progress=lambda *args: None)
    assert result["integrity"]["verified"]
    observed = {}
    for file in result["files"]:
        if file["recovered_path"]:
            observed[Path(file["path"]).name] = hashlib.md5((output / file["recovered_path"]).read_bytes()).hexdigest()
    assert observed == EXPECTED


def test_ext4_file_extraction(tmp_path):
    root = Path(__file__).resolve().parents[1]
    image = root / "demo/ext4.img"
    if not image.exists():
        pytest.skip("Optional locally created ext4 fixture not present")
    try:
        find_tools()
    except BackendError:
        pytest.skip("Sleuth Kit required")
    result = run(Config(str(image), str(tmp_path / "ext4")), progress=lambda *args: None)
    assert result["partitions"][0]["filesystem"].lower() == "ext4"
    file = next(f for f in result["files"] if f["path"] == "/readme.txt")
    assert file["sha256"] == hashlib.sha256(b"Ordinary file\n").hexdigest()
    assert result["integrity"]["verified"]
