"""Download Brian Carrier's public NTFS recovery benchmark with its license."""
import argparse
import hashlib
from io import BytesIO
from pathlib import Path
import urllib.request
import zipfile

URL = "https://raw.githubusercontent.com/sleuthkit/sleuthkit_test_data/abcb05bd7f01313115d213dcd83826989fe93535/from_brian/7-undel-ntfs.zip"
SHA256 = "be2a85eb4e4e210d0c974254483d5ecacd4ea23f1e19f2110249ba306f72b5b7"


def fetch(output):
    output = Path(output).resolve()
    if output.exists():
        raise SystemExit("Choose a new output directory")
    with urllib.request.urlopen(URL, timeout=60) as response:
        data = response.read(1024 * 1024)
    if hashlib.sha256(data).hexdigest() != SHA256:
        raise SystemExit("Download hash does not match the pinned benchmark")
    with zipfile.ZipFile(BytesIO(data)) as archive:
        for item in archive.infolist():
            target = (output / item.filename).resolve()
            if not target.is_relative_to(output) or item.file_size > 10 * 1024 * 1024:
                raise SystemExit("Unsafe archive entry")
        output.mkdir(parents=True)
        archive.extractall(output)
    print(output / "7-undel-ntfs" / "7-ntfs-undel.dd")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", default="demo/public")
    fetch(parser.parse_args().out)
