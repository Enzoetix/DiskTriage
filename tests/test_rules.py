from io import BytesIO
import random
import struct
import zipfile

from PIL import Image
import pytest

from disktriage.models import FileEntry
from disktriage.rules import content_findings, entropy, identify, image_end, keyword_matches


def entry(path="/sample.txt"):
    return FileEntry("p0:1:0", 0, "1", path, 0, mode="r/rrwx------")


def test_real_image_boundaries_and_appended_data():
    for fmt, kind, extension in (("PNG", "png", "png"), ("JPEG", "jpeg", "jpg")):
        buffer = BytesIO()
        Image.new("RGB", (8, 8), "blue").save(buffer, format=fmt)
        original = buffer.getvalue()
        assert image_end(original, kind) == len(original)
        assert not any(f.rule == "appended_image_data" for f in content_findings(entry("/a." + extension), original))
        findings = content_findings(entry("/a." + extension), original + b"HIDDEN")
        assert next(f for f in findings if f.rule == "appended_image_data").evidence["trailing_bytes"] == 6


def test_jpeg_marker_inside_metadata_is_not_image_end():
    buffer = BytesIO()
    Image.new("RGB", (4, 4)).save(buffer, format="JPEG")
    original = buffer.getvalue()
    metadata = b"literal \xff\xd9 marker"
    image = original[:2] + b"\xff\xe1" + struct.pack(">H", len(metadata) + 2) + metadata + original[2:]
    assert image_end(image, "jpeg") == len(image)


def test_pe_requires_signature_and_office_is_not_mislabelled_zip():
    assert identify(b"MZ plain text")[0] == "unknown"
    data = bytearray(256)
    data[:2] = b"MZ"
    data[60:64] = (128).to_bytes(4, "little")
    data[128:132] = b"PE\0\0"
    assert "extension_mismatch" in {f.rule for f in content_findings(entry("/invoice.pdf"), bytes(data))}
    assert "extension_mismatch" not in {f.rule for f in content_findings(entry("/extension.pyd"), bytes(data))}
    buffer = BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("[Content_Types].xml", "<Types/>")
        archive.writestr("word/document.xml", "<document/>")
    assert identify(buffer.getvalue())[0] == "word"
    assert not content_findings(entry("/report.docx"), buffer.getvalue())


def test_entropy_and_keyword_boundaries():
    assert entropy(b"") == 0
    assert entropy(b"a" * 1000) == 0
    data = random.Random(7).randbytes(65536)
    assert entropy(data) > 7.9
    assert "high_entropy" in {f.rule for f in content_findings(entry(), data)}
    assert keyword_matches("/password.txt", ["password"]) == ["password"]
    assert keyword_matches("/passwordless.txt", ["password"]) == []


@pytest.mark.parametrize("data", [b"", b"\xff\xd8\xff", b"\xff\xd8\xff\xe1\xff\xff", b"\x89PNG\r\n\x1a\n\xff\xff\xff\xffIEND"])
def test_truncated_images_do_not_raise(data):
    image_end(data, "jpeg")
    image_end(data, "png")
