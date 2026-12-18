"""1.7.0: an uploaded file name can never place the file outside the upload folder."""
import pathlib

import pytest

from vulnscan.server import _upload_dest


@pytest.mark.parametrize("name,expected", [
    ("/etc/passwd", "etc/passwd"),              # absolute: was written to /etc/passwd before 1.7.0
    ("../../x", "x"),
    ("C:/Windows/x", "Windows/x"),               # drive letter: would change drive on Windows
    ("C:\\Windows\\x", "Windows/x"),
    ("src/app/main.py", "src/app/main.py"),
    ("./a.py", "a.py"),
    ("a/../../b", "a/b"),
])
def test_upload_names_stay_inside(tmp_path, name, expected):
    base = tmp_path.resolve()
    dest = _upload_dest(base, name)
    assert dest is not None and dest.relative_to(base).as_posix() == expected


@pytest.mark.parametrize("name", ["", "..", "/", "./..", "C:"])
def test_empty_names_are_skipped(tmp_path, name):
    assert _upload_dest(tmp_path.resolve(), name) is None


def test_symlink_inside_upload_cannot_escape(tmp_path):
    base = (tmp_path / "up").resolve()
    base.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    try:
        (base / "link").symlink_to(outside, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("no symlinks here")
    assert _upload_dest(base, "link/x") is None
