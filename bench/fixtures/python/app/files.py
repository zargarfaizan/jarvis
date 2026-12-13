"""Serving and staging of uploaded files."""

import os
import tempfile
from pathlib import Path

UPLOAD_ROOT = "/srv/uploads"


def read_upload(filename):
    with open(os.path.join(UPLOAD_ROOT, filename), "rb") as fh:
        return fh.read()


def read_upload_checked(filename):
    root = Path(UPLOAD_ROOT).resolve()
    target = (root / filename).resolve()
    if not target.is_relative_to(root):
        raise PermissionError("path escapes upload folder")
    return target.read_bytes()


def staging_path():
    return tempfile.mktemp(suffix=".upload")


def staging_file():
    fd, path = tempfile.mkstemp(suffix=".upload")
    return os.fdopen(fd, "wb"), path
