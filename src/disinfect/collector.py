"""Read-only file collector for the first MVP slice."""

from __future__ import annotations

import hashlib
import os
import stat
from pathlib import Path

from .models import FileFact


def collect_file(path: str, *, include_hash: bool = False, include_content: bool = False) -> FileFact:
    target = Path(path)
    try:
        metadata = target.lstat()
    except FileNotFoundError:
        return FileFact(path=str(target), exists=False, type="missing")
    except OSError as exc:
        return FileFact(path=str(target), exists=False, type="missing", error=str(exc))

    kind = "other"
    if stat.S_ISREG(metadata.st_mode):
        kind = "file"
    elif stat.S_ISDIR(metadata.st_mode):
        kind = "directory"
    elif stat.S_ISLNK(metadata.st_mode):
        kind = "symlink"

    digest = None
    content = None
    error = None
    if kind == "file" and (include_hash or include_content):
        try:
            data = target.read_bytes()
            if include_hash:
                digest = hashlib.sha256(data).hexdigest()
            if include_content:
                content = data.decode("utf-8", errors="replace")
        except OSError as exc:
            error = str(exc)

    return FileFact(
        path=str(target),
        exists=True,
        type=kind,
        owner=metadata.st_uid,
        group=metadata.st_gid,
        mode=stat.S_IMODE(metadata.st_mode),
        size=metadata.st_size,
        sha256=digest,
        content=content,
        error=error,
    )


def canonical_path(path: str) -> str:
    return os.path.abspath(os.path.normpath(path))
