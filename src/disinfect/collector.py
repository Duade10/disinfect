"""Read file metadata and, when requested, hash and inspect the same open file."""

from __future__ import annotations

import hashlib
import os
import stat
from pathlib import Path

from .models import FileFact

MAX_CONTENT_BYTES = 1024 * 1024


def read_regular(
    fd: int, metadata: os.stat_result, *, content: bool = False
) -> tuple[str, str | None]:
    opened = os.fstat(fd)
    if (
        not stat.S_ISREG(metadata.st_mode)
        or not os.path.samestat(opened, metadata)
        or opened.st_ctime_ns != metadata.st_ctime_ns
    ):
        raise OSError("file changed before inspection")
    if content and metadata.st_size > MAX_CONTENT_BYTES:
        raise OSError(f"content exceeds collection limit of {MAX_CONTENT_BYTES} bytes")
    hasher = hashlib.sha256()
    data = bytearray()
    while chunk := os.read(fd, MAX_CONTENT_BYTES):
        hasher.update(chunk)
        if content:
            if len(data) + len(chunk) > MAX_CONTENT_BYTES:
                raise OSError(f"content exceeds collection limit of {MAX_CONTENT_BYTES} bytes")
            data.extend(chunk)
    after = os.fstat(fd)
    if (after.st_ctime_ns, after.st_mtime_ns, after.st_size) != (
        metadata.st_ctime_ns,
        metadata.st_mtime_ns,
        metadata.st_size,
    ):
        raise OSError("file changed during inspection")
    return hasher.hexdigest(), data.decode("utf-8", errors="replace") if content else None


def collect_file(
    path: str, *, include_hash: bool = False, include_content: bool = False
) -> FileFact:
    target = Path(path)
    try:
        metadata = target.lstat()
    except (FileNotFoundError, NotADirectoryError):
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

    digest = content = error = None
    if kind == "file" and (include_hash or include_content):
        try:
            fd = os.open(target, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            try:
                digest, content = read_regular(fd, metadata, content=include_content)
            finally:
                os.close(fd)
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
