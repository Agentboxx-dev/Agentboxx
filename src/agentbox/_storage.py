"""Local evidence storage. No signing or verification decisions live here."""
import json
import os
import stat
import tempfile
from contextlib import contextmanager
from pathlib import Path


def present(path: Path) -> bool:
    """Only a missing file permits creation. Propagate access errors."""
    try:
        mode = path.lstat().st_mode
    except FileNotFoundError:
        return False
    if stat.S_ISDIR(mode):
        raise IsADirectoryError(str(path))
    if not stat.S_ISREG(mode):
        raise ValueError("Expected a regular evidence file")
    return True


@contextmanager
def locked_log(path: Path):
    """Exclude concurrent recorder operations and recovery without a stale lock file."""
    with path.open("r+b") as log:
        if os.name == "nt":
            import msvcrt

            # Windows locks also deny reads of the locked range. Reserve one
            # byte beyond normal log data, without extending the file.
            log.seek(1 << 40)
            msvcrt.locking(log.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl

            fcntl.flock(log.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        # Closing the descriptor releases either lock, including on process exit.
        yield log


def _write(file, data: bytes) -> None:
    if file.write(data) != len(data):
        raise OSError("Short evidence write")
    file.flush()
    os.fsync(file.fileno())


def append_record(path: Path, record: dict, expected_size: int) -> int:
    data = (json.dumps(record, ensure_ascii=False) + os.linesep).encode("utf-8")
    with path.open("ab") as log:
        if os.fstat(log.fileno()).st_size != expected_size:
            raise OSError("Log changed outside this writer")
        _write(log, data)
    return expected_size + len(data)


def publish_json(path: Path, value: dict) -> None:
    """Expose a complete sidecar only after its data has reached the filesystem."""
    tmp = tempfile.NamedTemporaryFile(dir=path.parent, prefix=".agentbox-", delete=False)
    staging = Path(tmp.name)
    try:
        with tmp:
            _write(tmp, json.dumps(value, indent=2).encode("utf-8"))
        # Publish without replacing a file that appeared during the write.
        # Windows rename already refuses an existing target. POSIX rename
        # would overwrite it, so link the synced inode before dropping staging.
        if path.is_dir():
            raise IsADirectoryError(str(path))
        if os.name == "nt":
            os.rename(staging, path)
        else:
            os.link(staging, path)
    finally:
        staging.unlink(missing_ok=True)
    if os.name == "posix":
        directory = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
