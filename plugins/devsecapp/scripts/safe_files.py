"""File and git access for repositories that may be hostile.

A cloned project can hold links that point outside it, named pipes, and git settings that start programs.
Nothing here follows a link below the project root, opens anything but regular files, or overwrites through a link.
"""
import contextlib
import errno
import os
import stat
import subprocess
import tempfile
import time

try:
    import fcntl
except ImportError:  # Windows
    fcntl = None
    import msvcrt


class Refused(OSError):
    """The path is a link, a special file, or leaves the project."""


def check(path, root):
    """Refuse links in any part of the path below root, and paths outside it. Missing parts are fine."""
    root, path = os.path.abspath(root), os.path.abspath(path)
    rel = os.path.relpath(path, root)
    if rel == ".." or rel.startswith(".." + os.sep) or os.path.isabs(rel):
        raise Refused(f"fora do projeto: {path}")
    here = root
    for part in rel.split(os.sep):
        here = os.path.join(here, part)
        if os.path.islink(here):
            raise Refused(f"link não seguido: {os.path.relpath(here, root)}")
    return path


def read_bytes(path, root, limit=60_000_000):
    fd = os.open(check(path, root), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0))
    with os.fdopen(fd, "rb") as fh:
        info = os.fstat(fh.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise Refused(f"não é um arquivo comum: {path}")
        if info.st_size > limit:
            raise Refused(f"arquivo grande demais: {path}")
        return fh.read(limit + 1)


def read_text(path, root):
    return read_bytes(path, root).decode("utf-8-sig", errors="replace").replace("\r\n", "\n")


def write_text(path, root, text):
    """Write beside the target and move into place, so an existing link is replaced, never followed."""
    check(os.path.dirname(os.path.abspath(path)), root)
    folder = os.path.dirname(os.path.abspath(path))
    os.makedirs(folder, exist_ok=True)
    check(folder, root)
    fd, tmp = tempfile.mkstemp(dir=folder)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        mask = os.umask(0)
        os.umask(mask)
        os.chmod(tmp, 0o666 & ~mask)  # mkstemp is owner-only; keep the usual permissions
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


@contextlib.contextmanager
def lock(path, root):
    """One process at a time. The system releases it if the process dies, so it never stays stuck."""
    folder = os.path.dirname(os.path.abspath(path))
    check(path, root)
    os.makedirs(folder, exist_ok=True)
    fd = os.open(path, os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0), 0o600)
    try:
        if fcntl:
            fcntl.flock(fd, fcntl.LOCK_EX)
        else:
            limit = time.monotonic() + 60
            while True:
                try:
                    msvcrt.locking(fd, msvcrt.LK_LOCK, 1)  # gives up after ten seconds
                    break
                except OSError as e:
                    if e.errno not in (errno.EACCES, errno.EDEADLK) or time.monotonic() > limit:
                        raise
        yield
    finally:
        if not fcntl:
            with contextlib.suppress(OSError):
                msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
        os.close(fd)


def git(folder, *args):
    """Read-only git, without the programs that a repository's own settings can start. None on failure."""
    try:
        r = subprocess.run(["git", "-C", folder, "-c", "core.fsmonitor=false", "-c", f"core.hooksPath={os.devnull}", *args],
                           capture_output=True, text=True, encoding="utf-8", errors="replace",
                           env=dict(os.environ, GIT_OPTIONAL_LOCKS="0", GIT_TERMINAL_PROMPT="0"))
        return r.stdout if r.returncode == 0 else None
    except OSError:
        return None


def git_root(start):
    """Top of the repository that holds `start`. A work tree moved elsewhere by the repository's settings is refused."""
    start = os.path.realpath(start)
    top = git(start, "rev-parse", "--show-toplevel")
    top = os.path.realpath(top.strip()) if top and top.strip() else start
    return top if start == top or start.startswith(top.rstrip(os.sep) + os.sep) else start
