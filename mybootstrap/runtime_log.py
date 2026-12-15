"""Persistent secret-aware runtime logging for mybootstrap.

The bootstrap must be able to run before SysApps/JBLibs exists, therefore this
module intentionally uses only the Python standard library. Operator-visible
progress can be mirrored to the same log while command stdin is never recorded.
"""

import logging
import os
from datetime import datetime
from pathlib import Path
from typing import Optional, Sequence


LOG_ROOT = Path("/var/log/mybootstrap")
_LOGGER = logging.getLogger("mybootstrap.runtime")
_LOGGER.setLevel(logging.DEBUG)
_LOGGER.propagate = False
_LOG_PATH = None  # type: Optional[Path]


def _safe_argv(argv: Sequence[str]) -> str:
    """Render a command vector while redacting common secret-bearing arguments.

    Args:
        argv: Exact command argument vector.

    Returns:
        Shell-like display string safe enough for the bootstrap audit log.
    """
    result = []
    redact_next = False
    for raw in argv:
        value = str(raw)
        lower = value.lower()
        if redact_next:
            result.append("<redacted>")
            redact_next = False
            continue
        if lower in ("--password", "--passwd", "--token", "--secret", "--authorization"):
            result.append(value)
            redact_next = True
            continue
        if any(lower.startswith(prefix) for prefix in (
            "--password=", "--passwd=", "--token=", "--secret=", "--authorization="
        )):
            result.append(value.split("=", 1)[0] + "=<redacted>")
            continue
        result.append(value)
    return " ".join(result)


def configure_runtime_log(prefix: str, root: Path = LOG_ROOT) -> Path:
    """Create one root-only runtime log and attach it to the process logger.

    Args:
        prefix: Short filename prefix such as bootstrap or postcheck.
        root: Log directory, overridable by tests.

    Returns:
        Path of the newly created log file.
    """
    global _LOG_PATH
    root.mkdir(parents=True, exist_ok=True)
    os.chmod(str(root), 0o750)
    timestamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    path = root / "{}-{}.log".format(prefix, timestamp)
    handler = logging.FileHandler(str(path), mode="a", encoding="utf-8")
    handler.setLevel(logging.DEBUG)
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
    for old in list(_LOGGER.handlers):
        _LOGGER.removeHandler(old)
        try:
            old.close()
        except Exception:
            pass
    _LOGGER.addHandler(handler)
    os.chmod(str(path), 0o600)
    _LOG_PATH = path
    _LOGGER.info("runtime log initialized: %s", path)
    return path


def current_log_path() -> Optional[Path]:
    """Return the active runtime log path, if logging was configured.

    Returns:
        Current log path or None before initialization.
    """
    return _LOG_PATH


def log_event(message: str, level: int = logging.INFO) -> None:
    """Write one message to the runtime log without printing it.

    Logging failures are intentionally swallowed so diagnostics can never make
    provisioning fail.

    Args:
        message: Human-readable non-secret event.
        level: Standard-library logging level.
    """
    try:
        if _LOGGER.handlers:
            _LOGGER.log(level, message)
    except Exception:
        pass


def progress(message: str) -> None:
    """Print one operator-visible progress line and mirror it to the log.

    Args:
        message: Human-readable non-secret progress message.
    """
    print(message, flush=True)
    log_event(message)


def log_command_result(
    argv: Sequence[str],
    returncode: int,
    stdout: str,
    stderr: str,
    max_output: int = 4000,
) -> None:
    """Record a completed command without ever recording command stdin.

    Args:
        argv: Exact command argument vector.
        returncode: Process return code.
        stdout: Captured standard output.
        stderr: Captured standard error.
        max_output: Maximum characters stored from each output stream.
    """
    try:
        if not _LOGGER.handlers:
            return
        _LOGGER.debug("command: %s", _safe_argv(argv))
        _LOGGER.debug("returncode: %s", returncode)
        if stdout:
            _LOGGER.debug("stdout:\n%s", stdout[-max_output:])
        if stderr:
            _LOGGER.debug("stderr:\n%s", stderr[-max_output:])
    except Exception:
        pass
