"""Platform differences in one place (Kali/Linux is the target; Windows is a development host).

Everything POSIX-specific that the rest of the code needs goes through here, so the package can be
imported, unit-tested and used for `--check`, `--list-plugins`, `--dry-run`, `--verify` and report
generation on Windows. Real scans are validated on Linux only.
"""
from __future__ import annotations

import os
import signal
import subprocess
import sys

IS_WINDOWS = os.name == "nt"
IS_LINUX = sys.platform.startswith("linux")
NULL_DEVICE = os.devnull            # '/dev/null' or 'nul'


def geteuid() -> int:
    """Effective uid; 1 (never root) where the platform has no such concept."""
    return os.geteuid() if hasattr(os, "geteuid") else 1


def getuid() -> int:
    return os.getuid() if hasattr(os, "getuid") else 1


def getgid() -> int:
    return os.getgid() if hasattr(os, "getgid") else 1


def is_admin() -> bool:
    """Root on POSIX; an elevated token on Windows (informational only)."""
    if not IS_WINDOWS:
        return geteuid() == 0
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except (AttributeError, OSError):
        return False


def home_of(uid: int):
    """Home directory of a uid, or None (always None where `pwd` does not exist)."""
    try:
        import pwd
        return pwd.getpwuid(uid).pw_dir
    except (ImportError, KeyError):
        return None


def user_home() -> str:
    return os.environ.get("HOME") or os.environ.get("USERPROFILE") or os.path.expanduser("~")


def default_path() -> str:
    return os.environ.get("PATH") or ("" if IS_WINDOWS else "/usr/local/bin:/usr/bin:/bin")


def scratch_dir() -> str:
    import tempfile
    return tempfile.gettempdir()


def spawn_kwargs() -> dict:
    """create_subprocess_exec options that put the child in its own process group/session, so a
    timeout or Ctrl+C can end the whole tree."""
    if IS_WINDOWS:
        return {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP}
    return {"start_new_session": True}


def kill_tree(pid: int, force: bool) -> None:
    """Signal a child and everything it started. Never raises."""
    try:
        if IS_WINDOWS:
            # /T walks the child tree. Always /F: without it taskkill only asks windows to close,
            # which console tools ignore, so a "graceful" attempt would just waste the grace period.
            cmd = ["taskkill", "/T", "/F", "/PID", str(pid)]
            subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                           stdin=subprocess.DEVNULL, timeout=10, check=False)
        else:
            os.killpg(pid, signal.SIGKILL if force else signal.SIGTERM)
    except (ProcessLookupError, PermissionError, OSError, subprocess.SubprocessError):
        pass


def enable_ansi() -> bool:
    """Turn on escape-sequence handling in the Windows console (Windows 10+). True if colour and
    the live status line can be used; always True elsewhere."""
    if not IS_WINDOWS:
        return True
    try:
        import ctypes
        kernel = ctypes.windll.kernel32
        handle = kernel.GetStdHandle(-11)                  # STD_OUTPUT_HANDLE
        mode = ctypes.c_ulong()
        if not kernel.GetConsoleMode(handle, ctypes.byref(mode)):
            return False
        return bool(kernel.SetConsoleMode(handle, mode.value | 0x0004))   # ENABLE_VIRTUAL_TERMINAL_PROCESSING
    except (AttributeError, OSError):
        return False


def status_signals() -> list:
    """Signals that print a status table (Ctrl+\\, SIGUSR1) - POSIX only."""
    return [getattr(signal, n) for n in ("SIGQUIT", "SIGUSR1") if hasattr(signal, n)]


def install_signal_handlers(loop, on_stop, on_status) -> list:
    """Interrupt/terminate stop the scan; status signals show a table. Returns the signals
    installed so they can be removed later. Windows event loops lack add_signal_handler, so
    Ctrl+C there is delivered as KeyboardInterrupt (handled by the caller) and no status signal exists."""
    installed = []
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, on_stop)
            installed.append(sig)
        except (NotImplementedError, RuntimeError, ValueError):
            pass
    for sig in status_signals():
        try:
            loop.add_signal_handler(sig, on_status)
            installed.append(sig)
        except (NotImplementedError, RuntimeError, ValueError):
            pass
    return installed


def remove_signal_handlers(loop, installed) -> None:
    for sig in installed:
        try:
            loop.remove_signal_handler(sig)
        except (NotImplementedError, RuntimeError, ValueError):
            pass
