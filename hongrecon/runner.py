"""Safe, bounded subprocess execution.

  * argv lists only, never a shell (unless a plugin opts in AND --allow-shell)
  * own session/process group -> timeouts and Ctrl+C kill the whole tree
  * scrubbed environment (no tokens/keys leak into scanned-tool processes)
  * unprivileged by default when started via sudo
  * output streamed in chunks, hard size cap, control chars stripped
  * bounded concurrency: global slots + a smaller pool for 'heavy' tools
"""
from __future__ import annotations

import asyncio
import codecs
import heapq
import itertools
import os
import re
import shlex
import shutil
import stat
import time
from contextlib import AsyncExitStack, asynccontextmanager
from dataclasses import dataclass
from typing import Optional

from . import compat, fsutil
from .ui import log, sanitize

MAX_LINE = 8192
_LINE_SPLIT = re.compile(r"[\r\n]+")
_BAD_CTRL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")  # keeps \t \n \r
_ANSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")     # whole colour sequences, not just the ESC


def clean_output(text: str) -> str:
    return _BAD_CTRL.sub("", _ANSI.sub("", text))


class Masker:
    """Streaming secret redaction for tool output. Holds back the last len(secret)-1 characters
    so a password split across two read chunks is still caught."""

    def __init__(self, secrets):
        self.secrets = [s for s in secrets if s]
        self.hold = max((len(s) for s in self.secrets), default=1) - 1
        self.tail = ""

    def feed(self, text: str, final: bool = False) -> str:
        if not self.secrets:
            return text
        data = self.tail + text
        for s in self.secrets:
            data = data.replace(s, "****")
        if final:
            self.tail = ""
            return data
        cut = max(len(data) - self.hold, 0)
        self.tail = data[cut:]
        return data[:cut]


def root_binary_problem(path: str):
    """A program run as root must not be replaceable by other users. Returns a reason or None."""
    real = os.path.realpath(path)
    for p in (real, os.path.dirname(real)):
        try:
            st = os.stat(p)
        except OSError:
            return f"cannot inspect {p}"
        if st.st_uid != 0:
            return f"{p} is not owned by root"
        if st.st_mode & stat.S_IWOTH:
            return f"{p} is world-writable"
    return None


class PrioritySem:
    """Counting semaphore that wakes the LOWEST priority number first (FIFO among equals),
    so quick checks are never stuck behind long-running tools waiting for a slot."""

    def __init__(self, n: int):
        self._free = n
        self._q = []
        self._seq = itertools.count()

    async def _acquire(self, prio: int) -> None:
        if self._free > 0 and not self._q:
            self._free -= 1
            return
        fut = asyncio.get_running_loop().create_future()
        heapq.heappush(self._q, (prio, next(self._seq), fut))
        try:
            await fut
        except asyncio.CancelledError:
            if fut.done() and not fut.cancelled():   # slot was handed to us, give it back
                self._release()
            raise

    def _release(self) -> None:
        while self._q:
            _, _, fut = heapq.heappop(self._q)
            if not fut.done():
                fut.set_result(None)                 # hand the slot straight to the waiter
                return
        self._free += 1

    @asynccontextmanager
    async def slot(self, prio: int = 5):
        await self._acquire(prio)
        try:
            yield
        finally:
            self._release()


@dataclass
class Result:
    name: str
    rc: Optional[int]
    secs: float
    cmd: str
    status: str   # ok failed timeout truncated missing resumed dry-run refused interrupted


class Runner:
    _SHELL = "/bin/sh"          # only used for plugins that opt in with shell=true (POSIX)

    def __init__(self, opts, privs):
        self.opts = opts
        self.privs = privs
        self.cmd_sem = PrioritySem(opts.max_scans)         # enumeration + detail scans
        self.port_sem = PrioritySem(opts.max_port_scans)   # discovery scans (never starve plugins)
        self.heavy_sem = asyncio.Semaphore(opts.max_heavy)
        self._target_sems = {}                              # one fragile box never gets everything
        self.running = {}
        self.missing = set()
        self._which = {}
        self.env = {
            "PATH": compat.default_path(),
            "HOME": privs.home or compat.scratch_dir(),
            "LANG": "C.UTF-8",
            "TERM": "dumb",
        }
        if compat.IS_WINDOWS:       # child programs need these to start at all
            for var in ("SYSTEMROOT", "COMSPEC", "PATHEXT", "TEMP", "TMP", "USERPROFILE"):
                if var in os.environ:
                    self.env[var] = os.environ[var]

    def which(self, binary: str):
        if binary not in self._which:
            self._which[binary] = shutil.which(binary, path=self.env["PATH"])
        return self._which[binary]

    # ------------------------------------------------------------------ #
    async def run(self, t, name: str, argv: list, *, shell_cmd: Optional[str] = None,
                  timeout: Optional[int] = None, heavy: bool = False, priv: bool = False,
                  matcher=None, pool: str = "cmd", prio: int = 5,
                  secrets: tuple = ()) -> Result:
        cmd_str = shell_cmd if shell_cmd else shlex.join(argv)
        for secret in secrets:            # passwords never reach logs, reports or the console
            if secret:
                cmd_str = cmd_str.replace(shlex.quote(secret), "****").replace(secret, "****")
        if self.opts.proxychains:
            cmd_str = "proxychains4 -q " + cmd_str
        binary = self._SHELL if shell_cmd else argv[0]
        timeout = timeout or self.opts.timeout
        t.log_command(name, cmd_str)

        if self.opts.dry_run:
            log("cmd", t.address, f"[dry-run] {name}: {cmd_str}")
            return Result(name, 0, 0.0, cmd_str, "dry-run")

        done = t.scandir / f".{name}.done"
        if self.opts.resume and done.exists():
            log("info", t.address, f"{name}: already completed, resuming past it")
            return Result(name, 0, 0.0, cmd_str, "resumed")

        if self.opts.proxychains and self.which("proxychains4") is None:
            binary = "proxychains4"
        if self.which(binary) is None:
            if binary not in self.missing:
                self.missing.add(binary)
                log("warn", t.address, f"'{binary}' not installed - skipping (e.g. {name})")
            return Result(name, None, 0.0, cmd_str, "missing")

        free_mb = shutil.disk_usage(t.scandir).free // (1024 * 1024)
        if free_mb < self.opts.min_free_mb:
            log("err", t.address, f"{name}: only {free_mb} MB free (< --min-free-mb "
                                  f"{self.opts.min_free_mb}) - not started")
            return Result(name, None, 0.0, cmd_str, "refused")
        if priv and self.privs.is_root:
            problem = root_binary_problem(self.which(binary))
            if problem:
                log("err", t.address, f"{name}: refusing to run as root: {problem}")
                return Result(name, None, 0.0, cmd_str, "refused")

        async with AsyncExitStack() as stack:
            if pool != "port":
                await stack.enter_async_context(self._target_sem(t))
            if heavy:
                await stack.enter_async_context(self.heavy_sem)
            sem = self.port_sem if pool == "port" else self.cmd_sem
            await stack.enter_async_context(sem.slot(prio))
            return await self._exec(t, name, argv, shell_cmd, cmd_str, timeout, priv, matcher,
                                    done, secrets)

    def _target_sem(self, t):
        return self._target_sems.setdefault(t.address, asyncio.Semaphore(self.opts.max_per_target))

    async def _exec(self, t, name, argv, shell_cmd, cmd_str, timeout, priv, matcher, done,
                    secrets=()):
        kw = dict(stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT,
                  stdin=asyncio.subprocess.DEVNULL, env=self.env, cwd=str(t.scandir),
                  limit=1 << 20, **compat.spawn_kwargs())
        if not priv:
            kw.update(self.privs.popen_kwargs())
        start = time.monotonic()
        key = object()
        proc = None
        status = "failed"
        log("cmd", t.address, f"{name}: {cmd_str}")
        try:
            prefix = []
            if self.opts.max_file_mb and self.which("prlimit"):   # tools writing their own files
                prefix += ["prlimit", f"--fsize={self.opts.max_file_mb * 1024 * 1024}"]
            if self.opts.proxychains:
                prefix += ["proxychains4", "-q"]
            try:
                if shell_cmd:
                    proc = await asyncio.create_subprocess_exec(*prefix, self._SHELL, "-c", shell_cmd, **kw)
                else:
                    proc = await asyncio.create_subprocess_exec(*prefix, *argv, **kw)
            except OSError as exc:
                log("err", t.address, f"{name}: failed to start: {exc}")
                return Result(name, None, 0.0, cmd_str, "failed")
            self.running[key] = (t.address, name, start)
            try:
                truncated = await asyncio.wait_for(
                    self._pump(proc, t.scandir / f"{name}.txt", cmd_str, matcher, secrets), timeout)
                status = "truncated" if truncated else "ok"
            except asyncio.TimeoutError:
                status = "timeout"
                log("warn", t.address, f"{name}: timed out after {timeout}s - killing")
            except asyncio.CancelledError:
                # Ctrl+C / --target-timeout: keep a record so the report shows what never finished
                t.results.append(Result(name, None, time.monotonic() - start, cmd_str, "interrupted"))
                raise
            if status != "ok":
                await self._terminate(proc)
            rc = proc.returncode
            if status == "ok" and rc != 0:
                status = "failed"
            if status == "truncated":
                log("warn", t.address, f"{name}: output cap reached - killed")
            if status == "ok":
                done.touch()
                fsutil.chown(done)
            secs = time.monotonic() - start
            log("ok" if status == "ok" else "warn", t.address,
                f"{name}: {status} rc={rc} in {secs:.0f}s")
            return Result(name, rc, secs, cmd_str, status)
        finally:
            self.running.pop(key, None)
            if proc is not None and proc.returncode is None:   # cancelled: never leak children
                self._killpg(proc, True)

    async def _pump(self, proc, path, cmd_str: str, matcher, secrets=()) -> bool:
        cap = self.opts.max_output_mb * 1024 * 1024
        dec = codecs.getincrementaldecoder("utf-8")(errors="replace")
        carry, total, truncated = "", 0, False
        masker = Masker(secrets)
        with open(path, "w", encoding="utf-8", errors="replace", buffering=1 << 16) as fh:
            fh.write(f"# {sanitize(cmd_str, 4000)}\n\n")
            while True:
                chunk = await proc.stdout.read(1 << 16)
                if not chunk:
                    break
                total += len(chunk)
                text = masker.feed(clean_output(dec.decode(chunk)))
                fh.write(text)
                if matcher:
                    *lines, carry = _LINE_SPLIT.split(carry + text)
                    for line in lines:
                        if line:
                            matcher(line[:MAX_LINE])
                    if len(carry) > MAX_LINE:
                        matcher(carry[:MAX_LINE])
                        carry = ""
                if total > cap:
                    fh.write("\n[hongrecon] output size cap reached; command killed\n")
                    truncated = True
                    break
            tail = masker.feed("", final=True)
            if tail:
                fh.write(tail)
                carry += tail
            if matcher and carry:
                matcher(carry[:MAX_LINE])
        fsutil.chown(path)
        if not truncated:
            await proc.wait()
        return truncated

    # ------------------------------------------------------------------ #
    @staticmethod
    def _killpg(proc, force: bool) -> None:
        compat.kill_tree(proc.pid, force=force)

    async def _terminate(self, proc) -> None:
        if proc.returncode is None:
            self._killpg(proc, False)
            try:
                await asyncio.wait_for(proc.wait(), 3)
            except asyncio.TimeoutError:
                pass
        self._killpg(proc, True)   # sweep stragglers in the group
        await proc.wait()

    def kill_all(self) -> None:
        """Synchronous last-resort cleanup used on shutdown."""
        # processes are tracked through their tasks' finally blocks; nothing else to do
        # here except to report what was still running.
        if self.running:
            names = ", ".join(f"{a}:{n}" for a, n, _ in self.running.values())
            log("warn", "runner", f"stopping still-running commands: {names}")
