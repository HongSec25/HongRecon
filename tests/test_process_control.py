"""Real-subprocess tests of the runner (timeouts, cancellation, limits). They use the running
Python interpreter as the 'tool', so they run unchanged on Windows and Linux and need no root,
network or external security tools.

These are unit-level tests of process control. They do NOT replace testing with real nmap and
enumeration tools on Kali."""
import asyncio
import sys
import textwrap
import time
from types import SimpleNamespace

from hongrecon import compat
from hongrecon.models import Target
from hongrecon.privs import Privs
from hongrecon.runner import Runner

PY = sys.executable


def make_opts(**kw):
    base = dict(max_scans=8, max_port_scans=1, max_heavy=1, timeout=30, dry_run=False, resume=False,
                proxychains=False, max_output_mb=1, max_file_mb=0, min_free_mb=0, max_per_target=8)
    base.update(kw)
    return SimpleNamespace(**base)


def runner(tmp_path, **kw):
    return Runner(make_opts(**kw), Privs(False, 1000, 1000, str(tmp_path)))


def code(src: str) -> list:
    return [PY, "-c", textwrap.dedent(src)]


def test_command_output_is_captured_and_marked_done(tmp_path):
    async def scenario():
        t = Target("10.0.0.1", tmp_path)
        return t, await runner(tmp_path).run(t, "echo", code("print('hello from tool')"))

    t, res = asyncio.run(scenario())
    assert res.status == "ok" and res.rc == 0
    assert "hello from tool" in (t.scandir / "echo.txt").read_text(encoding="utf-8")
    assert (t.scandir / ".echo.done").exists()


def test_nonzero_exit_is_reported_as_failed(tmp_path):
    async def scenario():
        t = Target("10.0.0.1", tmp_path)
        return await runner(tmp_path).run(t, "bad", code("import sys; print('boom'); sys.exit(3)"))

    res = asyncio.run(scenario())
    assert res.status == "failed" and res.rc == 3


def test_missing_program_does_not_raise(tmp_path):
    async def scenario():
        r = runner(tmp_path)
        res = await r.run(Target("10.0.0.1", tmp_path), "nope", ["definitely-not-installed-xyz", "-h"])
        return r, res

    r, res = asyncio.run(scenario())
    assert res.status == "missing" and "definitely-not-installed-xyz" in r.missing


# a tool that starts a grandchild; both write a heartbeat file so we can see whether they live on
_TREE = """
    import subprocess, sys, time, pathlib
    beat = pathlib.Path(sys.argv[1])
    child = subprocess.Popen([sys.executable, "-c",
        "import sys,time,pathlib\\n"
        "p=pathlib.Path(sys.argv[1]+'.child')\\n"
        "while True:\\n"
        " p.write_text(str(time.time()))\\n"
        " time.sleep(0.05)\\n", sys.argv[1]])
    while True:
        beat.write_text(str(time.time()))
        time.sleep(0.05)
"""


def _alive(path) -> bool:
    """True while the heartbeat file keeps being refreshed."""
    try:
        first = path.read_text()
    except OSError:
        return False
    time.sleep(0.5)
    try:
        return path.read_text() != first
    except OSError:
        return False


def _wait_for(path, secs=10.0) -> None:
    end = time.monotonic() + secs
    while time.monotonic() < end:
        if path.exists() and path.read_text():
            return
        time.sleep(0.05)
    raise AssertionError(f"{path} never appeared")


def test_timeout_kills_the_tool_and_its_children(tmp_path):
    beat = tmp_path / "beat"
    child_beat = tmp_path / "beat.child"

    async def scenario():
        t = Target("10.0.0.1", tmp_path)
        start = time.monotonic()
        res = await runner(tmp_path).run(t, "hang", [PY, "-c", textwrap.dedent(_TREE), str(beat)],
                                         timeout=2)
        return res, time.monotonic() - start

    res, elapsed = asyncio.run(scenario())
    assert res.status == "timeout"
    assert elapsed < 20
    assert not _alive(beat), "the tool kept running after the timeout"
    assert not _alive(child_beat), "a child process of the tool survived the timeout"


def test_cancellation_stops_processes_and_records_interrupted(tmp_path):
    """Ctrl+C path: the scan task is cancelled while a tool runs."""
    beat = tmp_path / "beat"

    async def scenario():
        t = Target("10.0.0.1", tmp_path)
        r = runner(tmp_path)
        task = asyncio.create_task(r.run(t, "long", [PY, "-c", textwrap.dedent(_TREE), str(beat)]))
        for _ in range(100):                      # wait until it is really running
            if r.running:
                break
            await asyncio.sleep(0.05)
        await asyncio.sleep(0.5)
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass
        return t, r

    t, r = asyncio.run(scenario())
    assert [x.status for x in t.results] == ["interrupted"]
    assert not r.running
    assert not _alive(beat)
    assert not _alive(tmp_path / "beat.child")


def test_per_target_limit_caps_concurrent_commands(tmp_path):
    async def scenario():
        r = runner(tmp_path, max_per_target=2)
        t = Target("10.0.0.1", tmp_path)
        peak = 0

        async def watch():
            nonlocal peak
            while True:
                peak = max(peak, len(r.running))
                await asyncio.sleep(0.01)

        w = asyncio.create_task(watch())
        results = await asyncio.gather(*(r.run(t, f"c{i}", code("import time; time.sleep(0.5)"))
                                         for i in range(5)))
        w.cancel()
        return peak, results

    peak, results = asyncio.run(scenario())
    assert all(x.status == "ok" for x in results)
    assert 1 <= peak <= 2


def test_output_cap_stops_a_runaway_tool(tmp_path):
    async def scenario():
        t = Target("10.0.0.1", tmp_path)
        return await runner(tmp_path, max_output_mb=1).run(
            t, "flood", code("import sys\nwhile True: sys.stdout.write('x' * 65536)"), timeout=30)

    assert asyncio.run(scenario()).status == "truncated"


def test_a_crashing_task_does_not_end_the_scan(tmp_path):
    from hongrecon.scanner import Recon

    async def scenario():
        recon = Recon.__new__(Recon)
        t = Target("10.0.0.1", tmp_path)
        ran = []

        async def bad():
            raise RuntimeError("plugin exploded")

        async def good():
            ran.append(1)

        recon.spawn(t, bad())
        recon.spawn(t, good())
        await recon.wait_all(t)
        return ran

    assert asyncio.run(scenario()) == [1]


# ---- the platform layer ---------------------------------------------------------
def test_compat_basics():
    assert compat.geteuid() >= 0
    assert isinstance(compat.NULL_DEVICE, str) and compat.NULL_DEVICE
    assert compat.default_path() is not None
    assert ("creationflags" in compat.spawn_kwargs()) == compat.IS_WINDOWS
    assert ("start_new_session" in compat.spawn_kwargs()) == (not compat.IS_WINDOWS)


def test_kill_tree_on_a_dead_pid_is_silent():
    compat.kill_tree(2 ** 22 + 12345, force=True)        # must not raise


def test_signal_handler_install_tolerates_unsupported_loops():
    class Loop:
        def add_signal_handler(self, *a):
            raise NotImplementedError

        def remove_signal_handler(self, *a):
            raise NotImplementedError

    assert compat.install_signal_handlers(Loop(), lambda: None, lambda: None) == []
    compat.remove_signal_handlers(Loop(), [2])            # must not raise
