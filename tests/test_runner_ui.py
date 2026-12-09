import asyncio

from hongrecon.runner import PrioritySem
from hongrecon.scanner import finding_where
from hongrecon.ui import (_GUTTER, _Logger, block_logo, box, logo, panel, rule, sanitize,
                          startup_banner, table)


def test_priority_semaphore_wakes_lowest_number_first():
    async def scenario():
        sem = PrioritySem(1)
        order = []

        async def worker(name, prio):
            async with sem.slot(prio):
                order.append(name)

        async with sem.slot(0):
            tasks = [asyncio.create_task(worker("low", 9)),
                     asyncio.create_task(worker("high", 1)),
                     asyncio.create_task(worker("mid", 5))]
            await asyncio.sleep(0.01)
        await asyncio.gather(*tasks)
        return order

    assert asyncio.run(scenario()) == ["high", "mid", "low"]


def test_priority_semaphore_respects_capacity():
    async def scenario():
        sem = PrioritySem(2)
        active, peak = 0, 0

        async def worker():
            nonlocal active, peak
            async with sem.slot(5):
                active += 1
                peak = max(peak, active)
                await asyncio.sleep(0.01)
                active -= 1

        await asyncio.gather(*(worker() for _ in range(8)))
        return peak

    assert asyncio.run(scenario()) == 2


def test_cancelled_waiter_does_not_leak_a_slot():
    async def scenario():
        sem = PrioritySem(1)
        async with sem.slot(0):
            waiter = asyncio.create_task(sem._acquire(5))
            await asyncio.sleep(0.01)
            waiter.cancel()
            await asyncio.gather(waiter, return_exceptions=True)
        async with sem.slot(1):   # must be acquirable again
            return True

    assert asyncio.run(scenario())


def test_sanitize_strips_escape_sequences():
    assert sanitize("ok\x1b[31mred\x00\x07") == "ok[31mred"
    assert len(sanitize("a" * 1000, limit=50)) == 50


# ---- console layout ---------------------------------------------------------------
def make_logger(**kw):
    lg = _Logger()
    lg.tty, lg.live, lg.color, lg.verbose = True, True, False, False
    for k, v in kw.items():
        setattr(lg, k, v)
    return lg


def test_commands_hidden_on_terminal_unless_verbose(capsys):
    lg = make_logger()
    lg("cmd", "10.0.0.1", "nmap -p 1-65535 target")
    lg("ok", "10.0.0.1", "tcp_quick: ok rc=0 in 0s")
    out = capsys.readouterr().out
    assert "nmap" not in out and "tcp_quick: ok" in out
    lg.verbose = True
    lg("cmd", "10.0.0.1", "nmap -p 1-65535 target")
    assert "nmap" in capsys.readouterr().out


def test_piped_output_keeps_the_classic_format(capsys):
    lg = _Logger()
    lg.tty = False
    lg("cmd", "10.0.0.1", "curl x")
    assert "[CMD ] [10.0.0.1] curl x" in capsys.readouterr().out


def test_status_line_is_redrawn_around_events(capsys):
    lg = make_logger()
    lg.status("00:03 | 2 running")
    lg("ok", "10.0.0.1", "done")
    out = capsys.readouterr().out
    assert "2 running" in out and "\r\033[2K" in out and "done" in out
    lg.status("")
    assert "2 running" not in capsys.readouterr().out.split("\r\033[2K")[-1]


def test_escape_sequences_never_reach_the_terminal(capsys):
    lg = make_logger()
    lg("warn", "10.0.0.1", "evil \x1b]0;pwn\x07 text")
    assert "\x1b" not in capsys.readouterr().out


def test_long_event_wraps_with_hanging_indent(capsys):
    lg = make_logger()
    lg("find", "10.0.0.1", "word " * 80)
    lines = capsys.readouterr().out.splitlines()
    assert len(lines) > 1 and lines[1].startswith(" " * _GUTTER) and not lines[1].strip().startswith("[")


def test_layout_helpers():
    b = box(["ab", "abcd"])
    assert len({len(x) for x in b}) == 1
    t = table(["A", "B"], [["1", "22"]])
    assert t[0].startswith("A") and "22" in t[2]
    assert "title" in rule("title", 40)


def test_feed_uses_msfconsole_style_markers(capsys):
    lg = make_logger()
    for level, mark in (("info", "[*]"), ("ok", "[+]"), ("warn", "[!]"), ("err", "[-]")):
        lg(level, "10.0.0.1", "message")
        assert mark in capsys.readouterr().out


def test_tag_helper_prints_marker_and_strips_escapes(capsys):
    lg = make_logger()
    lg.tag("ok", "done \x1b[31mred")
    out = capsys.readouterr().out
    assert out.startswith("[+] done") and "\x1b" not in out


def test_logo_rows_are_aligned_ascii():
    rows = logo()
    assert len(rows) == 5 and max(len(r) for r in rows) < 60
    assert all(ord(c) < 128 for r in rows for c in r)
    assert "".join(rows).count("|") > 10


def test_interactive_banner_is_a_sectioned_panel_with_real_values():
    lines = startup_banner("interactive", "2.3.0", 52, 48, privileged=False)
    text = "\n".join(lines)
    assert len({len(ln) for ln in lines}) == 1                  # a clean rectangle
    for needle in ("HONGRECON", "VERSION", "2.3.0", "INTERACTIVE", "PLATFORM", "PRIVILEGES",
                   "48 enabled of 52", "USER"):
        assert needle in text
    assert text.count("├") == 1 or "+" in lines[0]               # one divider (UTF-8) or ASCII frame
    assert "ROOT" in "\n".join(startup_banner("interactive", "2.3.0", 1, 1, privileged=True))


def test_cli_banner_is_compact():
    lines = startup_banner("CLI", "2.3.0")
    assert len(lines) < 9 and len({len(ln) for ln in lines}) == 1
    text = "\n".join(lines)
    assert "Mode: CLI" in text and "authorised" in text and "VERSION" not in text


def test_block_logo_is_rectangular_enough():
    rows = block_logo()
    assert rows and max(len(r) for r in rows) <= 40


def test_panel_dividers_and_alignment():
    lines = panel([["a", "bb"], ["ccc"]])
    assert len({len(ln) for ln in lines}) == 1 and len(lines) == 6


def test_finding_where_shortens_the_source():
    assert finding_where("tcp_8080_whatweb") == "8080/tcp whatweb"
    assert finding_where("udp_161_snmpwalk") == "161/udp snmpwalk"
    assert finding_where("odd-name") == "odd-name"
