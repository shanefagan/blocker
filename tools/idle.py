#!/usr/bin/env python3
"""What Blocker costs while nobody uses it: processor time, wake-ups and memory of its programs.

    just idle                                    a minute, all of Blocker that is running
    tools/idle.py 30 --most blocker-netmon=0.5,40   fail over 0.5 % of one processor or 40 MB

It only reads /proc. Memory counts what is shared with other programs in parts (PSS), which takes root
for the services; without it, all of what is shared counts (RSS). CI sets the limits, in tools/vm.
"""

import argparse
import os
import sys
import time
from pathlib import Path

PROC = Path("/proc")
TICK = os.sysconf("SC_CLK_TCK")


def name_of(pid: Path) -> str:
    """The program, or the script that Python runs."""
    try:
        argv = (pid / "cmdline").read_bytes().split(b"\0")
    except OSError:
        return ""
    names = [Path(a.decode("utf-8", "replace")).name for a in argv if a and not a.startswith(b"-")]
    if names and names[0].startswith("python"):
        del names[0]
    return names[0] if names and names[0].startswith("blocker") else ""


def used(pid: Path) -> tuple[float, int]:
    """Processor seconds so far, with those of commands it ran, and how often its threads woke up."""
    fields = (pid / "stat").read_text().rpartition(")")[2].split()
    wakes = 0
    for task in (pid / "task").iterdir():
        for line in (task / "status").read_text().splitlines():
            if line.startswith("voluntary_ctxt_switches"):
                wakes += int(line.split()[1])
    return sum(map(int, fields[11:15])) / TICK, wakes


def memory(pid: Path) -> tuple[float, str]:
    for source, key in (("smaps_rollup", "Pss:"), ("status", "VmRSS:")):
        try:
            for line in (pid / source).read_text().splitlines():
                if line.startswith(key):
                    return int(line.split()[1]) / 1024, "" if key == "Pss:" else " (with shared)"
        except OSError:
            continue
    return 0.0, ""


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("seconds", nargs="?", type=float, default=60)
    ap.add_argument("--most", action="append", default=[], metavar="PROGRAM=PERCENT,MB")
    args = ap.parse_args()
    limits = {}
    for limit in args.most:
        program, _, most = limit.partition("=")
        percent, _, mb = most.partition(",")
        limits[program] = float(percent), float(mb)

    before = {}
    for pid in PROC.glob("[0-9]*"):
        name = name_of(pid)
        if name and int(pid.name) != os.getpid():
            before[pid] = name, used(pid)
    start = time.monotonic()
    time.sleep(args.seconds)
    took = time.monotonic() - start
    seen, too_much = set(), 0
    for pid, (name, (cpu, wakes)) in sorted(before.items(), key=lambda x: x[1][0]):
        try:
            cpu_now, wakes_now = used(pid)
        except OSError:
            continue  # it ended
        percent, (mb, how) = 100 * (cpu_now - cpu) / took, memory(pid)
        seen.add(name)
        over = name in limits and (percent > limits[name][0] or mb > limits[name][1])
        too_much += over
        most = f"   limit {limits[name][0]:g} %, {limits[name][1]:g} MB" if name in limits else ""
        print(
            f"{'OVER ' if over else ''}{name:<22} {percent:6.2f} % of a processor {max(0, wakes_now - wakes) / took:7.1f} "
            f"wake-ups/s {mb:7.1f} MB{how}{most}"
        )
    for name in limits.keys() - seen:
        print(f"{name} isn't running")
    if not seen:
        print("Nothing of Blocker is running")
    return 1 if too_much or limits.keys() - seen else 0


if __name__ == "__main__":
    sys.exit(main())
