# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 HunterEwok

"""The processes of a long run: each in a process group of its own, all of them ended together, and the
largest one ended when they hold too much memory."""

from __future__ import annotations

import os
import resource
import signal
import subprocess
import threading
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path

BYTES_OF_A_GIB = 1024**3
LONGEST_LINE = 240
# Places in /proc/PID/stat after the name of the program: the process group and the pages in memory.
GROUP_FIELD, PAGES_FIELD = 2, 21

# A program with a limit on its time of a processor may wait this long for what never comes, in seconds by the clock.
LONGEST_WAIT = 3600


class StoppedError(Exception):
    """The run was stopped before or while a process of it ran."""


def say(text: str) -> None:
    line = f"{time.strftime('%H:%M:%S')} {' '.join(text.split())}"
    print(line[:LONGEST_LINE], flush=True)


@dataclass
class Processes:
    """The processes of a run. Each has a process group of its own, which Ctrl-C does not reach, so that a
    process that is ended by hand is no finding."""

    lock: threading.Lock = field(default_factory=threading.Lock)
    running: dict[int, subprocess.Popen[bytes]] = field(default_factory=dict)
    above_the_limit: set[int] = field(default_factory=set)
    is_stopped: bool = False

    def run(
        self,
        command: Sequence[str],
        folder: Path,
        variables: Mapping[str, str],
        output: Path,
        cpu_seconds: int | None = None,
    ) -> tuple[int, bool]:
        """Runs a command with its output in a file; gives its exit status, and whether it was ended because the
        run held too much memory. With `cpu_seconds` a process of it that uses more time of a processor is ended by
        a signal, and the command is too once LONGEST_WAIT has passed, which a program that waits for ever reaches."""
        with output.open("wb") as file:
            with self.lock:
                if self.is_stopped:
                    raise StoppedError
                process = subprocess.Popen(
                    command,
                    cwd=folder,
                    env={**os.environ, **variables},
                    stdin=subprocess.DEVNULL,
                    stdout=file,
                    stderr=subprocess.STDOUT,
                    start_new_session=True,
                )
                self.running[process.pid] = process
            limit = None
            if cpu_seconds is not None:
                resource.prlimit(process.pid, resource.RLIMIT_CPU, (cpu_seconds, cpu_seconds))
                limit = threading.Timer(LONGEST_WAIT, self.end, [process.pid])
                limit.daemon = True
                limit.start()
            # The process is waited for but kept as an ended one until its group is ended too: only then can
            # its number be given to another.
            os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOWAIT)
            if limit:
                limit.cancel()
            with self.lock:
                end_group(process.pid)
                status = process.wait()
                del self.running[process.pid]
                too_large = process.pid in self.above_the_limit
                self.above_the_limit.discard(process.pid)
                if self.is_stopped and status == -signal.SIGKILL:
                    raise StoppedError
        return status, too_large

    def end(self, group: int) -> None:
        """Ends one process that still runs."""
        with self.lock:
            if group in self.running:
                end_group(group)

    def ask_to_end(self) -> None:
        """Asks every process to end by itself, and starts no other."""
        with self.lock:
            self.is_stopped = True
            for group in self.running:
                end_group(group, signal.SIGTERM)

    def stop(self) -> None:
        """Ends every process, and starts no other."""
        with self.lock:
            self.is_stopped = True
            for group in self.running:
                end_group(group)

    def keep_below(self, limit: int) -> None:
        """Ends the largest process group if all of them together hold more memory than the limit, in bytes."""
        with self.lock:
            held = memory_of_groups(self.running)
            if sum(held.values()) <= limit:
                return
            largest = max(held, key=lambda group: held[group])
            self.above_the_limit.add(largest)
            end_group(largest)
        say(f"MEMORY: the runs held {sum(held.values()) / BYTES_OF_A_GIB:.1f} GiB; the largest was ended")


def end_group(group: int, by: signal.Signals = signal.SIGKILL) -> None:
    try:
        os.killpg(group, by)
    except ProcessLookupError:
        return


def memory_of_groups(groups: Mapping[int, object]) -> dict[int, int]:
    """The bytes in memory that the processes of each group hold."""
    held = dict.fromkeys(groups, 0)
    page = os.sysconf("SC_PAGE_SIZE")
    for process in filter(lambda entry: entry.name.isdigit(), Path("/proc").iterdir()):
        try:
            stat = (process / "stat").read_text(errors="replace")
        except OSError:
            continue
        fields = stat.rpartition(")")[2].split()
        group = int(fields[GROUP_FIELD])
        if group in held:
            held[group] += int(fields[PAGES_FIELD]) * page
    return held
