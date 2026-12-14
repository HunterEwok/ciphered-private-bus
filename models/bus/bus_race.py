# SPDX-License-Identifier: MPL-2.0
# SPDX-FileCopyrightText: 2026 HunterEwok

"""Puts one question to two solvers and takes the answer that comes first.

usage: python3 bus_race.py SECONDS ANSWER FIRST... -- SECOND...

FIRST and SECOND are two commands that ask the same question. FIRST is started at once. SECOND is
started only if FIRST has not ended after SECONDS, and FIRST goes on beside it. A command has
answered when it has ended and its output matches the regular expression ANSWER. The output of the
command that answers first is printed, and the other command is stopped with every program it started.
A command that ends without an answer is left out; if both end so, the output of FIRST is printed.

Exit status: 0 the answer is that of FIRST, 3 it is that of SECOND, 4 neither answered.

Neither command is ever stopped for the time it takes: a solver that needs long on a question
keeps going until it answers or the other one does.
"""
import os
import re
import signal
import subprocess
import sys
import tempfile
import time


def start(cmd):
    out = tempfile.TemporaryFile()
    # a session of its own, so that the command and the programs it starts can be stopped together
    return subprocess.Popen(cmd, stdout=out, stderr=subprocess.STDOUT, start_new_session=True), out


def members(sid):
    """The programs of the session `sid`. A command may put a program it starts into a process group
    of its own (`timeout` does), so the group of the command does not hold them all; its session does."""
    found = []
    try:
        names = os.listdir('/proc')
    except OSError:
        return found
    for name in names:
        if name.isdigit():
            try:
                if os.getsid(int(name)) == sid:
                    found.append(int(name))
            except OSError:
                pass
    return found


def stop(proc):
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except OSError:
        pass
    # the session is listed again until it is empty: a program may have started another meanwhile
    for _ in range(50):
        left = [pid for pid in members(proc.pid) if pid != proc.pid or proc.poll() is None]
        if not left:
            break
        for pid in left:
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass
        time.sleep(0.1)
    proc.wait()


def text(out):
    out.seek(0)
    return out.read().decode('utf-8', 'replace')


def main():
    delay, answer, rest = float(sys.argv[1]), re.compile(sys.argv[2]), sys.argv[3:]
    cut = rest.index('--')
    cmds = [rest[:cut], rest[cut + 1:]]
    if not cmds[0] or not cmds[1]:
        sys.exit('usage: bus_race.py SECONDS ANSWER FIRST... -- SECOND...')
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    runs = [start(cmds[0])]
    silent = set()
    began = time.time()
    try:
        while True:
            for n, (proc, out) in enumerate(runs):
                if n in silent or proc.poll() is None:
                    continue
                got = text(out)
                if answer.search(got):
                    sys.stdout.write(got)
                    return 0 if n == 0 else 3
                silent.add(n)
                if len(runs) == 1:
                    runs.append(start(cmds[1]))
            if len(silent) == 2:
                sys.stdout.write(text(runs[0][1]))
                return 4
            if len(runs) == 1 and time.time() - began >= delay:
                runs.append(start(cmds[1]))
            time.sleep(0.05)
    finally:
        for proc, _ in runs:
            stop(proc)


if __name__ == '__main__':
    sys.exit(main())
