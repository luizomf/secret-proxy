"""Types into `secret-proxy set NAME` on a real pty, as a person would.

usage: type.py BINARY CONFIG NAME PASTE_FILE
Writes PASTE_FILE's bytes to the prompt in one go, waits for the command
to end, then prints `stty -a` from the same terminal: the Go test checks
the value stored, that nothing was echoed, and that the terminal is back
as it was: echo and canonical mode on, and the `time 3` set before (the
prompt sets `time 0`) restored too.
"""
import os
import pty
import select
import sys
import time

binary, config, name, paste = sys.argv[1:5]
data = open(paste, "rb").read()
pid, fd = pty.fork()
if pid == 0:
    os.execv("/bin/sh", ["/bin/sh", "-c", 'stty time 3; "$0" "$@"; echo "exit=$?"; stty -a', binary, "-config", config, "set", name])

out = b""


def drain(seconds, until=None):
    global out
    end = time.time() + seconds
    while time.time() < end:
        if until and until in out:
            return
        r, _, _ = select.select([fd], [], [], 0.05)
        if r:
            try:
                d = os.read(fd, 65536)
            except OSError:
                return
            if not d:
                return
            out += d


drain(10, b"(not shown): ")
for i in range(0, len(data), 1024):
    os.write(fd, data[i:i + 1024])
    drain(0.005)
drain(20, b"exit=")
drain(2)
if os.waitpid(pid, os.WNOHANG) == (0, 0):
    os.kill(pid, 9)  # a prompt that never returns: the test reports it
    os.waitpid(pid, 0)
    out += b"\n[type.py: the command never ended; killed]\n"
sys.stdout.write(out.decode("utf-8", "replace"))
