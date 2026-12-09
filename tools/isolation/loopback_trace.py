"""Opt-in Linux synthetic connect observation. No arbitrary command or PID input."""
import errno
import json
import os
from pathlib import Path
import re
import signal
import socket
import subprocess
import tempfile

MAX_BYTES = 16384
MAX_ATTEMPTS = 16
LINE = re.compile(
    r'[0-9]+ +connect\([0-9]+, \{sa_family=AF_INET, sin_port=htons\(([0-9]{1,5})\), '
    r'sin_addr=inet_addr\("127\.0\.0\.1"\)\}, 16\) += (0|-1 [A-Z0-9_]+ \([^\r\n]*\))'
)

# This fixed child sends no application data, resolves no names, and accepts
# only the parent-created ephemeral loopback port arguments.
CHILD = """
import errno, socket, sys
for port, expected in zip(sys.argv[1:], (0, errno.ECONNREFUSED)):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        if s.connect_ex(('127.0.0.1', int(port))) != expected:
            sys.exit(1)
"""


def evaluate(raw, expected):
    """Strict comparison of bounded supplied syscall observations; no provenance."""
    bad = {"matched": False, "reason": "incomplete_or_unexpected_trace"}
    if (not isinstance(raw, bytes) or not raw or len(raw) > MAX_BYTES or
            not isinstance(expected, tuple) or not 1 <= len(expected) <= MAX_ATTEMPTS or
            any(type(p) is not int or not 1024 <= p <= 65535 for p in expected)):
        return bad
    try:
        lines = raw.decode("ascii").splitlines()
    except UnicodeError:
        return bad
    if len(lines) != len(expected):
        return bad
    success = failed = 0
    for line, port in zip(lines, expected):
        match = LINE.fullmatch(line)
        if not match or int(match[1]) != port:
            return bad
        if match[2] == "0":
            success += 1
        elif match[2] == "-1 ECONNREFUSED (Connection refused)":
            failed += 1
        else:
            return bad
    return {"matched": True, "attempts": len(lines),
            "connected": success, "refused": failed}


def collect():
    """Observe only a fixed, newly launched synthetic child; never attach."""
    with socket.socket() as listener, socket.socket() as refused:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        refused.bind(("127.0.0.1", 0))  # bound but intentionally not listening
        ports = (listener.getsockname()[1], refused.getsockname()[1])
        if not all(p >= 1024 for p in ports):
            raise RuntimeError("invalid fixture allocation")
        with tempfile.TemporaryDirectory(prefix="wardveil-loopback-trace-") as directory:
            trace = Path(directory) / "connect.trace"
            # Fixed executable and child code. No ambient proxy, Python or
            # strace configuration. Never collect payloads or other processes.
            with subprocess.Popen(
                ["/usr/bin/strace", "-f", "-qq", "-e", "trace=connect", "-s", "0",
                 "-o", str(trace), "/usr/bin/python3", "-I", "-S", "-c", CHILD,
                 *map(str, ports)],
                cwd=directory, env={"PATH": "/usr/bin:/bin", "LC_ALL": "C", "HOME": directory},
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL, start_new_session=True,
            ) as proc:
                try:
                    status = proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    os.killpg(proc.pid, signal.SIGKILL)
                    proc.wait()
                    raise RuntimeError("fixture trace unavailable") from None
            if status != 0:
                raise RuntimeError("fixture trace unavailable")
            with trace.open("rb") as stream:
                raw = stream.read(MAX_BYTES + 1)
            observed = evaluate(raw, ports)
            if observed != {"matched": True, "attempts": 2, "connected": 1, "refused": 1}:
                raise RuntimeError("fixture trace mismatch")
            # A policy allowing only the first port must reject the second
            # attempted destination even though its connection was refused.
            if evaluate(raw, (ports[0],))["matched"]:
                raise RuntimeError("negative evidence admitted")
            return {"matched": True, "attempts": 2, "connected": 1, "refused": 1,
                    "unexpected_attempt_rejected": True, "productionReady": False}


if __name__ == "__main__":
    try:
        result = collect()
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError):
        print(json.dumps({"matched": False, "reason": "fixture_unavailable",
                          "productionReady": False}))
        raise SystemExit(1) from None
    print(json.dumps(result))
