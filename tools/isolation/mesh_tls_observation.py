"""Independent, source-pinned Mesh TLS loopback experiment. Linux test hosts only."""
import argparse
from collections import Counter
from contextlib import ExitStack
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import shutil
import signal
import ssl
import stat
import subprocess
import tempfile
import threading

# These two reviewed files are the ONLY code imported from Mesh #172,
# exact head 7f74d90fe313580aa6a31516cf99bdd8b8566499.
PINS = {
    "instance-loopback-tls.mjs": "88f31c101aa6c95fc53d1cef3b152f9812151c48dbe4a20d34117d03857e141e",
    "instance-route-binding.mjs": "1fdafd339b5b19e12c9e83993f84a2570ace604eaabd4672fd72c7f87c5a2261",
}
MAX_BYTES = 16384
TRACE = re.compile(rb'[0-9]+ +connect\([0-9]+, \{sa_family=AF_INET, sin_port=htons\(([0-9]{1,5})\), sin_addr=inet_addr\("127\.0\.0\.1"\)\}, 16\) += -1 EINPROGRESS \(Operation now in progress\)')
CHILD = """import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createInstanceLoopbackTLS } from './instance-loopback-tls.mjs';
const [a,b,wrong] = process.argv.slice(2).map(Number);
assert.equal(new Set([a,b,wrong]).size,3);
assert.ok([a,b,wrong].every(p=>Number.isInteger(p)&&p>=1024&&p<=65535));
function config(id,port) {
 const origin='https://'+id+'.example:'+port;
 return {instanceId:id,origin,credentialBinding:{instanceId:id,origin,credentialRef:id+'-ref'}};
}
const ca=config('fixture-a',a), cb=config('fixture-b',b), ci=config('fixture-a',wrong);
const intent=c=>({instanceId:c.instanceId,origin:c.origin,credentialRef:c.credentialBinding.credentialRef,redirect:false});
const sig=()=>new AbortController().signal;
const certA=readFileSync('a.crt','utf8'),certB=readFileSync('b.crt','utf8');
const pa=createInstanceLoopbackTLS(ca,certA),pb=createInstanceLoopbackTLS(cb,certB);
assert.equal((await pa(intent(ca),sig())).ok,true);
assert.equal((await pb(intent(cb),sig())).ok,true);
assert.equal((await pa(intent(cb),sig())).ok,false);
assert.equal((await pa({...intent(ca),credentialRef:'fixture-b-ref'},sig())).ok,false);
assert.equal((await pa({...intent(ca),redirect:true},sig())).ok,false);
assert.equal((await createInstanceLoopbackTLS(ci,certA)(intent(ci),sig())).ok,false);
assert.equal((await createInstanceLoopbackTLS(ca,certB)(intent(ca),sig())).ok,false);
// Parent's second request to A issues redirect to B.
assert.equal((await pa(intent(ca),sig())).ok,false);
assert.equal((await pa(intent(ca),sig())).ok,true);
"""


def evaluate_attempts(raw, expected):
    """Nonblocking TCP attempt evidence only, NOT connect completion."""
    if (not isinstance(raw, bytes) or not 0 < len(raw) <= MAX_BYTES or
            not raw.endswith(b"\n") or not isinstance(expected, tuple) or
            not 1 <= len(expected) <= 16 or
            any(type(p) is not int or not 1024 <= p <= 65535 for p in expected)):
        return False
    lines = raw[:-1].split(b"\n")
    if len(lines) != len(expected):
        return False
    for line, port in zip(lines, expected):
        match = TRACE.fullmatch(line)
        if not match or int(match[1]) != port:
            return False
    return True


def stage_sources(checkout, directory):
    """Read exactly two bounded regular files; stage ONLY verified bytes."""
    for name, digest in PINS.items():
        source = checkout / "examples" / "owner-contracts" / name
        fd = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                raise ValueError("invalid source")
            data = stream.read(MAX_BYTES + 1)
        if len(data) > MAX_BYTES or hashlib.sha256(data).hexdigest() != digest:
            raise ValueError("source pin mismatch")
        (directory / name).write_bytes(data)


def certificate(directory, name, host):
    subprocess.run(
        ["/usr/bin/openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
         "-days", "1", "-subj", "/CN=" + host, "-addext", "subjectAltName=DNS:" + host,
         "-keyout", name + ".key", "-out", name + ".crt"],
        cwd=directory, env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        timeout=15, check=True,
    )


def observe(checkout):
    node = shutil.which("node")
    if not node:
        raise RuntimeError("fixture runtime unavailable")
    # Operator must use the already approved Node installation.
    node = str(Path(node).resolve(strict=True))
    counts = Counter()
    lock = threading.Lock()
    with tempfile.TemporaryDirectory(prefix="wardveil-mesh-tls-") as tmp:
        directory = Path(tmp)
        stage_sources(checkout, directory)
        env = {"PATH": "/usr/bin:/bin", "HOME": tmp, "LC_ALL": "C", "TMPDIR": tmp}
        version = subprocess.check_output([node, "--version"], env=env, timeout=5)
        if not re.fullmatch(rb"v24\.[0-9]+\.[0-9]+\n", version):
            raise RuntimeError("unsupported fixture runtime")
        for name, host in (("a", "fixture-a.example"), ("b", "fixture-b.example"),
                           ("wrong", "fixture-a.example")):
            certificate(directory, name, host)
        (directory / "child.mjs").write_text(CHILD, encoding="utf-8")
        trace = directory / "connect.trace"
        with ExitStack() as stack:
            servers = {}

            def start(name, marker):
                class Handler(BaseHTTPRequestHandler):
                    def log_message(self, *_args):
                        pass

                    def do_GET(self):
                        with lock:
                            counts[name] += 1
                            index = counts[name]
                            if self.path != "/healthz" or self.headers.get("X-Mesh-Fixture") != marker:
                                counts["invalid"] += 1
                        if name == "a" and index == 2:
                            self.send_response(302)
                            self.send_header("Location", "https://fixture-b.example:" +
                                             str(servers["b"].server_port) + "/healthz")
                            self.end_headers()
                        else:
                            self.send_response(200)
                            self.send_header("Content-Length", "2")
                            self.end_headers()
                            self.wfile.write(b"{}")

                server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
                stack.callback(server.server_close)
                context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                context.minimum_version = ssl.TLSVersion.TLSv1_2
                context.load_cert_chain(directory / (name + ".crt"), directory / (name + ".key"))
                server.socket = context.wrap_socket(server.socket, server_side=True)
                thread = threading.Thread(target=server.serve_forever, daemon=True)
                thread.start()
                stack.callback(thread.join, 2)
                stack.callback(server.shutdown)
                servers[name] = server

            start("b", "fixture-b-ref")
            start("a", "fixture-a-ref")
            start("wrong", "fixture-a-ref")
            a, b, wrong = (servers[k].server_port for k in ("a", "b", "wrong"))
            with subprocess.Popen(
                ["/usr/bin/strace", "-f", "-qq", "-e", "trace=connect", "-s", "0",
                 "-o", str(trace), node, "child.mjs", str(a), str(b), str(wrong)],
                cwd=directory, env=env, stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True,
            ) as proc:
                try:
                    status = proc.wait(timeout=20)
                except subprocess.TimeoutExpired:
                    os.killpg(proc.pid, signal.SIGKILL)
                    proc.wait()
                    raise RuntimeError("fixture timed out") from None
            if status != 0:
                raise RuntimeError("fixture child failed")
            with trace.open("rb") as stream:
                raw = stream.read(MAX_BYTES + 1)
            if not evaluate_attempts(raw, (a, b, wrong, a, a)):
                raise RuntimeError("trace mismatch")
            with lock:
                if counts != Counter({"a": 3, "b": 1}):
                    raise RuntimeError("recipient mismatch")
        return {"matched": True, "tcp_attempts": 5, "accepted_http_requests": 4,
                "wrong_certificate_http_requests": 0, "productionReady": False}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Fixed source-pinned local TLS experiment")
    parser.add_argument("mesh_checkout", type=Path)
    args = parser.parse_args()
    try:
        print(json.dumps(observe(args.mesh_checkout)))
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError):
        print(json.dumps({"matched": False, "reason": "fixture_unavailable_or_mismatch",
                          "productionReady": False}))
        raise SystemExit(1) from None
