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



# Source-owned policy packages only; no repo build scripts, dependencies or ambient credentials.
IDENTITY_PINS = {"internal/policy/instance.go":"a15320a4b0d6d014dcc4da156190b32044f69b2c7547218052b775d5df8ff0eb","internal/policy/policy.go":"2c2923499a28b558eb888657b8b007b738f5071e5a658730e897697c78f91bdc"}
PRIVACY_PINS = {"internal/authz/guard.go":"1096ab255d6ac6e9efee77062429972b361812586a52dafef43867da096e8609","internal/choices/json_unique.go":"8f77da164cce0d7fb601786732ec0d57646767623fdb9ad96c6cc6d893681bda","internal/choices/registry.go":"6a8ee8474d8aaba08261710e3d4d35857f241fabe7455411797b152003adf964","internal/choices/revision_linux.go":"41fad4b052743a22fbe3770b66195cc56505136d15047acc8cd30177b3c46122","internal/choices/serialized_linux.go":"26bda7aa084b20a137cedfcff46958ecf30cf6b63189d0f1ac1821b1f8e84c10","internal/choices/state.go":"9685b827c8cd8100784fa0d5a09a1146479eb39d999f563087d94b6f6ab5e1fb","internal/choices/store_linux.go":"c6a710bf281f2d933c3b7e572f2d4b8690252e9f7534f67f953f7dfa12111a3f","internal/scoped/instance_linux.go":"3eb1dde4b4be8bafa13ae45fa4f25b3eaaebaba3492efa924e35bff4e31be1ce","internal/scoped/store_linux.go":"6bdd392ac133d990c60a1c51584ee47344ca5c974257e1101935d92561e2546b"}
IDENTITY_GO = "package main\n\nimport (\n \"os\"\n \"time\"\n \"github.com/GoreeCloud/identity/internal/policy\"\n)\n\nfunc main() {\n if len(os.Args)!=3 {os.Exit(20)}\n id, scenario:=os.Args[1],os.Args[2]\n if id!=\"fixture-a\" && id!=\"fixture-b\" {os.Exit(20)}\n now:=time.Date(2026,1,1,12,0,0,0,time.UTC)\n r:=policy.InstanceRequest{InstanceID:id,EnrollmentID:\"fixture-enrollment\",EnrollmentRevision:2,Subject:\"fixture-user\",Resource:\"fixture-metrics\",Action:\"read\"}\n e:=policy.Enrollment{InstanceID:id,EnrollmentID:r.EnrollmentID,Revision:2,Subject:r.Subject,Provisioning:\"owner_invitation\",State:\"active\",NotBefore:now.Add(-time.Hour),ExpiresAt:now.Add(time.Hour)}\n g:=[]policy.InstanceGrant{{InstanceID:id,EnrollmentID:r.EnrollmentID,EnrollmentRevision:2,Grant:policy.Grant{Subject:r.Subject,Resource:r.Resource,Action:r.Action,Effect:\"allow\"}}}\n switch scenario {\n case \"allow\":\n case \"foreign-enrollment\": e.InstanceID=\"fixture-foreign\"\n case \"revoked\": e.State=\"revoked\"\n case \"stale-enrollment\": r.EnrollmentRevision=1\n case \"missing-grant\": g=nil\n default: os.Exit(20)\n }\n d,err:=policy.EvaluateInstance(r,e,g,now)\n if err!=nil {os.Exit(20)}\n if !d.Allowed {os.Exit(10)}\n}\n"
PRIVACY_GO = "package main\n\nimport (\n \"context\"\n \"os\"\n \"path/filepath\"\n \"time\"\n \"github.com/GoreeCloud/goreeshield/internal/authz\"\n \"github.com/GoreeCloud/goreeshield/internal/choices\"\n \"github.com/GoreeCloud/goreeshield/internal/scoped\"\n)\n\ntype verifier struct { claims authz.Claims }\nfunc (v verifier) Verify(_ context.Context, c string)(authz.Claims,error) {\n if c!=\"synthetic-only\" {return authz.Claims{},authz.ErrDenied}\n return v.claims,nil\n}\nfunc main(){\n if len(os.Args)!=3 {os.Exit(20)}\n id, scenario:=os.Args[1],os.Args[2]\n if id!=\"fixture-a\" && id!=\"fixture-b\" {os.Exit(20)}\n now:=time.Date(2026,1,1,12,0,0,0,time.UTC)\n root,err:=os.MkdirTemp(\".\",\"consent-\")\n if err!=nil {os.Exit(20)}\n root,err=filepath.Abs(root)\n if err!=nil {os.Exit(20)}\n // The parent removes the entire private experiment directory, even on denial.\n d:=scoped.Directory{Root:filepath.Join(root,\"private\")}\n storeID:=id\n rev:=uint64(1)\n grant:=true\n switch scenario {\n case \"allow\":\n case \"foreign-consent\": if id==\"fixture-a\" {storeID=\"fixture-b\"} else {storeID=\"fixture-a\"}\n case \"stale-consent\": rev=2\n case \"withdrawn\": \n default: os.Exit(20)\n }\n store,err:=d.StoreInstance(storeID,\"fixture-tenant\",\"fixture-user\")\n if err!=nil {os.Exit(20)}\n if grant {\n if err=store.Update(func(s *choices.State)error{return s.Grant(\"demo-local-metrics\",\"1\",true,now)});err!=nil {os.Exit(20)}\n }\n if scenario==\"withdrawn\" {\n if err=store.Update(func(s *choices.State)error{return s.Withdraw(\"demo-local-metrics\",now.Add(time.Second))});err!=nil {os.Exit(20)}\n rev=2\n }\n c:=authz.Claims{Instance:id,Tenant:\"fixture-tenant\",Subject:\"fixture-user\",Issuer:\"fixture-issuer\",Audience:\"fixture-audience\",Scopes:[]string{\"privacy.synthetic.instance.metrics\"},NotBefore:now.Add(-time.Hour),ExpiresAt:now.Add(time.Hour)}\n guard:=authz.Guard{Verifier:verifier{c},ExpectedIssuer:c.Issuer,ExpectedAudience:c.Audience,Now:func()time.Time{return now}}\n gate,err:=scoped.NewInstanceGate(id,guard,d)\n if err!=nil {os.Exit(20)}\n if gate.Check(context.Background(),\"synthetic-only\",c.Tenant,c.Subject,rev)!=nil {os.Exit(10)}\n}\n"
POLICY_CHILD = CHILD.replace(
    "import assert from 'node:assert/strict';",
    "import assert from 'node:assert/strict';\nimport {spawnSync} from 'node:child_process';"
).replace(
    "const pa=createInstanceLoopbackTLS(ca,certA),pb=createInstanceLoopbackTLS(cb,certB);",
    """function decision(binary,id,scenario) {
 const r=spawnSync('./'+binary,[id,scenario],{stdio:'ignore',timeout:2000});
 assert.ok(!r.error && r.signal===null && (r.status===0 || r.status===10));
 return r.status===0;
}
function protect(id,probe) {
 return async (request,signal,identityCase='allow',privacyCase='allow')=>{
  if(!decision('identity-policy',id,identityCase) ||
     !decision('privacy-policy',id,privacyCase)) return {ok:false};
  return probe(request,signal);
 };
}
const pa=protect('fixture-a',createInstanceLoopbackTLS(ca,certA));
const pb=protect('fixture-b',createInstanceLoopbackTLS(cb,certB));
for(const scenario of ['foreign-enrollment','revoked','stale-enrollment','missing-grant'])
 assert.equal((await pa(intent(ca),sig(),scenario)).ok,false);
for(const scenario of ['foreign-consent','stale-consent','withdrawn'])
 assert.equal((await pa(intent(ca),sig(),'allow',scenario)).ok,false);
""").replace(
    "await createInstanceLoopbackTLS(ci,certA)(intent(ci),sig())",
    "await protect('fixture-a',createInstanceLoopbackTLS(ci,certA))(intent(ci),sig())"
).replace(
    "await createInstanceLoopbackTLS(ca,certB)(intent(ca),sig())",
    "await protect('fixture-a',createInstanceLoopbackTLS(ca,certB))(intent(ca),sig())"
)

def stage_policy(checkout, target, pins):
    for name, digest in pins.items():
        fd = os.open(checkout / name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                raise ValueError("invalid policy source")
            data = stream.read(65537)
        if len(data) > 65536 or hashlib.sha256(data).hexdigest() != digest:
            raise ValueError("policy pin mismatch")
        path = target / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)

def build_policies(sources, directory, env):
    go = shutil.which("go")
    if not go:
        raise RuntimeError("policy compiler unavailable")
    go = str(Path(go).resolve(strict=True))
    # No module downloads, cgo, workspace configuration, or build scripts.
    build_env = dict(env, GOTOOLCHAIN="local", GOPROXY="off", GOSUMDB="off",
                     GOWORK="off", GOENV="off", CGO_ENABLED="0",
                     GOCACHE=str(directory / "go-cache"), GOPATH=str(directory / "go-path"))
    for checkout, module, pins, program, binary in (
        (sources[0], "identity", IDENTITY_PINS, IDENTITY_GO, "identity-policy"),
        (sources[1], "goreeshield", PRIVACY_PINS, PRIVACY_GO, "privacy-policy"),
    ):
        target = directory / module
        target.mkdir()
        stage_policy(checkout, target, pins)
        (target / "go.mod").write_text("module github.com/GoreeCloud/" + module + "\ngo 1.23\n")
        (target / "main.go").write_text(program)
        subprocess.run([go, "build", "-mod=readonly", "-trimpath", "-o",
                        str(directory / binary), "."], cwd=target, env=build_env,
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, timeout=180, check=True)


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


def observe(checkout, policy_sources=None):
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
        child = CHILD
        if policy_sources is not None:
            try:
                build_policies(policy_sources, directory, env)
            except (OSError, RuntimeError, ValueError, subprocess.SubprocessError):
                raise RuntimeError("policy_build_failed") from None
            child = POLICY_CHILD
        (directory / "child.mjs").write_text(child, encoding="utf-8")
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
                ["/usr/bin/strace", "-f", "-qq", "-e", "trace=connect", "-e", "signal=none", "-s", "0",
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
                raise RuntimeError("fixture_child_failed")
            with trace.open("rb") as stream:
                raw = stream.read(MAX_BYTES + 1)
            if not evaluate_attempts(raw, (a, b, wrong, a, a)):
                raise RuntimeError("trace_mismatch")
            with lock:
                if counts != Counter({"a": 3, "b": 1}):
                    raise RuntimeError("recipient_mismatch")
        result = {"matched": True, "tcp_attempts": 5, "accepted_http_requests": 4,
                  "wrong_certificate_http_requests": 0, "productionReady": False}
        if policy_sources is not None:
            result["policy_denial_cases"] = 7
        return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Fixed source-pinned local TLS experiment")
    parser.add_argument("mesh_checkout", type=Path)
    parser.add_argument("--identity-checkout", type=Path)
    parser.add_argument("--privacy-checkout", type=Path)
    args = parser.parse_args()
    if (args.identity_checkout is None) != (args.privacy_checkout is None):
        parser.error("both policy source checkouts are required")
    policy_sources = (args.identity_checkout, args.privacy_checkout) if args.identity_checkout else None
    try:
        print(json.dumps(observe(args.mesh_checkout, policy_sources)))
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as error:
        reason = str(error) if isinstance(error, RuntimeError) and str(error) in {
            "policy_build_failed", "fixture_child_failed", "trace_mismatch", "recipient_mismatch"
        } else "fixture_unavailable_or_mismatch"
        print(json.dumps({"matched": False, "reason": reason,
                          "productionReady": False}))
        raise SystemExit(1) from None
