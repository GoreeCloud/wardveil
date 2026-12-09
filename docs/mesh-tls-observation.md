# Source-pinned Mesh TLS observation experiment

| Document control | Value |
| --- | --- |
| Internal document revision | rev.1 |
| Last edited | 2026-12-09T10:17:30-06:00 |
| Status | Development only |

Wardveil independently provisions three ephemeral IPv4 loopback TLS peers and their disposable certificates in a private temporary directory. The fixed traced Node child uses only two reviewed Mesh #172 files at exact content digests. The parent selects ports and expected sequence; reject any unknown or additional connect record. Nonblocking EINPROGRESS represents an attempted connection, not completion. The parent additionally checks HTTP receipt counters: independent A and B, foreign route/reference/redirect refusal before connection, wrong certificate connection without HTTP request, redirect denial, and recovery. No external network destinations, real credentials, arbitrary child commands, process attachment, persistent keys or real service modification. No private trace or destination output.

Use authorized Linux host, trusted existing Node 24, Python, OpenSSL and strace. Verify the Mesh source checkout at exact head 7f74d90fe313580aa6a31516cf99bdd8b8566499 and review the fixed child and two imported files before running. Run `python3 -B -m unittest discover -s tools/isolation -v` and separately `python3 -I -B tools/isolation/mesh_tls_observation.py /path/to/reviewed/mesh-checkout`. The argument supplies only a source location; two fixed bounded files are read and SHA-256 checked before execution. Stop on mismatch or unavailable ptrace. Existing CI runs parser tests only.

This is a scoped source-bound integration experiment, not general packet capture, actual TLS egress containment, production authorization or evidence of all network activity. TCP attempts cannot establish authenticated HTTPS origins by themselves. No direct Identity, GoreeShield or Open Sync runtime integration yet. Parent HTTP receipt evidence and actual traced attempts are separate. The observer relies on trusted local binaries and reviewed source; no independently authenticated collector attestation or production release qualification. Keep productionReady false.
