# Scoped synthetic connection-attempt observation

| Document control | Value |
| --- | --- |
| Internal document revision | rev.2 |
| Last edited | 2026-12-09T10:11:16-06:00 |
| Status | Linux development experiment only |

This is a deliberately separate TCP syscall evidence boundary from the HTTPS origin evaluator. An existing local strace executable launches only a fixed disposable Python child under a private temporary directory, following its descendants and tracing connect syscalls only. The parent binds two ephemeral IPv4 loopback ports; one listens, one deliberately refuses. The fixed child sends no application payload. The bounded parser requires exact expected destination/outcome records and complete newline-terminated lines, observes both successful and refused attempts, and rejects unknown formats, extra or foreign destinations. No arbitrary command, PID, hostname, network capture interface or trace file argument; no attachment to existing processes, real credentials, payload logging or persistent collection. Raw private trace is removed on exit; output is aggregate only.

Run parser tests with `python3 -B -m unittest discover -s tools/isolation -v`. On an authorized Linux test host with existing /usr/bin/strace and /usr/bin/python3, run `python3 -I -B tools/isolation/loopback_trace.py`; the real experiment must pass separately (CI parser tests do not execute ptrace). No elevated privilege, host tracing, or installation required. If ptrace is prohibited, stop rather than bypass host policy.

Limits: a TCP connect syscall is not an authenticated HTTPS origin, TLS peer identity, DNS/proxy qualification, kernel egress containment or independent packet capture. This deliberately narrow parser denies unsupported outputs, including nonblocking/incomplete calls. It observes only its controlled child, not all network behavior or pre-opened sockets; it cannot detect every bypass. Do not feed its result into the HTTPS evaluator as if it were origin evidence. Future isolated multi-process integration needs independently qualified scope, process and build/config provenance, containment, full protocol coverage, and protected operation acceptance. No production readiness or authorization.
