# Independent instance observation evaluator

| Document control | Value |
| --- | --- |
| Internal document revision | rev.1 |
| Last edited | 2026-12-09T09:24:29-06:00 |
| Status | Development-only, not runtime enforcement |

Wardveil evaluates cybersecurity evidence; Mesh owns integration routing, Identity owns authentication and authorization, GoreeShield owns privacy and consent. The internal isolation package is a pure Go evaluator of bounded synthetic, externally collected HTTPS origin observations. It has no collector, network client, secrets, persistent storage, API, authorization grants, or production enforcement.

Define a separate explicit policy for each test deployment (1–32 required HTTPS origins). Supply a complete independent capture summary (1–4096 origins). Exact normalized destinations and ports must match; every required origin must appear. Unknown, malformed, incomplete, ambiguous, non-HTTPS or unsupported origins deny. Results contain fixed reason codes and only an accepted observation count, never destination values or private evidence. IPv6 and non-HTTPS protocols require a future explicit contract rather than silently bypassing checks.

A positive result is only agreement with the supplied observations, not proof of capture completeness or trustworthy evidence. The collector and completeness signal MUST be independently qualified, with immutable test-build/configuration association, authenticated provenance, capture of denied attempts, DNS/redirect/proxy coverage, egress containment, and positive/negative independent deployment tests. The same test must never grant access to an owner server. Do not turn this evaluator into an authorization or release authority without the established release and MIPS gates. Public site references and repository licenses remain distinct from runtime access.

Run the standard Wardveil workflow: gofmt check, go vet ./..., go test -race ./.... Targeted unit tests: go test -race ./internal/isolation. All fixtures use synthetic reserved example domains and make no network connections.
