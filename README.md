# Wardveil

**Internal document revision:** rev.4  
**Last edited:** 2026-12-09T10:23:48-06:00

**See threats. Strengthen defenses.**

**GoreeCloud's proposed unified security command center.**

> **Status:** Product vision and initial technical design. The repository contains product plans and a development-only local event ingestion prototype. It does not provide deployed threat detection, malware protection, WAF enforcement, or automated incident response.

Wardveil is intended to protect GoreeCloud infrastructure, applications, services, and their users through coordinated detection, intelligence, policy evaluation, security monitoring, and controlled response. It complements rather than replaces other GoreeCloud products.

## Privacy boundary

**GoreeShield** owns user privacy controls, privacy protection, consent, data minimization, retention preferences, data-sharing choices, and personal-information governance. Wardveil owns **cybersecurity**: threat detection, malware and vulnerability scanning, network defense, intrusion monitoring, and incident response. Wardveil's security events and telemetry must respect applicable GoreeShield privacy controls, minimization, and retention requirements. It does not define privacy preferences, act as a consent authority, or take ownership of data-subject rights workflows.

## Product family

| Module | Responsibility |
| --- | --- |
| **Wardveil Security** | Unified security console, incidents, alerts, policies and posture |
| **Wardveil Scan** | Malware and vulnerability scans, verdicts and quarantine coordination |
| **Wardveil Shield** | Network/application protections, rate limits and authorized mitigations |
| **Wardveil Sentinel** | Continuous event, endpoint, and intrusion monitoring |
| **Wardveil Intel** | Threat feeds, reputations, enrichment and provenance |
| **Wardveil Response** | Auditable incident workflows and safeguarded response actions |
| **Wardveil Trust** | Security evidence, posture reporting and organizational transparency |

## Ecosystem boundaries

- **GoreeCloud Vault:** Owns password/secret/credential management, secure sharing, and Keycloak-related capabilities. Wardveil may request approved protective workflows through Vault-owned interfaces.
- **GoreeCloud Identity:** Owns identity, authentication, SSO, and Authentik-related capabilities. Wardveil may evaluate Identity signals and request Identity-owned sessions/protection actions.
- **Other GoreeCloud services:** Retain control of their content and runtime actions. Wardveil exchanges scoped events, verdicts, cases and policy-governed requests.

## Architecture direction

Design Wardveil as a **modular platform with replaceable provider adapters**, a normalized event and incident model, a policy engine, an isolated scan-worker design, a security command center, and verifiable audit trails.

Candidate technologies for evaluation include ClamAV, YARA, Trivy, CrowdSec, Cloudflare WAF, OWASP Core Rule Set, Wazuh, Suricata, VirusTotal, AbuseIPDB, URLhaus, AlienVault OTX and CISA KEV. Listing a provider is not a claim that the integration is installed, supported, licensed or deployed.

All interfaces must follow **GoreeCloud UI (GC UI)**, the project's governing design authority. Each declared native OS client or service requires an actual OS-targeted implementation and verification; a web wrapper is not a native substitute.

## Planning documents

- [Platform architecture](docs/architecture.md)
- [Security and trust model](docs/security-model.md)
- [Delivery roadmap](docs/roadmap.md)
- [Scan advisory contracts](docs/scan-contract.md)
- [Local ClamAV Unix-socket adapter (development only)](docs/clamd-adapter.md) — bounded engine protocol, not yet connected to the private VPS Mesh daemon or an authorized file owner
- [Owner-held scan coordinator (development only)](docs/scan-coordinator.md) — fake-authentication/owner test integration, never a live file-release authority
- [Private scan-lease journal and bounded admission (not integrated)](docs/scan-admission.md) — Linux owner-held, fail-closed replay markers; no automatic release or production queue
- [Development event service](docs/developer-setup.md)
- [PHP2Shell offline advisory prototype](docs/php2shell-offline-advisory.md) — bounded, local-only version/role triage for explicitly supplied records; not a host scan or remediation proof
- [Private ClamAV engine on VPS Mesh](deploy/clamav/README.md) — isolated, signature-updating development backend with private read-only audit; not an authenticated Wardveil Scan service or file owner

## First development target

A minimal, verifiable file-scanning workflow: a source product holds an upload pending scan; Wardveil Scan analyzes the file in an isolated worker and returns a provenance-rich verdict; the source product applies its authorized hold/release policy; Wardveil Security records and displays the resulting finding. Start with **alert-only** response policies.

## Development and security posture

- Source content is private and untrusted by default. Do not upload private samples to public analysis providers without explicit authorization.
- Apply least privilege, validated inputs, response approvals, bounded policy scope, reversible actions, and independent action readback.
- Keep security events and evidence protected, redacted, tenant-scoped when applicable, and retained only as authorized.
- Use verified implementation and runtime results to claim functionality or release readiness; documents are not implementation evidence.

Wardveil is maintained in this repository. The current documents capture GoreeCloud founder intent and proposed design; implementation choices remain subject to applicable GoreeCloud governance and engineering verification.

## License

The GoreeCloud-controlled source and documentation in this repository are provided under the [Apache License, Version 2.0](LICENSE). Named third-party security engines, frameworks, APIs, rule feeds and trademarks are **not** bundled or licensed by this repository's primary license merely because they are mentioned. Each future integration, signature database, rule set, or redistributed component requires its own provenance and license review before inclusion.


### Independent deployment observation checks

[Development-only observation evaluator](docs/independent-instance-observations.md) — compares explicit per-instance HTTPS origin policy with bounded supplied observations; does not collect traffic, prove completeness, authorize access or enforce network policy. No production deployment.


[Scoped loopback connection observation](docs/loopback-connect-observation.md) — a Linux development experiment tracing only its own fixed synthetic child, not host traffic or HTTPS identity.


[Mesh TLS observation experiment](docs/mesh-tls-observation.md) — source-pinned Mesh transport executed in a separately traced child against parent-owned synthetic TLS peers. No host-wide capture or production authority.


[Protected synthetic TLS policy experiment](docs/protected-policy-observation.md) composes pinned Identity and GoreeShield source policy checks before the Mesh loopback probe, with separate Wardveil attempt observation. No production authority.
