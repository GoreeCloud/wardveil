# Image dependency qualification — December 2, 2026

This is a reproducible **recipe for a local qualification build**, not a
published image, deployment approval or reproducible-build attestation.
Exact packages must remain available in the signed Alpine 3.24 repositories.
Do not bypass signature verification, substitute versions silently or
deploy this derivative using the official image's trusted digest.

Wardveil PR #47 merged at 2c8cbbf2f4778c9d10216f0957c7003bdd99948c;
all three protected-main CI runs passed (46951134640, 46951135556,
46951134898). The official 1.5.5 Linux/amd64 image is retained unchanged.

Actual VPS image inventory: Alpine 3.24.4, 39 packages, 27 distinct
package origins. Official Alpine v3.24 main/community security databases
retrieved over HTTPS on December 2; main SHA-256
caacd53f921197b9e46d16bfadd0ac466c310a97e637ec89bd6f2a5d98845dcc,
community SHA-256
23a8e5e08a4dc6e38db12ec62f328ecadf41f62d1477236aff303aced37143f6.
Sixteen origins matched advisory entries; 280 fixed-version comparisons
using the image's own apk version utility produced seven package/fix
mismatches and eight distinct CVE IDs. BusyBox 1.37.0-r31 and OpenSSL
3.5.9-r1 were below listed fixed versions.

On authorized VPS Mesh only, verify the exact base image digest before
building this minimal Dockerfile with Docker 28.5.2:
    docker build --pull=false --no-cache --tag wardveil-clamav-qualification:1.5.5-alpine-fixes-20261202 deploy/clamav/qualification

Observed local image configuration ID
sha256:c8674051bc2f2ee92587d513968cb6e84e85bec191edd0149b1ddf12c83c9621
is evidence of the actual build, not a registry manifest digest or
promised output identity for later builds. Only five packages changed:
busybox, busybox-binsh and ssl_client to 1.37.0-r32; libcrypto3 and
libssl3 to 3.5.10-r0. The same 280 comparisons returned zero mismatches.
Nonroot uid 100/gid 101, no network, read-only root, all capabilities
dropped, no-new-privileges, bounded CPU/RAM/PIDs, no host data mounts:
offline clamscan and freshclam version checks passed. The optional
openssl CLI is absent; installed library versions were verified directly.
No persistent containers or scanner port listeners remained.

This is a limited distribution package comparison, not a complete CVE
scan, SBOM completeness proof, supply-chain attestation, daemon readiness,
fresh signature proof, or permission to process data. Image-bundled
ClamAV and other non-Alpine dependencies require separate assessment.
Bundled database date November 29 is not current signature acceptance.
Current scanner remains UNREADY; no daemon start or actual file scan.
Before promotion, review official refreshed upstream images, package
provenance, deployment and audit pins, isolation, capacity, current
signature readiness, independent recovery, and actual owner/Identity/
GoreeShield/Wardveil admission. Keep the existing Compose and runtime
audit pins unchanged. No automatic fallback to older vulnerable images.
