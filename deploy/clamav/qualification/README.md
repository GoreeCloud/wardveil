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

## Actual isolated runtime qualification — December 2–3, 2026

The official Alpine 1.5.5 amd64 tag still resolves to the same manifest.
The exact patched local qualification image c8674051bc2f2ee92587d513968cb6e84e85bec191edd0149b1ddf12c83c9621
was used, not a mutable tag or modified deployment pin.

All three bundled CVDs verified with sigtool at a 2 GiB memory limit.
An earlier 256 MiB verification probe was killed during main database
verification; that result is not a signature failure. Daily generation
28196 (November 29 06:25 UTC) was older than the 72-hour admission limit.
Two bounded, isolated FreshClam qualification attempts succeeded using
only disposable signature volumes and a dedicated temporary bridge.
FreshClam tested the resulting daily.cld and advanced it to generation
28199, built December 2 06:27 UTC (about 19 hours old at qualification).
Main generation 63 and bytecode generation 339 were reported up to date;
all three refreshed databases independently reported Verification OK.
No permanent signature volume or service was created.

Actual offline clamscan with bundled signed databases detected the
standard inert 68-byte EICAR fixture and reported ordinary synthetic
text clean. The first combined fresh-database scan was blocked by fixture
construction; the corrected fixture checks its exact length and SHA-256.
The first private daemon test with refreshed signatures failed because
the clamdscan wait/ping invocation attempted an empty file scan.
A corrected independent, network-disabled daemon test succeeded using
the bundled database: private socket appeared in 20 seconds, mode 0600
and owner UID 100 verified, no scanner TCP listener, loaded version
ClamAV 1.5.5/28196 matched verified on-disk generation; both streaming
fixture verdicts passed. Foreground ClamD was bounded to 4 GiB RAM,
1 CPU, 32 PIDs, 2 threads, queue 4, stream/file 8 MiB, scan 32 MiB,
recursion 8, files 128, scan-time setting 10 seconds. Root read-only,
all capabilities dropped, no-new-privileges, no network or host-data
mounts; fixtures and socket only in private temporary storage. A bounded
socket existence wait and explicit input files avoid the incorrect
empty scan invocation. The engine's limits are settings, not proof
that every archive-limit or timeout case fails closed at the owner.

All temporary containers, signature volumes and networks were removed;
host scanner-port listeners absent, Kopia health successful. No
production scanner, updater schedule, authentication or privacy policy
was changed. Fresh signatures and daemon streaming are independently
qualified, but a single combined fresh-database daemon/stream test
remains open; do not claim actual production readiness. No additional
signature download was attempted after the two successful refreshes.
Full dependency/provenance, independent recovery, actual worker
admission and real MIPS authority gates remain open.

## Combined current-signature daemon qualification — December 2, 2026 (US Eastern)

The earlier combined runtime gap is closed. A single bounded repeat on
December 3, 01:12 UTC used the exact existing patched local image
c8674051bc2f2ee92587d513968cb6e84e85bec191edd0149b1ddf12c83c9621
and the previously corrected, reviewed private-socket fixture
(SHA-256 3dda890dc43dd2fd2bfc6603a103ba0557b187f74019fd551e4020b04da0ac20).
FreshClam exited zero, updating generation 28196 to 28199 in a new
disposable signature-only volume, with a dedicated temporary bridge.
The bridge was removed before scanning. All three resulting database
signatures were verified offline; daily age approximately 19 hours
passed the nonfuture/72-hour requirement.

Database file SHA-256 digests:
- main.cvd (63): 0b2182d229f46981ec8f535382222f7c9dfdd656b250ad47988b910a8d302365
- daily.cld (28199): 683728662057c1106e83af36c980f111dc24aba6c9527f5c724b7d32cd8f227e
- bytecode.cvd (339): 6d4aa01f219e988060fc419f495d07f27e0cdf1a2cccc065971da922c76f7ffb

The same signature volume was then mounted read-only in the isolated
network-none, nonroot daemon container with the previously reviewed
CPU, memory, PID, scan and socket restrictions. Private Unix socket
appeared after 19 seconds, mode 0600, owner UID 100; loaded daily
generation 28199 matched independently verified disk generation.
Streaming inspection of the explicit synthetic clean and harmless
antivirus-test files returned expected clean and detection verdicts.
Harness exited zero. No host data or real malware samples were used.

Evidence SHA-256: signature transcript
94087ffa4812f42f60474a9fa1b17552388e81510ca77fce7a3b2b973dd90a51;
scan transcript
ad431adf6fbcd24df6531545f36b1932b16e09b58a4e372ba4bbe375d7d972d0.
Both transcripts are retained privately by the VPS operator.

All disposable containers, volumes and bridge removed; independent
inventory readback confirmed no scanner TCP port listeners. Kopia
health passed, host memory pressure zero at observation, existing
scheduled Wardveil pulse remains review_required. This closes the
combined isolated engine test only. It does not establish persistent
updater health, comprehensive image provenance, owner-authorized worker
admission, independent recovery, operational MIPS approval or production
deployment. No Compose/audit pins, production service or settings changed.
