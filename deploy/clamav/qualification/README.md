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

## Registry provenance and local image integrity — December 2, 2026 Eastern

The official registry's 1.5.5 series has no newer numbered Alpine
security rebuild at observation. Exact amd64 manifest and configuration
digests remain as previously recorded. Local Docker inspection verified
all eight official rootfs diff IDs form the exact prefix of the nine
patched layers; runtime Config objects match. The sole extra diff ID
is sha256:b01b2f7579432de73cac4e481b416010f1ae48e255bd517ba38f9284f3ee2e9e.
An offline Docker save archive was independently read without extraction
or loading: actual image configuration bytes and all nine uncompressed
layer SHA-256 digests matched. Archive SHA-256
f867a94237ddb56afabbb1896e0feca169846e4456985459b8544ab0de68ddda.
The archive is retained privately, not published or promoted.

Registry index links to an amd64-subject attestation manifest
sha256:be66f1a9c82b4f6346704d53d081dc7eddb5bb372d1f2bed58f2f4c727cdd03b.
Both predicate blobs independently match their advertised SHA-256 and
explicitly bind the official manifest digest:
- SPDX: sha256:c3edb834fa75e49e227cbd8c8360c9a0be675d0eb55cd2a3a1943749d6d21fcb
- SLSA v0.2: sha256:adf7f77da5c5e9b7e75078b5ae8fbc20d5db609aebdad655d7499d835058a4e8

These are registry content-addressed statements, not independently
verified signer identity or signed build attestation. Provenance
identifies a Cisco Talos Jenkins builder and the official base image
material sha256:548d1393f9623108e24867107d0efe13ff29b9bff6a2a52efe7d9541f8d10a2b;
materials completeness is false. SPDX lists 39 Alpine packages and an
SBOM document package (40 entries), 745 file entries. All 39 actual
base package names and versions matched exactly. ClamAV and its
source-built dependency graph are not inventoried as packages in that
SBOM. A local verified five-package version delta supplements, not
replaces, upstream metadata. Complete transitive CVE coverage and
source/builder signing trust remain unresolved.

Independent offline comparison of the two exact images confirmed
byte-identical clamd, clamscan, freshclam, sigtool, clamdscan,
libclamav, libfreshclam, libclammspack, libclamunrar, libclamunrar_iface,
and three init/health scripts (13 files). Transcript SHA-256
043aca7239ce90e61c2de8240d4b8b94adf306fd28025b6bd321dd853c288e16.
The derivative layer contains 53 archive entries, including package
database, library, configuration and standard account-file changes.
A byte comparison of account files was not identical. Sanitized account
and group fields show only addition of klogd UID 101/GID 102, home
/dev/null, shell /sbin/nologin, and its group. The actual installed
BusyBox 1.37.0-r32 post-install and post-upgrade scripts explicitly
create that system account and group. Existing clamav UID 100/GID 101
and securetty are unchanged. No shadow contents or host accounts
accessed. This is expected package-script evidence, not a claim that
every filesystem effect is audited or an independently approved account.

No production container started. Temporary offline inventory probes
removed. Existing Kopia health passed and Wardveil remains review_required.
Persistent deployment is blocked by independent recovery, image
admission/complete dependency coverage and actual platform authorization.
Do not weaken admission or reuse stale upstream pins. No Compose or
runtime-audit pin change.

## Signed source dependency review — December 2, 2026 Eastern

On the authorized IdeaPad, downloaded the official ClamAV 1.5.5 source
release archive and detached signature. Verified their GitHub release
asset SHA-256 values:
- archive: 90284644e5568732c15fc4f4312fd0f09ac14c14e5b29fba3909d4da4e281b1e
- signature: 78d28ab2a2ea5b1b8fd51dd0eecaa9a6334e88fbc8bc24e43132a0a8884791e2

GnuPG in a disposable private keyring returned GOODSIG and VALIDSIG
against the vendor key linked from https://docs.clamav.net/manual/Installing.html.
Primary/signing fingerprint 5BADCA2665EF59DCF8A23D8B707F0DB480836771.
GnuPG trust was undefined; independent out-of-band key ownership and
binary-to-source build binding were not established. This authenticates
the source archive relative to the vendor-published key, not the OCI
image signature. No release code executed or installed.

Read the root Cargo.lock directly from the signed tar archive without
extracting its tree; SHA-256
720a91133006d91143b18b563574c708c64f5a7031ee7019a357ad7edf034a16.
288 registry package/version entries (plus local clamav_rust) queried
against OSV crates.io in six bounded batches. Public dependency names
and versions only; no private host data sent. Exact query/result
SHA-256 acd9a3895def8dc59c674efaeefd37a2dfe7f6da6b1b5a4f08598d6da7b62b2d;
advisory detail SHA-256
20c20f9748468da0bb9933ae656aefa7573eb78911efced4335d0a4d5ca51b97.

Six matched entries: four maintenance notices, two security advisories:
- chrono 0.4.42: RUSTSEC-2026-0543 (unmaintained).
- core2 0.4.0: RUSTSEC-2026-0105 (unmaintained/yanked).
- humantime 2.3.0: RUSTSEC-2026-0542 (unmaintained).
- paste 1.0.15: RUSTSEC-2024-0436 (unmaintained).
- rustix 1.1.2: RUSTSEC-2026-0486, fixed 1.1.6, xattr zero-length
  buffer initialization issue; shortest root lock path through tempfile
  3.23.0, also referenced by xattr 1.6.1.
- url 2.5.7: RUSTSEC-2026-0592, published November 20 after ClamAV
  1.5.5 release, fixed 2.5.9, nested blob origin stack overflow;
  root lock path through clam-sigutil 1.2.4.

Both affected crate manifests present in the signed vendored source.
Source inspection found tempfile uses in cdiff processing and clam-sigutil
imports in codesign. Lockfile paths include optional, target-specific
and build dependencies; this is not a build-feature or vulnerable
call-site reachability proof, nor a confirmed vulnerability in the
exact staged binary. No exploit fixtures used. Do not equate maintenance
notices with CVEs. Seek upstream supported remediation or documented
applicability assessment before admission; do not silently edit the
vendor lockfile or replace the tested image with an unqualified build.
The prior Alpine-only zero-mismatch result does not cover these crates.
Other embedded C/C++ components and full transitive build coverage
remain open. No runtime or production pin changes. Independent recovery
and actual MIPS approvals remain outstanding.

## Delegated technical qualification: Rust remediation candidate

The signed source review found no lexical calls to Url::origin outside
the URL/Rustix implementation crates among the 7,447 inspected Rust
files. ClamAV CVD unpacking uses tar::Archive's default disabled xattr
restoration; tar nevertheless enables xattr in its default features.
The xattr crate's allocation helpers invoke affected rustix xattr read
functions. These observations narrow applicability, but are not a
complete compiled call-graph proof.

On VPS Mesh, the exact patched local image c8674051 was inspected by
creating a network-none container without starting it, copying only
the public libclamav and libfreshclam libraries, and removing the
container. ELF static symbol tables include xattr read/list helpers,
rustix xattr functions and tar xattr code. Library SHA-256 values:
libclamav 09a292bd8b949737a72673871653d4cf977dcfb23365ab9d2420303dae599b13;
libfreshclam 2a54989f352f553b3f59b5d518a706e87c494cabe05c0a2d74c416352c4e72c7.
This is positive compiled dependency evidence, not proof of a vulnerable
runtime call or proof of non-applicability. No exploit or private file
was used. The upstream latest release remains 1.5.5; inspected upstream
main still locks both affected versions.

A private, verified-source candidate was prepared on the IdeaPad with
Cargo 1.85.0, an isolated CARGO_HOME, vendor source replacement and
CARGO_NET_OFFLINE=true. Five exact registry archives were verified
against registry-published SHA-256, safely extracted into the candidate
vendor tree, and checksum manifests generated. No crate build scripts or
release source were executed. The attached JSON records archive digests.
Starting with the original signed lock SHA-256
720a91133006d91143b18b563574c708c64f5a7031ee7019a357ad7edf034a16,
the successful resolution order was:
    cargo update --offline -p url@2.5.7 --precise 2.5.9
    cargo update --offline -p libc@0.2.177 --precise 0.2.182
    cargo update --offline -p rustix@1.1.2 --precise 1.1.6
    cargo metadata --offline --locked --format-version 1 --filter-platform x86_64-unknown-linux-musl

The first attempt to update rustix alone silently retained its old
version. Updating its libc prerequisite first resolved the problem.
Exact lock changes are five package upgrades: rustix 1.1.6, url 2.5.9,
libc 0.2.182, linux-raw-sys 0.12.0 and form_urlencoded 1.2.3; dependency
edges for unchanged tempfile/xattr adjusted. Older rustix 0.38.44 and
linux-raw-sys 0.4.15 remain. No unrelated package version changes.
Candidate lock SHA-256:
20faca6a20b8e8effe24f5dc49bc3a3111ef4c57ddfe469f891e1c8b8fb69c3c.
The attached patch SHA-256:
5f5fa45182be753c91bf222422855c5ecd4ee5369ce28d04c4107697aa8bdd88.
Zero-context diff avoids whitespace-only context lines. Verify the exact original lock digest first; independent clean-lock git apply --unidiff-zero --check, application and resulting hash passed.

Requeried all 288 registry package/version entries via OSV; snapshot
SHA-256 d4ccc3ef8f4d4e5b6607cdd5eed7c737dc84a6fd73387e7ae59694236ae72bb7.
Neither targeted security advisory matched the resolved candidate.
Four pre-existing maintenance notices remain. This qualifies dependency
resolution, not a patched executable or comprehensive vulnerability
clearance. A compiler build and isolated integration qualification
remain required. Existing toolchain Rust 1.85.0 is below the 1.87
requirement reported for zune-jpeg; do not bypass MSRV or install an
unreviewed toolchain. Do not apply the patch to live deployments. No
Compose/audit pin or production changes. Independent recovery, actual
platform authorization, and remaining embedded C/C++ assessment open.

## Native corrected engine build — actual PASS, December 2, 2026 Eastern

Reused the existing IdeaPad Rust/Cargo 1.99.1 GNU toolchain (rustc
58cf8f9c3, LLVM 23.1.1), CMake 3.28.3, GCC 13.3.0 and Ninja.
Compiler executable SHA-256
b53b780f77f952062f8ca8a3b70aef2390b1e45ad91939be94afdc9543026853;
Cargo SHA-256
a670e02cfa39ac2e53f77a2d911ca1fc9e2c479b0603ec956625be1daf24e3af.
This is an existing toolchain identity, not a new independently signed
compiler distribution verification. Target x86_64-unknown-linux-gnu,
not the Alpine musl deployment ABI.

Five exact Ubuntu package archives downloaded using apt-get download,
matched SHA-256 from locally trusted APT metadata, and extracted using
dpkg-deb -x into a private sysroot; no maintainer scripts or system
package installation. See native-build-dependencies.json for versions
and digests. Reused installed bzip2/zlib/XML/PCRE2/curl and other host
build dependencies. Local OpenSSL packages match the host, not the
Alpine image. No production vulnerability-clearance claim.

Private build sandbox: bwrap --unshare-all --die-with-parent
--new-session, read-only OS/toolchain/sysroot, exact Cargo.lock
read-only mount, source/build/private HOME/CARGO_HOME only writable,
cleared environment, no host home, credential, network or device
access except minimal sandbox /dev and /proc. Transient systemd-run
--user --scope MemoryMax=3G CPUQuota=150% TasksMax=256; bounded
180-second compile attempts and two build jobs. CMake Release/Ninja
private install prefix, tests enabled, Milter/ClamOnAcc/systemd off,
static JSON-C selected; explicit private OpenSSL and multiarch
include paths. Cargo wrapper enforces --offline --locked without
duplicate arguments. Explicit installed GCC linker avoids absent
/etc/alternatives. Exact source and lock remained unchanged except
the authorized lock patch; compiled rlibs of all five upgraded
crates confirmed from dependency paths and artifacts.

Initial attempts corrected duplicate offline flag, unresolved cc
symlink, OpenSSL multiarch include flags and a bounded time limit;
resumed existing objects rather than resetting. Final targeted
cmake --build /build --parallel 2 --target clamscan clamd clamdscan
sigtool freshclam/freshclam exited zero; Rust static archive linked
and all five executables built. The full upstream test suite was
not executed. Some vendor test input files were generated by the
initial all-target build in the private build directory; no vendor
sample files were executed or scanned.

Native synthetic smoke first needed a private daemon config, then
the exact vendor certs/clamav.crt from the signed archive (SHA-256
60200e4b4b1b1b7257bb4550487aeb142034341f3300a8526e77a3134a940e9d),
then an explicit Python listener check in place of an unavailable
awk alternatives symlink. Corrected smoke exited zero in the
nonroot network-none sandbox. Five executable version probes report
ClamAV 1.5.5. Standalone and private Unix-socket streaming scans
returned clean and detection verdicts for two inert synthetic files
using a locally generated hash signature only. Socket owner and mode
0600 verified; no TCP scanner listener or surviving scanner/compiler.
No vendor database freshness or full daemon regression claim.

Final independent source comparison: all 14,599 original regular
files matched signed release bytes except Cargo.lock; all 1,121
added crate files verified against archive-derived checksums.
Exact lock remains 20faca6a20b8e8effe24f5dc49bc3a3111ef4c57ddfe469f891e1c8b8fb69c3c.
The attached native-build-evidence.json SHA-256
63a5c18e3b609203802434a7c2752fd2107bcc1bfb6dd72f6d3e6657c8cc2a98
records the eight artifact hashes and actual exit statuses.
Synthetic transcript SHA-256
8714a16a3bd9b328e5e642372bdec3898dd8320bde3b948b241b812568b97748.
Private binaries and evidence retained on the IdeaPad, not installed
or published. Existing Kopia health/replica and VPS security timer
healthy/active; no production scanner or listener.

Embedded source version labels inventoried: libclamunrar 6.24,
libclammspack 0.11alpha, LZMA SDK 9.20; vendor 1.5.5 includes
security fixes in archive/parser code. Version labels alone are not
a proven vulnerability or a comprehensive patched-code assessment.
Remaining: qualify production-target build/provenance and fresh
vendor signatures against that exact image, review embedded/native
dependencies, actual owner/Identity/privacy/Mesh worker admission
and independent recovery. Do not substitute GNU binaries into the
Alpine image. No protected deployment pins or Documentor release
changed.
