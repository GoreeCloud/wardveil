//go:build linux

package advisory

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"github.com/GoreeCloud/wardveil/internal/coverage"
	"github.com/GoreeCloud/wardveil/internal/protection"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestCapturedDevelopmentEvidence is an opt-in integration test for an
// operator-owned synthetic npm scan. It does not execute the scanner or
// authenticate the external capture operator. Ordinary CI skips it.
func TestCapturedDevelopmentEvidence(t *testing.T) {
	root := os.Getenv("GC_TRIVY_CAPTURE_DIR")
	if root == "" {
		t.Skip("explicit synthetic capture not supplied")
	}
	read := func(name string, max int64) []byte {
		t.Helper()
		f, err := os.Open(filepath.Join(root, name))
		if err != nil {
			t.Fatal("capture input unavailable")
		}
		defer f.Close()
		s, err := f.Stat()
		if err != nil || !s.Mode().IsRegular() || s.Size() < 1 || s.Size() > max {
			t.Fatal("invalid capture input")
		}
		raw, err := io.ReadAll(io.LimitReader(f, max+1))
		if err != nil || int64(len(raw)) != s.Size() {
			t.Fatal("capture input read failed")
		}
		return raw
	}
	digest := func(raw []byte) string { sum := sha256.Sum256(raw); return hex.EncodeToString(sum[:]) }
	pin := func(name string) string {
		t.Helper()
		v := os.Getenv(name)
		if !trivyDigest.MatchString(v) {
			t.Fatal("missing independent capture pin")
		}
		return v
	}
	seconds := func(name string) time.Time {
		t.Helper()
		n, err := strconv.ParseInt(os.Getenv(name), 10, 64)
		if err != nil || n <= 0 {
			t.Fatal("invalid capture timestamp")
		}
		return time.Unix(n, 0).UTC()
	}
	raw := read("report.json", maxTrivyReport)
	metadata := read("cache/db/metadata.json", maxDevelopmentDatabaseMetadataBytes)
	source := read("fixture/package-lock.json", 65536)
	reportPin, sourcePin, scannerPin := pin("GC_TRIVY_REPORT_SHA256"), pin("GC_TRIVY_SOURCE_SHA256"), pin("GC_TRIVY_SCANNER_SHA256")
	if digest(raw) != reportPin || digest(source) != sourcePin {
		t.Fatal("capture report/source digest changed")
	}
	scanner, err := os.Open("/capture-scanner")
	if err != nil {
		t.Fatal("scanner snapshot unavailable")
	}
	defer scanner.Close()
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(scanner, 256*1024*1024+1))
	if err != nil || n < 1 || n > 256*1024*1024 || hex.EncodeToString(h.Sum(nil)) != scannerPin {
		t.Fatal("scanner digest mismatch")
	}
	db, err := os.Open(filepath.Join(root, "cache/db/trivy.db"))
	if err != nil {
		t.Fatal("database unavailable")
	}
	defer db.Close()
	size, err := strconv.ParseInt(os.Getenv("GC_TRIVY_DATABASE_SIZE"), 10, 64)
	if err != nil {
		t.Fatal("invalid independent database size")
	}
	now := time.Now().UTC()
	pins := DevelopmentDatabasePins{DatabaseSHA256: pin("GC_TRIVY_DATABASE_SHA256"), MetadataSHA256: pin("GC_TRIVY_METADATA_SHA256"), DatabaseSize: size}
	d, err := VerifyDevelopmentDatabase(metadata, db, pins, now)
	if err != nil {
		t.Fatal(err)
	}
	o, err := d.Observation(raw, sourcePin, scannerPin, seconds("GC_TRIVY_STARTED"), seconds("GC_TRIVY_COMPLETED"), seconds("GC_TRIVY_OBSERVED"))
	if err != nil {
		t.Fatal(err)
	}
	// Ephemeral signer for testing only; this is not an enrolled scanner key.
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	r := DevelopmentReceipt{Version: 1, Scope: developmentAdvisoryScope, ReportSHA256: reportPin, SourceSHA256: sourcePin, ScannerSHA256: scannerPin, DatabaseSHA256: pins.DatabaseSHA256, IssuedAt: now.Unix(), ExpiresAt: now.Add(time.Minute).Unix()}
	wire, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	sig := replaySign(t, r, key)
	tr := DevelopmentTrust{PublicKey: pub, SourceSHA256: sourcePin, ScannerSHA256: scannerPin, DatabaseSHA256: pins.DatabaseSHA256, Now: now}
	policy := DevelopmentFreshnessPolicy{MaxScanAgeSeconds: 3600, MaxDatabaseAgeSeconds: 86400}
	dir := filepath.Join(t.TempDir(), "ledger")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	g, err := OpenDurableDevelopmentReplayGuard(dir, 1)
	if err != nil {
		t.Fatal(err)
	}
	changed := append(append([]byte{}, raw...), ' ')
	if _, err := g.VerifyDatabaseFreshOnceJSON(changed, wire, sig, tr, d, o, policy); err == nil {
		t.Fatal("changed report admitted")
	}
	out, err := g.VerifyDatabaseFreshOnceJSON(raw, wire, sig, tr, d, o, policy)
	if err != nil || out.Status != "reported_findings" || out.Occurrences < 1 {
		t.Fatal("captured positive control rejected")
	}
	reopened, err := OpenDurableDevelopmentReplayGuard(dir, 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := reopened.VerifyDatabaseFreshOnceJSON(raw, wire, sig, tr, d, o, policy); err == nil {
		t.Fatal("captured receipt replay admitted")
	}
	t.Logf("captured npm report admitted: %d occurrences, %d advisory/severity groups; tampering and replay rejected", out.Occurrences, len(out.Findings))
	// Independent disposable test boundary: verify the bridge without
	// resetting or reusing the first ledger.
	bridgeDir := filepath.Join(t.TempDir(), "bridge-ledger")
	if err := os.Mkdir(bridgeDir, 0700); err != nil {
		t.Fatal(err)
	}
	bridge, err := OpenDurableDevelopmentReplayGuard(bridgeDir, 1)
	if err != nil {
		t.Fatal(err)
	}
	asset := coverage.Asset{ID: strings.Repeat("1", 32), RevisionSHA256: sourcePin, PolicySHA256: strings.Repeat("b", 64), Required: []coverage.Requirement{{Scope: "npm-advisory", MaxAgeSeconds: 3600}, {Scope: "compromise", MaxAgeSeconds: 3600}}}
	binding := DevelopmentCoverageBinding{AssetID: asset.ID, PolicySHA256: asset.PolicySHA256}
	findingPreview, err := PreviewNPMFindings(raw, wire, sig, tr, d, o, policy, asset, binding)
	if err != nil {
		t.Fatal(err)
	}
	e, err := bridge.AdmitAndPersistNPMCoverage(raw, wire, sig, tr, d, o, policy, asset, binding)
	if err != nil {
		t.Fatal(err)
	}
	recovered, err := OpenDurableDevelopmentReplayGuard(bridgeDir, 1)
	if err != nil {
		t.Fatal(err)
	}
	history, err := recovered.ReadCoverageHistory()
	if err != nil || len(history) != 1 || history[0] != e {
		t.Fatal("captured coverage recovery failed")
	}
	snapshot, err := coverage.RecoverSnapshot([]coverage.Asset{asset}, history, now.Unix())
	if err != nil {
		t.Fatal(err)
	}
	result, err := coverage.Evaluate(snapshot, now.Unix())
	if err != nil || result.Counts.Partial != 1 || result.Counts.WithReportedFindings != 1 || result.Assets[0].Checks[0].State != "missing" || result.Assets[0].Checks[1].State != "current" {
		t.Fatal("captured coverage classified incorrectly")
	}
	t.Log("captured report: current npm-advisory coverage with reported findings, compromise missing")

	decision, err := protection.Evaluate(protection.Policy{Action: "release", Asset: asset}, snapshot, now.Unix())
	if err != nil || decision.Disposition != "would_hold" || len(decision.Reasons) != 2 || decision.Reasons[0].Code != "missing_evidence" || decision.Reasons[1].Code != "reported_findings_require_review" {
		t.Fatal("captured evidence did not produce scoped hold")
	}
	t.Log("Protection Gate preview after journal recovery: hold for missing compromise assessment and reported advisory findings")

	if findingPreview.Evidence != e {
		t.Fatal("finding preview does not match admitted evidence")
	}
	findings, err := TrackNPMFindings(asset, history, []FindingAssessment{findingPreview}, now.Unix())
	if err != nil || len(findings) != 6 {
		t.Fatal("captured finding groups failed")
	}
	for _, f := range findings {
		if f.State != "reported_in_latest" || f.Assessments != 1 {
			t.Fatal("incorrect finding tracking")
		}
	}
	t.Log("six captured component finding groups correlated to recovered evidence; no finding closure")

	// Separate disposable detail-mode ledger, never a production migration.
	detailDir := filepath.Join(t.TempDir(), "detail-ledger")
	if err := os.Mkdir(detailDir, 0700); err != nil {
		t.Fatal(err)
	}
	detail, err := OpenDurableDevelopmentReplayGuard(detailDir, 1)
	if err != nil {
		t.Fatal(err)
	}
	f, err := detail.AdmitAndPersistNPMFindings(raw, wire, sig, tr, d, o, policy, asset, binding)
	if err != nil {
		t.Fatal(err)
	}
	again, err := OpenDurableDevelopmentReplayGuard(detailDir, 1)
	if err != nil {
		t.Fatal(err)
	}
	details, err := again.ReadFindingHistory()
	if err != nil || len(details) != 1 || !reflect.DeepEqual(details[0], f) {
		t.Fatal("detailed recovery failed")
	}
	recoveredFindings, err := TrackNPMFindings(asset, []coverage.Evidence{details[0].Evidence}, details, now.Unix())
	if err != nil || len(recoveredFindings) != 6 {
		t.Fatal("detail correlation failed")
	}
	t.Log("all six finding groups recovered from single detail-mode journal entry")

}
