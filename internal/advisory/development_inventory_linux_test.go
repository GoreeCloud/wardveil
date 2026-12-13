//go:build linux

package advisory

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/GoreeCloud/wardveil/internal/coverage"
)

func TestPersistentCoverageRecovery(t *testing.T) {
	raw, r, tr, key := replayFixture(t)
	metadata, db, pins := databaseFixture(t, tr.Now)
	d, err := VerifyDevelopmentDatabase(metadata, bytes.NewReader(db), pins, tr.Now)
	if err != nil {
		t.Fatal(err)
	}
	r.DatabaseSHA256 = pins.DatabaseSHA256
	tr.DatabaseSHA256 = pins.DatabaseSHA256
	wire, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	sig := replaySign(t, r, key)
	o, err := d.Observation(raw, r.SourceSHA256, r.ScannerSHA256, tr.Now.Add(-30*time.Second), tr.Now.Add(-10*time.Second), tr.Now)
	if err != nil {
		t.Fatal(err)
	}
	p := DevelopmentFreshnessPolicy{MaxScanAgeSeconds: 30, MaxDatabaseAgeSeconds: 600}
	a := coverage.Asset{ID: strings.Repeat("1", 32), RevisionSHA256: r.SourceSHA256, PolicySHA256: strings.Repeat("b", 64), Required: []coverage.Requirement{{Scope: "npm-advisory", MaxAgeSeconds: 60}, {Scope: "compromise", MaxAgeSeconds: 60}}}
	b := DevelopmentCoverageBinding{AssetID: a.ID, PolicySHA256: a.PolicySHA256}
	dir := filepath.Join(t.TempDir(), "ledger")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	g, err := OpenDurableDevelopmentReplayGuard(dir, 2)
	if err != nil {
		t.Fatal(err)
	}
	changed := append(append([]byte{}, raw...), ' ')
	if _, err := g.AdmitAndPersistNPMCoverage(changed, wire, sig, tr, d, o, p, a, b); err == nil {
		t.Fatal("modified report admitted")
	}
	if h, err := g.ReadCoverageHistory(); err != nil || len(h) != 0 {
		t.Fatal("failed admission changed ledger")
	}
	e, err := g.AdmitAndPersistNPMCoverage(raw, wire, sig, tr, d, o, p, a, b)
	if err != nil {
		t.Fatal(err)
	}
	reopened, err := OpenDurableDevelopmentReplayGuard(dir, 2)
	if err != nil {
		t.Fatal(err)
	}
	history, err := reopened.ReadCoverageHistory()
	if err != nil || len(history) != 1 || history[0] != e {
		t.Fatalf("recovery mismatch: %v", err)
	}
	snapshot, err := coverage.RecoverSnapshot([]coverage.Asset{a}, history, tr.Now.Unix())
	if err != nil {
		t.Fatal(err)
	}
	report, err := coverage.Evaluate(snapshot, tr.Now.Unix())
	if err != nil || report.Counts.Partial != 1 {
		t.Fatal("recovery incorrectly promoted coverage")
	}
	if _, err := reopened.AdmitAndPersistNPMCoverage(raw, wire, sig, tr, d, o, p, a, b); err == nil {
		t.Fatal("replayed receipt accepted")
	}
	// Different signed claims are still unable to mix ledger modes.
	r.ExpiresAt++
	wire2, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	sig2 := replaySign(t, r, key)
	if _, err := reopened.AdmitNPMCoverage(raw, wire2, sig2, tr, d, o, p, a, b); err == nil {
		t.Fatal("marker-only admission mixed into coverage ledger")
	}
	legacy := filepath.Join(t.TempDir(), "legacy")
	if err := os.Mkdir(legacy, 0700); err != nil {
		t.Fatal(err)
	}
	old, err := OpenDurableDevelopmentReplayGuard(legacy, 2)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := old.AdmitNPMCoverage(raw, wire, sig, tr, d, o, p, a, b); err != nil {
		t.Fatal(err)
	}
	if _, err := old.ReadCoverageHistory(); err == nil {
		t.Fatal("marker-only ledger treated as complete history")
	}
	if _, err := old.AdmitAndPersistNPMCoverage(raw, wire2, sig2, tr, d, o, p, a, b); err == nil {
		t.Fatal("coverage admission mixed into legacy ledger")
	}
	path := filepath.Join(dir, e.EvidenceSHA256+durableReceiptSuffix)
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("unsafe record mode")
	}
	// An interrupted/truncated entry must not become a missing record.
	if err := os.WriteFile(path, []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if h, err := reopened.ReadCoverageHistory(); err == nil || h != nil {
		t.Fatal("corrupt history returned as complete")
	}
	if _, err := reopened.AdmitAndPersistNPMCoverage(raw, wire2, sig2, tr, d, o, p, a, b); err == nil {
		t.Fatal("corrupt ledger admitted another record")
	}
}

func TestCoverageRecordCanonicalValidation(t *testing.T) {
	e := coverage.Evidence{AssetID: strings.Repeat("1", 32), Scope: "npm-advisory", RevisionSHA256: strings.Repeat("a", 64), PolicySHA256: strings.Repeat("b", 64), EvidenceSHA256: strings.Repeat("c", 64), ObservedAt: 1800000000, ValidUntil: 1800000060, Outcome: "completed", Findings: "reported"}
	data, err := json.Marshal(persistedCoverage{1, e})
	if err != nil {
		t.Fatal(err)
	}
	n := e.EvidenceSHA256 + durableReceiptSuffix
	if got, err := decodeCoverageRecord(n, data); err != nil || got != e {
		t.Fatal("valid record rejected")
	}
	for _, bad := range [][]byte{append(append([]byte{}, data...), ' '), []byte(strings.Replace(string(data), `"version":1`, `"version":1,"version":1`, 1)), []byte(strings.Replace(string(data), "npm-advisory", "compromise", 1)), data[:len(data)-1]} {
		if _, err := decodeCoverageRecord(n, bad); err == nil {
			t.Fatal("invalid stored record accepted")
		}
	}
	if _, err := decodeCoverageRecord(strings.Repeat("d", 64)+durableReceiptSuffix, data); err == nil {
		t.Fatal("wrong record name accepted")
	}
}
