//go:build linux

package advisory

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/GoreeCloud/wardveil/internal/coverage"
)

func TestFindingJournalRecovery(t *testing.T) {
	_, r, tr, key := replayFixture(t)
	raw := []byte(`{"SchemaVersion":2,"ArtifactType":"filesystem","Results":[{"Class":"lang-pkgs","Type":"npm","Target":"package-lock.json","Vulnerabilities":[{"VulnerabilityID":"CVE-2021-23337","PkgID":"lodash@4.17.15","PkgName":"lodash","InstalledVersion":"4.17.15","Severity":"HIGH"}]}]}`)
	r.ReportSHA256 = fmt.Sprintf("%x", sha256.Sum256(raw))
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
	bad := append(append([]byte{}, raw...), ' ')
	if _, err := g.AdmitAndPersistNPMFindings(bad, wire, sig, tr, d, o, p, a, b); err == nil {
		t.Fatal("tampering admitted")
	}
	if h, err := g.ReadFindingHistory(); err != nil || len(h) != 0 {
		t.Fatal("invalid receipt consumed capacity")
	}
	f, err := g.AdmitAndPersistNPMFindings(raw, wire, sig, tr, d, o, p, a, b)
	if err != nil {
		t.Fatal(err)
	}
	reopened, err := OpenDurableDevelopmentReplayGuard(dir, 2)
	if err != nil {
		t.Fatal(err)
	}
	h, err := reopened.ReadFindingHistory()
	if err != nil || len(h) != 1 || !reflect.DeepEqual(f, h[0]) {
		t.Fatal("finding detail recovery mismatch")
	}
	out, err := TrackNPMFindings(a, []coverage.Evidence{h[0].Evidence}, h, tr.Now.Unix())
	if err != nil || len(out) != 1 || out[0].State != "reported_in_latest" {
		t.Fatal("recovered history lost findings")
	}
	if _, err := reopened.AdmitAndPersistNPMFindings(raw, wire, sig, tr, d, o, p, a, b); err == nil {
		t.Fatal("replay admitted")
	}
	if _, err := reopened.ReadCoverageHistory(); err == nil {
		t.Fatal("detail silently downgraded")
	}
	r.ExpiresAt++
	wire2, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	sig2 := replaySign(t, r, key)
	if _, err := reopened.AdmitAndPersistNPMCoverage(raw, wire2, sig2, tr, d, o, p, a, b); err == nil {
		t.Fatal("mixed coverage mode")
	}
	if _, err := reopened.VerifyOnceJSON(raw, wire2, sig2, tr); err == nil {
		t.Fatal("mixed marker mode")
	}
	legacy := filepath.Join(t.TempDir(), "legacy")
	if err := os.Mkdir(legacy, 0700); err != nil {
		t.Fatal(err)
	}
	old, err := OpenDurableDevelopmentReplayGuard(legacy, 2)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := old.AdmitAndPersistNPMCoverage(raw, wire, sig, tr, d, o, p, a, b); err != nil {
		t.Fatal(err)
	}
	if _, err := old.AdmitAndPersistNPMFindings(raw, wire2, sig2, tr, d, o, p, a, b); err == nil {
		t.Fatal("legacy mode mixed")
	}
	if _, err := old.ReadFindingHistory(); err == nil {
		t.Fatal("legacy record accepted as detailed")
	}
	path := filepath.Join(dir, f.Evidence.EvidenceSHA256+durableReceiptSuffix)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "lodash") || strings.Contains(string(data), "package-lock.json") {
		t.Fatal("raw package metadata stored")
	}
	if err := os.WriteFile(path, []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if h, err := reopened.ReadFindingHistory(); err == nil || h != nil {
		t.Fatal("truncated detail returned")
	}
	if _, err := reopened.AdmitAndPersistNPMFindings(raw, wire2, sig2, tr, d, o, p, a, b); err == nil {
		t.Fatal("corrupt ledger accepted admission")
	}
}

func TestFindingRecordStrict(t *testing.T) {
	f, _ := findingFixture(t)
	data, err := json.Marshal(findingRecord{2, f})
	if err != nil {
		t.Fatal(err)
	}
	name := f.Evidence.EvidenceSHA256 + durableReceiptSuffix
	if _, err := decodeFindingRecord(name, data); err != nil {
		t.Fatal(err)
	}
	for _, bad := range [][]byte{append(append([]byte{}, data...), ' '), data[:len(data)-1], []byte(strings.Replace(string(data), `"version":2`, `"version":2,"version":2`, 1)), bytes.Repeat([]byte(" "), maxFindingRecordBytes+1)} {
		if _, err := decodeFindingRecord(name, bad); err == nil {
			t.Fatal("invalid record accepted")
		}
	}
	f.Findings = nil
	bad, err := json.Marshal(findingRecord{2, f})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decodeFindingRecord(name, bad); err == nil {
		t.Fatal("missing detail accepted")
	}
}
