//go:build linux

package advisory

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestDurableReceiptRestartAndCapacity(t *testing.T) {
	raw, r, tr, key := replayFixture(t)
	wire, _ := json.Marshal(r)
	sig := replaySign(t, r, key)
	dir := filepath.Join(t.TempDir(), "ledger")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	g, err := OpenDurableDevelopmentReplayGuard(dir, 2)
	if err != nil {
		t.Fatal(err)
	}
	bad := append([]byte{}, sig...)
	bad[0] ^= 1
	if _, err := g.VerifyOnceJSON(raw, wire, bad, tr); err == nil {
		t.Fatal("invalid signature admitted")
	}
	if _, err := g.VerifyOnceJSON(raw, wire, sig, tr); err != nil {
		t.Fatal(err)
	}
	g2, err := OpenDurableDevelopmentReplayGuard(dir, 2)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := g2.VerifyOnceJSON(raw, wire, sig, tr); err == nil {
		t.Fatal("reopened guard admitted replay")
	}
	r.ExpiresAt++
	wire2, _ := json.Marshal(r)
	if _, err := g2.VerifyOnceJSON(raw, wire2, replaySign(t, r, key), tr); err != nil {
		t.Fatal(err)
	}
	r.ExpiresAt++
	wire3, _ := json.Marshal(r)
	if _, err := g.VerifyOnceJSON(raw, wire3, replaySign(t, r, key), tr); err == nil {
		t.Fatal("full ledger admitted receipt")
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 2 {
		t.Fatal("wrong marker count")
	}
	for _, e := range entries {
		info, err := e.Info()
		body, readErr := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil || readErr != nil || info.Mode().Perm() != 0600 || string(body) != durableReceiptMarker {
			t.Fatal("unsafe marker")
		}
	}
}

func TestDurableReceiptConcurrentIndependentGuards(t *testing.T) {
	raw, r, tr, key := replayFixture(t)
	dir := filepath.Join(t.TempDir(), "ledger")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	var accepted atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 24; i++ {
		g, err := OpenDurableDevelopmentReplayGuard(dir, 1)
		if err != nil {
			t.Fatal(err)
		}
		claim := r
		claim.ExpiresAt += int64(i)
		wire, _ := json.Marshal(claim)
		sig := replaySign(t, claim, key)
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := g.VerifyOnceJSON(raw, wire, sig, tr); err == nil {
				accepted.Add(1)
			}
		}()
	}
	wg.Wait()
	if accepted.Load() != 1 {
		t.Fatalf("capacity race: %d admitted", accepted.Load())
	}
}

func TestDurableReceiptUnsafeDirectory(t *testing.T) {
	raw, r, tr, key := replayFixture(t)
	wire, _ := json.Marshal(r)
	sig := replaySign(t, r, key)
	root := t.TempDir()
	dir := filepath.Join(root, "ledger")
	if _, err := OpenDurableDevelopmentReplayGuard(dir, 1); err == nil {
		t.Fatal("missing directory created")
	}
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	g, err := OpenDurableDevelopmentReplayGuard(dir, 2)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	if _, err := g.VerifyOnceJSON(raw, wire, sig, tr); err == nil {
		t.Fatal("permission drift admitted")
	}
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(dir, dir+".old"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := g.VerifyOnceJSON(raw, wire, sig, tr); err == nil {
		t.Fatal("replacement directory admitted")
	}
	g2, err := OpenDurableDevelopmentReplayGuard(dir, 2)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "unexpected"), []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := g2.VerifyOnceJSON(raw, wire, sig, tr); err == nil {
		t.Fatal("unknown ledger entry admitted")
	}
	if err := os.Symlink(dir, filepath.Join(root, "alias")); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenDurableDevelopmentReplayGuard(filepath.Join(root, "alias"), 2); err == nil {
		t.Fatal("symlink directory admitted")
	}
}

// Separate process exercises the complete signed receipt admission path
// with disposable synthetic public evidence; no private key is transmitted.
func TestDurableReceiptProcessHelper(t *testing.T) {
	path := os.Getenv("WARDVEIL_TEST_LEDGER")
	if path == "" {
		t.Skip("subprocess helper only")
	}
	decode := func(name string) []byte {
		b, err := base64.StdEncoding.DecodeString(os.Getenv(name))
		if err != nil {
			t.Fatal("invalid test fixture")
		}
		return b
	}
	raw, wire, sig := decode("WARDVEIL_TEST_RAW"), decode("WARDVEIL_TEST_WIRE"), decode("WARDVEIL_TEST_SIG")
	pub := decode("WARDVEIL_TEST_PUB")
	r, err := DecodeDevelopmentReceipt(wire)
	if err != nil {
		t.Fatal(err)
	}
	tr := DevelopmentTrust{PublicKey: ed25519.PublicKey(pub), SourceSHA256: r.SourceSHA256, ScannerSHA256: r.ScannerSHA256, DatabaseSHA256: r.DatabaseSHA256, Now: time.Unix(r.IssuedAt, 0)}
	g, err := OpenDurableDevelopmentReplayGuard(path, 2)
	if err != nil {
		t.Fatal(err)
	}
	out, err := g.VerifyOnceJSON(raw, wire, sig, tr)
	if os.Getenv("WARDVEIL_TEST_EXPECT") == "accepted" {
		if err != nil || out.Status == "" {
			t.Fatal("first process did not admit")
		}
	} else if err == nil || out.Status != "" {
		t.Fatal("second process admitted replay")
	}
}

func TestDurableReceiptSeparateProcesses(t *testing.T) {
	raw, r, tr, key := replayFixture(t)
	wire, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	sig := replaySign(t, r, key)
	dir := filepath.Join(t.TempDir(), "ledger")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	encode := base64.StdEncoding.EncodeToString
	for _, expected := range []string{"accepted", "rejected"} {
		cmd := exec.Command(exe, "-test.run=^TestDurableReceiptProcessHelper$")
		cmd.Env = append(os.Environ(),
			"WARDVEIL_TEST_LEDGER="+dir,
			"WARDVEIL_TEST_RAW="+encode(raw),
			"WARDVEIL_TEST_WIRE="+encode(wire),
			"WARDVEIL_TEST_SIG="+encode(sig),
			"WARDVEIL_TEST_PUB="+encode(tr.PublicKey),
			"WARDVEIL_TEST_EXPECT="+expected)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("separate process %s: %v %s", expected, err, out)
		}
	}
}

func TestDurableFreshnessDoesNotConsumeRejectedReceipt(t *testing.T) {
	raw, r, tr, key := replayFixture(t)
	wire, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	sig := replaySign(t, r, key)
	dir := filepath.Join(t.TempDir(), "ledger")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	g, err := OpenDurableDevelopmentReplayGuard(dir, 1)
	if err != nil {
		t.Fatal(err)
	}
	o, p := freshFixture(r)
	stale := o
	stale.DatabaseUpdatedAt--
	if _, err := g.VerifyFreshOnceJSON(raw, wire, sig, tr, stale, p); err == nil {
		t.Fatal("stale database admitted")
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 0 {
		t.Fatal("failed freshness consumed marker")
	}
	if _, err := g.VerifyFreshOnceJSON(raw, wire, sig, tr, o, p); err != nil {
		t.Fatal(err)
	}
	g2, err := OpenDurableDevelopmentReplayGuard(dir, 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := g2.VerifyFreshOnceJSON(raw, wire, sig, tr, o, p); err == nil {
		t.Fatal("persistent replay admitted")
	}
}

func TestDurableDatabaseFreshAdmission(t *testing.T) {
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
	_, policy := freshFixture(r)
	dir := filepath.Join(t.TempDir(), "ledger")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	g, err := OpenDurableDevelopmentReplayGuard(dir, 1)
	if err != nil {
		t.Fatal(err)
	}
	overdue := d
	overdue.nextUpdate = tr.Now
	if _, err := g.VerifyDatabaseFreshOnceJSON(raw, wire, sig, tr, overdue, o, policy); err == nil {
		t.Fatal("overdue database admitted")
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 0 {
		t.Fatal("rejected database consumed marker")
	}
	if _, err := g.VerifyDatabaseFreshOnceJSON(raw, wire, sig, tr, d, o, policy); err != nil {
		t.Fatal(err)
	}
	reopened, err := OpenDurableDevelopmentReplayGuard(dir, 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := reopened.VerifyDatabaseFreshOnceJSON(raw, wire, sig, tr, d, o, policy); err == nil {
		t.Fatal("replay admitted")
	}
}
