package advisory

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func replayFixture(t *testing.T) ([]byte, DevelopmentReceipt, DevelopmentTrust, ed25519.PrivateKey) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	raw := []byte(`{"SchemaVersion":2,"ArtifactType":"filesystem","Results":[{"Class":"lang-pkgs","Type":"npm","Vulnerabilities":[]}]}`)
	now := time.Unix(1800000000, 0)
	r := DevelopmentReceipt{Version: 1, Scope: developmentReceiptScope, ReportSHA256: fmt.Sprintf("%x", sha256.Sum256(raw)), SourceSHA256: strings.Repeat("a", 64), ScannerSHA256: strings.Repeat("b", 64), DatabaseSHA256: strings.Repeat("c", 64), IssuedAt: now.Unix(), ExpiresAt: now.Unix() + 60}
	tr := DevelopmentTrust{PublicKey: pub, SourceSHA256: r.SourceSHA256, ScannerSHA256: r.ScannerSHA256, DatabaseSHA256: r.DatabaseSHA256, Now: now}
	return raw, r, tr, key
}
func replaySign(t *testing.T, r DevelopmentReceipt, key ed25519.PrivateKey) []byte {
	t.Helper()
	m, err := r.signingBytes()
	if err != nil {
		t.Fatal(err)
	}
	return ed25519.Sign(key, m)
}
func TestDevelopmentReplayGuardConcurrent(t *testing.T) {
	raw, r, tr, key := replayFixture(t)
	g, _ := NewDevelopmentReplayGuard(16)
	sig := replaySign(t, r, key)
	var accepted atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := g.VerifyOnce(raw, r, sig, tr); err == nil {
				accepted.Add(1)
			}
		}()
	}
	wg.Wait()
	if accepted.Load() != 1 {
		t.Fatalf("expected exactly one admission; got %d", accepted.Load())
	}
}
func TestDevelopmentReplayGuardBoundaries(t *testing.T) {
	raw, r, tr, key := replayFixture(t)
	g, _ := NewDevelopmentReplayGuard(1)
	sig := replaySign(t, r, key)
	bad := append([]byte{}, sig...)
	bad[0] ^= 1
	if _, err := g.VerifyOnce(raw, r, bad, tr); err == nil {
		t.Fatal("bad signature accepted")
	}
	if _, err := g.VerifyOnce(raw, r, sig, tr); err != nil {
		t.Fatal("invalid attempt consumed capacity")
	}
	if _, err := g.VerifyOnce(raw, r, sig, tr); err == nil {
		t.Fatal("repeat admitted")
	}
	// Re-sign under a second independently trusted key: same claims stay consumed.
	pub2, key2, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tr2 := tr
	tr2.PublicKey = pub2
	if _, err := g.VerifyOnce(raw, r, replaySign(t, r, key2), tr2); err == nil {
		t.Fatal("re-signed receipt admitted")
	}
	next := r
	next.ExpiresAt++
	nextSig := replaySign(t, next, key)
	if _, err := g.VerifyOnce(raw, next, nextSig, tr); err == nil {
		t.Fatal("full guard evicted live claim")
	}
	later := tr
	later.Now = time.Unix(r.ExpiresAt, 0)
	if _, err := g.VerifyOnce(raw, next, nextSig, later); err != nil {
		t.Fatal("expired capacity not released")
	}
	if _, err := g.VerifyOnce(raw, r, sig, tr); err == nil {
		t.Fatal("clock rollback admitted expired claim")
	}
	if _, err := g.VerifyOnce(raw, next, nextSig, later); err == nil {
		t.Fatal("new claim replay admitted")
	}
	var zero DevelopmentReplayGuard
	if _, err := zero.VerifyOnce(raw, r, sig, tr); err == nil {
		t.Fatal("uninitialized guard admitted")
	}
	for _, cap := range []int{-1, 0, 4097} {
		if _, err := NewDevelopmentReplayGuard(cap); err == nil {
			t.Fatal("invalid capacity accepted")
		}
	}
}
