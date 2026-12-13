//go:build linux

package advisory

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/GoreeCloud/wardveil/internal/coverage"
)

func TestFindingReviewJournalRecovery(t *testing.T) {
	first, a := findingFixture(t)
	next := first
	next.Evidence.ObservedAt += 20
	next.Evidence.ValidUntil += 60
	next.Evidence.EvidenceSHA256 = strings.Repeat("d", 64)
	next.ReportSHA256 = strings.Repeat("e", 64)
	next.Findings = []ComponentFinding{}
	next.Evidence.Findings = "none_reported"
	now := next.Evidence.ObservedAt + 1
	h := []coverage.Evidence{first.Evidence, next.Evidence}
	details := []FindingAssessment{first, next}
	digest, err := FindingReviewHistoryDigest(a, h, details, now)
	if err != nil {
		t.Fatal(err)
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	scanner, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tr := FindingReviewerTrust{PublicKey: pub, ScannerPublicKey: scanner, Active: true, AssetID: a.ID, PolicySHA256: a.PolicySHA256, NotBefore: now - 60, NotAfter: now + 60}
	c := FindingReviewClaim{"wardveil-finding-review", 1, a.ID, a.RevisionSHA256, a.PolicySHA256, first.Findings[0].ID, first.Evidence.EvidenceSHA256, next.Evidence.EvidenceSHA256, strings.Repeat("f", 64), digest, first.Evidence.ObservedAt + 1, now, now + 10}
	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	sig := ed25519.Sign(key, raw)
	dir := filepath.Join(t.TempDir(), "reviews")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	j, err := OpenFindingReviewJournal(dir, 1)
	if err != nil {
		t.Fatal(err)
	}
	bad := append([]byte{}, sig...)
	bad[0] ^= 1
	if _, err := j.Append(raw, bad, tr, a, h, details, now); err == nil {
		t.Fatal("bad signature persisted")
	}
	if records, err := j.ReadHistory(); err != nil || len(records) != 0 {
		t.Fatal("failed append modified journal")
	}
	id, err := j.Append(raw, sig, tr, a, h, details, now)
	if err != nil {
		t.Fatal(err)
	}
	again, err := OpenFindingReviewJournal(dir, 1)
	if err != nil {
		t.Fatal(err)
	}
	records, err := again.ReadHistory()
	if err != nil || len(records) != 1 || !bytes.Equal(records[0].Claim, raw) || !bytes.Equal(records[0].Signature, sig) || !bytes.Equal(records[0].ReviewerPublicKey, pub) {
		t.Fatal("recovered signed bytes differ")
	}
	r := records[0]
	if _, err := r.VerifyCurrent(tr, a, h, details, now); err != nil {
		t.Fatal(err)
	}
	if same, err := again.Append(raw, sig, tr, a, h, details, now); err != nil || same != id {
		t.Fatal("identical retry not idempotent")
	}
	revoked := tr
	revoked.Active = false
	if _, err := r.VerifyCurrent(revoked, a, h, details, now); err == nil {
		t.Fatal("revoked review remained current")
	}
	if _, err := again.Append(raw, sig, revoked, a, h, details, now); err == nil {
		t.Fatal("revoked identical retry accepted")
	}
	if _, err := r.VerifyCurrent(tr, a, h, details, c.ExpiresAt); err == nil {
		t.Fatal("expired review remained current")
	}
	if _, err := r.VerifyCurrent(tr, a, h, details[:1], now); err == nil {
		t.Fatal("missing history accepted")
	}
	if _, err := coverage.RecoverSnapshot([]coverage.Asset{a}, h, now); err == nil {
		t.Fatal("review altered historical hold")
	}
	c.FindingID = first.Findings[1].ID
	raw2, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	sig2 := ed25519.Sign(key, raw2)
	if _, err := again.Append(raw2, sig2, tr, a, h, details, now); err == nil {
		t.Fatal("capacity exceeded")
	}
	path := filepath.Join(dir, id+".review")
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("unsafe file mode")
	}
	// Independently opened directory lock: contention must not return a partial view.
	lock, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	if got, err := again.ReadHistory(); err == nil || got != nil {
		t.Fatal("contention did not fail closed")
	}
	lock.Close()
	// A valid self-signature from an unknown signer is NOT an authorized review.
	stranger, other, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	unknown := StoredFindingReview{1, raw, ed25519.Sign(other, raw), stranger}
	if _, err := unknown.recordID(); err != nil {
		t.Fatal("self-signature check failed")
	}
	if _, err := unknown.VerifyCurrent(tr, a, h, details, now); err == nil {
		t.Fatal("embedded key trusted")
	}
	if err := os.WriteFile(path, []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if got, err := again.ReadHistory(); err == nil || got != nil {
		t.Fatal("corrupt history accepted")
	}
	if _, err := again.Append(raw, sig, tr, a, h, details, now); err == nil {
		t.Fatal("corrupt history accepted append")
	}
}

func TestReviewJournalDirectoryBoundary(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "reviews")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenFindingReviewJournal(dir, maxReviewRecords+1); err == nil {
		t.Fatal("unbounded capacity accepted")
	}
	j, err := OpenFindingReviewJournal(dir, 2)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(dir, filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenFindingReviewJournal(filepath.Join(root, "link"), 2); err == nil {
		t.Fatal("symlink directory accepted")
	}
	if err := os.Rename(dir, filepath.Join(root, "original")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := j.ReadHistory(); err == nil {
		t.Fatal("replaced directory accepted")
	}
}
