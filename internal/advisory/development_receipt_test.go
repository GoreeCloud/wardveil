package advisory

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestSignedDevelopmentReport(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal("synthetic key generation failed")
	}
	raw := []byte(fixtureReport)
	now := time.Unix(1800000000, 0)
	receipt := DevelopmentReceipt{Version: 1, Scope: developmentReceiptScope,
		ReportSHA256: fmt.Sprintf("%x", sha256.Sum256(raw)), SourceSHA256: reportSource,
		ScannerSHA256: strings.Repeat("b", 64), DatabaseSHA256: strings.Repeat("c", 64),
		IssuedAt: now.Unix(), ExpiresAt: now.Add(10 * time.Minute).Unix()}
	trust := DevelopmentTrust{PublicKey: pub, SourceSHA256: receipt.SourceSHA256, ScannerSHA256: receipt.ScannerSHA256, DatabaseSHA256: receipt.DatabaseSHA256, Now: now}
	sign := func(r DevelopmentReceipt) []byte {
		t.Helper()
		m, e := r.signingBytes()
		if e != nil {
			t.Fatal(e)
		}
		return ed25519.Sign(key, m)
	}
	sig := sign(receipt)
	out, err := VerifySignedDevelopmentReport(raw, receipt, sig, trust)
	if err != nil || out.Status != "reported_findings" || out.Occurrences != 3 {
		t.Fatal("valid signed fixture rejected")
	}
	other, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	type scenario struct {
		name string
		r    DevelopmentReceipt
		tr   DevelopmentTrust
		sig  []byte
		raw  []byte
	}
	cases := []scenario{}
	add := func(name string, change func(*scenario)) {
		s := scenario{name, receipt, trust, append([]byte{}, sig...), raw}
		change(&s)
		cases = append(cases, s)
	}
	add("wrong pinned key", func(s *scenario) { s.tr.PublicKey = other })
	add("short key", func(s *scenario) { s.tr.PublicKey = pub[:1] })
	add("short signature", func(s *scenario) { s.sig = s.sig[:1] })
	add("modified signature", func(s *scenario) { s.sig[0] ^= 1 })
	add("modified report", func(s *scenario) { s.raw = append(append([]byte{}, raw...), ' ') })
	add("modified signed timestamp", func(s *scenario) { s.r.ExpiresAt++ })
	add("wrong source", func(s *scenario) { s.tr.SourceSHA256 = strings.Repeat("d", 64) })
	add("wrong scanner", func(s *scenario) { s.tr.ScannerSHA256 = strings.Repeat("d", 64) })
	add("wrong database", func(s *scenario) { s.tr.DatabaseSHA256 = strings.Repeat("d", 64) })
	add("expired", func(s *scenario) { s.tr.Now = time.Unix(receipt.ExpiresAt, 0) })
	add("future receipt", func(s *scenario) { s.tr.Now = now.Add(-time.Second) })
	add("missing trusted clock", func(s *scenario) { s.tr.Now = time.Time{} })
	add("wrong scope", func(s *scenario) { s.r.Scope = "production" })
	add("wrong version", func(s *scenario) { s.r.Version = 2 })
	add("overlong lifetime", func(s *scenario) { s.r.ExpiresAt = s.r.IssuedAt + 901 })
	add("different report digest signed by trusted key", func(s *scenario) { s.r.ReportSHA256 = strings.Repeat("d", 64); s.sig = sign(s.r) })
	for _, s := range cases {
		t.Run(s.name, func(t *testing.T) {
			out, err := VerifySignedDevelopmentReport(s.raw, s.r, s.sig, s.tr)
			if err == nil || out.Status != "" {
				t.Fatal("invalid receipt admitted")
			}
		})
	}
}

func TestDevelopmentAdvisoryScopePreservesNonCVE(t *testing.T) {
	raw, r, tr, key := replayFixture(t)
	raw = []byte(strings.Replace(string(raw), `"Vulnerabilities":[]`, `"Vulnerabilities":[{"VulnerabilityID":"CVE-2021-23337","Severity":"HIGH"},{"VulnerabilityID":"NSWG-ECO-516","Severity":"HIGH"}]`, 1))
	r.ReportSHA256 = fmt.Sprintf("%x", sha256.Sum256(raw))
	if _, err := VerifySignedDevelopmentReport(raw, r, replaySign(t, r, key), tr); err == nil {
		t.Fatal("legacy CVE scope admitted NSWG")
	}
	r.Scope = developmentAdvisoryScope
	sig := replaySign(t, r, key)
	out, err := VerifySignedDevelopmentReport(raw, r, sig, tr)
	if err != nil || out.Scope != developmentAdvisoryScope || out.Occurrences != 2 || len(out.Findings) != 2 {
		t.Fatal("mixed advisory report not retained")
	}
	r.Scope = developmentReceiptScope
	if _, err := VerifySignedDevelopmentReport(raw, r, sig, tr); err == nil {
		t.Fatal("scope signature substitution admitted")
	}
	for _, bad := range []string{"NSWG-ECO-", "NSWG-ECO-1234567890123", "NSWG-ECO-abc", "UNKNOWN-516"} {
		changed := []byte(strings.Replace(string(raw), "NSWG-ECO-516", bad, 1))
		if _, err := SummarizeTrivyNPMAdvisories(changed, r.SourceSHA256); err == nil {
			t.Fatal("unsupported advisory identifier admitted")
		}
	}
}
