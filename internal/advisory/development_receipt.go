package advisory

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"time"
)

const developmentReceiptDomain = "Wardveil/TrivyNPM/development-receipt/v1\x00"
const developmentReceiptScope = "filesystem-npm-reported-cve"
const developmentAdvisoryScope = "filesystem-npm-reported-cve-nswg"

// developmentCanaryScope additionally claims that the scanned tree held the
// Wardveil scan canary. Only this scope may interpret an omitted finding list.
const developmentCanaryScope = "filesystem-npm-reported-cve-nswg-canary"

func validDevelopmentScope(scope string) bool {
	return scope == developmentReceiptScope || scope == developmentAdvisoryScope || scope == developmentCanaryScope
}

// DevelopmentReceipt is a signed claim, not proof of scan execution.
// All timestamps are UTC Unix seconds. Hashes use lowercase SHA-256.
type DevelopmentReceipt struct {
	Version        int    `json:"version"`
	Scope          string `json:"scope"`
	ReportSHA256   string `json:"report_sha256"`
	SourceSHA256   string `json:"source_sha256"`
	ScannerSHA256  string `json:"scanner_sha256"`
	DatabaseSHA256 string `json:"database_sha256"`
	IssuedAt       int64  `json:"issued_at"`
	ExpiresAt      int64  `json:"expires_at"`
}

// DevelopmentTrust is independently supplied by the caller, never from a
// report or receipt. Authorization, revocation, replay and key custody are
// outside this pure verification boundary.
type DevelopmentTrust struct {
	PublicKey      ed25519.PublicKey
	SourceSHA256   string
	ScannerSHA256  string
	DatabaseSHA256 string
	Now            time.Time
}

func (r DevelopmentReceipt) signingBytes() ([]byte, error) {
	if r.Version != 1 || !validDevelopmentScope(r.Scope) ||
		!trivyDigest.MatchString(r.ReportSHA256) || !trivyDigest.MatchString(r.SourceSHA256) ||
		!trivyDigest.MatchString(r.ScannerSHA256) || !trivyDigest.MatchString(r.DatabaseSHA256) ||
		r.IssuedAt <= 0 || r.ExpiresAt <= r.IssuedAt || r.ExpiresAt-r.IssuedAt > 900 {
		return nil, errors.New("invalid development receipt")
	}
	body, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	return append([]byte(developmentReceiptDomain), body...), nil
}

// VerifySignedDevelopmentReport verifies a bounded, short-lived signed claim
// using an explicitly pinned trusted public key and expected context hashes.
// It does not establish whether the signer actually performed the scan.
// A successful result remains advisory-only and grants no authority.
func VerifySignedDevelopmentReport(raw []byte, receipt DevelopmentReceipt, signature []byte, trust DevelopmentTrust) (DevelopmentVulnerabilitySummary, error) {
	var empty DevelopmentVulnerabilitySummary
	reject := errors.New("development receipt verification failed")
	if len(raw) == 0 || len(raw) > maxTrivyReport || len(signature) != ed25519.SignatureSize ||
		len(trust.PublicKey) != ed25519.PublicKeySize || trust.Now.IsZero() ||
		receipt.SourceSHA256 != trust.SourceSHA256 || receipt.ScannerSHA256 != trust.ScannerSHA256 ||
		receipt.DatabaseSHA256 != trust.DatabaseSHA256 {
		return empty, reject
	}
	message, err := receipt.signingBytes()
	if err != nil {
		return empty, reject
	}
	now := trust.Now.Unix()
	if now < receipt.IssuedAt || now >= receipt.ExpiresAt || !ed25519.Verify(trust.PublicKey, message, signature) {
		return empty, reject
	}
	return verifyTrivyNPMReport(raw, receipt.ReportSHA256, receipt.SourceSHA256, receipt.Scope)
}
