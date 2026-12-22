package advisory

import (
	"encoding/json"
	"errors"
	"unicode/utf8"

	"github.com/GoreeCloud/wardveil/internal/core"
)

const maxDevelopmentReceiptBytes = 1024

// DecodeDevelopmentReceipt validates a bounded v1 wire receipt before
// returning typed claims. Every field is mandatory and exactly named.
// Decoding alone establishes neither authenticity nor authorization.
func DecodeDevelopmentReceipt(wire []byte) (DevelopmentReceipt, error) {
	var empty DevelopmentReceipt
	reject := errors.New("invalid development receipt wire object")
	if len(wire) == 0 || len(wire) > maxDevelopmentReceiptBytes ||
		!utf8.Valid(wire) || core.HasAmbiguousFlatJSONKeys(wire) {
		return empty, reject
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(wire, &fields); err != nil || len(fields) != 8 {
		return empty, reject
	}
	for _, name := range []string{"version", "scope", "report_sha256", "source_sha256",
		"scanner_sha256", "database_sha256", "issued_at", "expires_at"} {
		if _, present := fields[name]; !present {
			return empty, reject
		}
	}
	var receipt DevelopmentReceipt
	if err := json.Unmarshal(wire, &receipt); err != nil {
		return empty, reject
	}
	if _, err := receipt.signingBytes(); err != nil {
		return empty, reject
	}
	return receipt, nil
}

// VerifyOnceJSON validates serialized claims before invoking the existing
// signature, pinned-trust and process-local replay checks. Invalid wire
// objects never consume replay capacity. This remains advisory-only.
func (g *DevelopmentReplayGuard) VerifyOnceJSON(raw, wire, signature []byte, trust DevelopmentTrust) (DevelopmentVulnerabilitySummary, error) {
	receipt, err := DecodeDevelopmentReceipt(wire)
	if err != nil {
		return DevelopmentVulnerabilitySummary{}, err
	}
	return g.VerifyOnce(raw, receipt, signature, trust)
}
