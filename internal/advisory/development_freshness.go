package advisory

import "errors"

// DevelopmentFreshnessObservation is independently obtained by the caller
// from an authorized scanner capture and authenticated database metadata.
// It is not a signed receipt extension and MUST NOT be derived solely from
// the submitted receipt or report. All times are UTC Unix seconds.
type DevelopmentFreshnessObservation struct {
	ReportSHA256      string
	SourceSHA256      string
	ScannerSHA256     string
	DatabaseSHA256    string
	DatabaseUpdatedAt int64
	ScanStartedAt     int64
	ScanCompletedAt   int64
	ObservedAt        int64
}

// DevelopmentFreshnessPolicy is independently selected by the caller.
// Zero/unconfigured policies fail closed. These upper bounds limit this
// development pilot; they are not ecosystem-wide production SLAs.
type DevelopmentFreshnessPolicy struct {
	MaxScanAgeSeconds     int64
	MaxDatabaseAgeSeconds int64
}

// validateDevelopmentFreshness checks capture identity, chronological
// consistency and age at admission. It cannot authenticate the observation
// or establish scanner execution; callers must do so independently.
func validateDevelopmentFreshness(r DevelopmentReceipt, tr DevelopmentTrust, o DevelopmentFreshnessObservation, p DevelopmentFreshnessPolicy) error {
	reject := errors.New("development evidence freshness rejected")
	if tr.Now.IsZero() || p.MaxScanAgeSeconds < 1 || p.MaxScanAgeSeconds > 86400 ||
		p.MaxDatabaseAgeSeconds < 1 || p.MaxDatabaseAgeSeconds > 604800 {
		return reject
	}
	now := tr.Now.Unix()
	if o.ReportSHA256 != r.ReportSHA256 || o.SourceSHA256 != r.SourceSHA256 ||
		o.ScannerSHA256 != r.ScannerSHA256 || o.DatabaseSHA256 != r.DatabaseSHA256 ||
		o.SourceSHA256 != tr.SourceSHA256 || o.ScannerSHA256 != tr.ScannerSHA256 ||
		o.DatabaseSHA256 != tr.DatabaseSHA256 {
		return reject
	}
	// Check order before subtracting positive integer times, preventing
	// signed overflow even when a caller supplies extreme values.
	if o.DatabaseUpdatedAt <= 0 || o.DatabaseUpdatedAt > o.ScanStartedAt ||
		o.ScanStartedAt > o.ScanCompletedAt || o.ScanCompletedAt > r.IssuedAt ||
		o.ScanCompletedAt > o.ObservedAt || o.ObservedAt > now ||
		r.IssuedAt > now || now >= r.ExpiresAt {
		return reject
	}
	if now-o.ScanCompletedAt > p.MaxScanAgeSeconds ||
		now-o.DatabaseUpdatedAt > p.MaxDatabaseAgeSeconds {
		return reject
	}
	return nil
}

func decodeFreshDevelopmentReceipt(wire []byte, tr DevelopmentTrust, o DevelopmentFreshnessObservation, p DevelopmentFreshnessPolicy) (DevelopmentReceipt, error) {
	r, err := DecodeDevelopmentReceipt(wire)
	if err != nil {
		return DevelopmentReceipt{}, err
	}
	if err := validateDevelopmentFreshness(r, tr, o, p); err != nil {
		return DevelopmentReceipt{}, err
	}
	return r, nil
}

// VerifyFreshOnceJSON is the freshness-aware process-local advisory path.
// Rejected freshness checks do not consume replay capacity.
func (g *DevelopmentReplayGuard) VerifyFreshOnceJSON(raw, wire, signature []byte, tr DevelopmentTrust, o DevelopmentFreshnessObservation, p DevelopmentFreshnessPolicy) (DevelopmentVulnerabilitySummary, error) {
	r, err := decodeFreshDevelopmentReceipt(wire, tr, o, p)
	if err != nil {
		return DevelopmentVulnerabilitySummary{}, err
	}
	return g.VerifyOnce(raw, r, signature, tr)
}

// VerifyFreshOnceJSON is the freshness-aware durable advisory path. The
// underlying guard still refuses unsupported platforms and unsafe storage.
func (g *DurableDevelopmentReplayGuard) VerifyFreshOnceJSON(raw, wire, signature []byte, tr DevelopmentTrust, o DevelopmentFreshnessObservation, p DevelopmentFreshnessPolicy) (DevelopmentVulnerabilitySummary, error) {
	r, err := decodeFreshDevelopmentReceipt(wire, tr, o, p)
	if err != nil {
		return DevelopmentVulnerabilitySummary{}, err
	}
	return g.verifyOnce(raw, r, signature, tr)
}
