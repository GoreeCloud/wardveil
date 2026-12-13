//go:build !linux

package advisory

import "errors"

// DurableDevelopmentReplayGuard deliberately has no weaker non-Linux fallback.
type DurableDevelopmentReplayGuard struct{}

func OpenDurableDevelopmentReplayGuard(string, int) (*DurableDevelopmentReplayGuard, error) {
	return nil, errors.New("durable development receipt admission requires Linux")
}

func (*DurableDevelopmentReplayGuard) VerifyOnceJSON([]byte, []byte, []byte, DevelopmentTrust) (DevelopmentVulnerabilitySummary, error) {
	return DevelopmentVulnerabilitySummary{}, errors.New("durable development receipt admission requires Linux")
}

func (*DurableDevelopmentReplayGuard) verifyOnce([]byte, DevelopmentReceipt, []byte, DevelopmentTrust) (DevelopmentVulnerabilitySummary, error) {
	return DevelopmentVulnerabilitySummary{}, errors.New("durable development receipt admission requires Linux")
}
