//go:build !linux

package advisory

import (
	"errors"
	"github.com/GoreeCloud/wardveil/internal/coverage"
)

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

func (*DurableDevelopmentReplayGuard) persistCoverage(coverage.Evidence, bool) error {
	return errors.New("durable development receipt admission requires Linux")
}
func (*DurableDevelopmentReplayGuard) ReadCoverageHistory() ([]coverage.Evidence, error) {
	return nil, errors.New("durable development receipt admission requires Linux")
}

func (*DurableDevelopmentReplayGuard) AdmitAndPersistNPMFindings([]byte, []byte, []byte, DevelopmentTrust, VerifiedDevelopmentDatabase, DevelopmentFreshnessObservation, DevelopmentFreshnessPolicy, coverage.Asset, DevelopmentCoverageBinding) (FindingAssessment, error) {
	return FindingAssessment{}, errors.New("durable development finding admission requires Linux")
}
func (*DurableDevelopmentReplayGuard) ReadFindingHistory() ([]FindingAssessment, error) {
	return nil, errors.New("durable development finding admission requires Linux")
}
