//go:build !linux

package advisory

import (
	"errors"
	"github.com/GoreeCloud/wardveil/internal/coverage"
)

type FindingReviewJournal struct{}

func OpenFindingReviewJournal(string, int) (*FindingReviewJournal, error) {
	return nil, errors.New("finding review journal requires Linux")
}
func (*FindingReviewJournal) Append([]byte, []byte, FindingReviewerTrust, coverage.Asset, []coverage.Evidence, []FindingAssessment, int64) (string, error) {
	return "", errors.New("finding review journal requires Linux")
}
func (*FindingReviewJournal) ReadHistory() ([]StoredFindingReview, error) {
	return nil, errors.New("finding review journal requires Linux")
}
