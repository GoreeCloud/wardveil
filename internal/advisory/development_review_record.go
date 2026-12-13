package advisory

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"

	"github.com/GoreeCloud/wardveil/internal/coverage"
)

const maxReviewRecords = 128
const maxReviewRecordBytes = 4096

// StoredFindingReview preserves the exact signed bytes for later verification.
// Neither the embedded key nor the record itself confers current authority.
type StoredFindingReview struct {
	Version           int    `json:"version"`
	Claim             []byte `json:"claim"`
	Signature         []byte `json:"signature"`
	ReviewerPublicKey []byte `json:"reviewer_public_key"`
}

func (r StoredFindingReview) recordID() (string, error) {
	reject := errors.New("invalid stored finding review")
	if r.Version != 1 || len(r.Claim) == 0 || len(r.Claim) > 2048 || len(r.Signature) != ed25519.SignatureSize || len(r.ReviewerPublicKey) != ed25519.PublicKeySize || !ed25519.Verify(ed25519.PublicKey(r.ReviewerPublicKey), r.Claim, r.Signature) {
		return "", reject
	}
	var c FindingReviewClaim
	if json.Unmarshal(r.Claim, &c) != nil {
		return "", reject
	}
	raw, err := json.Marshal(c)
	if err != nil || !bytes.Equal(raw, r.Claim) || c.Kind != "wardveil-finding-review" || c.Version != 1 {
		return "", reject
	}
	// Digest identifies the complete canonical envelope, including signer.
	envelope, err := json.Marshal(r)
	if err != nil || len(envelope) > maxReviewRecordBytes {
		return "", reject
	}
	sum := sha256.Sum256(envelope)
	return hex.EncodeToString(sum[:]), nil
}

func decodeStoredFindingReview(name string, raw []byte) (StoredFindingReview, error) {
	reject := errors.New("invalid stored finding review")
	var r StoredFindingReview
	if len(raw) == 0 || len(raw) > maxReviewRecordBytes || json.Unmarshal(raw, &r) != nil {
		return StoredFindingReview{}, reject
	}
	canon, err := json.Marshal(r)
	if err != nil || !bytes.Equal(canon, raw) {
		return StoredFindingReview{}, reject
	}
	id, err := r.recordID()
	if err != nil || name != id+".review" {
		return StoredFindingReview{}, reject
	}
	return r, nil
}

// VerifyCurrent revalidates against independently supplied live trust and
// complete current history. A historically valid signature is insufficient.
func (r StoredFindingReview) VerifyCurrent(tr FindingReviewerTrust, a coverage.Asset, h []coverage.Evidence, details []FindingAssessment, now int64) (VerifiedFindingReview, error) {
	if _, err := r.recordID(); err != nil || !bytes.Equal(r.ReviewerPublicKey, tr.PublicKey) {
		return VerifiedFindingReview{}, errors.New("stored finding review rejected")
	}
	return VerifyFindingReview(r.Claim, r.Signature, tr, a, h, details, now)
}
