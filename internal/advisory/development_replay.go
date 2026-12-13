package advisory

import (
	"crypto/sha256"
	"errors"
	"sync"
)

// DevelopmentReplayGuard is a bounded, process-local one-use receipt guard.
// Use exactly one instance per trust boundary, do not copy it or reset it.
// Restart/multi-process replay protection requires a separate durable store.
type DevelopmentReplayGuard struct {
	mu         sync.Mutex
	used       map[[32]byte]int64
	maxEntries int
	lastTime   int64
}

func NewDevelopmentReplayGuard(maxEntries int) (*DevelopmentReplayGuard, error) {
	if maxEntries < 1 || maxEntries > 4096 {
		return nil, errors.New("invalid replay guard capacity")
	}
	return &DevelopmentReplayGuard{used: make(map[[32]byte]int64), maxEntries: maxEntries}, nil
}

// VerifyOnce authenticates the receipt before consuming it atomically.
// Full capacity rejects new receipts rather than evicting live entries.
// The caller supplies trusted time and independently authorized trust.
func (g *DevelopmentReplayGuard) VerifyOnce(raw []byte, r DevelopmentReceipt, sig []byte, trust DevelopmentTrust) (DevelopmentVulnerabilitySummary, error) {
	var empty DevelopmentVulnerabilitySummary
	reject := errors.New("development receipt replay admission rejected")
	if g == nil {
		return empty, reject
	}
	out, err := VerifySignedDevelopmentReport(raw, r, sig, trust)
	if err != nil {
		return empty, err
	}
	message, err := r.signingBytes()
	if err != nil {
		return empty, reject
	}
	// Use the signed claims, not signature bytes, as the identity.
	// Re-signing identical claims does not bypass the guard.
	id := sha256.Sum256(message)
	now := trust.Now.Unix()
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.used == nil || g.maxEntries < 1 || now < g.lastTime {
		return empty, reject
	}
	g.lastTime = now
	for key, expires := range g.used {
		if expires <= now {
			delete(g.used, key)
		}
	}
	if _, exists := g.used[id]; exists || len(g.used) >= g.maxEntries {
		return empty, reject
	}
	g.used[id] = r.ExpiresAt
	return out, nil
}
