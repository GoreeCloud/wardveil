package managementadmission

import (
	"context"
	"sync"
	"time"
)

// EvidenceSignal is supplied by an independently trusted producer inside the
// owning security process, not decoded from a request or inferred from health.
// Each observation has its own expiry; a refresh cannot extend old evidence.
type EvidenceSignal struct {
	State                  string
	ObservedAt, ValidUntil time.Time
}

// CatalogEvidence binds every required signal to one exact trusted request.
// This is a development-only input contract, not authentication or a sensor.
type CatalogEvidence struct {
	Binding                                Binding
	Peer, Transport, Threat, Abuse, Policy EvidenceSignal
}

type catalogSourceState struct {
	mu       sync.Mutex
	binding  Binding
	revision uint64
	closed   bool
	current  Assessment
	last     [5]time.Time
}

// Separate producer and reader handles prevent a Source consumer from
// obtaining the mutation interface by type assertion. This is an in-process
// capability boundary, not protection against a compromised process.
type catalogReader struct{ state *catalogSourceState }
type CatalogEvidenceWriter struct{ state *catalogSourceState }

// NewCatalogSource allocates exactly one request-bound, initially denied
// source. The caller must establish the binding independently. There is no
// public listener, persistent grant, automatic renewal or default evidence.
func NewCatalogSource(b Binding) (Source, *CatalogEvidenceWriter, error) {
	if !validBinding(b, time.Now(), CatalogAction, CatalogResource) {
		return nil, nil, ErrDenied
	}
	s := &catalogSourceState{binding: b}
	return catalogReader{s}, &CatalogEvidenceWriter{s}, nil
}

// Publish is an owner-local compare-and-swap. A stale writer cannot change
// state. Invalid evidence at the current revision permanently denies this
// request; an independent newly authorized request is required to retry.
// All five signals must be newly observed on refresh, never replayed.
func (w *CatalogEvidenceWriter) Publish(expected uint64, e CatalogEvidence) (uint64, error) {
	return w.publishAt(expected, e, time.Time{})
}

func (w *CatalogEvidenceWriter) publishAt(expected uint64, e CatalogEvidence, now time.Time) (uint64, error) {
	if w == nil || w.state == nil {
		return 0, ErrDenied
	}
	s := w.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if now.IsZero() {
		now = time.Now()
	}
	if s.closed || expected != s.revision {
		return s.revision, ErrDenied
	}
	deny := func() (uint64, error) {
		s.closed = true
		s.current = Assessment{}
		return s.revision, ErrDenied
	}
	if s.revision == ^uint64(0) || e.Binding != s.binding || !validBinding(s.binding, now, CatalogAction, CatalogResource) {
		return deny()
	}
	signals := [5]EvidenceSignal{e.Peer, e.Transport, e.Threat, e.Abuse, e.Policy}
	states := [5]string{"verified", "verified-private", "no-active-hold", "within-policy", "allow"}
	oldest, end := now, s.binding.Expires
	for i, signal := range signals {
		if signal.State != states[i] || signal.ObservedAt.IsZero() ||
			signal.ObservedAt.After(now) || now.Sub(signal.ObservedAt) > maxEvidenceAge ||
			!signal.ValidUntil.After(now) || !signal.ValidUntil.After(signal.ObservedAt) ||
			signal.ValidUntil.After(signal.ObservedAt.Add(maxEvidenceAge)) ||
			(!s.last[i].IsZero() && !signal.ObservedAt.After(s.last[i])) {
			return deny()
		}
		if signal.ObservedAt.Before(oldest) {
			oldest = signal.ObservedAt
		}
		if signal.ValidUntil.Before(end) {
			end = signal.ValidUntil
		}
	}
	if deadline := oldest.Add(maxEvidenceAge); deadline.Before(end) {
		end = deadline
	}
	a := Assessment{Schema: CatalogSchema, Binding: s.binding, Revision: s.revision + 1,
		ObservedAt: oldest, ValidUntil: end, Decision: "allow", Peer: states[0],
		Transport: states[1], Threat: states[2], Abuse: states[3]}
	if !validAssessment(a, s.binding, now, CatalogAction, CatalogResource, CatalogSchema) {
		return deny()
	}
	for i, signal := range signals {
		s.last[i] = signal.ObservedAt
	}
	s.revision++
	s.current = a
	return s.revision, nil
}

// Revoke permanently closes this instance, including all reader copies.
// It is idempotent, and a concurrent publish cannot restore access.
func (w *CatalogEvidenceWriter) Revoke() {
	if w == nil || w.state == nil {
		return
	}
	s := w.state
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	s.current = Assessment{}
}

func (r catalogReader) Assess(ctx context.Context, b Binding) (Assessment, error) {
	return r.assessAt(ctx, b, time.Time{})
}

func (r catalogReader) assessAt(ctx context.Context, b Binding, now time.Time) (Assessment, error) {
	if ctx == nil || ctx.Err() != nil || r.state == nil {
		return Assessment{}, ErrDenied
	}
	s := r.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if now.IsZero() {
		now = time.Now()
	}
	if ctx.Err() != nil || s.closed || b != s.binding ||
		!validAssessment(s.current, b, now, CatalogAction, CatalogResource, CatalogSchema) {
		return Assessment{}, ErrDenied
	}
	// Preserve actual observation timestamps: reads never renew evidence.
	return s.current, nil
}
