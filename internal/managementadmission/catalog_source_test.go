package managementadmission

import (
	"context"
	"sync"
	"testing"
	"time"
)

func evidence(b Binding, now time.Time) CatalogEvidence {
	s := func(state string) EvidenceSignal { return EvidenceSignal{state, now, now.Add(3 * time.Second)} }
	return CatalogEvidence{b, s("verified"), s("verified-private"), s("no-active-hold"), s("within-policy"), s("allow")}
}

func TestCatalogSourceCurrentEvidence(t *testing.T) {
	b := catalogBinding()
	ctx := context.Background()
	r, w, err := NewCatalogSource(b)
	if err != nil {
		t.Fatal(err)
	}
	g := Gate{r}
	if g.CheckCatalog(ctx, b) != ErrDenied {
		t.Fatal("uninitialized source allowed")
	}
	if _, ok := r.(interface{ Revoke() }); ok {
		t.Fatal("reader exposes mutation")
	}
	now := time.Now()
	e := evidence(b, now)
	e.Peer.ObservedAt = now.Add(-time.Second)
	e.Abuse.ValidUntil = now.Add(time.Second)
	if rev, err := w.Publish(0, e); err != nil || rev != 1 {
		t.Fatal("valid evidence refused")
	}
	a, err := r.Assess(ctx, b)
	if err != nil || a.Revision != 1 || a.ObservedAt != e.Peer.ObservedAt || a.ValidUntil != e.Abuse.ValidUntil || g.CheckCatalog(ctx, b) != nil {
		t.Fatal("incorrect aggregate")
	}
	again, err := r.Assess(ctx, b)
	if err != nil || again != a {
		t.Fatal("read renewed evidence")
	}
	if _, err := r.(catalogReader).assessAt(ctx, b, e.Abuse.ValidUntil); err != ErrDenied {
		t.Fatal("expired evidence allowed")
	}
	for _, mutate := range []func(*Binding){
		func(b *Binding) { b.Tenant = "other" }, func(b *Binding) { b.Actor = "other" },
		func(b *Binding) { b.Session = "other" }, func(b *Binding) { b.Host = "other" },
		func(b *Binding) { b.Resource = "other" }, func(b *Binding) { b.Request = "other" },
		func(b *Binding) { b.Action = Action }, func(b *Binding) { b.Expires = b.Expires.Add(time.Second) },
	} {
		bad := b
		mutate(&bad)
		if _, err := r.Assess(ctx, bad); err != ErrDenied {
			t.Fatal("foreign binding allowed")
		}
	}
	if g.Check(ctx, b) != ErrDenied {
		t.Fatal("Containers admitted")
	}
	c, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := r.Assess(c, b); err != ErrDenied {
		t.Fatal("cancelled allowed")
	}
}

func TestCatalogSourceInvalidEvidenceCloses(t *testing.T) {
	for _, mutate := range []func(*CatalogEvidence){
		func(e *CatalogEvidence) { e.Peer.State = "unknown" },
		func(e *CatalogEvidence) { e.Transport.State = "public" },
		func(e *CatalogEvidence) { e.Threat.State = "hold" },
		func(e *CatalogEvidence) { e.Abuse.State = "limited" },
		func(e *CatalogEvidence) { e.Policy.State = "deny" },
		func(e *CatalogEvidence) { e.Peer.ObservedAt = time.Time{} },
		func(e *CatalogEvidence) { e.Peer.ObservedAt = time.Now().Add(time.Minute) },
		func(e *CatalogEvidence) { e.Threat.ObservedAt = time.Now().Add(-time.Minute) },
		func(e *CatalogEvidence) { e.Abuse.ValidUntil = time.Now() },
		func(e *CatalogEvidence) { e.Policy.ValidUntil = time.Now().Add(time.Minute) },
		func(e *CatalogEvidence) { e.Binding.Request = "other" },
	} {
		b := catalogBinding()
		r, w, err := NewCatalogSource(b)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = w.Publish(0, evidence(b, time.Now())); err != nil {
			t.Fatal(err)
		}
		bad := evidence(b, time.Now())
		mutate(&bad)
		if _, err = w.Publish(1, bad); err != ErrDenied {
			t.Fatal("bad evidence accepted")
		}
		if (Gate{r}).CheckCatalog(context.Background(), b) != ErrDenied {
			t.Fatal("prior allow survived")
		}
		if _, err = w.Publish(1, evidence(b, time.Now())); err != ErrDenied {
			t.Fatal("closed request revived")
		}
	}
}

func TestCatalogSourceRevisionAndRevocation(t *testing.T) {
	b := catalogBinding()
	r, w, err := NewCatalogSource(b)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	first := evidence(b, now.Add(-time.Second))
	if rev, err := w.publishAt(0, first, now); err != nil || rev != 1 {
		t.Fatal("first")
	}
	next := evidence(b, now)
	if rev, err := w.publishAt(0, next, now); err != ErrDenied || rev != 1 {
		t.Fatal("stale writer")
	}
	if rev, err := w.publishAt(1, next, now); err != nil || rev != 2 {
		t.Fatal("new revision")
	}
	if _, err := w.publishAt(2, first, now); err != ErrDenied {
		t.Fatal("replayed evidence")
	}
	if (Gate{r}).CheckCatalog(context.Background(), b) != ErrDenied {
		t.Fatal("replay retained access")
	}

	r, w, err = NewCatalogSource(b)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = w.Publish(0, first); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); <-start; _, _ = w.Publish(1, evidence(b, time.Now())) }()
	}
	close(start)
	w.Revoke()
	wg.Wait()
	w.Revoke()
	if _, err := w.Publish(2, evidence(b, time.Now())); err != ErrDenied {
		t.Fatal("revoked request revived")
	}
	if (Gate{r}).CheckCatalog(context.Background(), b) != ErrDenied {
		t.Fatal("revoked reader allowed")
	}
}

func TestCatalogSourceNoDefaultOrInvalidBinding(t *testing.T) {
	for _, b := range []Binding{{}, binding()} {
		if r, w, err := NewCatalogSource(b); err != ErrDenied || r != nil || w != nil {
			t.Fatal("invalid binding admitted")
		}
	}
	var w *CatalogEvidenceWriter
	w.Revoke()
	if _, err := w.Publish(0, CatalogEvidence{}); err != ErrDenied {
		t.Fatal("nil writer allowed")
	}
	if _, err := (catalogReader{}).Assess(context.Background(), catalogBinding()); err != ErrDenied {
		t.Fatal("nil reader allowed")
	}
}
