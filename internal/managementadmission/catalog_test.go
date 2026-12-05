package managementadmission

import (
	"context"
	"errors"
	"testing"
	"time"
)

func catalogBinding() Binding {
	b := binding()
	b.Action = CatalogAction
	b.Resource = CatalogResource
	return b
}

func catalogAssessment(b Binding) Assessment {
	a := assessment(b)
	a.Schema = CatalogSchema
	return a
}

func TestCatalogAdmission(t *testing.T) {
	ctx := context.Background()
	b := catalogBinding()
	calls := 0
	g := Gate{source(func(_ context.Context, b Binding) (Assessment, error) {
		calls++
		return catalogAssessment(b), nil
	})}
	if g.CheckCatalog(ctx, b) != nil || calls != 1 {
		t.Fatal("valid fictional assessment denied")
	}
	for _, invalid := range []Binding{binding(), {Action: CatalogAction, Resource: "different-resource"}, {Action: "cli-library.search", Resource: CatalogResource}} {
		if g.CheckCatalog(ctx, invalid) != ErrDenied || calls != 1 {
			t.Fatal("unrelated operation assessed")
		}
	}
	if g.Check(ctx, b) != ErrDenied || calls != 1 {
		t.Fatal("catalog request accepted by Containers gate")
	}
	if (Gate{}).CheckCatalog(ctx, b) != ErrDenied {
		t.Fatal("missing source accepted")
	}
}

func TestCatalogAssessmentDenialsAndRevocation(t *testing.T) {
	ctx := context.Background()
	b := catalogBinding()
	for _, mutate := range []func(*Assessment){
		func(a *Assessment) { a.Schema = Schema },
		func(a *Assessment) { a.Binding.Tenant = "other" },
		func(a *Assessment) { a.Binding.Actor = "other" },
		func(a *Assessment) { a.Binding.Session = "other" },
		func(a *Assessment) { a.Binding.Request = "other" },
		func(a *Assessment) { a.Binding.Host = "other" },
		func(a *Assessment) { a.Binding.Resource = "other" },
		func(a *Assessment) { a.Binding.Action = Action },
		func(a *Assessment) { a.Revision = 0 },
		func(a *Assessment) { a.Decision = "deny" },
		func(a *Assessment) { a.Peer = "unknown" },
		func(a *Assessment) { a.Transport = "public" },
		func(a *Assessment) { a.Threat = "hold" },
		func(a *Assessment) { a.Abuse = "limited" },
		func(a *Assessment) { a.ObservedAt = time.Now().Add(-time.Minute) },
		func(a *Assessment) { a.ObservedAt = time.Now().Add(time.Minute) },
		func(a *Assessment) { a.ValidUntil = time.Now() },
		func(a *Assessment) { a.ValidUntil = time.Now().Add(time.Minute) },
	} {
		g := Gate{source(func(_ context.Context, b Binding) (Assessment, error) {
			a := catalogAssessment(b)
			mutate(&a)
			return a, nil
		})}
		if g.CheckCatalog(ctx, b) != ErrDenied {
			t.Fatal("unsafe assessment accepted")
		}
	}
	calls := 0
	g := Gate{source(func(_ context.Context, b Binding) (Assessment, error) {
		calls++
		if calls == 1 {
			return catalogAssessment(b), nil
		}
		return Assessment{}, errors.New("private")
	})}
	if g.CheckCatalog(ctx, b) != nil || g.CheckCatalog(ctx, b) != ErrDenied || calls != 2 {
		t.Fatal("fresh assessment not required")
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if g.CheckCatalog(cancelled, b) != ErrDenied || calls != 2 {
		t.Fatal("cancelled request assessed")
	}
}
