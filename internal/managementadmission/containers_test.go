package managementadmission

import (
	"context"
	"errors"
	"testing"
	"time"
)

type source func(context.Context, Binding) (Assessment, error)

func (s source) Assess(c context.Context, b Binding) (Assessment, error) { return s(c, b) }
func binding() Binding {
	return Binding{"tenant-a", "actor-a", "session-a", "laptop", "native-a", "req-a", Action, time.Now().Add(time.Minute)}
}
func assessment(b Binding) Assessment {
	now := time.Now()
	return Assessment{Schema: Schema, Binding: b, Revision: 1, ObservedAt: now, ValidUntil: now.Add(3 * time.Second), Decision: "allow", Peer: "verified", Transport: "verified-private", Threat: "no-active-hold", Abuse: "within-policy"}
}
func TestExactAdmission(t *testing.T) {
	b := binding()
	g := Gate{source(func(_ context.Context, b Binding) (Assessment, error) { return assessment(b), nil })}
	if e := g.Check(context.Background(), b); e != nil {
		t.Fatal(e)
	}
	for _, mut := range []func(*Assessment){
		func(a *Assessment) { a.Binding.Host = "vps" }, func(a *Assessment) { a.Binding.Resource = "native-b" },
		func(a *Assessment) { a.Binding.Tenant = "tenant-b" }, func(a *Assessment) { a.Binding.Actor = "actor-b" },
		func(a *Assessment) { a.Binding.Session = "session-b" }, func(a *Assessment) { a.Binding.Request = "req-b" },
		func(a *Assessment) { a.Binding.Action = "containers.write" },
		func(a *Assessment) { a.Revision = 0 }, func(a *Assessment) { a.Schema = "healthz" },
		func(a *Assessment) { a.Decision = "deny" }, func(a *Assessment) { a.Peer = "unknown" },
		func(a *Assessment) { a.Transport = "public" }, func(a *Assessment) { a.Threat = "hold" },
		func(a *Assessment) { a.Abuse = "limited" },
		func(a *Assessment) { a.ObservedAt = time.Now().Add(time.Minute) },
		func(a *Assessment) { a.ObservedAt = time.Now().Add(-time.Minute) },
		func(a *Assessment) { a.ValidUntil = time.Now() },
		func(a *Assessment) { a.ValidUntil = time.Now().Add(time.Minute) },
	} {
		g.Source = source(func(_ context.Context, b Binding) (Assessment, error) { a := assessment(b); mut(&a); return a, nil })
		if e := g.Check(context.Background(), b); e != ErrDenied {
			t.Fatal("unsafe assessment accepted")
		}
	}
}
func TestUnavailableAndRevocation(t *testing.T) {
	b := binding()
	ctx := context.Background()
	if e := (Gate{}).Check(ctx, b); e != ErrDenied {
		t.Fatal("unconfigured accepted")
	}
	calls := 0
	g := Gate{source(func(_ context.Context, b Binding) (Assessment, error) {
		calls++
		if calls == 1 {
			return assessment(b), nil
		}
		return Assessment{}, errors.New("private")
	})}
	if e := g.Check(ctx, b); e != nil {
		t.Fatal(e)
	}
	if e := g.Check(ctx, b); e != ErrDenied {
		t.Fatal("cached allow used")
	}
	b.Action = "containers.write"
	if e := g.Check(ctx, b); e != ErrDenied || calls != 2 {
		t.Fatal("mutation admitted")
	}
	b = binding()
	b.Expires = time.Now()
	if e := g.Check(ctx, b); e != ErrDenied || calls != 2 {
		t.Fatal("expired request assessed")
	}
	b = binding()
	c, cancel := context.WithCancel(ctx)
	cancel()
	if e := g.Check(c, b); e != ErrDenied || calls != 2 {
		t.Fatal("cancelled request assessed")
	}
}
