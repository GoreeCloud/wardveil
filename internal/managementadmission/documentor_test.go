package managementadmission

import (
	"context"
	"testing"
	"time"
)

type documentorSource func(context.Context, Binding) (Assessment, error)

func (s documentorSource) Assess(ctx context.Context, b Binding) (Assessment, error) {
	return s(ctx, b)
}

func TestDocumentorExactScopeAndEvidence(t *testing.T) {
	now := time.Now()
	b := Binding{Tenant: "fixture-tenant", Actor: "fixture-reader", Session: "fixture-session",
		Host: "fixture-host", Resource: DocumentorResource, Request: "fixture-request",
		Action: DocumentorAction, Expires: now.Add(4 * time.Second)}
	good := Assessment{Schema: DocumentorSchema, Binding: b, Revision: 1,
		ObservedAt: now, ValidUntil: now.Add(3 * time.Second), Decision: "allow",
		Peer: "verified", Transport: "verified-private", Threat: "no-active-hold", Abuse: "within-policy"}
	cases := []struct {
		name string
		edit func(*Assessment)
	}{
		{"wrong-schema", func(a *Assessment) { a.Schema = CatalogSchema }},
		{"wrong-binding", func(a *Assessment) { a.Binding.Request = "different-request" }},
		{"wrong-action", func(a *Assessment) { a.Binding.Action = CatalogAction }},
		{"wrong-resource", func(a *Assessment) { a.Binding.Resource = CatalogResource }},
		{"zero-revision", func(a *Assessment) { a.Revision = 0 }},
		{"stale", func(a *Assessment) { a.ObservedAt = now.Add(-6 * time.Second) }},
		{"expired", func(a *Assessment) { a.ValidUntil = now.Add(-time.Second) }},
		{"future", func(a *Assessment) { a.ObservedAt = now.Add(time.Hour) }},
		{"long-validity", func(a *Assessment) { a.ValidUntil = now.Add(time.Hour) }},
		{"deny", func(a *Assessment) { a.Decision = "deny" }},
		{"peer", func(a *Assessment) { a.Peer = "unknown" }},
		{"transport", func(a *Assessment) { a.Transport = "unverified" }},
		{"hold", func(a *Assessment) { a.Threat = "active-hold" }},
		{"abuse", func(a *Assessment) { a.Abuse = "blocked" }},
	}
	source := func(a Assessment) Gate {
		return Gate{Source: documentorSource(func(context.Context, Binding) (Assessment, error) { return a, nil })}
	}
	if err := source(good).CheckDocumentor(context.Background(), b); err != nil {
		t.Fatal("valid synthetic evidence denied")
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a := good
			tc.edit(&a)
			if err := source(a).CheckDocumentor(context.Background(), b); err != ErrDenied {
				t.Fatal("invalid evidence admitted")
			}
		})
	}
	if err := (Gate{}).CheckDocumentor(context.Background(), b); err != ErrDenied {
		t.Fatal("missing source admitted")
	}
	if err := source(good).CheckCatalog(context.Background(), b); err != ErrDenied {
		t.Fatal("cross-operation admission")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := source(good).CheckDocumentor(ctx, b); err != ErrDenied {
		t.Fatal("cancelled request admitted")
	}
}
