// Development-only fixed fictional assessments; never a security service.
package main

import (
	"context"
	"fmt"
	"os"
	"time"

	"github.com/GoreeCloud/wardveil/internal/managementadmission"
)

type fixtureSource struct {
	scenario string
	now      time.Time
}

func (s fixtureSource) Assess(_ context.Context, b managementadmission.Binding) (managementadmission.Assessment, error) {
	a := managementadmission.Assessment{
		Schema: managementadmission.DocumentorSchema, Binding: b, Revision: 1,
		ObservedAt: s.now, ValidUntil: s.now.Add(3 * time.Second),
		Decision: "allow", Peer: "verified", Transport: "verified-private",
		Threat: "no-active-hold", Abuse: "within-policy",
	}
	switch s.scenario {
	case "allow":
	case "hold":
		a.Threat = "active-hold"
	case "stale":
		a.ObservedAt = s.now.Add(-6 * time.Second)
	case "wrong-binding":
		a.Binding.Request = "different-request"
	case "unavailable":
		return managementadmission.Assessment{}, managementadmission.ErrDenied
	default:
		return managementadmission.Assessment{}, managementadmission.ErrDenied
	}
	return a, nil
}

func main() {
	if len(os.Args) != 2 {
		os.Exit(2)
	}
	now := time.Now()
	b := managementadmission.Binding{Tenant: "fixture-tenant", Actor: "fixture-reader",
		Session: "fixture-session", Host: "fixture-host", Resource: managementadmission.DocumentorResource,
		Request: "fixture-request", Action: managementadmission.DocumentorAction, Expires: now.Add(4 * time.Second)}
	g := managementadmission.Gate{Source: fixtureSource{scenario: os.Args[1], now: now}}
	if g.CheckDocumentor(context.Background(), b) != nil {
		fmt.Println("DENIED (synthetic Wardveil assessment only)")
		return
	}
	fmt.Println("ALLOWED (synthetic Wardveil assessment only)")
}
