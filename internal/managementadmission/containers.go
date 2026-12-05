// Package managementadmission defines a development-only security decision
// for Containers read observations. It does not authenticate peers, issue
// credentials, detect threats, enforce network controls, or authorize writes.
package managementadmission

import (
	"context"
	"errors"
	"regexp"
	"time"
)

const Action = "containers.native-session.read"
const Schema = "wardveil.containers-observation.v1"
const maxEvidenceAge = 5 * time.Second

var ErrDenied = errors.New("management security admission unavailable")
var id = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")

// Binding is established by a trusted future service boundary, not decoded
// from a user assertion. Tenant and actor remain separate from resource IDs.
type Binding struct {
	Tenant, Actor, Session, Host, Resource, Request, Action string
	Expires                                                 time.Time
}

// Assessment is a short-lived assessment from a separately qualified,
// authoritative security provider. A struct or a matching sourceRef is
// not proof of origin. Health checks and scanner verdicts are not evidence
// for these independent transport and security policy dimensions.
type Assessment struct {
	Schema                                   string
	Binding                                  Binding
	Revision                                 uint64
	ObservedAt, ValidUntil                   time.Time
	Decision, Peer, Transport, Threat, Abuse string
}

// Source must obtain current authoritative evidence for each exact request.
// No default allow, cached fallback, or health-derived assessment.
type Source interface {
	Assess(context.Context, Binding) (Assessment, error)
}

type Gate struct{ Source Source }

func validBinding(b Binding, now time.Time) bool {
	if b.Action != Action || !b.Expires.After(now) {
		return false
	}
	for _, v := range []string{b.Tenant, b.Actor, b.Session, b.Host, b.Resource, b.Request} {
		if !id.MatchString(v) {
			return false
		}
	}
	return true
}

func validAssessment(a Assessment, b Binding, now time.Time) bool {
	return validBinding(b, now) && a.Schema == Schema && a.Binding == b && a.Revision > 0 &&
		!a.ObservedAt.IsZero() && !a.ObservedAt.After(now) && now.Sub(a.ObservedAt) <= maxEvidenceAge &&
		a.ValidUntil.After(now) && !a.ValidUntil.After(a.ObservedAt.Add(maxEvidenceAge)) &&
		!a.ValidUntil.After(b.Expires) && a.Decision == "allow" && a.Peer == "verified" &&
		a.Transport == "verified-private" && a.Threat == "no-active-hold" && a.Abuse == "within-policy"
}

// Check must be called before the read and again before disclosure by the
// independently reviewed gateway. A cooperative deadline is not a hard
// sandbox; the provider and decision-to-disclosure fencing remain open.
func (g Gate) Check(ctx context.Context, b Binding) error {
	if ctx == nil || ctx.Err() != nil || g.Source == nil || !validBinding(b, time.Now()) {
		return ErrDenied
	}
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	a, err := g.Source.Assess(ctx, b)
	if err != nil || ctx.Err() != nil || !validAssessment(a, b, time.Now()) {
		return ErrDenied
	}
	return nil
}
