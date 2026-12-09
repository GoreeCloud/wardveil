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
const CatalogAction = "cli-library.status.read"
const CatalogSchema = "wardveil.cli-library-status.v1"
const CatalogResource = "cli-library-status"
const DocumentorAction = "documentor.metadata.status"
const DocumentorResource = "documentor-metadata-status"
const DocumentorSchema = "wardveil.documentor-metadata-status.v1"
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

func validBinding(b Binding, now time.Time, action, resource string) bool {
	if b.Action != action || (resource != "" && b.Resource != resource) || !b.Expires.After(now) {
		return false
	}
	for _, v := range []string{b.Tenant, b.Actor, b.Session, b.Host, b.Resource, b.Request} {
		if !id.MatchString(v) {
			return false
		}
	}
	return true
}

func validAssessment(a Assessment, b Binding, now time.Time, action, resource, schema string) bool {
	return validBinding(b, now, action, resource) && a.Schema == schema && a.Binding == b && a.Revision > 0 &&
		!a.ObservedAt.IsZero() && !a.ObservedAt.After(now) && now.Sub(a.ObservedAt) <= maxEvidenceAge &&
		a.ValidUntil.After(now) && !a.ValidUntil.After(a.ObservedAt.Add(maxEvidenceAge)) &&
		!a.ValidUntil.After(b.Expires) && a.Decision == "allow" && a.Peer == "verified" &&
		a.Transport == "verified-private" && a.Threat == "no-active-hold" && a.Abuse == "within-policy"
}

// Check must be called before the read and again before disclosure by the
// independently reviewed gateway. A cooperative deadline is not a hard
// sandbox; the provider and decision-to-disclosure fencing remain open.
func (g Gate) Check(ctx context.Context, b Binding) error {
	return g.check(ctx, b, Action, "", Schema)
}

// CheckCatalog accepts only the fixed fictional CLI-library status operation.
// The source must be independently trusted; an assessment is not authentication.
func (g Gate) CheckCatalog(ctx context.Context, b Binding) error {
	return g.check(ctx, b, CatalogAction, CatalogResource, CatalogSchema)
}

func (g Gate) check(ctx context.Context, b Binding, action, resource, schema string) error {
	if ctx == nil || ctx.Err() != nil || g.Source == nil || !validBinding(b, time.Now(), action, resource) {
		return ErrDenied
	}
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	a, err := g.Source.Assess(ctx, b)
	if err != nil || ctx.Err() != nil || !validAssessment(a, b, time.Now(), action, resource, schema) {
		return ErrDenied
	}
	return nil
}

// CheckDocumentor accepts only the fixed synthetic metadata status operation.
// A qualified authoritative evidence source remains required for real use.
func (g Gate) CheckDocumentor(ctx context.Context, b Binding) error {
	return g.check(ctx, b, DocumentorAction, DocumentorResource, DocumentorSchema)
}
