package managementadmission

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"net"
	"time"
)

// LocalCatalogALPN identifies only the isolated catalog transport profile.
const LocalCatalogALPN = "goreecloud-catalog-status-fixture/1"

// LocalPeerEvidence is server-side evidence for a single accepted Unix
// stream and exact trusted binding. It does not grant access or establish
// the actor/tenant mapping. No threat, abuse or policy signal is inferred.
type LocalPeerEvidence struct {
	Binding         Binding
	Peer, Transport EvidenceSignal
}

// AcceptLocalCatalogPeer consumes an accepted Unix stream owned by the
// caller. Trusted server configuration supplies certificate, roots and
// expected client SPKI pin. No socket path, trust or identity comes from a
// model request. On failure the stream is closed. On success the caller
// owns the TLS stream and must close it, enforce I/O bounds and reauthorize
// before disclosure. This is a development primitive, not a listener.
func AcceptLocalCatalogPeer(ctx context.Context, raw *net.UnixConn, b Binding, certificate tls.Certificate, roots *x509.CertPool, pin [32]byte) (*tls.Conn, LocalPeerEvidence, error) {
	fail := func() (*tls.Conn, LocalPeerEvidence, error) {
		if raw != nil {
			_ = raw.Close()
		}
		return nil, LocalPeerEvidence{}, ErrDenied
	}
	now := time.Now()
	if ctx == nil || ctx.Err() != nil || raw == nil || roots == nil || pin == ([32]byte{}) ||
		!validBinding(b, now, CatalogAction, CatalogResource) || len(certificate.Certificate) == 0 ||
		raw.LocalAddr() == nil || raw.RemoteAddr() == nil ||
		raw.LocalAddr().Network() != "unix" || raw.RemoteAddr().Network() != "unix" {
		return fail()
	}
	deadline := now.Add(time.Second)
	if b.Expires.Before(deadline) {
		deadline = b.Expires
	}
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	if err := raw.SetDeadline(deadline); err != nil {
		return fail()
	}
	// Fresh config, no resumption, no caller-selected ALPN or trust callback.
	conn := tls.Server(raw, &tls.Config{
		MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
		Certificates: []tls.Certificate{certificate},
		ClientAuth:   tls.RequireAndVerifyClientCert, ClientCAs: roots.Clone(),
		NextProtos: []string{LocalCatalogALPN}, SessionTicketsDisabled: true,
	})
	if err := conn.HandshakeContext(ctx); err != nil || ctx.Err() != nil {
		return fail()
	}
	state := conn.ConnectionState()
	if !state.HandshakeComplete || state.DidResume || state.Version != tls.VersionTLS13 ||
		state.NegotiatedProtocol != LocalCatalogALPN || len(state.PeerCertificates) == 0 || len(state.VerifiedChains) == 0 {
		return fail()
	}
	leaf := state.PeerCertificates[0]
	actual := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	if subtle.ConstantTimeCompare(pin[:], actual[:]) != 1 {
		return fail()
	}
	now = time.Now()
	end := now.Add(maxEvidenceAge)
	if b.Expires.Before(end) {
		end = b.Expires
	}
	// Conservative expiry across every verified chain, not only the leaf.
	for _, chain := range state.VerifiedChains {
		if len(chain) == 0 || !chain[0].Equal(leaf) {
			return fail()
		}
		for _, cert := range chain {
			if cert.NotAfter.Before(end) {
				end = cert.NotAfter
			}
			if now.Before(cert.NotBefore) {
				return fail()
			}
		}
	}
	if !end.After(now) || ctx.Err() != nil {
		return fail()
	}
	// Keep the successful stream bounded by evidence expiry. Do not turn
	// this into an unlimited read/write transport or implicit renewal.
	if err := raw.SetDeadline(end); err != nil {
		return fail()
	}
	return conn, LocalPeerEvidence{Binding: b,
		Peer:      EvidenceSignal{"verified", now, end},
		Transport: EvidenceSignal{"verified-private", now, end}}, nil
}
