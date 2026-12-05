package managementadmission

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"path/filepath"
	"testing"
	"time"
)

func catalogTLSFixture(t *testing.T) (*x509.CertPool, tls.Certificate, tls.Certificate, tls.Certificate, [32]byte) {
	t.Helper()
	now := time.Now()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "fictional root"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	root, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(root)
	issue := func(serial int64, usage x509.ExtKeyUsage) (tls.Certificate, [32]byte) {
		p, k, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		c := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "fictional peer"}, DNSNames: []string{"catalog.fixture.invalid"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Minute), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage}}
		b, err := x509.CreateCertificate(rand.Reader, c, root, p, key)
		if err != nil {
			t.Fatal(err)
		}
		leaf, err := x509.ParseCertificate(b)
		if err != nil {
			t.Fatal(err)
		}
		return tls.Certificate{Certificate: [][]byte{b}, PrivateKey: k, Leaf: leaf}, sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	}
	server, _ := issue(2, x509.ExtKeyUsageServerAuth)
	client, pin := issue(3, x509.ExtKeyUsageClientAuth)
	other, _ := issue(4, x509.ExtKeyUsageClientAuth)
	return roots, server, client, other, pin
}

func TestLocalCatalogMutualTLS(t *testing.T) {
	roots, server, client, other, pin := catalogTLSFixture(t)
	for _, tc := range []struct {
		name        string
		cert        tls.Certificate
		alpn        string
		clientRoots *x509.CertPool
		pin         [32]byte
		want        bool
	}{
		{"allow", client, LocalCatalogALPN, roots, pin, true},
		{"missing-client", tls.Certificate{}, LocalCatalogALPN, roots, pin, false},
		{"wrong-pinned-client", other, LocalCatalogALPN, roots, pin, false},
		{"wrong-protocol", client, "different", roots, pin, false},
		{"missing-protocol", client, "", roots, pin, false},
		{"untrusted-server", client, LocalCatalogALPN, x509.NewCertPool(), pin, false},
		{"missing-pin", client, LocalCatalogALPN, roots, [32]byte{}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "peer.sock")
			listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			_ = listener.SetDeadline(time.Now().Add(2 * time.Second))
			type outcome struct {
				e   LocalPeerEvidence
				err error
			}
			done := make(chan outcome, 1)
			b := catalogBinding()
			go func() {
				raw, err := listener.AcceptUnix()
				if err != nil {
					done <- outcome{err: err}
					return
				}
				conn, e, err := AcceptLocalCatalogPeer(context.Background(), raw, b, server, roots, tc.pin)
				if conn != nil {
					defer conn.Close()
				}
				done <- outcome{e, err}
			}()
			raw, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
			if err != nil {
				t.Fatal(err)
			}
			_ = raw.SetDeadline(time.Now().Add(2 * time.Second))
			cfg := &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, RootCAs: tc.clientRoots, ServerName: "catalog.fixture.invalid"}
			if len(tc.cert.Certificate) > 0 {
				cfg.Certificates = []tls.Certificate{tc.cert}
			}
			if tc.alpn != "" {
				cfg.NextProtos = []string{tc.alpn}
			}
			c := tls.Client(raw, cfg)
			clientErr := c.Handshake()
			result := <-done
			_ = raw.Close()
			if (result.err == nil) != tc.want {
				t.Fatal("unexpected server admission")
			}
			if !tc.want {
				if result.e != (LocalPeerEvidence{}) {
					t.Fatal("denied evidence returned")
				}
				return
			}
			if clientErr != nil || result.e.Binding != b || result.e.Peer.State != "verified" || result.e.Transport.State != "verified-private" {
				t.Fatal("invalid peer observation")
			}
			// The real handshake is not enough for catalog admission.
			r, w, err := NewCatalogSource(b)
			if err != nil {
				t.Fatal(err)
			}
			e := CatalogEvidence{Binding: b, Peer: result.e.Peer, Transport: result.e.Transport}
			if _, err = w.Publish(0, e); err != ErrDenied || (Gate{r}).CheckCatalog(context.Background(), b) != ErrDenied {
				t.Fatal("transport granted missing signals")
			}
			r, w, err = NewCatalogSource(b)
			if err != nil {
				t.Fatal(err)
			}
			now := time.Now()
			s := func(v string) EvidenceSignal { return EvidenceSignal{v, now, now.Add(time.Second)} }
			e.Threat, e.Abuse, e.Policy = s("no-active-hold"), s("within-policy"), s("allow")
			if _, err = w.Publish(0, e); err != nil || (Gate{r}).CheckCatalog(context.Background(), b) != nil {
				t.Fatal("complete fictional policy refused")
			}
			w.Revoke()
			if (Gate{r}).CheckCatalog(context.Background(), b) != ErrDenied {
				t.Fatal("revocation failed")
			}
		})
	}
}
