package store

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func localTestTLSConfigs(
	t *testing.T,
	dnsName string,
) (*tls.Config, *tls.Config) {
	t.Helper()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}

	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		t.Fatal(err)
	}

	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName: dnsName,
		},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		DNSNames:              []string{dnsName},
	}

	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}

	certificate, err := tls.X509KeyPair(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{
			Type:  "RSA PRIVATE KEY",
			Bytes: x509.MarshalPKCS1PrivateKey(key),
		}),
	)
	if err != nil {
		t.Fatal(err)
	}

	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}

	roots := x509.NewCertPool()
	roots.AddCert(parsed)

	serverTLS := &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{certificate},
	}
	clientTLS := &tls.Config{
		MinVersion: tls.VersionTLS12,
		RootCAs:    roots,
	}

	return serverTLS, clientTLS
}

func startLocalTLSServer(
	t *testing.T,
	serverTLS *tls.Config,
	handler http.Handler,
) *httptest.Server {
	t.Helper()

	server := httptest.NewUnstartedServer(handler)
	server.TLS = serverTLS
	server.StartTLS()
	t.Cleanup(server.Close)
	return server
}

// This dialer intentionally ignores the policy IP and connects only to the
// temporary loopback test server. It is not used by production entry points.
func localOnlyTestDialer(
	server *httptest.Server,
) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, _ string) (net.Conn, error) {
		if network != "tcp" {
			return nil, errors.New("test accepts TCP only")
		}
		d := &net.Dialer{Timeout: 3 * time.Second}
		return d.DialContext(ctx, "tcp", server.Listener.Addr().String())
	}
}

func testPublicDNS() fakeResolver {
	return fakeResolver{
		"example.com": {fakeIP("1.1.1.1")},
	}
}

func TestLocalHTTPSValidTLSCertificateAccepted(t *testing.T) {
	s := openTestStore(t)
	engagementID := createActiveRuntimeEngagement(t, s)
	enableHTTPTestExecution(t, s)

	serverTLS, clientTLS := localTestTLSConfigs(t, "example.com")
	server := startLocalTLSServer(t, serverTLS, http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/health" {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte("sentinel-local-tls-ok"))
		},
	))

	result, err := s.fetchHTTPSWithTestTLS(
		context.Background(),
		engagementID,
		"https://example.com/health",
		http.MethodGet,
		testPublicDNS(),
		localOnlyTestDialer(server),
		clientTLS,
	)
	if err != nil {
		t.Fatal(err)
	}
	if result.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", result.StatusCode)
	}
	if string(result.Body) != "sentinel-local-tls-ok" {
		t.Fatalf("unexpected response body: %q", result.Body)
	}
	if result.RemoteIP != "1.1.1.1" {
		t.Fatalf("recorded remote IP = %q, want pinned IP", result.RemoteIP)
	}

	if _, err := s.VerifyAuditChain(context.Background()); err != nil {
		t.Fatalf("audit chain verification: %v", err)
	}
}

func TestLocalHTTPSRejectsWrongCertificateHostname(t *testing.T) {
	s := openTestStore(t)
	engagementID := createActiveRuntimeEngagement(t, s)
	enableHTTPTestExecution(t, s)

	serverTLS, clientTLS := localTestTLSConfigs(t, "wrong.example")
	server := startLocalTLSServer(t, serverTLS, http.HandlerFunc(
		func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("must-not-be-trusted"))
		},
	))

	_, err := s.fetchHTTPSWithTestTLS(
		context.Background(),
		engagementID,
		"https://example.com/",
		http.MethodGet,
		testPublicDNS(),
		localOnlyTestDialer(server),
		clientTLS,
	)
	if err == nil {
		t.Fatal("TLS accepted a certificate for the wrong hostname")
	}

	if _, auditErr := s.VerifyAuditChain(context.Background()); auditErr != nil {
		t.Fatalf("audit chain verification: %v", auditErr)
	}
}

func TestLocalHTTPSRedirectIsReturnedButNotFollowed(t *testing.T) {
	s := openTestStore(t)
	engagementID := createActiveRuntimeEngagement(t, s)
	enableHTTPTestExecution(t, s)

	serverTLS, clientTLS := localTestTLSConfigs(t, "example.com")
	var hits atomic.Int32

	server := startLocalTLSServer(t, serverTLS, http.HandlerFunc(
		func(w http.ResponseWriter, _ *http.Request) {
			hits.Add(1)
			w.Header().Set("Location", "https://other.example/second-hop")
			w.WriteHeader(http.StatusFound)
		},
	))

	result, err := s.fetchHTTPSWithTestTLS(
		context.Background(),
		engagementID,
		"https://example.com/redirect",
		http.MethodGet,
		testPublicDNS(),
		localOnlyTestDialer(server),
		clientTLS,
	)
	if err != nil {
		t.Fatal(err)
	}
	if result.StatusCode != http.StatusFound || !result.Redirect {
		t.Fatalf("expected an un-followed redirect, got status=%d redirect=%v",
			result.StatusCode, result.Redirect)
	}
	if hits.Load() != 1 {
		t.Fatalf("server hit count = %d, want exactly 1", hits.Load())
	}
}

func TestLocalHTTPSResponseSizeLimit(t *testing.T) {
	s := openTestStore(t)
	engagementID := createActiveRuntimeEngagement(t, s)
	enableHTTPTestExecution(t, s)

	serverTLS, clientTLS := localTestTLSConfigs(t, "example.com")
	server := startLocalTLSServer(t, serverTLS, http.HandlerFunc(
		func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte(strings.Repeat("A", maxHTTPResponseBytes+1)))
		},
	))

	_, err := s.fetchHTTPSWithTestTLS(
		context.Background(),
		engagementID,
		"https://example.com/large",
		http.MethodGet,
		testPublicDNS(),
		localOnlyTestDialer(server),
		clientTLS,
	)
	if err == nil || !strings.Contains(err.Error(), "1 MiB") {
		t.Fatalf("expected response-size limit error, got: %v", err)
	}

	if _, auditErr := s.VerifyAuditChain(context.Background()); auditErr != nil {
		t.Fatalf("audit chain verification: %v", auditErr)
	}
}
