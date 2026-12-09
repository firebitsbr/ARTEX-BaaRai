package qai

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"
)

func TestProbeTLSPQCBlocksNonRoutableTargets(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, target := range []string{
		"169.254.169.254",
		"169.254.169.254:443",
		"https://224.0.0.1/",
		"[fe80::1]:443",
		"0.0.0.0",
	} {
		res := ProbeTLSPQC(ctx, target, false)
		if res.Reachable || res.Verdict != "blocked target" {
			t.Errorf("target %q: got reachable=%v verdict=%q error=%q, want blocked", target, res.Reachable, res.Verdict, res.Error)
		}
		if !strings.Contains(res.Error, "blocked probe target") {
			t.Errorf("target %q: error %q does not name the block", target, res.Error)
		}
	}
}

func TestNormalizeTLSTargetKeepsServerName(t *testing.T) {
	cases := []struct{ raw, addr, serverName string }{
		{"example.com", "example.com:443", "example.com"},
		{"https://example.com:8443/path", "example.com:8443", "example.com"},
		{"127.0.0.1:8443", "127.0.0.1:8443", "127.0.0.1"},
		{"[::1]:8443", "[::1]:8443", "::1"},
	}
	for _, c := range cases {
		addr, serverName, err := normalizeTLSTarget(c.raw)
		if err != nil || addr != c.addr || serverName != c.serverName {
			t.Errorf("normalizeTLSTarget(%q) = (%q, %q, %v), want (%q, %q, nil)", c.raw, addr, serverName, err, c.addr, c.serverName)
		}
	}
}

// TestProbeTLSPQCLoopbackServer proves the resolve-once + dial-IP path works
// end to end against a real local TLS server (loopback stays permitted for
// operator lab targets).
func TestProbeTLSPQCLoopbackServer(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				if tc, ok := c.(*tls.Conn); ok {
					_ = tc.Handshake()
				}
			}(conn)
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	res := ProbeTLSPQC(ctx, ln.Addr().String(), true)
	if !res.Reachable {
		t.Fatalf("loopback probe not reachable: %+v", res)
	}
	if res.TLSVersion == "" || res.CertAlgorithm != "ECDSA" {
		t.Fatalf("unexpected loopback probe result: %+v", res)
	}
}
