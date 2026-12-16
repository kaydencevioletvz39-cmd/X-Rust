// Generates tests/fixtures/rsa.crt and tests/fixtures/rsa.key: a self-signed
// RSA-2048 certificate (SAN localhost + 127.0.0.1, valid 2025-2035) used by
// the TLS tests that exercise the fingerprint (uTLS-style) client's RSA
// CertificateVerify support (TLS 1.3 schemes rsa_pss_rsae_sha256/384/512).
//
// This file is not part of the Cargo build; it only records how the committed
// fixture was produced:
//
//	cd tests/fixtures && go run gen_rsa_cert.go
//
// The certificate's SubjectPublicKeyInfo algorithm is rsaEncryption
// (1.2.840.113549.1.1.1) and its signature algorithm is SHA256-RSA.
package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"time"
)

func main() {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(0x52534132),
		Subject: pkix.Name{
			CommonName:   "localhost",
			Organization: []string{"x-rust test fixture"},
		},
		NotBefore:           time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:            time.Date(2035, 1, 1, 0, 0, 0, 0, time.UTC),
		KeyUsage:            x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:         []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:            []string{"localhost"},
		IPAddresses:         []net.IP{net.ParseIP("127.0.0.1")},
		SignatureAlgorithm:  x509.SHA256WithRSA,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		panic(err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		panic(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		panic(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile("rsa.crt", certPEM, 0o644); err != nil {
		panic(err)
	}
	if err := os.WriteFile("rsa.key", keyPEM, 0o600); err != nil {
		panic(err)
	}
	fmt.Printf("wrote rsa.crt / rsa.key: subject=%s spki=%v sigalg=%v dns=%v ips=%v notBefore=%s notAfter=%s\n",
		parsed.Subject.CommonName,
		parsed.PublicKeyAlgorithm,
		parsed.SignatureAlgorithm,
		parsed.DNSNames,
		parsed.IPAddresses,
		parsed.NotBefore.Format(time.RFC3339),
		parsed.NotAfter.Format(time.RFC3339),
	)
}
