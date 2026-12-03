//go:build ignore

// Generates the fixtures that docs/quickstart.md runs against:
//
//	testdata/quickstart/root.pem          the trust anchor, passed with --roots
//	testdata/quickstart/leaf-only.pem     the leaf alone: the intermediate is missing
//	testdata/quickstart/wrong-order.pem   the intermediate first, then the leaf
//	testdata/quickstart/chain.pem         the leaf, then the intermediate
//
// Unlike the demo chain, these are committed: the quick start is run in CI and
// its output must not change from one run to the next. The certificates are
// valid from 2026-01-01 to 2126-01-01 so they do not expire under the page.
// Regenerate with `make quickstart-certs`, then re-run the quick start test.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"log"
	"math/big"
	"os"
	"path/filepath"
	"time"
)

const dir = "testdata/quickstart"

func main() {
	if err := run(); err != nil {
		log.Fatalf("generate quick start certificates: %v", err)
	}
	log.Printf("wrote %s", dir)
}

func run() error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	notBefore := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	notAfter := time.Date(2126, 1, 1, 0, 0, 0, 0, time.UTC)

	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	rootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "y509 Quick Start Root", Organization: []string{"y509 quick start"}},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	rootDer, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	if err != nil {
		return err
	}
	root, err := x509.ParseCertificate(rootDer)
	if err != nil {
		return err
	}

	intKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	intTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "y509 Quick Start Intermediate", Organization: []string{"y509 quick start"}},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLenZero:        true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		IssuingCertificateURL: []string{"http://ca.example.test/root.cer"},
		CRLDistributionPoints: []string{"http://ca.example.test/root.crl"},
	}
	intDer, err := x509.CreateCertificate(rand.Reader, intTmpl, root, &intKey.PublicKey, rootKey)
	if err != nil {
		return err
	}
	intermediate, err := x509.ParseCertificate(intDer)
	if err != nil {
		return err
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(3),
		Subject:      pkix.Name{CommonName: "www.example.test"},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"www.example.test"},
		// Pointers to where the issuer and its CRL would be published, so the
		// output carries only the finding the quick start is about. Nothing
		// fetches them.
		IssuingCertificateURL: []string{"http://ca.example.test/intermediate.cer"},
		CRLDistributionPoints: []string{"http://ca.example.test/intermediate.crl"},
	}
	leafDer, err := x509.CreateCertificate(rand.Reader, leafTmpl, intermediate, &leafKey.PublicKey, intKey)
	if err != nil {
		return err
	}

	files := map[string][][]byte{
		"root.pem":        {rootDer},
		"leaf-only.pem":   {leafDer},
		"wrong-order.pem": {intDer, leafDer},
		"chain.pem":       {leafDer, intDer},
	}
	for name, ders := range files {
		if err := write(filepath.Join(dir, name), ders); err != nil {
			return err
		}
	}
	return nil
}

func write(path string, ders [][]byte) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	for _, der := range ders {
		if err := pem.Encode(f, &pem.Block{Type: "CERTIFICATE", Bytes: der}); err != nil {
			_ = f.Close()
			return err
		}
	}
	return f.Close()
}
