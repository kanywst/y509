//go:build ignore

// Package main provides a utility script to generate demo certificates.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"log"
	"math/big"
	"os"
	"time"
)

func main() {
	if err := run(); err != nil {
		log.Fatalf("Failed to generate certs: %v", err)
	}
	log.Println("Successfully generated testdata/demo/certs.pem")
}

// demoKey derives a fixed P-256 key from a label, so every run writes the
// same keys and, with deterministic signatures, the same fingerprints.
// Demo use only: anyone can recompute these keys.
func demoKey(label string) (*ecdsa.PrivateKey, error) {
	sum := sha256.Sum256([]byte("y509 demo key: " + label))
	return ecdsa.ParseRawPrivateKey(elliptic.P256(), sum[:])
}

func run() error {
	// Every date is an offset from the start of the current UTC day, so the
	// story never changes with the calendar (the expired leaf is always
	// expired, the expiring one always about to expire) and two runs on the
	// same day write the same bundle. A nil rand makes the ECDSA signatures
	// deterministic (RFC 6979).
	now := time.Now().UTC().Truncate(24 * time.Hour)

	// Create output directory
	if err := os.MkdirAll("testdata/demo", 0755); err != nil {
		return err
	}

	// 1. Root CA
	rootKey, err := demoKey("root")
	if err != nil {
		return err
	}

	rootTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			CommonName:   "Y509 Demo Root CA",
			Organization: []string{"Y509 Demo Org"},
		},
		NotBefore:             now.AddDate(-10, 0, 0),
		NotAfter:              now.AddDate(10, 0, 0),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}

	rootDer, err := x509.CreateCertificate(nil, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	if err != nil {
		return err
	}

	// 2. Intermediate CA
	intKey, err := demoKey("int")
	if err != nil {
		return err
	}

	intTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject: pkix.Name{
			CommonName:   "Y509 Demo Intermediate",
			Organization: []string{"Y509 Demo Org"},
		},
		NotBefore:             now.AddDate(-5, 0, 0),
		NotAfter:              now.AddDate(5, 0, 0),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}

	intDer, err := x509.CreateCertificate(nil, intTmpl, rootTmpl, &intKey.PublicKey, rootKey)
	if err != nil {
		return err
	}

	intCert, _ := x509.ParseCertificate(intDer)

	// Helper to create leaf certs
	createLeaf := func(cn string, days int, sn int64) ([]byte, error) {
		key, err := demoKey(cn)
		if err != nil {
			return nil, err
		}

		var notBefore, notAfter time.Time
		if days < 0 {
			// Expired: valid from [now + days - 365] to [now + days]
			notAfter = now.AddDate(0, 0, days)
			notBefore = notAfter.AddDate(-1, 0, 0)
		} else {
			// Valid/Expiring: valid from [now - 1 day] to [now + days]
			notBefore = now.AddDate(0, 0, -1)
			notAfter = now.AddDate(0, 0, days)
		}

		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(sn),
			Subject: pkix.Name{
				CommonName:   cn,
				Organization: []string{"Y509 Demo Org"},
			},
			NotBefore:   notBefore,
			NotAfter:    notAfter,
			KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			DNSNames:    []string{cn, "internal.demo"},
		}

		return x509.CreateCertificate(nil, tmpl, intCert, &key.PublicKey, intKey)
	}

	// 3. Valid Leaf (1 year)
	validDer, err := createLeaf("valid.y509.demo", 365, 3)
	if err != nil {
		return err
	}

	// 4. Expired Leaf (Expired 10 days ago)
	expiredDer, err := createLeaf("expired.y509.demo", -10, 4)
	if err != nil {
		return err
	}

	// 5. Expiring Leaf (Expires in 5 days)
	expiringDer, err := createLeaf("expiring.y509.demo", 5, 5)
	if err != nil {
		return err
	}

	// Write to file (Mix order to show sorting/listing)
	f, err := os.Create("testdata/demo/certs.pem")
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()

	// Order in file: Valid, Expired, Expiring, Intermediate, Root
	certs := [][]byte{validDer, expiredDer, expiringDer, intDer, rootDer}
	for _, cert := range certs {
		if err := pem.Encode(f, &pem.Block{Type: "CERTIFICATE", Bytes: cert}); err != nil {
			return err
		}
	}

	return nil
}
