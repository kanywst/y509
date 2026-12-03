package certificate

import (
	"testing"
)

// FuzzParseCertificatesReport feeds the input parser every command reads a
// chain through (PEM bundles, DER, PKCS#7, Kubernetes secrets): bytes from a
// file, stdin or a pipe, never trusted. It must never panic, and a certificate
// it returns must be one that crypto/x509 parsed.
func FuzzParseCertificatesReport(f *testing.F) {
	_, _, leafPEM, rootPEM := generateTestChain()
	chain := []byte(leafPEM + rootPEM)
	f.Add(chain)
	f.Add(append([]byte("junk before\n"), chain...))
	f.Add([]byte("-----BEGIN CERTIFICATE-----\nMAA=\n-----END CERTIFICATE-----\n"))
	f.Add([]byte{0x30, 0x82, 0x01})
	f.Add([]byte(`{"data":{"tls.crt":"AAAA"}}`))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		certs, _, err := ParseCertificatesReport(data)
		if err != nil {
			return
		}
		for _, c := range certs {
			if c == nil || c.Certificate == nil {
				t.Fatal("nil certificate returned without an error")
			}
		}
	})
}
