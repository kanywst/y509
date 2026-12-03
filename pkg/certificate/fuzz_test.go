package certificate

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"testing"
	"time"
)

// FuzzParseCertificates drives the one entry point that decides what it is
// looking at: PEM armour, bare DER, a PKCS#7 bundle, or a Kubernetes TLS secret
// as kubectl prints it. All four readers are reached from here, so a single
// target covers the ones that are y509's own code rather than crypto/x509.
func FuzzParseCertificates(f *testing.F) {
	cert := containerCert(f, "fuzz.example.org")

	// Start the corpus inside each branch instead of at random bytes.
	f.Add(certPEM(cert))
	f.Add(cert.Raw)
	f.Add(kubeSecret(f, map[string][]byte{"tls.crt": certPEM(cert), "tls.key": []byte("not a key")}))
	f.Add(buildPKCS7(f, cert))
	f.Add([]byte{})
	f.Add([]byte("-----BEGIN CERTIFICATE-----\nnot base64\n-----END CERTIFICATE-----\n"))

	f.Fuzz(func(_ *testing.T, data []byte) {
		// Only a panic is a finding. A parse error is a legitimate outcome for
		// arbitrary input, and it is part of the contract rather than a bug.
		_, _, _ = ParseCertificatesReport(data)
	})
}

// FuzzSCTs feeds the SCT list extension. SCTs takes a parsed certificate in
// normal use, so the target builds the smallest one that carries the extension
// and lets the input fill the value.
func FuzzSCTs(f *testing.F) {
	logID := make([]byte, 32)
	f.Add(sctExtension(f, sctList(f, serializedSCT(f, logID, time.Unix(0, 0)))))
	f.Add(sctExtension(f, nil))
	f.Add(sctExtension(f, []byte{0x00, 0x00}))

	f.Fuzz(func(_ *testing.T, raw []byte) {
		cert := &x509.Certificate{
			Extensions: []pkix.Extension{{Id: oidSCTList, Value: raw}},
		}
		_, _ = SCTs(cert)
	})
}

// FuzzOtherSANs feeds the SAN extension. crypto/x509 drops the GeneralName
// forms OtherSANs exists to report, so the target bypasses the parser and hands
// the raw extension value straight to the reader.
//
// Besides the absence of a panic, it asserts that no reported Type or Value
// still holds a rune sanitizeSANText strips: the point of that pass is that a
// terminal never sees a control character or a bidi override, and a decoder
// added later could quietly reintroduce one.
func FuzzOtherSANs(f *testing.F) {
	upn := asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 20, 2, 3}
	f.Add(sanExtension(f, otherNameValue(f, upn, asn1.RawValue{
		Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true,
		Bytes: mustMarshal(f, "user@example.org"),
	})))
	f.Add(sanExtension(f, asn1.RawValue{
		Class: asn1.ClassContextSpecific, Tag: sanRegisteredID,
		Bytes: mustMarshal(f, upn)[2:], // drop the OID's own tag and length
	}))
	f.Add([]byte{})
	f.Add([]byte{0x30, 0x00})

	f.Fuzz(func(t *testing.T, raw []byte) {
		cert := &x509.Certificate{
			Extensions: []pkix.Extension{{Id: oidSubjectAltName, Value: raw}},
		}
		for _, san := range OtherSANs(cert) {
			if stripped := sanitizeSANText(san.Type); stripped != san.Type {
				t.Fatalf("Type %q still holds a rune sanitizeSANText strips", san.Type)
			}
			if stripped := sanitizeSANText(san.Value); stripped != san.Value {
				t.Fatalf("Value %q still holds a rune sanitizeSANText strips", san.Value)
			}
		}
	})
}

// sctExtension wraps an SCT list in the OCTET STRING the extension carries.
func sctExtension(t testing.TB, list []byte) []byte {
	t.Helper()
	return mustMarshal(t, list)
}

// sctList builds the TLS-encoded SCT list that carries one serialized SCT. The
// list is an opaque<0..2^16-1> of opaque<1..2^16-1> SCTs, so both layers get a
// two-byte length.
func sctList(t testing.TB, sct []byte) []byte {
	t.Helper()
	if len(sct) < 47 {
		t.Fatalf("an SCT needs at least 47 bytes, got %d", len(sct))
	}
	return opaque16(opaque16(sct))
}

// sanExtension wraps one GeneralName in the SEQUENCE the extension holds.
func sanExtension(t testing.TB, name asn1.RawValue) []byte {
	t.Helper()
	return concatRaw(t, []asn1.RawValue{name})
}
