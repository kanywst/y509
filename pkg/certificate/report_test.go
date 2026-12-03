package certificate

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

// marshal renders a report the way the command does, and returns both the raw
// bytes and the generic decoding, so a test can assert on the wire form rather
// than on the Go structs it was built from. Asserting on the structs would pass
// even if every json tag were wrong.
func marshal(t *testing.T, report *JSONReport) (string, map[string]any) {
	t.Helper()

	var sb strings.Builder
	enc := json.NewEncoder(&sb)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	if err := enc.Encode(report); err != nil {
		t.Fatalf("the report does not marshal: %v", err)
	}

	var decoded map[string]any
	if err := json.Unmarshal([]byte(sb.String()), &decoded); err != nil {
		t.Fatalf("the report does not round-trip: %v", err)
	}
	return sb.String(), decoded
}

// TestJSONReport_LevelsAreStrings is the contract this whole type exists to
// protect. TrustLevel and ChainProblem are iota constants, and marshalling them
// directly would publish their numeric values as an API -- which then breaks
// the moment a constant is inserted in the middle.
func TestJSONReport_LevelsAreStrings(t *testing.T) {
	for _, tc := range []struct {
		level TrustLevel
		want  string
	}{
		{TrustAnchored, "trusted"},
		{TrustSelfAnchored, "self-anchored"},
		{TrustBroken, "broken"},
	} {
		report := NewJSONReport("", nil, &VerifyResult{Level: tc.level})
		_, decoded := marshal(t, report)

		trust, ok := decoded["trust"].(map[string]any)
		if !ok {
			t.Fatalf("trust is not an object: %#v", decoded["trust"])
		}
		if got := trust["level"]; got != tc.want {
			t.Errorf("level = %#v, want %q", got, tc.want)
		}
	}
}

// TestJSONReport_TrustedMirrorsTheExitCode: the boolean is the convenience
// field, and it must agree with the level rather than drift from it.
func TestJSONReport_TrustedMirrorsTheExitCode(t *testing.T) {
	for _, level := range []TrustLevel{TrustAnchored, TrustSelfAnchored, TrustBroken} {
		report := NewJSONReport("", nil, &VerifyResult{Level: level})
		want := level == TrustAnchored
		if report.Trust.Trusted != want {
			t.Errorf("level %s: trusted = %v, want %v", level, report.Trust.Trusted, want)
		}
	}
}

// TestJSONReport_SelfAnchoredCarriesItsReason is the distinction the exit code
// cannot make: self-anchored and broken both exit 1, so a consumer needs the
// level and the error to tell an internal PKI apart from a real failure.
func TestJSONReport_SelfAnchoredCarriesItsReason(t *testing.T) {
	report := NewJSONReport("", nil, &VerifyResult{
		Level:  TrustSelfAnchored,
		Anchor: "Internal Root CA",
		Err:    errors.New("x509: certificate signed by unknown authority"),
	})

	if report.Trust.Level != "self-anchored" {
		t.Errorf("level = %q", report.Trust.Level)
	}
	if report.Trust.Anchor != "Internal Root CA" {
		t.Errorf("anchor = %q", report.Trust.Anchor)
	}
	if !strings.Contains(report.Trust.Error, "unknown authority") {
		t.Errorf("error = %q, want the trust store's reason", report.Trust.Error)
	}
}

// TestJSONReport_EmptyFindingsMarshalAsArray guards the null-vs-[] trap: "no
// findings" is the common case, and a consumer ranging over a null gets an
// unhelpful surprise in most languages.
func TestJSONReport_EmptyFindingsMarshalAsArray(t *testing.T) {
	report := NewJSONReport("", nil, &VerifyResult{Level: TrustAnchored})
	raw, decoded := marshal(t, report)

	if strings.Contains(raw, "null") {
		t.Errorf("the report contains a null:\n%s", raw)
	}

	presentation, ok := decoded["presentation"].(map[string]any)
	if !ok {
		t.Fatalf("presentation is not an object: %#v", decoded["presentation"])
	}
	if _, ok := presentation["findings"].([]any); !ok {
		t.Errorf("findings is not an array: %#v", presentation["findings"])
	}
	if _, ok := decoded["chain"].([]any); !ok {
		t.Errorf("chain is not an array: %#v", decoded["chain"])
	}
}

// TestJSONReport_TrustedChainCanStillBeMisserved is the headline case, and the
// reason a consumer must not stop at the trust level: incomplete-chain.badssl.com
// verifies on a platform that chases AIA and is still misconfigured.
func TestJSONReport_TrustedChainCanStillBeMisserved(t *testing.T) {
	root, rootKey := issue(t, "Root CA", true, nil, nil)
	intermediate, intermediateKey := issue(t, "Issuing CA", true, root, rootKey)
	leaf, _ := issue(t, "leaf.example.com", false, intermediate, intermediateKey)

	// Only the leaf is sent, so the intermediate is missing.
	chainReport := AnalyzeChain([]*x509.Certificate{leaf})
	report := NewJSONReport("leaf.example.com", chainReport, &VerifyResult{Level: TrustAnchored})

	if !report.Trust.Trusted {
		t.Fatal("the fixture is meant to be trusted")
	}
	if report.Presentation.OK {
		t.Fatal("a chain missing its intermediate was reported as correctly served")
	}

	var found bool
	for _, finding := range report.Presentation.Findings {
		if finding.Problem == "missing issuer" {
			found = true
			if !strings.Contains(finding.Detail, "Issuing CA") {
				t.Errorf("the finding does not name the missing issuer: %q", finding.Detail)
			}
		}
	}
	if !found {
		t.Errorf("no missing-issuer finding; got %#v", report.Presentation.Findings)
	}
}

// TestJSONReport_ChainIsInThePresentedOrder: sorting is what destroys the
// evidence, so the emitted chain must be the one that was sent, and the indices
// must match it.
func TestJSONReport_ChainIsInThePresentedOrder(t *testing.T) {
	root, rootKey := issue(t, "Root CA", true, nil, nil)
	intermediate, intermediateKey := issue(t, "Issuing CA", true, root, rootKey)
	leaf, _ := issue(t, "leaf.example.com", false, intermediate, intermediateKey)

	// Deliberately backwards: root first, leaf last.
	sent := []*x509.Certificate{root, intermediate, leaf}
	report := NewJSONReport("", AnalyzeChain(sent), &VerifyResult{Level: TrustSelfAnchored})

	if len(report.Chain) != len(sent) {
		t.Fatalf("chain has %d entries, want %d", len(report.Chain), len(sent))
	}
	for i, entry := range report.Chain {
		if entry.Index != i {
			t.Errorf("entry %d has index %d", i, entry.Index)
		}
		if entry.CommonName != sent[i].Subject.CommonName {
			t.Errorf("entry %d is %q, want %q (the order as presented)",
				i, entry.CommonName, sent[i].Subject.CommonName)
		}
	}
}

// TestJSONReport_CertificateFields checks the fields a script actually gates on.
func TestJSONReport_CertificateFields(t *testing.T) {
	root, rootKey := issue(t, "Root CA", true, nil, nil)
	leaf, _ := issue(t, "leaf.example.com", false, root, rootKey)

	report := NewJSONReport("", AnalyzeChain([]*x509.Certificate{leaf, root}), nil)
	if len(report.Chain) != 2 {
		t.Fatalf("chain has %d entries, want 2", len(report.Chain))
	}

	gotLeaf, gotRoot := report.Chain[0], report.Chain[1]

	if gotLeaf.IsCA {
		t.Error("the leaf is reported as a CA")
	}
	if gotLeaf.SelfSigned {
		t.Error("the leaf is reported as self-signed")
	}
	if !gotRoot.IsCA || !gotRoot.SelfSigned {
		t.Errorf("the root is not reported as a self-signed CA: isCa=%v selfSigned=%v",
			gotRoot.IsCA, gotRoot.SelfSigned)
	}
	if gotLeaf.Expired {
		t.Error("a freshly issued certificate is reported as expired")
	}
	// issue() mints a NotAfter 24 hours out, so the count is 1 -- or 0 if the
	// clock crossed a second boundary between minting the certificate and
	// building the report. Both are correct; pinning either one makes the test
	// flaky. The arithmetic itself is pinned in
	// TestJSONReport_ExpiredCertificateCountsBackwards, which supplies its own
	// "now" and so has no race to lose.
	if gotLeaf.DaysUntilExpiry != 1 && gotLeaf.DaysUntilExpiry != 0 {
		t.Errorf("daysUntilExpiry = %d, want 1 (or 0) for a certificate expiring in 24h",
			gotLeaf.DaysUntilExpiry)
	}
	if len(gotLeaf.DNSNames) != 1 || gotLeaf.DNSNames[0] != "leaf.example.com" {
		t.Errorf("dnsNames = %v", gotLeaf.DNSNames)
	}
	if gotLeaf.KeyAlgorithm != "ECDSA" {
		t.Errorf("keyAlgorithm = %q", gotLeaf.KeyAlgorithm)
	}
	// The fingerprint is what a consumer pins on, so it must be the same hex
	// SHA-256 the rest of the tool prints.
	if gotLeaf.FingerprintSHA256 != FormatFingerprint(leaf) {
		t.Errorf("fingerprintSha256 = %q, want %q",
			gotLeaf.FingerprintSHA256, FormatFingerprint(leaf))
	}
	// Hex, matching openssl and the CAs, not the decimal big.Int default.
	if gotLeaf.SerialNumber != leaf.SerialNumber.Text(16) {
		t.Errorf("serialNumber = %q, want the hex form %q",
			gotLeaf.SerialNumber, leaf.SerialNumber.Text(16))
	}
}

// TestJSONReport_ExpiredCertificateCountsBackwards: an expiry monitor needs to
// know how far past due a certificate is, so the count must go negative rather
// than clamp at zero.
func TestJSONReport_ExpiredCertificateCountsBackwards(t *testing.T) {
	now := time.Now()

	for _, tc := range []struct {
		name     string
		notAfter time.Time
		want     int
	}{
		{"expires in ten days", now.AddDate(0, 0, 10).Add(time.Hour), 10},
		{"expires in twelve hours", now.Add(12 * time.Hour), 0},
		{"expired two hours ago", now.Add(-2 * time.Hour), -1},
		{"expired five days ago", now.AddDate(0, 0, -5).Add(-time.Hour), -6},
	} {
		if got := daysUntil(tc.notAfter, now); got != tc.want {
			t.Errorf("%s: daysUntil = %d, want %d", tc.name, got, tc.want)
		}
	}
}

// TestJSONReport_FarFutureExpiryDoesNotOverflow guards the 9999-12-31 "no
// expiry" convention: time.Duration is int64 nanoseconds and caps at ~292
// years, so the arithmetic has to stay in Unix seconds.
func TestJSONReport_FarFutureExpiryDoesNotOverflow(t *testing.T) {
	now := time.Now()
	noExpiry := time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC)

	days := daysUntil(noExpiry, now)
	if days <= 0 {
		t.Errorf("daysUntil = %d for a 9999 expiry; the arithmetic overflowed", days)
	}
}

// TestJSONReport_NilInputsDoNotPanic: NewJSONReport is reachable from a command
// that failed earlier, so it must not assume both arguments are present.
func TestJSONReport_NilInputsDoNotPanic(t *testing.T) {
	report := NewJSONReport("", nil, nil)
	if report == nil {
		t.Fatal("NewJSONReport returned nil")
	}
	if !report.Presentation.OK {
		t.Error("a report with no analysis claims a presentation problem")
	}
	marshal(t, report)
}

// TestNewJSONConnection checks the handshake fields cross the boundary as
// strings, and that a chain with no handshake behind it produces nothing.
func TestNewJSONConnection(t *testing.T) {
	if got := NewJSONConnection(nil); got != nil {
		t.Errorf("a file or stdin input produced a connection object: %+v", got)
	}

	conn := NewJSONConnection(&ConnectResult{
		Version:     tls.VersionTLS13,
		CipherSuite: tls.TLS_AES_128_GCM_SHA256,
		OCSPStapled: true,
	})
	if conn == nil {
		t.Fatal("expected a connection object for a live handshake")
	}
	if conn.TLSVersion != "TLS 1.3" {
		t.Errorf("TLSVersion = %q, want %q", conn.TLSVersion, "TLS 1.3")
	}
	if conn.CipherSuite != "TLS_AES_128_GCM_SHA256" {
		t.Errorf("CipherSuite = %q, want %q", conn.CipherSuite, "TLS_AES_128_GCM_SHA256")
	}
	if !conn.OCSPStapled {
		t.Error("OCSPStapled = false, want true")
	}
}

// TestJSONReport_ConnectionOmittedWithoutHandshake pins the wire format: the
// key must be absent rather than null, so a consumer can test for its presence
// to tell a live check from a file one.
func TestJSONReport_ConnectionOmittedWithoutHandshake(t *testing.T) {
	report := NewJSONReport("", nil, &VerifyResult{Level: TrustAnchored})

	encoded, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(encoded, []byte(`"connection"`)) {
		t.Errorf("connection present with no handshake: %s", encoded)
	}

	report.Connection = NewJSONConnection(&ConnectResult{Version: tls.VersionTLS12})
	encoded, err = json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(encoded, []byte(`"tlsVersion":"TLS 1.2"`)) {
		t.Errorf("connection missing or wrong after a handshake: %s", encoded)
	}
}

// selfSigned mints a certificate from template, signed by its own key, so a
// test can set the extensions issue() leaves at their defaults.
func selfSigned(t *testing.T, template *x509.Certificate) *x509.Certificate {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template.SerialNumber = randomSerial(t)
	template.NotBefore = time.Now().Add(-time.Hour)
	template.NotAfter = time.Now().Add(24 * time.Hour)
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

// chainEntry marshals a one-certificate report and returns its chain entry as
// the consumer sees it.
func chainEntry(t *testing.T, cert *x509.Certificate) map[string]any {
	t.Helper()

	_, decoded := marshal(t, NewJSONReport("", AnalyzeChain([]*x509.Certificate{cert}), nil))
	chain, ok := decoded["chain"].([]any)
	if !ok || len(chain) != 1 {
		t.Fatalf("chain = %v, want one entry", decoded["chain"])
	}
	return chain[0].(map[string]any)
}

// TestJSONReport_UsageAndKeyIDs: the usages, the key identifiers and the basic
// constraints the TUI shows on the Misc tab must be in the JSON too.
func TestJSONReport_UsageAndKeyIDs(t *testing.T) {
	root, rootKey := issue(t, "Root CA", true, nil, nil)
	leaf, _ := issue(t, "leaf.example.com", false, root, rootKey)

	_, decoded := marshal(t, NewJSONReport("", AnalyzeChain([]*x509.Certificate{leaf, root}), nil))
	chain := decoded["chain"].([]any)
	gotLeaf, gotRoot := chain[0].(map[string]any), chain[1].(map[string]any)

	if got := fmt.Sprint(gotLeaf["keyUsage"]); got != "[digitalSignature]" {
		t.Errorf("leaf keyUsage = %s", got)
	}
	if got := fmt.Sprint(gotLeaf["extKeyUsage"]); got != "[serverAuth]" {
		t.Errorf("leaf extKeyUsage = %s", got)
	}
	if got := fmt.Sprint(gotRoot["keyUsage"]); got != "[keyCertSign cRLSign]" {
		t.Errorf("root keyUsage = %s", got)
	}
	if _, ok := gotRoot["extKeyUsage"]; ok {
		t.Errorf("root extKeyUsage = %v, want it absent", gotRoot["extKeyUsage"])
	}

	if got := fmt.Sprint(gotLeaf["basicConstraints"]); got != "map[ca:false]" {
		t.Errorf("leaf basicConstraints = %s", got)
	}
	if got := fmt.Sprint(gotRoot["basicConstraints"]); got != "map[ca:true]" {
		t.Errorf("root basicConstraints = %s, want no pathLen", got)
	}

	// Go fills in the root's SKI and copies it into the leaf's AKI, which is
	// the link a consumer follows.
	ski, _ := gotRoot["subjectKeyId"].(string)
	if ski == "" || ski != hex.EncodeToString(root.SubjectKeyId) {
		t.Errorf("root subjectKeyId = %q, want %x", ski, root.SubjectKeyId)
	}
	if aki := gotLeaf["authorityKeyId"]; aki != ski {
		t.Errorf("leaf authorityKeyId = %v, want the root's subjectKeyId %q", aki, ski)
	}
}

// TestJSONReport_BasicConstraintsPathLen: pathLen 0 and no limit are different
// answers, and a certificate without the extension is different again.
func TestJSONReport_BasicConstraintsPathLen(t *testing.T) {
	for _, tc := range []struct {
		name     string
		template *x509.Certificate
		want     string
	}{
		{"pathLen 0", &x509.Certificate{IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true}, "map[ca:true pathLen:0]"},
		{"pathLen 2", &x509.Certificate{IsCA: true, BasicConstraintsValid: true, MaxPathLen: 2}, "map[ca:true pathLen:2]"},
		{"no limit", &x509.Certificate{IsCA: true, BasicConstraintsValid: true, MaxPathLen: -1}, "map[ca:true]"},
	} {
		entry := chainEntry(t, selfSigned(t, tc.template))
		if got := fmt.Sprint(entry["basicConstraints"]); got != tc.want {
			t.Errorf("%s: basicConstraints = %s, want %s", tc.name, got, tc.want)
		}
	}

	entry := chainEntry(t, selfSigned(t, &x509.Certificate{}))
	if bc, ok := entry["basicConstraints"]; ok {
		t.Errorf("no extension: basicConstraints = %v, want it absent", bc)
	}
}

// TestJSONReport_Endpoints: the AIA, OCSP and CRL URLs, and an extended key
// usage Go does not know, which comes back as its OID.
func TestJSONReport_Endpoints(t *testing.T) {
	entry := chainEntry(t, selfSigned(t, &x509.Certificate{
		IssuingCertificateURL: []string{"http://ca.example/issuer.crt"},
		OCSPServer:            []string{"http://ocsp.example"},
		CRLDistributionPoints: []string{"http://crl.example/a.crl", "http://crl.example/b.crl"},
		UnknownExtKeyUsage:    []asn1.ObjectIdentifier{{1, 3, 6, 1, 4, 1, 311, 20, 2, 2}},
	}))

	for field, want := range map[string]string{
		"caIssuers":             "[http://ca.example/issuer.crt]",
		"ocspServers":           "[http://ocsp.example]",
		"crlDistributionPoints": "[http://crl.example/a.crl http://crl.example/b.crl]",
		"extKeyUsage":           "[1.3.6.1.4.1.311.20.2.2]",
	} {
		if got := fmt.Sprint(entry[field]); got != want {
			t.Errorf("%s = %s, want %s", field, got, want)
		}
	}

	bare := chainEntry(t, selfSigned(t, &x509.Certificate{}))
	for _, field := range []string{"caIssuers", "ocspServers", "crlDistributionPoints", "keyUsage", "extKeyUsage", "authorityKeyId"} {
		if v, ok := bare[field]; ok {
			t.Errorf("%s = %v on a certificate without it, want it absent", field, v)
		}
	}
}
