package cmd

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/dyokto/y509/internal/truststore"
	"github.com/dyokto/y509/pkg/certificate"
)

// isrgPEM writes the bundled certificates with the given common name and
// issuer, as a server would send them, and returns the file.
//
// The TestPathsRealISRG tests use it on purpose. A verdict of "validates" or
// "needs intermediate" needs a chain under a root the bundled stores hold, and
// no chain minted per run is. They pin --at so the real certificates do not
// age out of them, and select stores by family so a regenerated snapshot set
// does not break them. Everything that does not need a real root runs on a
// chain from newTestChain.
func isrgPEM(t *testing.T, pairs ...[2]string) string {
	t.Helper()
	c, err := truststore.Load()
	if err != nil {
		t.Fatal(err)
	}
	var out []byte
	for _, p := range pairs {
		found := false
		for _, cert := range c.Intermediates() {
			if cert.Subject.CommonName == p[0] && cert.Issuer.CommonName == p[1] {
				out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})...)
				found = true
			}
		}
		if !found {
			t.Fatalf("no bundled %s issued by %s", p[0], p[1])
		}
	}
	return write(t, "chain.pem", out)
}

var (
	yr2    = [2]string{"YR2", "Root YR"}
	yrByX1 = [2]string{"Root YR", "ISRG Root X1"}
)

func TestPathsListStores(t *testing.T) {
	out, err := runRoot(t, "paths", "--list-stores")
	if err != nil {
		t.Fatal(err)
	}
	catalog, err := truststore.Load()
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"STORE"}
	for _, s := range catalog.Snapshots() {
		want = append(want, s.ID)
	}
	for _, w := range want {
		if !strings.Contains(out, w) {
			t.Errorf("--list-stores lacks %s:\n%s", w, out)
		}
	}
}

// storeCount is how many bundled snapshots a family has.
func storeCount(t *testing.T, family string) int {
	t.Helper()
	catalog, err := truststore.Load()
	if err != nil {
		t.Fatal(err)
	}
	snaps, err := catalog.Select([]string{family})
	if err != nil {
		t.Fatal(err)
	}
	return len(snaps)
}

func TestPathsRealISRGShortChainNeedsIntermediate(t *testing.T) {
	path := isrgPEM(t, yr2)
	out, err := runRoot(t, "paths", path, "--store", "curl,debian", "--at", "2026-12-01")
	if err == nil {
		t.Fatal("a chain no store validates as sent must exit non-zero")
	}
	for _, want := range []string{"needs intermediate", "cross-sign of Root YR by ISRG Root X1", "[bundled]", "fetch from:"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
}

func TestPathsRealISRGLongChainValidates(t *testing.T) {
	path := isrgPEM(t, yr2, yrByX1)
	out, err := runRoot(t, "paths", path, "--store", "curl", "--at", "2026-12-01T00:00:00Z")
	if err != nil {
		t.Fatalf("paths: %v\n%s", err, out)
	}
	if n := storeCount(t, "curl"); strings.Count(out, "✅ validates") != n {
		t.Errorf("want all %d curl snapshots to validate:\n%s", n, out)
	}
}

func TestPathsRealISRGJSON(t *testing.T) {
	path := isrgPEM(t, yr2, yrByX1)
	out, err := runRoot(t, "paths", path, "--store", "chrome", "--at", "2026-04-01", "--json")
	if err == nil {
		t.Fatal("before the cross-sign is valid the chain must fail")
	}
	var report struct {
		Verifier string `json:"verifier"`
		Stores   []struct {
			ID       string `json:"id"`
			Verdict  string `json:"verdict"`
			OK       bool   `json:"ok"`
			Findings []struct {
				Problem string `json:"problem"`
			} `json:"findings"`
		} `json:"stores"`
	}
	if err := json.NewDecoder(strings.NewReader(out)).Decode(&report); err != nil {
		t.Fatalf("JSON does not parse: %v\n%s", err, out)
	}
	if len(report.Stores) != storeCount(t, "chrome") {
		t.Fatalf("stores = %+v, want one result per chrome snapshot", report.Stores)
	}
	for _, st := range report.Stores {
		if st.Verdict != "fails" || st.OK {
			t.Fatalf("stores = %+v, want every chrome snapshot to fail", report.Stores)
		}
	}
	var problems []string
	for _, f := range report.Stores[0].Findings {
		problems = append(problems, f.Problem)
	}
	if !strings.Contains(strings.Join(problems, ","), "CA outside validity") {
		t.Errorf("problems %v, want CA outside validity", problems)
	}
	if !strings.HasPrefix(report.Verifier, "crypto/x509") {
		t.Errorf("verifier %q", report.Verifier)
	}
}

func TestPathsHostFlagChecksTheName(t *testing.T) {
	chain := newTestChain(t, "example.test")
	path := write(t, "chain.pem", chain.ChainPEM)
	out, err := runRoot(t, "paths", path, "--store", "curl", "--host", "other.test")
	if err == nil || !strings.Contains(out, "hostname mismatch") {
		t.Errorf("err %v, output:\n%s\nwant hostname mismatch", err, out)
	}
	if !strings.Contains(out, "Host:     other.test") {
		t.Errorf("output does not name the host checked:\n%s", out)
	}
}

// TestPathsWithoutHostSaysTheNameIsNotChecked: a file with no --host is not
// checked against any name, and a pass must not read as one for some host.
func TestPathsWithoutHostSaysTheNameIsNotChecked(t *testing.T) {
	path := write(t, "chain.pem", newTestChain(t, "example.test").ChainPEM)
	out, _ := runRoot(t, "paths", path, "--store", "curl")
	if !strings.Contains(out, "Host:     not checked") {
		t.Errorf("output does not say the name was not checked:\n%s", out)
	}
}

func TestPathsSelfSignedTestChainNamesItsRoot(t *testing.T) {
	chain := newTestChain(t)
	path := write(t, "chain.pem", chain.ChainPEM)
	out, err := runRoot(t, "paths", path, "--store", "debian")
	if err == nil || !strings.Contains(out, "root absent") || !strings.Contains(out, "y509 test CA") {
		t.Errorf("err %v, output:\n%s\nwant root absent naming the test CA", err, out)
	}
}

func TestPathsRealISRGIntermediatesFlag(t *testing.T) {
	path := isrgPEM(t, yr2)
	extra := isrgPEM(t, yrByX1)
	if _, err := runRoot(t, "paths", path, "--store", "curl", "--at", "2026-12-01", "--intermediates", extra); err == nil {
		t.Error("an extra intermediate is still not one the server sent")
	}
	// A bundle with one unreadable block says so, and still runs.
	corrupt := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte{0x30, 0x03, 0x02, 0x01, 0x00}})
	extraData, err := os.ReadFile(extra)
	if err != nil {
		t.Fatal(err)
	}
	partial := write(t, "partial.pem", append(extraData, corrupt...))
	out, _ := runRoot(t, "paths", path, "--store", "curl", "--at", "2026-12-01", "--intermediates", partial)
	if !strings.Contains(out, "1 skipped as unreadable") {
		t.Errorf("no notice for the skipped block:\n%s", out)
	}
	out, _ = runRoot(t, "paths", path, "--store", "curl", "--at", "2026-12-01", "--intermediates", extra)
	if strings.Contains(out, "skipped") {
		t.Errorf("notice for a clean bundle:\n%s", out)
	}
	bad := write(t, "bad.csv", []byte("no,pem,here\n1,2,3\n"))
	if _, err := runRoot(t, "paths", path, "--intermediates", bad); err == nil || !strings.Contains(err.Error(), "intermediates") {
		t.Errorf("bad --intermediates: %v", err)
	}
}

func TestPathsRejectsBadFlags(t *testing.T) {
	path := write(t, "chain.pem", newTestChain(t).ChainPEM)
	for name, args := range map[string][]string{
		"unknown store": {"paths", path, "--store", "netscape-4"},
		"bad time":      {"paths", path, "--at", "yesterday"},
		"two targets":   {"paths", path, path},
	} {
		if _, err := runRoot(t, args...); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestPathsVerdictFailsClosed(t *testing.T) {
	if err := pathsVerdict(&certificate.PathsReport{}, nil); err == nil {
		t.Error("a report with no stores checked must not pass")
	}
	pass := &certificate.PathsReport{Results: []certificate.StoreResult{{Verdict: certificate.PathValidates}}}
	if err := pathsVerdict(pass, nil); err != nil {
		t.Errorf("every store validates: %v", err)
	}
	unread := []certificate.ParseFailure{{Block: 2, Err: errors.New("x509: malformed certificate")}}
	if err := pathsVerdict(pass, unread); err == nil || !strings.Contains(err.Error(), "could not be parsed") {
		t.Errorf("an unreadable block must fail the run, got %v", err)
	}
	pass.Results = append(pass.Results, certificate.StoreResult{Verdict: certificate.PathNeedsIntermediate})
	if err := pathsVerdict(pass, nil); err == nil {
		t.Error("a store that needs an intermediate must fail the run")
	}
}

// TestPathsRealISRGReportsUnreadableBlocks: a chain every store validates still fails
// when a block of the input could not be read, because the verdict is about a
// chain the input did not hold.
func TestPathsRealISRGReportsUnreadableBlocks(t *testing.T) {
	good, err := os.ReadFile(isrgPEM(t, yr2, yrByX1))
	if err != nil {
		t.Fatal(err)
	}
	corrupt := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte{0x30, 0x03, 0x02, 0x01, 0x00}})
	path := write(t, "partial.pem", append(good, corrupt...))

	out, err := runRoot(t, "paths", path, "--store", "curl", "--at", "2026-12-01")
	if err == nil {
		t.Fatalf("an input with an unreadable block must exit non-zero:\n%s", out)
	}
	if !strings.Contains(out, "Unread:") || !strings.Contains(out, "could not be parsed (at 2)") {
		t.Errorf("text output does not name the unreadable block:\n%s", out)
	}

	out, err = runRoot(t, "paths", path, "--store", "curl", "--at", "2026-12-01", "--json")
	if err == nil {
		t.Fatal("--json: an input with an unreadable block must exit non-zero")
	}
	var got struct {
		Unparsed []struct {
			Block int `json:"block"`
		} `json:"unparsed"`
	}
	if err := json.NewDecoder(strings.NewReader(out)).Decode(&got); err != nil {
		t.Fatalf("JSON: %v\n%s", err, out)
	}
	if len(got.Unparsed) != 1 || got.Unparsed[0].Block != 2 {
		t.Errorf("unparsed = %+v, want block 2", got.Unparsed)
	}

	// Everything parsed: the key is left out.
	out, err = runRoot(t, "paths", isrgPEM(t, yr2, yrByX1), "--store", "curl", "--at", "2026-12-01", "--json")
	if err != nil {
		t.Fatalf("paths: %v\n%s", err, out)
	}
	if strings.Contains(out, `"unparsed"`) {
		t.Errorf("unparsed present though everything parsed:\n%s", out)
	}
}

// TestPathsNamesCertificatesWithoutACommonName: a SAN-only leaf and a CA with
// no CN are named by their whole subject, as the JSON names them, not printed
// as an empty string.
func TestPathsNamesCertificatesWithoutACommonName(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{Organization: []string{"No CN CA"}},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{Organization: []string{"No CN Leaf"}},
		DNSNames:  []string{"nocn.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, ca, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	var pemData []byte
	for _, der := range [][]byte{leafDER, caDER} {
		pemData = append(pemData, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	path := write(t, "nocn.pem", pemData)

	out, _ := runRoot(t, "paths", path, "--store", "debian")
	for _, want := range []string{"Leaf:     O=No CN Leaf (issued by O=No CN CA)", "Sent:     O=No CN Leaf, O=No CN CA"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
}
