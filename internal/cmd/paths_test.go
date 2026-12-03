package cmd

import (
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/dyokto/y509/internal/truststore"
	"github.com/dyokto/y509/pkg/certificate"
)

// isrgPEM writes the bundled certificates with the given common name and
// issuer, as a server would send them, and returns the file.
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
	for _, want := range []string{"STORE", "curl-2026-12-03", "debian-12", "openjdk-21.0.13", "chrome-45", "certifi-2026.11.20"} {
		if !strings.Contains(out, want) {
			t.Errorf("--list-stores lacks %s:\n%s", want, out)
		}
	}
}

func TestPathsShortChainNeedsIntermediate(t *testing.T) {
	path := isrgPEM(t, yr2)
	out, err := runRoot(t, "paths", path, "--store", "curl-2026-12-03,debian-12", "--at", "2026-12-01")
	if err == nil {
		t.Fatal("a chain no store validates as sent must exit non-zero")
	}
	for _, want := range []string{"needs intermediate", "cross-sign of Root YR by ISRG Root X1", "[bundled]", "fetch from:"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
}

func TestPathsLongChainValidates(t *testing.T) {
	path := isrgPEM(t, yr2, yrByX1)
	out, err := runRoot(t, "paths", path, "--store", "curl", "--at", "2026-12-01T00:00:00Z")
	if err != nil {
		t.Fatalf("paths: %v\n%s", err, out)
	}
	if strings.Count(out, "✅ validates") != 4 {
		t.Errorf("want four curl snapshots to validate:\n%s", out)
	}
}

func TestPathsJSON(t *testing.T) {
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
	if len(report.Stores) != 1 || report.Stores[0].Verdict != "fails" || report.Stores[0].OK {
		t.Fatalf("stores = %+v, want one failing chrome result", report.Stores)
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
	out, err := runRoot(t, "paths", path, "--store", "curl-2026-12-03", "--host", "other.test")
	if err == nil || !strings.Contains(out, "hostname mismatch") {
		t.Errorf("err %v, output:\n%s\nwant hostname mismatch", err, out)
	}
}

func TestPathsSelfSignedTestChainNamesItsRoot(t *testing.T) {
	chain := newTestChain(t)
	path := write(t, "chain.pem", chain.ChainPEM)
	out, err := runRoot(t, "paths", path, "--store", "debian-13")
	if err == nil || !strings.Contains(out, "root absent") || !strings.Contains(out, "y509 test CA") {
		t.Errorf("err %v, output:\n%s\nwant root absent naming the test CA", err, out)
	}
}

func TestPathsIntermediatesFlag(t *testing.T) {
	path := isrgPEM(t, yr2)
	extra := isrgPEM(t, yrByX1)
	if _, err := runRoot(t, "paths", path, "--store", "curl-2026-12-03", "--at", "2026-12-01", "--intermediates", extra); err == nil {
		t.Error("an extra intermediate is still not one the server sent")
	}
	bad := write(t, "bad.csv", []byte("no,pem,here\n1,2,3\n"))
	if _, err := runRoot(t, "paths", path, "--intermediates", bad); err == nil || !strings.Contains(err.Error(), "intermediates") {
		t.Errorf("bad --intermediates: %v", err)
	}
}

func TestPathsRejectsBadFlags(t *testing.T) {
	path := isrgPEM(t, yr2)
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

// TestPathsReportsUnreadableBlocks: a chain every store validates still fails
// when a block of the input could not be read, because the verdict is about a
// chain the input did not hold.
func TestPathsReportsUnreadableBlocks(t *testing.T) {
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
