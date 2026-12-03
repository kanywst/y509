package truststore

import (
	"bytes"
	"compress/gzip"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/dyokto/y509/pkg/certificate"
)

// Fingerprints of the ISRG roots, as published at
// https://letsencrypt.org/certificates/.
const (
	isrgRootX1 = "96bcec06264976f37460779acf28c5a7cfe8a3c0aae11a8ffcee05c0bddf08c6"
	isrgRootX2 = "69729b8e15a86efc177a57afb7171dfc64add28c2fca8cf1507e34453ccb1470"
	isrgRootYE = "e14ffcad5b0025731006caa43a121a22d8e9700f4fb9cf852f02a708aa5d5666"
	isrgRootYR = "e57b7e6f150c419102e8d5c055729ff967b9d1a829bf00cec89ca604ebf4a86f"
)

func mustLoad(t *testing.T) *Catalog {
	t.Helper()
	c, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	return c
}

func TestBundledDataLoads(t *testing.T) {
	c := mustLoad(t)
	snaps := c.Snapshots()
	if len(snaps) < 12 {
		t.Fatalf("%d snapshots, want the 12 the generator pins", len(snaps))
	}
	families := map[string]bool{}
	for _, s := range snaps {
		families[s.Family] = true
		if s.Source == "" || s.SourceSHA256 == "" || s.License == "" || s.Date == "" {
			t.Errorf("%s: provenance incomplete: %+v", s.ID, s)
		}
		if len(c.Roots(s)) != len(s.Roots) {
			t.Errorf("%s: roots did not resolve", s.ID)
		}
	}
	for _, f := range []string{"curl", "certifi", "debian", "openjdk", "chrome"} {
		if !families[f] {
			t.Errorf("no %s snapshot", f)
		}
	}
}

func TestBundledISRGRoots(t *testing.T) {
	c := mustLoad(t)
	for _, fp := range []string{isrgRootX1, isrgRootX2, isrgRootYE, isrgRootYR} {
		if _, ok := c.Certificate(fp); !ok {
			t.Errorf("ISRG root %s is not bundled", fp)
		}
	}
	// Every bundled store of 2025 or later has X1; none has the Generation Y
	// roots yet, which is why the cross-signs matter.
	for _, s := range c.Snapshots() {
		has := func(fp string) bool {
			for _, r := range s.Roots {
				if r == fp {
					return true
				}
			}
			return false
		}
		if !has(isrgRootX1) {
			t.Errorf("%s lacks ISRG Root X1", s.ID)
		}
		if has(isrgRootYE) || has(isrgRootYR) {
			t.Logf("%s now carries a Generation Y root; update TestRealISRGGenerationY", s.ID)
		}
	}
	known := map[string]bool{}
	for _, r := range c.KnownRoots() {
		known[Fingerprint(r)] = true
	}
	if !known[isrgRootYR] || !known[isrgRootYE] {
		t.Error("the Generation Y roots must be known roots, so a failure can name them")
	}
}

// pathStores turns snapshots into the analysis's stores.
func pathStores(c *Catalog, snaps []Snapshot) []certificate.PathStore {
	var out []certificate.PathStore
	for _, s := range snaps {
		out = append(out, certificate.PathStore{
			ID: s.ID, Name: s.Name, Version: s.Version, Date: s.Date,
			Roots: c.Roots(s), NotServerAuth: c.NotServerAuth(s), DistrustAfter: c.DistrustAfter(s),
		})
	}
	return out
}

func byCN(t *testing.T, c *Catalog, cn, issuer string) *x509.Certificate {
	t.Helper()
	for _, cert := range c.Intermediates() {
		if cert.Subject.CommonName == cn && cert.Issuer.CommonName == issuer {
			return cert
		}
	}
	t.Fatalf("no bundled %s issued by %s", cn, issuer)
	return nil
}

// TestRealISRGGenerationY replays the 2026 rollout with the real certificates:
// YR2 stands in for the leaf (Go verifies a CA certificate as a leaf just as
// well, and no real leaf's key is available), at a pinned time.
func TestRealISRGGenerationY(t *testing.T) {
	c := mustLoad(t)
	yr2 := byCN(t, c, "YR2", "Root YR")
	yrByX1 := byCN(t, c, "Root YR", "ISRG Root X1")
	snaps, err := c.Select([]string{"curl-2026-12-03", "openjdk-21.0.13", "chrome"})
	if err != nil {
		t.Fatal(err)
	}
	opts := certificate.PathsOptions{
		Stores:        pathStores(c, snaps),
		Intermediates: c.Intermediates(),
		KnownRoots:    c.KnownRoots(),
		CurrentTime:   time.Date(2026, time.December, 1, 0, 0, 0, 0, time.UTC),
	}

	// The short chain: Root YR is in no store, so every store needs the
	// cross-sign the server did not send.
	short, err := certificate.AnalyzePaths([]*x509.Certificate{yr2}, opts)
	if err != nil {
		t.Fatal(err)
	}
	for _, res := range short.Results {
		if res.Verdict != certificate.PathNeedsIntermediate {
			t.Errorf("short chain, %s: %s, want needs intermediate (%+v)", res.Store.ID, res.Verdict, res.Findings)
		}
		last := res.Paths[0].Certs[len(res.Paths[0].Certs)-1]
		if Fingerprint(last) != isrgRootX1 {
			t.Errorf("short chain, %s: anchored at %s, want ISRG Root X1", res.Store.ID, last.Subject.CommonName)
		}
	}

	// Without the bundled certificates the reason is the root itself.
	bare := opts
	bare.Intermediates = nil
	r, err := certificate.AnalyzePaths([]*x509.Certificate{yr2}, bare)
	if err != nil {
		t.Fatal(err)
	}
	for _, res := range r.Results {
		if res.Verdict != certificate.PathFails || res.Findings[0].Reason != certificate.ReasonRootAbsent ||
			res.Findings[0].Subject != "Root YR" {
			t.Errorf("bare short chain, %s: %s %+v, want fails: root absent (Root YR)", res.Store.ID, res.Verdict, res.Findings)
		}
	}

	// The long chain, with the cross-sign sent, validates in every store.
	long, err := certificate.AnalyzePaths([]*x509.Certificate{yr2, yrByX1}, opts)
	if err != nil {
		t.Fatal(err)
	}
	for _, res := range long.Results {
		if res.Verdict != certificate.PathValidates {
			t.Errorf("long chain, %s: %s, want validates (%+v)", res.Store.ID, res.Verdict, res.Findings)
		}
	}

	// Before the cross-sign's notBefore (2026-05-13) the long chain fails,
	// and the analysis says why.
	early := opts
	early.CurrentTime = time.Date(2026, time.April, 1, 0, 0, 0, 0, time.UTC)
	r, err = certificate.AnalyzePaths([]*x509.Certificate{yr2, yrByX1}, early)
	if err != nil {
		t.Fatal(err)
	}
	for _, res := range r.Results {
		found := false
		for _, f := range res.Findings {
			found = found || (f.Reason == certificate.ReasonCAOutsideValidity && strings.Contains(f.Detail, "not yet valid"))
		}
		if res.Verdict != certificate.PathFails || !found {
			t.Errorf("early long chain, %s: %s %+v, want fails with the cross-sign not yet valid", res.Store.ID, res.Verdict, res.Findings)
		}
	}
}

// TestRealISRGRootX2VersionAxis: E7 chains to ISRG Root X2, which the 2021
// Mozilla bundle predates. The version axis is the point: same chain, older
// store, different answer.
func TestRealISRGRootX2VersionAxis(t *testing.T) {
	c := mustLoad(t)
	e7 := byCN(t, c, "E7", "ISRG Root X2")
	snaps, err := c.Select([]string{"curl-2021-10-26", "curl-2023-01-10"})
	if err != nil {
		t.Fatal(err)
	}
	r, err := certificate.AnalyzePaths([]*x509.Certificate{e7}, certificate.PathsOptions{
		Stores:        pathStores(c, snaps),
		Intermediates: c.Intermediates(),
		KnownRoots:    c.KnownRoots(),
		CurrentTime:   time.Date(2026, time.December, 1, 0, 0, 0, 0, time.UTC),
	})
	if err != nil {
		t.Fatal(err)
	}
	if v := r.Results[0].Verdict; v != certificate.PathNeedsIntermediate {
		t.Errorf("curl-2021-10-26: %s, want needs intermediate through the X2 cross-sign (%+v)", v, r.Results[0].Findings)
	}
	if v := r.Results[1].Verdict; v != certificate.PathValidates {
		t.Errorf("curl-2023-01-10: %s, want validates (%+v)", v, r.Results[1].Findings)
	}
}

func TestSelect(t *testing.T) {
	c := mustLoad(t)
	all, err := c.Select(nil)
	if err != nil || len(all) != len(c.Snapshots()) {
		t.Fatalf("Select(nil) = %d, %v; want every snapshot", len(all), err)
	}
	curl, err := c.Select([]string{"curl", "curl-2026-12-03", " debian-12 "})
	if err != nil {
		t.Fatal(err)
	}
	ids := []string{}
	for _, s := range curl {
		ids = append(ids, s.ID)
	}
	if len(curl) != 5 || ids[4] != "debian-12" {
		t.Errorf("Select(curl, curl-2026-12-03, debian-12) = %v; want four curl snapshots once each, then debian-12", ids)
	}
	if _, err := c.Select([]string{"netscape-4"}); err == nil || !strings.Contains(err.Error(), "known:") {
		t.Errorf("unknown store: %v, want an error listing the known ones", err)
	}
}

func TestDistrustAfterParsed(t *testing.T) {
	c := mustLoad(t)
	snaps, err := c.Select([]string{"chrome"})
	if err != nil {
		t.Fatal(err)
	}
	d := c.DistrustAfter(snaps[0])
	if len(d) == 0 {
		t.Fatal("the Chrome snapshot should carry sct_not_after cut-offs")
	}
	for fp, when := range d {
		if when.IsZero() {
			t.Errorf("%s: zero cut-off", fp)
		}
	}
	if len(c.Manifest().Intermediates) == 0 {
		t.Error("manifest has no intermediates")
	}
}

// fixture builds a manifest and pool around one certificate.
func fixture(t *testing.T, mutate func(*Manifest)) ([]byte, []byte) {
	t.Helper()
	c := mustLoad(t)
	root, _ := c.Certificate(isrgRootX1)
	sum := sha256.Sum256(root.Raw)
	m := Manifest{
		Format:     FormatVersion,
		Snapshots:  []Snapshot{{ID: "s", Family: "f", Roots: []string{isrgRootX1}}},
		PoolSHA256: hex.EncodeToString(sum[:]),
	}
	if mutate != nil {
		mutate(&m)
	}
	js, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	_, _ = zw.Write(root.Raw)
	_ = zw.Close()
	return js, gz.Bytes()
}

func TestParseFailsClosed(t *testing.T) {
	if _, err := Parse(fixture(t, nil)); err != nil {
		t.Fatalf("valid fixture: %v", err)
	}
	cases := map[string]func(*Manifest){
		"wrong format":       func(m *Manifest) { m.Format = 2 },
		"pool hash mismatch": func(m *Manifest) { m.PoolSHA256 = strings.Repeat("0", 64) },
		"unresolved root":    func(m *Manifest) { m.Snapshots[0].Roots = []string{isrgRootYR} },
		"no roots":           func(m *Manifest) { m.Snapshots[0].Roots = nil },
		"no snapshots":       func(m *Manifest) { m.Snapshots = nil },
		"duplicate id":       func(m *Manifest) { m.Snapshots = append(m.Snapshots, m.Snapshots[0]) },
		"empty id":           func(m *Manifest) { m.Snapshots[0].ID = "" },
		"distrust non-root": func(m *Manifest) {
			m.Snapshots[0].DistrustAfter = map[string]string{isrgRootYR: "2027-01-01T00:00:00Z"}
		},
		"distrust bad time":   func(m *Manifest) { m.Snapshots[0].DistrustAfter = map[string]string{isrgRootX1: "soon"} },
		"unresolved bundled":  func(m *Manifest) { m.Intermediates = []Bundled{{SHA256: isrgRootYE}} },
		"unresolved notsauth": func(m *Manifest) { m.Snapshots[0].NotServerAuth = []string{isrgRootYE} },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := Parse(fixture(t, mutate)); err == nil {
				t.Error("Parse accepted it")
			}
		})
	}

	js, _ := fixture(t, nil)
	if _, err := Parse(js, []byte("not gzip")); err == nil {
		t.Error("Parse accepted a pool that is not gzip")
	}
	if _, err := Parse([]byte(`{"format":1,"surprise":true}`), nil); err == nil {
		t.Error("Parse accepted an unknown manifest field")
	}
}

func TestPoolSizeCap(t *testing.T) {
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	_, _ = zw.Write(make([]byte, maxPoolSize+1))
	_ = zw.Close()
	if _, err := gunzip(gz.Bytes()); err == nil {
		t.Error("gunzip accepted a pool over the cap")
	}
}

func TestReadIntermediatesPEM(t *testing.T) {
	c := mustLoad(t)
	var buf bytes.Buffer
	for _, cert := range c.Intermediates()[:3] {
		_ = pem.Encode(&buf, &pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
	}
	// A duplicate, a block of another type, and garbage are all skipped.
	_ = pem.Encode(&buf, &pem.Block{Type: "CERTIFICATE", Bytes: c.Intermediates()[0].Raw})
	_ = pem.Encode(&buf, &pem.Block{Type: "PRIVATE KEY", Bytes: []byte{1}})
	_ = pem.Encode(&buf, &pem.Block{Type: "CERTIFICATE", Bytes: []byte{0x30, 0x00}})
	// A leaf parses but is not a CA, so it is skipped and counted too.
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "leaf"},
		NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	leafDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	_ = pem.Encode(&buf, &pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
	got, skipped, err := ReadIntermediates(buf.Bytes())
	if err != nil || len(got) != 3 {
		t.Fatalf("ReadIntermediates = %d, %v; want 3", len(got), err)
	}
	// The garbage block and the leaf are counted; the duplicate and the key
	// are not certificates that went unused.
	if skipped != 2 {
		t.Errorf("skipped = %d, want 2 (the unparsable block and the leaf)", skipped)
	}

	// A clean bundle skips nothing.
	var clean bytes.Buffer
	_ = pem.Encode(&clean, &pem.Block{Type: "CERTIFICATE", Bytes: c.Intermediates()[0].Raw})
	if _, skipped, err := ReadIntermediates(clean.Bytes()); err != nil || skipped != 0 {
		t.Errorf("clean bundle: skipped %d, err %v", skipped, err)
	}
}

func TestReadIntermediatesCCADB(t *testing.T) {
	c := mustLoad(t)
	inter := c.Intermediates()[0]
	pemText := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: inter.Raw}))
	csvData := `"CA Owner","Certificate Name","SHA-256 Fingerprint","PEM Info",` + "\n" +
		`"ISRG","x","` + Fingerprint(inter) + `","'` + pemText + `'",` + "\n" +
		`"ISRG","short row"` + "\n"
	got, skipped, err := ReadIntermediates([]byte(csvData))
	if err != nil || len(got) != 1 || !got[0].Equal(inter) {
		t.Fatalf("ReadIntermediates(CCADB) = %v, %v", got, err)
	}
	if skipped != 1 {
		t.Errorf("skipped = %d, want 1 (the short row)", skipped)
	}

	// The other report's column name.
	csvData = `"SHA-256 Fingerprint","X.509 Certificate (PEM)"` + "\n" + `"x","` + pemText + `"` + "\n"
	if got, _, err := ReadIntermediates([]byte(csvData)); err != nil || len(got) != 1 {
		t.Fatalf("ReadIntermediates(AllCertificatePEMs) = %v, %v", got, err)
	}

	for name, data := range map[string]string{
		"no PEM column": `"a","b"` + "\n" + `"1","2"` + "\n",
		"empty":         "",
		"no certs":      `"PEM Info"` + "\n" + `"nothing here"` + "\n",
	} {
		if _, _, err := ReadIntermediates([]byte(data)); err == nil {
			t.Errorf("%s: no error", name)
		} else if name == "no certs" && !errors.Is(err, ErrNoCertificates) {
			t.Errorf("%s: %v, want ErrNoCertificates", name, err)
		}
	}
}
