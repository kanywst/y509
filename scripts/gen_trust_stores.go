//go:build ignore

// Package main regenerates the bundled trust store snapshots in
// internal/truststore/data from their upstream sources.
//
// Every source is pinned: a dated curl bundle, a certifi release on PyPI, a
// Debian source package version, an OpenJDK GA tag, a Chromium commit. Run it
// again and the output is byte-identical unless a pinned source changed under
// its name, which the recorded SHA-256 makes visible. To add a snapshot, add
// it to the lists below and run `make trust-stores`.
//
// It needs the network. The hosts it contacts: curl.se, pypi.org,
// files.pythonhosted.org, sources.debian.org, api.github.com,
// raw.githubusercontent.com, letsencrypt.org, ccadb.my.salesforce-sites.com
// and www.mozilla.org.
package main

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"crypto/x509"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/dyokto/y509/internal/truststore"
)

// Pinned sources. Each list spans releases from before and after the changes
// a chain is most likely to trip over: ISRG Root X2 entering the Mozilla
// store, and the 2026 root removals.
var (
	curlDates       = []string{"2021-10-26", "2023-01-10", "2025-12-02", "2026-12-03"}
	certifiVersions = []string{"2021.10.8", "2025.1.31", "2026.11.20"}
	debianReleases  = []struct{ id, release, version string }{
		{"debian-12", "Debian 12 (bookworm)", "20230311+deb12u1"},
		{"debian-13", "Debian 13 (trixie)", "20250419+deb13u1"},
	}
	// JDK 17 keeps cacerts under make/; later releases moved them to src/.
	openjdkTags = []struct{ repo, tag, version, dir string }{
		{"jdk17u", "jdk-17.0.21-ga", "17.0.21", "make/data/cacerts"},
		{"jdk21u", "jdk-21.0.13-ga", "21.0.13", "src/java.base/share/data/cacerts"},
	}
	// chromeCommit is the chromium/chromium commit the Chrome Root Store is
	// read at. It is the last commit that touched root_store.textproto before
	// this file was last regenerated.
	chromeCommit = "772326f1d2236239f1151db50138c5dbd1fc67f0"

	// letsEncryptCerts are the ISRG roots, cross-signs and Let's Encrypt
	// intermediates, from https://letsencrypt.org/certificates/. They are
	// bundled whether or not a store trusts them, so a path through a
	// cross-sign the server did not send can still be found and named.
	letsEncryptCerts = []string{
		"isrgrootx1", "isrg-root-x2",
		"gen-y/root-ye", "gen-y/root-yr",
		"gen-y/root-ye-by-x2", "gen-y/root-yr-by-x1", "gen-y/root-x2-by-x1",
		"gen-y/int-ye1", "gen-y/int-ye2", "gen-y/int-ye3",
		"gen-y/int-yr1", "gen-y/int-yr2", "gen-y/int-yr3",
		"2024/r10", "2024/r11", "2024/r12", "2024/r13", "2024/r14",
		"2024/e5", "2024/e6", "2024/e7", "2024/e8", "2024/e9",
		"2024/e5-cross", "2024/e6-cross", "2024/e7-cross", "2024/e8-cross", "2024/e9-cross",
	}
)

const (
	mplURL          = "https://www.mozilla.org/media/MPL/2.0/index.txt"
	ccadbPEMsByYear = "https://ccadb.my.salesforce-sites.com/ccadb/AllCertificatePEMsCSVFormat?NotBeforeYear="
	chromeStorePath = "net/data/ssl/chrome_root_store/"
)

type generator struct {
	cacheDir string
	// pool is every certificate the manifest refers to, by fingerprint.
	pool map[string]*x509.Certificate
	// wanted are fingerprints a store lists without supplying the DER (OpenJDK),
	// with the notBefore year CCADB files them under.
	wanted map[string]int
}

func main() {
	out := flag.String("out", "internal/truststore/data", "output directory")
	cache := flag.String("cache", "", "directory to cache downloads in (optional)")
	flag.Parse()

	g := &generator{cacheDir: *cache, pool: map[string]*x509.Certificate{}, wanted: map[string]int{}}
	m := truststore.Manifest{Format: truststore.FormatVersion}

	for _, d := range curlDates {
		m.Snapshots = append(m.Snapshots, g.curl(d))
	}
	for _, v := range certifiVersions {
		m.Snapshots = append(m.Snapshots, g.certifi(v))
	}
	for _, d := range debianReleases {
		m.Snapshots = append(m.Snapshots, g.debian(d.id, d.release, d.version))
	}
	for _, t := range openjdkTags {
		m.Snapshots = append(m.Snapshots, g.openjdk(t.repo, t.tag, t.version, t.dir))
	}
	m.Snapshots = append(m.Snapshots, g.chrome())

	m.Intermediates, m.ExtraRoots = g.letsEncrypt(m.Snapshots)
	g.resolveWanted()

	poolDER := g.poolDER()
	sum := sha256.Sum256(poolDER)
	m.PoolSHA256 = hex.EncodeToString(sum[:])

	must(os.MkdirAll(filepath.Join(*out, "LICENSES"), 0o755))
	must(writeJSON(filepath.Join(*out, "stores.json"), m))
	must(os.WriteFile(filepath.Join(*out, "certs.der.gz"), gzipDeterministic(poolDER), 0o644))
	must(os.WriteFile(filepath.Join(*out, "PROVENANCE.md"), provenance(m, len(g.pool)), 0o644))
	mpl, _ := g.fetch(mplURL)
	must(os.WriteFile(filepath.Join(*out, "LICENSES", "MPL-2.0.txt"), mpl, 0o644))
	chromium, _ := g.fetch("https://raw.githubusercontent.com/chromium/chromium/" + chromeCommit + "/LICENSE")
	must(os.WriteFile(filepath.Join(*out, "LICENSES", "Chromium-BSD-3-Clause.txt"), chromium, 0o644))

	log.Printf("wrote %d snapshots, %d certificates", len(m.Snapshots), len(g.pool))
}

func (g *generator) curl(date string) truststore.Snapshot {
	src := "https://curl.se/ca/cacert-" + date + ".pem"
	data, sum := g.fetch(src)
	roots, skipped := g.addPEM(data)
	return truststore.Snapshot{
		ID: "curl-" + date, Family: "curl", Name: "curl CA bundle (Mozilla)", Version: date, Date: date,
		Source: src, SourceSHA256: sum, License: "MPL-2.0", Roots: roots,
		Note: "mk-ca-bundle extract of Mozilla's certdata.txt, roots trusted for server authentication only." + skipNote(skipped),
	}
}

func (g *generator) certifi(version string) truststore.Snapshot {
	var meta struct {
		URLs []struct {
			PackageType string            `json:"packagetype"`
			URL         string            `json:"url"`
			Digests     map[string]string `json:"digests"`
			UploadTime  string            `json:"upload_time"`
		} `json:"urls"`
	}
	raw, _ := g.fetch("https://pypi.org/pypi/certifi/" + version + "/json")
	must(json.Unmarshal(raw, &meta))
	for _, u := range meta.URLs {
		if u.PackageType != "bdist_wheel" {
			continue
		}
		wheel, sum := g.fetch(u.URL)
		if sum != u.Digests["sha256"] {
			log.Fatalf("certifi %s: wheel sha256 %s, PyPI says %s", version, sum, u.Digests["sha256"])
		}
		zr, err := zip.NewReader(bytes.NewReader(wheel), int64(len(wheel)))
		must(err)
		f, err := zr.Open("certifi/cacert.pem")
		must(err)
		pemData, err := io.ReadAll(f)
		must(err)
		roots, skipped := g.addPEM(pemData)
		return truststore.Snapshot{
			ID: "certifi-" + version, Family: "certifi", Name: "Python certifi", Version: version,
			Date: u.UploadTime[:10], Source: u.URL, SourceSHA256: sum, License: "MPL-2.0",
			Roots: roots,
			Note:  "certifi/cacert.pem from the wheel; Mozilla roots trusted for server authentication." + skipNote(skipped),
		}
	}
	log.Fatalf("certifi %s: no wheel on PyPI", version)
	return truststore.Snapshot{}
}

// debian follows mozilla/certdata2pem.py in the Debian source package: a
// certificate is installed when its NSS trust object has
// CKA_TRUST_SERVER_AUTH CKT_NSS_TRUSTED_DELEGATOR and its label is not in
// blacklist.txt. Debian ignores CKA_NSS_SERVER_DISTRUST_AFTER, so no
// distrust date is recorded.
func (g *generator) debian(id, release, version string) truststore.Snapshot {
	pkg := "https://sources.debian.org/data/main/c/ca-certificates/" + url.PathEscape(version) + "/"
	base := pkg + "mozilla/"
	certdata, sum := g.fetch(base + "certdata.txt")
	blacklistRaw, _ := g.fetch(base + "blacklist.txt")
	changelog, _ := g.fetch(pkg + "debian/changelog")
	date := debianDate(changelog)

	blacklist := map[string]bool{}
	for _, line := range strings.Split(string(blacklistRaw), "\n") {
		line = strings.TrimSpace(strings.SplitN(line, "#", 2)[0])
		if line != "" {
			blacklist[line] = true
		}
	}

	objects := parseCertdata(certdata)
	serverAuth := map[string]bool{}
	for _, o := range objects {
		if o.attrs["CKA_CLASS"] == "CKO_NSS_TRUST" && !blacklist[o.attrs["CKA_LABEL"]] &&
			o.attrs["CKA_TRUST_SERVER_AUTH"] == "CKT_NSS_TRUSTED_DELEGATOR" {
			serverAuth[o.attrs["CKA_LABEL"]] = true
		}
	}
	var roots, other []string
	for _, o := range objects {
		if o.attrs["CKA_CLASS"] != "CKO_CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(o.value)
		if err != nil {
			log.Printf("%s: skipping %s: %v", id, o.attrs["CKA_LABEL"], err)
			continue
		}
		fp := g.add(cert)
		if serverAuth[o.attrs["CKA_LABEL"]] {
			roots = append(roots, fp)
		} else {
			other = append(other, fp)
		}
	}
	sort.Strings(roots)
	sort.Strings(other)
	return truststore.Snapshot{
		ID: id, Family: "debian", Name: release + " ca-certificates", Version: version, Date: date,
		Source: base + "certdata.txt", SourceSHA256: sum,
		License:       "MPL-2.0 (certdata.txt from NSS)",
		Roots:         roots,
		NotServerAuth: other,
		Note:          "Rebuilt from the source package's certdata.txt and blacklist.txt with the selection rule of its certdata2pem.py.",
	}
}

type nssObject struct {
	attrs map[string]string
	value []byte
}

// parseCertdata reads NSS certdata.txt: objects separated by blank lines,
// "NAME TYPE VALUE" attributes, MULTILINE_OCTAL values as \ooo escapes up to
// END.
func parseCertdata(data []byte) []nssObject {
	var out []nssObject
	cur := nssObject{attrs: map[string]string{}}
	inData, inMulti := false, false
	var field string
	var buf []byte
	octal := regexp.MustCompile(`\\([0-3][0-7][0-7])`)
	flush := func() {
		if len(cur.attrs) > 0 {
			out = append(out, cur)
		}
		cur = nssObject{attrs: map[string]string{}}
	}
	for _, line := range strings.Split(string(data), "\n") {
		if !inData {
			inData = strings.HasPrefix(line, "BEGINDATA")
			continue
		}
		if strings.HasPrefix(line, "#") {
			continue
		}
		if inMulti {
			if strings.HasPrefix(line, "END") {
				if field == "CKA_VALUE" {
					cur.value = buf
				}
				inMulti = false
				continue
			}
			for _, m := range octal.FindAllStringSubmatch(line, -1) {
				n, _ := strconv.ParseUint(m[1], 8, 8)
				buf = append(buf, byte(n))
			}
			continue
		}
		if strings.TrimSpace(line) == "" {
			flush()
			continue
		}
		parts := strings.SplitN(strings.TrimSpace(line), " ", 3)
		if len(parts) < 2 {
			continue
		}
		field = parts[0]
		if parts[1] == "MULTILINE_OCTAL" {
			inMulti, buf = true, nil
			continue
		}
		val := ""
		if len(parts) == 3 {
			val = parts[2]
		}
		// A UTF8 value keeps its quotes and escapes, as certdata2pem.py keeps
		// them: blacklist.txt names labels in that form.
		cur.attrs[field] = val
	}
	flush()
	return out
}

// openjdk records only fingerprints. The cacerts files sit in a GPLv2 +
// Classpath Exception tree and carry no licence header of their own, so they
// are not copied; each certificate's DER comes from another bundled source or
// from CCADB.
func (g *generator) openjdk(repo, tag, version, dir string) truststore.Snapshot {
	date := g.githubCommitDate("openjdk/"+repo, tag)
	var listing []struct {
		Name        string `json:"name"`
		DownloadURL string `json:"download_url"`
	}
	raw, _ := g.fetch("https://api.github.com/repos/openjdk/" + repo + "/contents/" + dir + "?ref=" + tag)
	must(json.Unmarshal(raw, &listing))
	h := sha256.New()
	var roots []string
	for _, f := range listing {
		if f.Name == "README" {
			continue
		}
		data, sum := g.fetch(f.DownloadURL)
		fmt.Fprintf(h, "%s  %s\n", sum, f.Name)
		block, _ := pem.Decode(data[bytes.Index(data, []byte("-----BEGIN")):])
		cert, err := x509.ParseCertificate(block.Bytes)
		must(err)
		fp := truststore.Fingerprint(cert)
		if _, ok := g.pool[fp]; !ok {
			g.wanted[fp] = cert.NotBefore.UTC().Year()
		}
		roots = append(roots, fp)
	}
	sort.Strings(roots)
	return truststore.Snapshot{
		ID: "openjdk-" + version, Family: "openjdk", Name: "OpenJDK " + version + " cacerts", Version: version, Date: date,
		Source:       "https://github.com/openjdk/" + repo + "/tree/" + tag + "/" + dir,
		SourceSHA256: hex.EncodeToString(h.Sum(nil)),
		License:      "GPL-2.0-only WITH Classpath-exception-2.0 (not redistributed: fingerprints only)",
		Roots:        roots,
		Note: "Fingerprints only; the DER comes from another bundled source or CCADB. sourceSha256 is over " +
			"`sha256  name` lines of the directory's files. Java trusts every cacerts entry for every purpose.",
	}
}

// chrome reads the Chrome Root Store at a pinned commit. Trust anchors, plus
// the additional certificates marked tls_trust_anchor, are roots. Constraints
// are evaluated for the newest Chrome: a constraint with
// max_version_exclusive no longer applies, min_version always does, and an
// anchor whose remaining constraints all carry sct_not_after_sec is trusted
// only for leaves before the latest of those times.
func (g *generator) chrome() truststore.Snapshot {
	base := "https://raw.githubusercontent.com/chromium/chromium/" + chromeCommit + "/" + chromeStorePath
	textproto, sum := g.fetch(base + "root_store.textproto")
	certs, _ := g.fetch(base + "root_store.certs")
	additional, _ := g.fetch(base + "additional.certs")
	byFP := map[string]*x509.Certificate{}
	for _, data := range [][]byte{certs, additional} {
		for _, c := range parsePEM(data) {
			byFP[truststore.Fingerprint(c)] = c
		}
	}

	major := regexp.MustCompile(`(?m)^version_major:\s*(\d+)`).FindSubmatch(textproto)
	if major == nil {
		log.Fatal("chrome: no version_major")
	}
	version := string(major[1])

	var roots []string
	distrust := map[string]string{}
	for _, e := range parseChromeEntries(string(textproto)) {
		if e.kind == "additional_certs" && !e.tlsAnchor {
			continue
		}
		cert, ok := byFP[e.sha256]
		if !ok {
			log.Fatalf("chrome: %s has no certificate in the .certs files", e.sha256)
		}
		trusted, after := e.latestChrome()
		if !trusted {
			continue
		}
		fp := g.add(cert)
		roots = append(roots, fp)
		if !after.IsZero() {
			distrust[fp] = after.UTC().Format(time.RFC3339)
		}
	}
	sort.Strings(roots)
	return truststore.Snapshot{
		ID: "chrome-" + version, Family: "chrome", Name: "Chrome Root Store", Version: version,
		Date:   g.githubCommitDate("chromium/chromium", chromeCommit),
		Source: base + "root_store.textproto", SourceSHA256: sum, License: "BSD-3-Clause (Chromium)",
		Roots: roots, DistrustAfter: distrust,
		Note: "Constraints evaluated for the newest Chrome. sct_not_after is approximated by the leaf's notBefore.",
	}
}

type chromeEntry struct {
	kind        string
	sha256      string
	tlsAnchor   bool
	constraints []map[string]string
}

// latestChrome says whether the newest Chrome trusts the anchor, and the
// cut-off for leaves under it, zero for none.
func (e chromeEntry) latestChrome() (bool, time.Time) {
	if len(e.constraints) == 0 {
		return true, time.Time{}
	}
	var latest time.Time
	trusted := false
	for _, c := range e.constraints {
		if _, ok := c["max_version_exclusive"]; ok {
			continue
		}
		for k := range c {
			if k != "min_version" && k != "sct_not_after_sec" {
				log.Fatalf("chrome: %s: constraint %s is not modelled", e.sha256, k)
			}
		}
		trusted = true
		s, ok := c["sct_not_after_sec"]
		if !ok {
			return true, time.Time{}
		}
		n, err := strconv.ParseInt(s, 10, 64)
		must(err)
		if t := time.Unix(n, 0); t.After(latest) {
			latest = t
		}
	}
	return trusted, latest
}

// parseChromeEntries reads just enough of the text proto: top-level
// trust_anchors and additional_certs blocks, their sha256_hex,
// tls_trust_anchor, and the scalar fields of each constraints block.
func parseChromeEntries(text string) []chromeEntry {
	var out []chromeEntry
	var cur *chromeEntry
	var constraint map[string]string
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		if i := strings.Index(line, "#"); i >= 0 && !strings.Contains(line[:i], `"`) {
			line = strings.TrimSpace(line[:i])
		}
		switch {
		case line == "trust_anchors {" || line == "additional_certs {":
			out = append(out, chromeEntry{kind: strings.TrimSuffix(line, " {")})
			cur = &out[len(out)-1]
		case cur == nil || line == "":
		case strings.HasPrefix(line, "constraints"):
			constraint = map[string]string{}
		case line == "}" && constraint != nil:
			cur.constraints = append(cur.constraints, constraint)
			constraint = nil
		case line == "}":
			cur = nil
		default:
			k, v, ok := strings.Cut(line, ":")
			if !ok {
				continue
			}
			k, v = strings.TrimSpace(k), strings.Trim(strings.TrimSpace(v), `"`)
			switch {
			case constraint != nil:
				constraint[k] = v
			case k == "sha256_hex":
				cur.sha256 = strings.ToLower(v)
			case k == "tls_trust_anchor":
				cur.tlsAnchor = v == "true"
			}
		}
	}
	return out
}

// letsEncrypt bundles the ISRG and Let's Encrypt certificates. Non-self-signed
// ones are intermediates; self-signed ones no snapshot trusts are extra roots.
func (g *generator) letsEncrypt(snaps []truststore.Snapshot) (inter, extra []truststore.Bundled) {
	inStore := map[string]bool{}
	for _, s := range snaps {
		for _, fp := range s.Roots {
			inStore[fp] = true
		}
	}
	for _, name := range letsEncryptCerts {
		src := "https://letsencrypt.org/certs/" + name + ".pem"
		data, _ := g.fetch(src)
		certs := parsePEM(data)
		if len(certs) != 1 {
			log.Fatalf("%s: %d certificates", src, len(certs))
		}
		c := certs[0]
		fp := g.add(c)
		b := truststore.Bundled{SHA256: fp, Source: src, Note: describe(c)}
		selfSigned := bytes.Equal(c.RawIssuer, c.RawSubject) && c.CheckSignatureFrom(c) == nil
		switch {
		case !selfSigned:
			inter = append(inter, b)
		case !inStore[fp]:
			extra = append(extra, b)
		}
	}
	return inter, extra
}

func describe(c *x509.Certificate) string {
	if c.Subject.CommonName == c.Issuer.CommonName {
		return c.Subject.CommonName
	}
	return c.Subject.CommonName + " issued by " + c.Issuer.CommonName
}

// resolveWanted fetches the DER for fingerprints no other source supplied, from
// CCADB's per-year PEM reports.
func (g *generator) resolveWanted() {
	years := map[int]bool{}
	for fp, y := range g.wanted {
		if _, ok := g.pool[fp]; !ok {
			years[y] = true
		}
	}
	for y := range years {
		data, _ := g.fetch(ccadbPEMsByYear + strconv.Itoa(y))
		r := csv.NewReader(bytes.NewReader(data))
		r.FieldsPerRecord = -1
		for {
			row, err := r.Read()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil || len(row) < 2 {
				continue
			}
			fp := strings.ToLower(row[0])
			if _, need := g.wanted[fp]; !need {
				continue
			}
			for _, c := range parsePEM([]byte(strings.Trim(row[1], "'"))) {
				if truststore.Fingerprint(c) == fp {
					g.add(c)
				}
			}
		}
	}
	for fp := range g.wanted {
		if _, ok := g.pool[fp]; !ok {
			log.Fatalf("certificate %s: not in any bundled source or CCADB", fp)
		}
	}
}

// debianDate is the date of the newest entry in a debian/changelog, from its
// " -- Maintainer <address>  Day, DD Mon YYYY HH:MM:SS +ZZZZ" trailer line.
func debianDate(changelog []byte) string {
	for _, line := range strings.Split(string(changelog), "\n") {
		if !strings.HasPrefix(line, " -- ") {
			continue
		}
		_, stamp, ok := strings.Cut(line, ">  ")
		if !ok {
			break
		}
		t, err := time.Parse(time.RFC1123Z, strings.TrimSpace(stamp))
		must(err)
		return t.UTC().Format("2006-01-02")
	}
	log.Fatal("debian/changelog: no trailer line")
	return ""
}

// githubCommitDate is the committer date of a commit or tag, YYYY-MM-DD.
func (g *generator) githubCommitDate(repo, ref string) string {
	var c struct {
		Commit struct {
			Committer struct {
				Date time.Time `json:"date"`
			} `json:"committer"`
		} `json:"commit"`
	}
	raw, _ := g.fetch("https://api.github.com/repos/" + repo + "/commits/" + ref)
	must(json.Unmarshal(raw, &c))
	return c.Commit.Committer.Date.UTC().Format("2006-01-02")
}

func (g *generator) add(c *x509.Certificate) string {
	fp := truststore.Fingerprint(c)
	g.pool[fp] = c
	return fp
}

// addPEM adds every certificate in a PEM bundle and returns their
// fingerprints, and how many blocks crypto/x509 could not parse.
func (g *generator) addPEM(data []byte) ([]string, int) {
	var fps []string
	certs, skipped := parsePEMCounting(data)
	for _, c := range certs {
		fps = append(fps, g.add(c))
	}
	sort.Strings(fps)
	return slices.Compact(fps), skipped
}

// skipNote records certificates left out because Go cannot parse them (a
// negative serial number, in the older Mozilla bundles). Go could not use them
// as anchors either, so leaving them out changes no result.
func skipNote(n int) string {
	if n == 0 {
		return ""
	}
	return fmt.Sprintf(" %d certificate(s) omitted: crypto/x509 does not parse them, so they could not anchor a path here anyway.", n)
}

func parsePEM(data []byte) []*x509.Certificate {
	certs, _ := parsePEMCounting(data)
	return certs
}

func parsePEMCounting(data []byte) ([]*x509.Certificate, int) {
	var out []*x509.Certificate
	skipped := 0
	for {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			return out, skipped
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			log.Printf("skipping a certificate that does not parse: %v", err)
			skipped++
			continue
		}
		out = append(out, c)
	}
}

// poolDER concatenates the pool in fingerprint order, so the output does not
// depend on the order sources were read in.
func (g *generator) poolDER() []byte {
	fps := make([]string, 0, len(g.pool))
	for fp := range g.pool {
		fps = append(fps, fp)
	}
	sort.Strings(fps)
	var buf bytes.Buffer
	for _, fp := range fps {
		buf.Write(g.pool[fp].Raw)
	}
	return buf.Bytes()
}

// gzipDeterministic leaves the header's name and time empty, so the same input
// gives the same bytes.
func gzipDeterministic(data []byte) []byte {
	var buf bytes.Buffer
	zw, err := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	must(err)
	_, err = zw.Write(data)
	must(err)
	must(zw.Close())
	return buf.Bytes()
}

func provenance(m truststore.Manifest, poolSize int) []byte {
	var b strings.Builder
	b.WriteString("# Trust store provenance\n\n")
	b.WriteString("Generated by `make trust-stores` (`scripts/gen_trust_stores.go`). Do not edit by hand.\n\n")
	b.WriteString("| Snapshot | Version | Date | Roots | Licence | Source | SHA-256 of source |\n")
	b.WriteString("| :--- | :--- | :--- | --: | :--- | :--- | :--- |\n")
	for _, s := range m.Snapshots {
		fmt.Fprintf(&b, "| `%s` | %s | %s | %d | %s | <%s> | `%s` |\n",
			s.ID, s.Version, s.Date, len(s.Roots), s.License, s.Source, s.SourceSHA256)
	}
	fmt.Fprintf(&b, "\nBundled intermediates and cross-signs: %d. Roots in no bundled store: %d. "+
		"Certificates in the pool: %d. Pool SHA-256: `%s`.\n\n", len(m.Intermediates), len(m.ExtraRoots), poolSize, m.PoolSHA256)
	b.WriteString("| Bundled certificate | Source |\n| :--- | :--- |\n")
	for _, x := range slices.Concat(m.ExtraRoots, m.Intermediates) {
		fmt.Fprintf(&b, "| %s | <%s> |\n", x.Note, x.Source)
	}
	b.WriteString("\nLicences: `LICENSES/MPL-2.0.txt` covers the curl, certifi and Debian data, " +
		"`LICENSES/Chromium-BSD-3-Clause.txt` the Chrome Root Store. OpenJDK's cacerts files are not " +
		"redistributed: only their fingerprints are recorded, and the DER of a root no other bundled " +
		"source carries is taken from CCADB's public `AllCertificatePEMsCSVFormat` report. The ISRG and " +
		"Let's Encrypt certificates are as published at <https://letsencrypt.org/certificates/>.\n")
	return []byte(b.String())
}

// fetch downloads a URL, from the cache when one is set, and returns the body
// with its SHA-256.
func (g *generator) fetch(src string) ([]byte, string) {
	var cached string
	if g.cacheDir != "" {
		key := sha256.Sum256([]byte(src))
		cached = filepath.Join(g.cacheDir, hex.EncodeToString(key[:]))
		if data, err := os.ReadFile(cached); err == nil {
			return data, sha(data)
		}
	}
	client := &http.Client{Timeout: 2 * time.Minute}
	req, err := http.NewRequest(http.MethodGet, src, nil)
	must(err)
	req.Header.Set("User-Agent", "y509-gen-trust-stores")
	resp, err := client.Do(req)
	must(err)
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		log.Fatalf("%s: %s", src, resp.Status)
	}
	data, err := io.ReadAll(resp.Body)
	must(err)
	if cached != "" {
		must(os.MkdirAll(g.cacheDir, 0o755))
		must(os.WriteFile(cached, data, 0o644))
	}
	return data, sha(data)
}

func sha(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func writeJSON(path string, v any) error {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return err
	}
	return os.WriteFile(path, buf.Bytes(), 0o644)
}

func must(err error) {
	if err != nil {
		log.Fatal(err)
	}
}
