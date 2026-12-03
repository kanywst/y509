// Package truststore holds dated snapshots of the trust stores that TLS clients
// ship, so a chain can be judged against the store a given client had, not
// only against the machine y509 runs on.
//
// The data is bundled: a manifest naming each snapshot, where it came from and
// which roots it trusts, plus one deduplicated pool of DER certificates the
// manifest refers to by SHA-256. Nothing is fetched at run time. `make
// trust-stores` regenerates both from the sources listed in the manifest; see
// scripts/gen_trust_stores.go.
package truststore

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"crypto/x509"
	_ "embed" // the bundled store data
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"
)

// FormatVersion is the manifest format this package reads. A manifest with any
// other value is refused rather than half-read.
const FormatVersion = 1

// maxPoolSize caps the decompressed certificate pool. The bundled pool is a
// few hundred kilobytes; the cap only exists so a damaged or hostile pool
// cannot make the decompressor allocate without bound.
const maxPoolSize = 16 << 20

//go:embed data/stores.json
var bundledManifest []byte

//go:embed data/certs.der.gz
var bundledPool []byte

// Snapshot is one trust store as a particular client release shipped it.
type Snapshot struct {
	// ID names the snapshot on the command line: "curl-2026-12-03",
	// "debian-12", "openjdk-21.0.13", "chrome-45".
	ID string `json:"id"`
	// Family groups snapshots of the same store: "curl", "certifi", "debian",
	// "openjdk", "chrome". --store accepts a family to mean all of its
	// snapshots.
	Family string `json:"family"`
	// Name is the store's name for a person.
	Name string `json:"name"`
	// Version is the release the snapshot was taken from, in the store's own
	// numbering.
	Version string `json:"version"`
	// Date is when that release was published, YYYY-MM-DD.
	Date string `json:"date"`
	// Source is the URL the snapshot was built from.
	Source string `json:"source"`
	// SourceSHA256 is the SHA-256 of what was fetched from Source, so a rebuild
	// can tell whether upstream changed under the same name.
	SourceSHA256 string `json:"sourceSha256"`
	// License is the licence of the source data.
	License string `json:"license"`
	// Roots are the SHA-256 fingerprints of the certificates the store trusts
	// as anchors for TLS server authentication.
	Roots []string `json:"roots"`
	// NotServerAuth are certificates the store carries but does not trust for
	// TLS server authentication (an e-mail-only root in NSS, for instance).
	// Only sources that record trust bits can fill it.
	NotServerAuth []string `json:"notServerAuth,omitempty"`
	// DistrustAfter maps a root's fingerprint to the time after which the
	// store stops trusting leaves under it (Chrome's sct_not_after
	// constraint). RFC 3339.
	DistrustAfter map[string]string `json:"distrustAfter,omitempty"`
	// Note says anything about how the snapshot was derived that the fields
	// above do not.
	Note string `json:"note,omitempty"`
}

// Bundled is a certificate bundled for path building rather than as part of a
// store: an intermediate, a cross-sign, or a root no bundled store has yet.
type Bundled struct {
	SHA256 string `json:"sha256"`
	Source string `json:"source"`
	Note   string `json:"note,omitempty"`
}

// Manifest is the bundled stores.json.
type Manifest struct {
	Format    int        `json:"format"`
	Snapshots []Snapshot `json:"snapshots"`
	// Intermediates are CA certificates bundled so a path can be completed
	// when the server did not send them, the way a browser's preloaded or
	// AIA-fetched intermediates would.
	Intermediates []Bundled `json:"intermediates"`
	// ExtraRoots are self-signed roots that no bundled snapshot trusts. They
	// are never trust anchors; they let the analysis say "this chain ends at
	// ISRG Root YR, which this store does not have" instead of "unknown
	// authority".
	ExtraRoots []Bundled `json:"extraRoots"`
	// PoolSHA256 is the SHA-256 of the uncompressed certificate pool.
	PoolSHA256 string `json:"poolSha256"`
}

// Catalog is the manifest with every fingerprint resolved to a certificate.
type Catalog struct {
	manifest Manifest
	certs    map[string]*x509.Certificate
}

// Load parses the bundled data.
func Load() (*Catalog, error) {
	return Parse(bundledManifest, bundledPool)
}

// Parse reads a manifest and a gzip-compressed pool of concatenated DER
// certificates. It fails closed: a fingerprint the pool cannot resolve, a
// pool certificate whose hash does not match, or a pool hash that differs
// from the manifest is an error, not a store with a root missing. So is a
// manifest with no snapshots, which would leave nothing to check a chain
// against.
func Parse(manifestJSON, poolGzip []byte) (*Catalog, error) {
	var m Manifest
	dec := json.NewDecoder(bytes.NewReader(manifestJSON))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("trust store manifest: %w", err)
	}
	if m.Format != FormatVersion {
		return nil, fmt.Errorf("trust store manifest: format %d, want %d", m.Format, FormatVersion)
	}
	if len(m.Snapshots) == 0 {
		return nil, errors.New("trust store manifest: no snapshots")
	}

	der, err := gunzip(poolGzip)
	if err != nil {
		return nil, fmt.Errorf("trust store pool: %w", err)
	}
	sum := sha256.Sum256(der)
	if got := hex.EncodeToString(sum[:]); got != m.PoolSHA256 {
		return nil, fmt.Errorf("trust store pool: sha256 %s, manifest says %s", got, m.PoolSHA256)
	}
	parsed, err := x509.ParseCertificates(der)
	if err != nil {
		return nil, fmt.Errorf("trust store pool: %w", err)
	}

	c := &Catalog{manifest: m, certs: make(map[string]*x509.Certificate, len(parsed))}
	for _, cert := range parsed {
		c.certs[Fingerprint(cert)] = cert
	}

	seen := make(map[string]bool, len(m.Snapshots))
	for _, s := range m.Snapshots {
		if s.ID == "" || seen[s.ID] {
			return nil, fmt.Errorf("trust store manifest: empty or duplicate snapshot id %q", s.ID)
		}
		seen[s.ID] = true
		if len(s.Roots) == 0 {
			return nil, fmt.Errorf("trust store %s: no roots", s.ID)
		}
		for _, list := range [][]string{s.Roots, s.NotServerAuth} {
			if err := c.resolveAll(s.ID, list); err != nil {
				return nil, err
			}
		}
		for fp, when := range s.DistrustAfter {
			if !slices.Contains(s.Roots, fp) {
				return nil, fmt.Errorf("trust store %s: distrustAfter names %s, which is not one of its roots", s.ID, fp)
			}
			if _, err := time.Parse(time.RFC3339, when); err != nil {
				return nil, fmt.Errorf("trust store %s: distrustAfter %s: %w", s.ID, fp, err)
			}
		}
	}
	for _, b := range slices.Concat(m.Intermediates, m.ExtraRoots) {
		if err := c.resolveAll("bundled", []string{b.SHA256}); err != nil {
			return nil, err
		}
	}
	return c, nil
}

func (c *Catalog) resolveAll(owner string, fps []string) error {
	for _, fp := range fps {
		if _, ok := c.certs[fp]; !ok {
			return fmt.Errorf("trust store %s: certificate %s is not in the pool", owner, fp)
		}
	}
	return nil
}

// gunzip decompresses at most maxPoolSize bytes, and refuses anything larger.
func gunzip(data []byte) ([]byte, error) {
	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	defer func() { _ = zr.Close() }()
	out, err := io.ReadAll(io.LimitReader(zr, maxPoolSize+1))
	if err != nil {
		return nil, err
	}
	if len(out) > maxPoolSize {
		return nil, fmt.Errorf("decompressed pool exceeds %d bytes", maxPoolSize)
	}
	return out, nil
}

// Fingerprint is the lowercase hex SHA-256 of a certificate's DER, the key the
// manifest uses.
func Fingerprint(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(sum[:])
}

// Snapshots lists every bundled snapshot, in manifest order.
func (c *Catalog) Snapshots() []Snapshot {
	return slices.Clone(c.manifest.Snapshots)
}

// Manifest returns the parsed manifest.
func (c *Catalog) Manifest() Manifest {
	return c.manifest
}

// Select resolves --store arguments. Each name is a snapshot ID or a family,
// which means every snapshot of it. No names means every snapshot. An unknown
// name is an error that lists what exists.
func (c *Catalog) Select(names []string) ([]Snapshot, error) {
	if len(names) == 0 {
		return c.Snapshots(), nil
	}
	var out []Snapshot
	picked := map[string]bool{}
	for _, name := range names {
		name = strings.TrimSpace(name)
		matched := false
		for _, s := range c.manifest.Snapshots {
			if s.ID != name && s.Family != name {
				continue
			}
			matched = true
			if !picked[s.ID] {
				picked[s.ID] = true
				out = append(out, s)
			}
		}
		if !matched {
			return nil, fmt.Errorf("unknown trust store %q (known: %s)", name, strings.Join(c.names(), ", "))
		}
	}
	return out, nil
}

// names lists the families and IDs, for an error message.
func (c *Catalog) names() []string {
	var out []string
	for _, s := range c.manifest.Snapshots {
		if !slices.Contains(out, s.Family) {
			out = append(out, s.Family)
		}
	}
	for _, s := range c.manifest.Snapshots {
		out = append(out, s.ID)
	}
	return out
}

// Certificate returns the pool certificate with the given fingerprint.
func (c *Catalog) Certificate(fp string) (*x509.Certificate, bool) {
	cert, ok := c.certs[fp]
	return cert, ok
}

func (c *Catalog) lookup(fps []string) []*x509.Certificate {
	out := make([]*x509.Certificate, 0, len(fps))
	for _, fp := range fps {
		// Parse checked every fingerprint resolves.
		out = append(out, c.certs[fp])
	}
	return out
}

// Roots returns the snapshot's trust anchors for TLS server authentication.
func (c *Catalog) Roots(s Snapshot) []*x509.Certificate {
	return c.lookup(s.Roots)
}

// NotServerAuth returns the certificates the snapshot carries without trusting
// them for TLS server authentication.
func (c *Catalog) NotServerAuth(s Snapshot) []*x509.Certificate {
	return c.lookup(s.NotServerAuth)
}

// DistrustAfter returns the snapshot's per-root cut-off times, keyed by
// fingerprint.
func (c *Catalog) DistrustAfter(s Snapshot) map[string]time.Time {
	out := make(map[string]time.Time, len(s.DistrustAfter))
	for fp, when := range s.DistrustAfter {
		// Parse checked every value parses.
		t, _ := time.Parse(time.RFC3339, when)
		out[fp] = t
	}
	return out
}

// Intermediates returns the bundled intermediates and cross-signs.
func (c *Catalog) Intermediates() []*x509.Certificate {
	fps := make([]string, 0, len(c.manifest.Intermediates))
	for _, b := range c.manifest.Intermediates {
		fps = append(fps, b.SHA256)
	}
	return c.lookup(fps)
}

// KnownRoots returns every root the catalog knows: each snapshot's anchors and
// the extra roots no snapshot trusts. It is for explaining a failure ("this
// chain ends at a root the store lacks"), never for trusting anything.
func (c *Catalog) KnownRoots() []*x509.Certificate {
	seen := map[string]bool{}
	var out []*x509.Certificate
	add := func(fp string) {
		if !seen[fp] {
			seen[fp] = true
			out = append(out, c.certs[fp])
		}
	}
	for _, s := range c.manifest.Snapshots {
		for _, fp := range s.Roots {
			add(fp)
		}
	}
	for _, b := range c.manifest.ExtraRoots {
		add(b.SHA256)
	}
	return out
}

// ErrNoCertificates is returned by ReadIntermediates for input that holds no
// certificate.
var ErrNoCertificates = errors.New("no certificates found")
