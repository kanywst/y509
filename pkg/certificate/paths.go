package certificate

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// Path building against several trust stores.
//
// The question is "will this chain validate there": for each trust store, does
// a certification path exist from the leaf to one of that store's anchors
// using what the server sent, and if not, why. A path is a sequence of
// certificates each signed by the next, ending at a trust anchor, as RFC 5280
// section 6.1 defines it; finding the candidates is path building, RFC 4158.
//
// The verifier is crypto/x509's. Its path builder tries every candidate issuer
// and returns every path that verifies (RFC 4158 section 2.4's depth-first
// search with backtracking), which is what makes cross-signs visible as a
// second path. It is not the client's own verifier: Go departs from a strict
// reading of RFC 5280 section 6 in edge cases the x509-limbo suite catalogues
// (golang/go#65085), and differs from OpenSSL, NSS, Java's PKIX and the
// platform verifiers in which path it prefers and which failures it
// tolerates. A result here means "a standards path builder with this store's
// anchors", not "this exact client".

// PathVerdict is how a chain fares against one trust store.
type PathVerdict int

const (
	// PathFails means no path reaches one of the store's anchors.
	PathFails PathVerdict = iota
	// PathNeedsIntermediate means a path exists only through a bundled
	// intermediate or cross-sign the server did not send. A client that
	// fetches it (AIA) or preloads it, as browsers do, succeeds; curl, Go,
	// Java and Python fail.
	PathNeedsIntermediate
	// PathValidates means a path exists from what the server sent alone.
	PathValidates
)

// String names the verdict.
func (v PathVerdict) String() string {
	switch v {
	case PathValidates:
		return "validates"
	case PathNeedsIntermediate:
		return "needs intermediate"
	default:
		return "fails"
	}
}

// PathReason classifies why a store fails a chain, or why a pass is fragile.
type PathReason int

const (
	// ReasonRootAbsent means a path exists, but to a root this store does not
	// have: this store version predates the root's inclusion, or dropped it.
	ReasonRootAbsent PathReason = iota
	// ReasonRootNotForServerAuth means the store carries the root but does
	// not trust it for TLS server authentication.
	ReasonRootNotForServerAuth
	// ReasonRootDistrusted means the store trusts the root only for leaves
	// issued before a cut-off, and this leaf is newer.
	ReasonRootDistrusted
	// ReasonMissingIntermediate means the path needs an intermediate or
	// cross-sign the server did not send.
	ReasonMissingIntermediate
	// ReasonUnknownIssuer means no certificate anywhere (sent, bundled, any
	// store) issued a certificate in the chain.
	ReasonUnknownIssuer
	// ReasonExpired means the leaf is outside its validity period.
	ReasonExpired
	// ReasonCAOutsideValidity means the only path runs through a CA certificate, often
	// a cross-sign, that is outside its validity period.
	ReasonCAOutsideValidity
	// ReasonEKU means the extended key usage does not allow serverAuth: a
	// clientAuth-only leaf, or a CA whose EKU excludes it.
	ReasonEKU
	// ReasonNameConstraints means a CA's name constraints exclude the leaf.
	ReasonNameConstraints
	// ReasonHostname means the leaf is not valid for the host dialled.
	ReasonHostname
	// ReasonLifetime means the leaf's validity period exceeds the CA/Browser
	// Forum maximum for the date it was issued.
	ReasonLifetime
	// ReasonServedInvalid means the server sent a CA certificate outside its
	// validity period. A path builder routes around it; a client that only
	// follows the order sent does not.
	ReasonServedInvalid
	// ReasonDistrustDateApprox means a path that passes ends at a root this
	// store trusts only for leaves issued before a cut-off, and the leaf
	// passed because its notBefore is earlier. notBefore is chosen by the
	// issuer; Chrome judges the cut-off by the earliest SCT timestamp, so a
	// backdated leaf passes here and fails there. It makes a pass fragile,
	// it does not fail one.
	ReasonDistrustDateApprox
	// ReasonOther is a verification error none of the above covers.
	ReasonOther
)

// String names the reason, the same words the JSON uses.
func (r PathReason) String() string {
	switch r {
	case ReasonRootAbsent:
		return "root absent"
	case ReasonRootNotForServerAuth:
		return "root not trusted for serverAuth"
	case ReasonRootDistrusted:
		return "root distrusted"
	case ReasonMissingIntermediate:
		return "missing intermediate"
	case ReasonUnknownIssuer:
		return "unknown issuer"
	case ReasonExpired:
		return "expired"
	case ReasonCAOutsideValidity:
		return "CA outside validity"
	case ReasonEKU:
		return "EKU mismatch"
	case ReasonNameConstraints:
		return "name constraints"
	case ReasonHostname:
		return "hostname mismatch"
	case ReasonLifetime:
		return "lifetime exceeds BR limit"
	case ReasonServedInvalid:
		return "served invalid CA"
	case ReasonDistrustDateApprox:
		return "distrust date from notBefore"
	default:
		return "other"
	}
}

// PathFinding is one reason, tied to the certificate it concerns.
type PathFinding struct {
	Reason PathReason
	// Subject is the common name of the certificate concerned.
	Subject string
	// Detail explains the finding in a sentence.
	Detail string
	// FetchURLs are AIA CA Issuers URLs that would supply what is missing.
	FetchURLs []string
	// sha256 identifies the certificate concerned when Subject alone may
	// not: two roots can share a common name. Empty when there is no one
	// certificate, and then Subject is the key.
	sha256 string
}

// CertPath is one certification path, leaf first, anchor last.
type CertPath struct {
	Certs []*x509.Certificate
	// Sent says, per certificate, whether the server sent it.
	Sent []bool
	// UsesBundled reports a certificate between the leaf and the anchor that
	// the server did not send.
	UsesBundled bool
}

// PathStore is one trust store to build paths against.
type PathStore struct {
	ID   string
	Name string
	// Version and Date are the store release, for display.
	Version string
	Date    string
	// Roots are the store's anchors for TLS server authentication.
	Roots []*x509.Certificate
	// NotServerAuth are certificates the store has without trusting them for
	// TLS server authentication. Never anchors; used to explain a failure.
	NotServerAuth []*x509.Certificate
	// DistrustAfter maps a root's lowercase hex SHA-256 to the time after
	// which leaves under it are not trusted. The leaf's notBefore stands in
	// for the issuance time, so a pass under such a root carries a
	// ReasonDistrustDateApprox finding.
	DistrustAfter map[string]time.Time
}

// PathsOptions configures AnalyzePaths.
type PathsOptions struct {
	Stores []PathStore
	// Intermediates are bundled CA certificates offered for path building in
	// addition to what the server sent.
	Intermediates []*x509.Certificate
	// KnownRoots are roots used only to explain a failure: "a path exists,
	// to a root this store lacks". Never trusted.
	KnownRoots []*x509.Certificate
	// DNSName, when set, is checked against the leaf.
	DNSName string
	// CurrentTime is the verification time. Zero means now.
	CurrentTime time.Time
}

// StoreResult is one store's verdict.
type StoreResult struct {
	Store   PathStore
	Verdict PathVerdict
	// Paths are every path that reached one of the store's anchors, the ones
	// built from what was sent first.
	Paths []CertPath
	// Findings say why the store fails, or what makes a pass fragile.
	Findings []PathFinding
}

// PathsReport is the result of AnalyzePaths.
type PathsReport struct {
	Leaf *x509.Certificate
	Sent []*x509.Certificate
	Time time.Time
	// LeafFindings hold for every store: a lifetime over the BR limit.
	LeafFindings []PathFinding
	Results      []StoreResult
}

// AnalyzePaths builds every certification path from the chain's leaf to each
// store's anchors and explains each store that has none.
//
// sent is the chain as presented. It has to be one chain: input that holds
// more than one certificate nothing else in it was issued under (two leaves,
// or a second, unrelated chain) is an error, because only one leaf would be
// checked and the report would not say the rest were skipped. The leaf is the
// first certificate of the chain as AnalyzeChain sorts it, the same one
// validate uses. Every certificate sent is offered as an intermediate, and so
// is every one in opts.Intermediates; a path that needed one of the latter is
// reported as PathNeedsIntermediate.
//
// A failure is explained by asking narrower questions, RFC 4158 section 3's
// advice to keep the reasons a path was rejected:
//
//  1. Does a path exist to any known root? Then the store lacks that root, or
//     has it without serverAuth trust.
//  2. Is a candidate CA certificate outside its validity period? Then try at a
//     time inside it; if a path appears, that certificate is the cause.
//  3. Otherwise classify crypto/x509's error: expiry of the leaf, EKU, name
//     constraints, hostname, an issuer nobody has.
func AnalyzePaths(sent []*x509.Certificate, opts PathsOptions) (*PathsReport, error) {
	sent = slices.DeleteFunc(slices.Clone(sent), func(c *x509.Certificate) bool { return c == nil })
	if len(sent) == 0 {
		return nil, errors.New("empty certificate chain")
	}
	chain := AnalyzeChain(sent)
	if chain.SortErr != nil {
		return nil, fmt.Errorf("sorting the chain: %w", chain.SortErr)
	}
	if ends := chainEnds(sent); len(ends) > 1 {
		names := make([]string, len(ends))
		for i, c := range ends {
			names[i] = commonName(c)
		}
		return nil, fmt.Errorf("the input holds %d separate chains, ending in %s; paths checks one chain at a time",
			len(ends), strings.Join(names, ", "))
	}
	// Sorted is never empty for a non-empty input.
	leaf := chain.Sorted[0]
	now := opts.CurrentTime
	if now.IsZero() {
		now = time.Now()
	}

	a := &pathAnalysis{
		leaf:    leaf,
		sent:    sent,
		now:     now,
		dnsName: opts.DNSName,
		known:   opts.KnownRoots,
	}
	for _, c := range sent {
		if !c.Equal(leaf) {
			a.candidates = append(a.candidates, c)
		}
	}
	for _, c := range opts.Intermediates {
		if c != nil && !slices.ContainsFunc(a.candidates, c.Equal) && !c.Equal(leaf) {
			a.candidates = append(a.candidates, c)
		}
	}

	report := &PathsReport{Leaf: leaf, Sent: sent, Time: now}
	publiclyTrusted := false
	for _, store := range opts.Stores {
		res := a.analyzeStore(store)
		if res.Verdict != PathFails {
			publiclyTrusted = true
		}
		report.Results = append(report.Results, res)
	}
	// CA/Browser Forum Baseline Requirements v2.3.2, section 6.3.2: the
	// maximum validity period of a Subscriber Certificate is 398 days if
	// issued before 2026-03-15, 200 days from 2026-03-15, 100 days from
	// 2027-03-15 and 47 days from 2029-03-15 (ballot SC-081v3). It binds
	// publicly-trusted CAs, so it is only judged for a leaf some store trusts.
	if publiclyTrusted && ExceedsCABMaxLifetime(leaf) {
		report.LeafFindings = append(report.LeafFindings, PathFinding{
			Reason:  ReasonLifetime,
			Subject: commonName(leaf),
			Detail: fmt.Sprintf("valid for %d days; CA/B Forum Baseline Requirements section 6.3.2 allows %d for a certificate issued on %s",
				ValidityPeriodDays(leaf), CABMaxLifetimeFor(leaf), leaf.NotBefore.UTC().Format("2006-01-02")),
		})
	}
	return report, nil
}

type pathAnalysis struct {
	leaf       *x509.Certificate
	sent       []*x509.Certificate
	candidates []*x509.Certificate
	known      []*x509.Certificate
	now        time.Time
	dnsName    string
}

func (a *pathAnalysis) verify(roots []*x509.Certificate, at time.Time) ([][]*x509.Certificate, error) {
	rootPool := x509.NewCertPool()
	for _, r := range roots {
		if r != nil {
			rootPool.AddCert(r)
		}
	}
	inter := x509.NewCertPool()
	for _, c := range a.candidates {
		inter.AddCert(c)
	}
	return a.leaf.Verify(x509.VerifyOptions{
		Roots:         rootPool,
		Intermediates: inter,
		DNSName:       a.dnsName,
		CurrentTime:   at,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	})
}

func (a *pathAnalysis) wasSent(c *x509.Certificate) bool {
	return slices.ContainsFunc(a.sent, c.Equal)
}

func (a *pathAnalysis) analyzeStore(store PathStore) StoreResult {
	res := StoreResult{Store: store}
	// The error is not needed here: chains is nil on any error, which falls
	// through to diagnose, and diagnose verifies again to explain why.
	chains, _ := a.verify(store.Roots, a.now)

	var distrusted []PathFinding
	chains = slices.DeleteFunc(chains, func(chain []*x509.Certificate) bool {
		root := chain[len(chain)-1]
		cutoff, ok := store.DistrustAfter[sha256Hex(root)]
		if !ok || !a.leaf.NotBefore.After(cutoff) {
			return false
		}
		distrusted = append(distrusted, PathFinding{
			Reason:  ReasonRootDistrusted,
			Subject: commonName(root),
			sha256:  sha256Hex(root),
			Detail: fmt.Sprintf("this store trusts %s only for certificates issued before %s; the leaf was issued %s",
				commonName(root), cutoff.UTC().Format("2006-01-02"), a.leaf.NotBefore.UTC().Format("2006-01-02")),
		})
		return true
	})

	if len(chains) > 0 {
		res.Paths = a.toPaths(chains)
		res.Verdict = PathNeedsIntermediate
		if !res.Paths[0].UsesBundled {
			res.Verdict = PathValidates
		}
		if res.Verdict == PathNeedsIntermediate {
			res.Findings = append(res.Findings, a.missingIntermediate(res.Paths[0]))
		}
		res.Findings = append(res.Findings, a.servedInvalid()...)
		res.Findings = append(res.Findings, a.distrustApprox(store, res.Paths)...)
		return res
	}
	if len(distrusted) > 0 {
		res.Findings = dedupeFindings(distrusted)
		return res
	}
	res.Findings = a.diagnose(store)
	return res
}

// toPaths sorts paths built from what was sent first, then shortest first.
func (a *pathAnalysis) toPaths(chains [][]*x509.Certificate) []CertPath {
	paths := make([]CertPath, 0, len(chains))
	for _, chain := range chains {
		p := CertPath{Certs: chain, Sent: make([]bool, len(chain))}
		for i, c := range chain {
			p.Sent[i] = a.wasSent(c)
			if i > 0 && i < len(chain)-1 && !p.Sent[i] {
				p.UsesBundled = true
			}
		}
		paths = append(paths, p)
	}
	slices.SortStableFunc(paths, func(x, y CertPath) int {
		if x.UsesBundled != y.UsesBundled {
			if x.UsesBundled {
				return 1
			}
			return -1
		}
		return len(x.Certs) - len(y.Certs)
	})
	return paths
}

func (a *pathAnalysis) missingIntermediate(p CertPath) PathFinding {
	var names, urls []string
	for i, c := range p.Certs[1 : len(p.Certs)-1] {
		if p.Sent[i+1] {
			continue
		}
		names = append(names, a.describeCandidate(c))
		// The URL that supplies c is on the certificate c issued.
		urls = append(urls, p.Certs[i].IssuingCertificateURL...)
	}
	return PathFinding{
		Reason:  ReasonMissingIntermediate,
		Subject: strings.Join(names, ", "),
		Detail: fmt.Sprintf("the server did not send %s; only clients that fetch (AIA) or preload intermediates, such as browsers, build this path",
			strings.Join(names, " or ")),
		FetchURLs: slices.Compact(urls),
	}
}

// distrustApprox flags each passing path that ends at a root with a
// distrust-after date. The leaf passed on its notBefore, which stands in for
// the issuance time but is the issuer's to set.
func (a *pathAnalysis) distrustApprox(store PathStore, paths []CertPath) []PathFinding {
	var out []PathFinding
	for _, p := range paths {
		root := p.Certs[len(p.Certs)-1]
		cutoff, ok := store.DistrustAfter[sha256Hex(root)]
		if !ok {
			continue
		}
		out = append(out, PathFinding{
			Reason:  ReasonDistrustDateApprox,
			Subject: commonName(root),
			sha256:  sha256Hex(root),
			Detail: fmt.Sprintf("this store trusts %s only for certificates issued before %s; the leaf passes on its notBefore, %s, which its issuer sets. Chrome uses the earliest SCT timestamp instead, so a backdated leaf passes here and not there",
				commonName(root), cutoff.UTC().Format("2006-01-02"), a.leaf.NotBefore.UTC().Format("2006-01-02")),
		})
	}
	return dedupeFindings(out)
}

// servedInvalid flags CA certificates the server sent that are outside their
// validity period. The classic case is an expired cross-sign: a path builder
// routes around it, OpenSSL before 1.1.0 (no trusted-first) did not.
func (a *pathAnalysis) servedInvalid() []PathFinding {
	var out []PathFinding
	for _, c := range a.sent {
		if c.Equal(a.leaf) || !c.IsCA || withinValidity(c, a.now) {
			continue
		}
		out = append(out, PathFinding{
			Reason:  ReasonServedInvalid,
			Subject: commonName(c),
			Detail: fmt.Sprintf("the server sent %s, which is %s; a path builder routes around it, a client that only follows the order sent does not",
				a.describeCandidate(c), validityState(c, a.now)),
		})
	}
	return out
}

// diagnose explains a store with no path.
func (a *pathAnalysis) diagnose(store PathStore) []PathFinding {
	// The leaf itself: nothing else matters if it is expired or the wrong
	// shape, and crypto/x509 checks it before building anything.
	if !withinValidity(a.leaf, a.now) {
		return []PathFinding{{
			Reason:  ReasonExpired,
			Subject: commonName(a.leaf),
			Detail: fmt.Sprintf("the leaf is %s (valid %s to %s)", validityState(a.leaf, a.now),
				a.leaf.NotBefore.UTC().Format("2006-01-02"), a.leaf.NotAfter.UTC().Format("2006-01-02")),
		}}
	}

	// 1. A path to a root this store lacks, or has without serverAuth trust.
	explain := slices.Concat(a.known, store.NotServerAuth, selfSignedIn(a.sent))
	var findings []PathFinding
	chains, explainErr := a.verify(explain, a.now)
	if explainErr == nil {
		findings = a.rootFindings(store, a.toPaths(chains))
	}

	// 2. A CA certificate outside its validity period that a path to this
	// store's roots needs: an expired cross-sign, or one not valid yet. Asked
	// even when step 1 found a root, because "the store lacks Root YR" and
	// "the cross-sign to a root it has is not valid yet" are both true and the
	// second is the one an operator can act on. Without a root finding, a
	// path to any known root will do.
	if f, ok := a.invalidCA(store.Roots); ok {
		return append(findings, f)
	}
	if len(findings) > 0 {
		return findings
	}
	if f, ok := a.invalidCA(explain); ok {
		return []PathFinding{f}
	}

	// 3. Whatever crypto/x509 said against the wider root set, classified:
	// "unknown authority" against one store says less than the reason no
	// path exists at all.
	// explainErr is never nil here: a nil error comes with at least one
	// chain, so step 1 found a root and returned above.
	return []PathFinding{a.classify(explainErr)}
}

// invalidCA looks for a CA certificate outside its validity period whose
// absence is the only thing between the leaf and roots: verification at a time
// inside its validity period succeeds and uses it.
func (a *pathAnalysis) invalidCA(roots []*x509.Certificate) (PathFinding, bool) {
	for _, c := range a.candidates {
		if withinValidity(c, a.now) {
			continue
		}
		at, ok := overlap(a.leaf, c)
		if !ok {
			continue
		}
		chains, err := a.verify(roots, at)
		if err != nil || !chainsUse(chains, c) {
			continue
		}
		return PathFinding{
			Reason:  ReasonCAOutsideValidity,
			Subject: commonName(c),
			Detail: fmt.Sprintf("a path runs through %s, which is %s (valid %s to %s)", a.describeCandidate(c),
				validityState(c, a.now), c.NotBefore.UTC().Format("2006-01-02"), c.NotAfter.UTC().Format("2006-01-02")),
		}, true
	}
	return PathFinding{}, false
}

func (a *pathAnalysis) rootFindings(store PathStore, paths []CertPath) []PathFinding {
	var out []PathFinding
	for _, p := range paths {
		root := p.Certs[len(p.Certs)-1]
		f := PathFinding{Subject: commonName(root), sha256: sha256Hex(root)}
		via := pathSummary(p)
		switch {
		case slices.ContainsFunc(store.NotServerAuth, root.Equal):
			f.Reason = ReasonRootNotForServerAuth
			f.Detail = fmt.Sprintf("this store has %s but does not trust it for TLS server authentication (path: %s)", commonName(root), via)
		default:
			f.Reason = ReasonRootAbsent
			f.Detail = fmt.Sprintf("a path exists to %s, which this store does not have (path: %s)", commonName(root), via)
		}
		if p.UsesBundled {
			f.Detail += "; that path also needs an intermediate the server did not send"
		}
		out = append(out, f)
	}
	return dedupeFindings(out)
}

func (a *pathAnalysis) classify(err error) PathFinding {
	var invalid x509.CertificateInvalidError
	var unknown x509.UnknownAuthorityError
	var host x509.HostnameError
	switch {
	case errors.As(err, &host):
		return PathFinding{Reason: ReasonHostname, Subject: commonName(a.leaf), Detail: host.Error()}
	case errors.As(err, &invalid):
		subject := commonName(a.leaf)
		if invalid.Cert != nil {
			subject = commonName(invalid.Cert)
		}
		f := PathFinding{Subject: subject, Detail: invalid.Error()}
		switch invalid.Reason {
		case x509.Expired:
			f.Reason = ReasonCAOutsideValidity
			if invalid.Cert == nil || invalid.Cert.Equal(a.leaf) {
				f.Reason = ReasonExpired
			}
		case x509.IncompatibleUsage:
			f.Reason = ReasonEKU
			f.Detail = fmt.Sprintf("no path allows serverAuth; the leaf's extended key usage is %s", ekuList(a.leaf))
		case x509.CANotAuthorizedForExtKeyUsage:
			f.Reason = ReasonEKU
		case x509.CANotAuthorizedForThisName, x509.NameConstraintsWithoutSANs,
			x509.UnconstrainedName, x509.TooManyConstraints:
			f.Reason = ReasonNameConstraints
		default:
			f.Reason = ReasonOther
		}
		return f
	case errors.As(err, &unknown):
		stuck := a.leaf
		if unknown.Cert != nil {
			stuck = unknown.Cert
		}
		return PathFinding{
			Reason:  ReasonUnknownIssuer,
			Subject: commonName(stuck),
			Detail: fmt.Sprintf("no certificate the server sent, none bundled and no root of any bundled store issued %s (issuer %q)",
				commonName(stuck), NameOf(stuck.Issuer)),
			FetchURLs: stuck.IssuingCertificateURL,
		}
	case err == nil:
		return PathFinding{Reason: ReasonOther, Detail: "no path, and no error to say why"}
	default:
		return PathFinding{Reason: ReasonOther, Detail: err.Error()}
	}
}

// describeCandidate names a CA certificate, calling a cross-sign one: a
// certificate whose subject and key belong to a root that also exists
// self-signed.
func (a *pathAnalysis) describeCandidate(c *x509.Certificate) string {
	if isGenuinelySelfSigned(c) {
		return commonName(c)
	}
	for _, r := range slices.Concat(a.known, a.candidates) {
		if r != c && isGenuinelySelfSigned(r) && bytes.Equal(r.RawSubject, c.RawSubject) &&
			bytes.Equal(r.RawSubjectPublicKeyInfo, c.RawSubjectPublicKeyInfo) {
			return fmt.Sprintf("the cross-sign of %s by %s", commonName(c), NameOf(c.Issuer))
		}
	}
	return describeCA(c)
}

func describeCA(c *x509.Certificate) string {
	return fmt.Sprintf("%s (issued by %s)", commonName(c), NameOf(c.Issuer))
}

func pathSummary(p CertPath) string {
	names := make([]string, len(p.Certs))
	for i, c := range p.Certs {
		names[i] = commonName(c)
	}
	return strings.Join(names, " -> ")
}

func ekuList(c *x509.Certificate) string {
	if len(c.ExtKeyUsage) == 0 && len(c.UnknownExtKeyUsage) == 0 {
		return "absent"
	}
	var names []string
	for _, u := range c.ExtKeyUsage {
		names = append(names, extKeyUsageName(u))
	}
	for _, oid := range c.UnknownExtKeyUsage {
		names = append(names, oid.String())
	}
	return strings.Join(names, ", ")
}

func extKeyUsageName(u x509.ExtKeyUsage) string {
	switch u {
	case x509.ExtKeyUsageServerAuth:
		return "serverAuth"
	case x509.ExtKeyUsageClientAuth:
		return "clientAuth"
	case x509.ExtKeyUsageCodeSigning:
		return "codeSigning"
	case x509.ExtKeyUsageEmailProtection:
		return "emailProtection"
	case x509.ExtKeyUsageTimeStamping:
		return "timeStamping"
	case x509.ExtKeyUsageOCSPSigning:
		return "OCSPSigning"
	case x509.ExtKeyUsageAny:
		return "anyExtendedKeyUsage"
	default:
		return fmt.Sprintf("EKU %d", u)
	}
}

func commonName(c *x509.Certificate) string {
	return NameOf(c.Subject)
}

// NameOf is how paths names a subject or issuer: its common name, or the whole
// distinguished name when it has none, as SAN-only leaves often do. Text and
// JSON output both use it, so they name a certificate the same way.
func NameOf(n pkix.Name) string {
	if n.CommonName != "" {
		return n.CommonName
	}
	return n.String()
}

func sha256Hex(c *x509.Certificate) string {
	sum := sha256.Sum256(c.Raw)
	return hex.EncodeToString(sum[:])
}

func withinValidity(c *x509.Certificate, at time.Time) bool {
	return !at.Before(c.NotBefore) && !at.After(c.NotAfter)
}

func validityState(c *x509.Certificate, at time.Time) string {
	if at.Before(c.NotBefore) {
		return "not yet valid"
	}
	return "expired"
}

// overlap returns a time inside both certificates' validity periods.
func overlap(a, b *x509.Certificate) (time.Time, bool) {
	start := a.NotBefore
	if b.NotBefore.After(start) {
		start = b.NotBefore
	}
	end := a.NotAfter
	if b.NotAfter.Before(end) {
		end = b.NotAfter
	}
	if start.After(end) {
		return time.Time{}, false
	}
	return start.Add(end.Sub(start) / 2), true
}

func chainsUse(chains [][]*x509.Certificate, c *x509.Certificate) bool {
	for _, chain := range chains {
		if slices.ContainsFunc(chain, c.Equal) {
			return true
		}
	}
	return false
}

func selfSignedIn(certs []*x509.Certificate) []*x509.Certificate {
	var out []*x509.Certificate
	for _, c := range certs {
		if isGenuinelySelfSigned(c) {
			out = append(out, c)
		}
	}
	return out
}

// chainEnds returns the distinct certificates that issued none of the others,
// the bottom of each chain the input holds. The parent test is SortChain's:
// matching names and a signature that verifies. A single chain has one end;
// a chain whose certificates all issue each other (a cross-sign loop) has
// none, which is left to SortChain.
func chainEnds(certs []*x509.Certificate) []*x509.Certificate {
	var unique []*x509.Certificate
	for _, c := range certs {
		if !slices.ContainsFunc(unique, c.Equal) {
			unique = append(unique, c)
		}
	}
	var ends []*x509.Certificate
	for _, parent := range unique {
		issued := slices.ContainsFunc(unique, func(child *x509.Certificate) bool {
			return child != parent && child.Issuer.String() == parent.Subject.String() &&
				child.CheckSignatureFrom(parent) == nil
		})
		if !issued {
			ends = append(ends, parent)
		}
	}
	return ends
}

// dedupeFindings keeps the first finding per reason and certificate: by
// fingerprint where the finding has one, so same-named roots stay apart, and
// by subject otherwise.
func dedupeFindings(in []PathFinding) []PathFinding {
	var out []PathFinding
	for _, f := range in {
		if !slices.ContainsFunc(out, func(g PathFinding) bool {
			return g.Reason == f.Reason && g.Subject == f.Subject && g.sha256 == f.sha256
		}) {
			out = append(out, f)
		}
	}
	return out
}
