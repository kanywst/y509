package certificate

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"time"
)

// The JSON types below are a deliberate translation layer rather than json tags
// bolted onto the internal structs.
//
// TrustLevel and ChainProblem are integer constants whose numeric values exist
// only to make iota work; marshalling them directly would publish `"level": 2`
// as an API contract and break every consumer the moment a constant is
// inserted. Everything crossing this boundary is therefore a string, a
// timestamp, or a bool, and the field set is chosen rather than inherited.

// JSONReport is the machine-readable form of a validate run.
//
// It answers the two questions validate asks, separately: whether the chain
// verifies (Trust) and whether it was served correctly (Presentation). A chain
// can be trusted and still mis-served, so a consumer that only looks at Trust
// is throwing away the finding it most likely came for.
type JSONReport struct {
	// Host is the server the chain came from, empty for a file or stdin.
	Host string `json:"host,omitempty"`
	// Trust is the verification outcome against the configured trust anchors.
	Trust JSONTrust `json:"trust"`
	// Presentation is how the chain was served, judged structurally.
	Presentation JSONPresentation `json:"presentation"`
	// Chain is the certificates in the order they were presented -- the order a
	// server sent them, or the order they appear in a file. It is not sorted,
	// because sorting is what destroys the evidence Presentation reports on.
	Chain []JSONCertificate `json:"chain"`
	// Connection describes the handshake the chain arrived over. It is absent
	// for a file or stdin, where there was no handshake and every field would
	// be an invention.
	Connection *JSONConnection `json:"connection,omitempty"`
	// Conformance is what each certificate breaks of the rules clients enforce:
	// a weak signature, a weak key, a name only in the common name, a served
	// precertificate, a critical extension Go does not process. Its own ok,
	// for the same reason as Revocation.
	Conformance JSONConformance `json:"conformance"`
	// Revocation judges what the server stapled and, with --check-crl, what
	// the CRLs say. It has its own ok rather than adding to
	// Presentation.Findings, so a gate written against presentation.ok keeps
	// meaning what it meant. Absent, like Connection, when there was no
	// handshake and no CRL check: a file has nothing stapled to judge.
	Revocation *JSONRevocation `json:"revocation,omitempty"`
	// Unparsed lists the CERTIFICATE blocks the input held that could not be
	// read, so a consumer can tell "this chain is fine" from "this chain is
	// fine as far as it could be read". Absent when everything parsed, which
	// keeps the common case byte-identical for existing consumers.
	Unparsed []JSONUnparsed `json:"unparsed,omitempty"`
	// Policy is the verdict against --policy, absent without it.
	Policy *JSONPolicy `json:"policy,omitempty"`
	// Advisories are non-gating notes on missing pointers: "no AIA" or "no
	// CRL pointer". No ok, since nothing here fails a gate. Always an array,
	// never null.
	Advisories []JSONFinding `json:"advisories"`
}

// JSONPolicy is the verdict against an opt-in algorithm policy.
type JSONPolicy struct {
	// Name is the policy as given to --policy, such as "fips".
	Name string `json:"name"`
	// OK is false when any finding is present.
	OK bool `json:"ok"`
	// Findings use the same shape as the conformance ones. Problem is one of
	// "unapproved signature" or "unapproved key". Always an array, never null.
	Findings []JSONFinding `json:"findings"`
}

// NewJSONPolicy renders a policy verdict.
func NewJSONPolicy(policy Policy, findings []ConformanceFinding) *JSONPolicy {
	c := NewJSONConformance(findings)
	return &JSONPolicy{Name: string(policy), OK: c.OK, Findings: c.Findings}
}

// JSONUnparsed is one CERTIFICATE block that failed to parse.
//
// The error text is the parser's own and is not a stable contract; Block and
// Bytes are what a consumer can act on -- where in the input it was, and enough
// to tell an empty block from a truncated certificate.
type JSONUnparsed struct {
	// Block is the position in the input, counting every CERTIFICATE block
	// from zero including the ones that failed.
	//
	// It is deliberately not called "index": Chain[].Index is a contiguous
	// counter over the certificates that parsed, so for an input of
	// good/bad/good the chain holds indexes 0 and 1 while this block is 1, and
	// the two ones are different certificates. Two numbering spaces with one
	// name would be worse than two names.
	Block int `json:"block"`
	// Bytes is the size of the DER that could not be parsed.
	Bytes int `json:"bytes"`
	// Error is what crypto/x509 reported.
	Error string `json:"error"`
}

// NewJSONUnparsed translates parse failures for the report. Returns nil for
// none, so the field is omitted rather than marshalled as an empty array: here
// "absent" and "empty" mean the same thing, and absent keeps the output
// unchanged for the overwhelming majority of runs.
func NewJSONUnparsed(failures []ParseFailure) []JSONUnparsed {
	if len(failures) == 0 {
		return nil
	}

	out := make([]JSONUnparsed, 0, len(failures))
	for _, f := range failures {
		entry := JSONUnparsed{Block: f.Block, Bytes: len(f.Raw)}
		if f.Err != nil {
			entry.Error = f.Err.Error()
		}
		out = append(out, entry)
	}
	return out
}

// JSONInspection is the machine-readable form of an inspection: what the chain
// is, and how it was served.
//
// It is a separate type from JSONReport rather than the same one with an empty
// Trust, because "not verified" and "verified as untrusted" are different
// claims and a consumer must not have to tell them apart by reading an empty
// string. Nothing here asserts trust: y509 was not asked to verify anything.
type JSONInspection struct {
	// Host is the server the chain came from, empty for a file or stdin.
	Host string `json:"host,omitempty"`
	// Presentation is how the chain was served, judged structurally. This is
	// the question an inspection can answer without a trust store.
	Presentation JSONPresentation `json:"presentation"`
	// Conformance is what each certificate breaks of the rules clients enforce.
	// It needs no trust store either.
	Conformance JSONConformance `json:"conformance"`
	// Advisories are non-gating notes on missing pointers.
	Advisories []JSONFinding `json:"advisories"`
	// Chain is the certificates in the order they were presented.
	Chain []JSONCertificate `json:"chain"`
	// Connection describes the handshake, absent for a file or stdin.
	Connection *JSONConnection `json:"connection,omitempty"`
	// Unparsed lists the CERTIFICATE blocks that could not be read.
	Unparsed []JSONUnparsed `json:"unparsed,omitempty"`
}

// NewJSONInspection assembles the inspection report from the chain as
// presented.
func NewJSONInspection(host string, report *ChainReport) *JSONInspection {
	full := NewJSONReport(host, report, nil)
	return &JSONInspection{
		Host:         full.Host,
		Presentation: full.Presentation,
		Conformance:  full.Conformance,
		Advisories:   full.Advisories,
		Chain:        full.Chain,
	}
}

// JSONConnection is what the handshake itself revealed, as opposed to what the
// certificates say.
//
// "Is anything still negotiating TLS 1.0" and "did stapling quietly stop
// working" are both questions a scheduled check wants to answer, and neither is
// visible anywhere in the chain.
type JSONConnection struct {
	// TLSVersion is the negotiated version, as "TLS 1.3" rather than 0x0304.
	TLSVersion string `json:"tlsVersion"`
	// CipherSuite is the negotiated suite by its IANA name.
	CipherSuite string `json:"cipherSuite"`
	// OCSPStapled reports whether the server stapled an OCSP response.
	OCSPStapled bool `json:"ocspStapled"`
	// Staple is what that response said, absent when none was stapled. Its
	// absence is not a finding: a stapled response is optional, and a growing
	// share of servers will never send one.
	//
	// Reading it is not revocation checking. The bytes arrived in the
	// handshake; nothing here goes to the network to fetch them, and y509 does
	// not treat the result as a verdict on the certificate.
	Staple *JSONStaple `json:"ocspStaple,omitempty"`
	// StapleError is why a stapled response could not be read, absent when
	// there was nothing wrong or nothing stapled. It is reported rather than
	// dropped: bytes that do not parse are a fact about the server.
	StapleError string `json:"ocspStapleError,omitempty"`
}

// JSONStaple is a stapled OCSP response, as reported.
//
// Times cross as RFC 3339 strings and the status as its name, for the same
// reason the rest of this file translates: the numeric OCSP status constants
// would otherwise become an API.
type JSONStaple struct {
	// Status is "good", "revoked" or "unknown".
	Status string `json:"status"`
	// SerialNumber is the certificate the response is about. A response for a
	// different serial than the certificate being served is a real
	// misconfiguration, and invisible without this.
	SerialNumber string `json:"serialNumber,omitempty"`
	// ProducedAt, ThisUpdate and NextUpdate are the response's own freshness.
	// NextUpdate is absent when the responder gave none, which means the
	// response is not to be cached rather than that it never expires.
	ProducedAt time.Time  `json:"producedAt"`
	ThisUpdate time.Time  `json:"thisUpdate"`
	NextUpdate *time.Time `json:"nextUpdate,omitempty"`
	// Expired reports whether NextUpdate has passed. False for a response that
	// carries none.
	Expired bool `json:"expired"`
	// RevokedAt and RevocationReason are present only for a revoked
	// certificate.
	RevokedAt        *time.Time `json:"revokedAt,omitempty"`
	RevocationReason string     `json:"revocationReason,omitempty"`
	// Responder names who signed the response, when it identified its signer
	// by name rather than by key hash.
	Responder string `json:"responder,omitempty"`
	// Verified reports whether the signature was checked against the issuer the
	// server presented, and passed.
	Verified bool `json:"verified"`
	// VerifyError is why that check failed, present only when an issuer was
	// available and the signature did not verify against it. Its absence
	// alongside verified:false means there was no issuer to check against,
	// which is the ordinary missing-intermediate case rather than a response
	// that failed.
	VerifyError string `json:"verifyError,omitempty"`
}

// NewJSONStaple renders a stapled response, or nil when there was none.
func NewJSONStaple(staple *Staple) *JSONStaple {
	if staple == nil {
		return nil
	}
	out := &JSONStaple{
		Status:       staple.Status,
		SerialNumber: staple.SerialNumber,
		ProducedAt:   staple.ProducedAt,
		ThisUpdate:   staple.ThisUpdate,
		Expired:      staple.Expired(time.Now()),
		Responder:    staple.Responder,
		Verified:     staple.Verified,
	}
	if staple.VerifyErr != nil {
		out.VerifyError = staple.VerifyErr.Error()
	}
	if !staple.NextUpdate.IsZero() {
		next := staple.NextUpdate
		out.NextUpdate = &next
	}
	if !staple.RevokedAt.IsZero() {
		revoked := staple.RevokedAt
		out.RevokedAt = &revoked
		out.RevocationReason = staple.RevocationReason
	}
	return out
}

// NewJSONConnection renders a handshake for the report, or nil when there was
// none. Both fields cross the boundary as strings: Version and CipherSuite are
// uint16 on the wire, and publishing those numbers would make the constant
// values an API in exactly the way this package avoids elsewhere.
func NewJSONConnection(result *ConnectResult) *JSONConnection {
	if result == nil {
		return nil
	}
	conn := &JSONConnection{
		TLSVersion:  result.TLSVersionName(),
		CipherSuite: tls.CipherSuiteName(result.CipherSuite),
		OCSPStapled: result.OCSPStapled,
		Staple:      NewJSONStaple(result.Staple),
	}
	if result.StapleErr != nil {
		conn.StapleError = result.StapleErr.Error()
	}
	return conn
}

// JSONTrust is the verification outcome.
type JSONTrust struct {
	// Level is "trusted", "self-anchored" or "broken".
	//
	// The distinction between the latter two is the reason this field exists:
	// both exit non-zero, so an exit code alone cannot tell an internal PKI
	// apart from a genuinely broken chain.
	Level string `json:"level"`
	// Trusted is true only for "trusted", mirroring the exit status for a
	// consumer that wants a single boolean.
	Trusted bool `json:"trusted"`
	// Anchor is the common name of the root the chain terminated at, when one
	// was found.
	Anchor string `json:"anchor,omitempty"`
	// Error is why the chain is not anchored, set for every level below
	// "trusted" -- including "self-anchored", where it explains why the chain
	// is not publicly trusted.
	Error string `json:"error,omitempty"`
}

// JSONPresentation is how the chain was served, as opposed to whether it
// verifies.
type JSONPresentation struct {
	// OK reports whether the chain was presented correctly.
	OK bool `json:"ok"`
	// Findings are the problems with how it was presented, in the order they
	// were discovered. Always an array, never null, so a consumer can range
	// over it unconditionally.
	Findings []JSONFinding `json:"findings"`
}

// JSONFinding is one presentation problem, tied to the certificate it concerns.
type JSONFinding struct {
	// Problem is the short name: "missing issuer", "redundant root",
	// "out of order", "duplicate" or "unrelated".
	Problem string `json:"problem"`
	// Subject is the common name of the certificate concerned.
	Subject string `json:"subject"`
	// Detail explains the finding in a sentence.
	Detail string `json:"detail"`
	// FetchURLs are the AIA CA-Issuers URLs that would supply a missing issuer.
	// Only set for a missing issuer.
	FetchURLs []string `json:"fetchUrls,omitempty"`
}

// JSONExtension is one extension. Name is absent for an extension y509 does not
// know, rather than guessed at; OID always identifies it.
type JSONExtension struct {
	OID      string `json:"oid"`
	Name     string `json:"name,omitempty"`
	Critical bool   `json:"critical"`
}

// JSONBasicConstraints is the basic constraints extension. PathLen is absent
// when the certificate sets no limit, and 0 when it forbids further CAs, which
// is the distinction a technically constrained subordinate turns on.
type JSONBasicConstraints struct {
	CA      bool `json:"ca"`
	PathLen *int `json:"pathLen,omitempty"`
}

// JSONIDN is one internationalized name, as its xn-- form and as Unicode.
// For one that fails IDNA validation, only the spelling the certificate
// carries is present and error says why.
type JSONIDN struct {
	ASCII   string `json:"ascii,omitempty"`
	Unicode string `json:"unicode,omitempty"`
	Error   string `json:"error,omitempty"`
}

// JSONSCT is one embedded SCT. Log, Operator and LogState are absent when the
// bundled list does not know the log.
type JSONSCT struct {
	LogID     string    `json:"logId"`
	Log       string    `json:"log,omitempty"`
	Operator  string    `json:"operator,omitempty"`
	LogState  string    `json:"logState,omitempty"`
	Timestamp time.Time `json:"timestamp"`
}

// JSONConformance is the verdict on the certificates themselves.
type JSONConformance struct {
	// OK is false when any finding is present.
	OK bool `json:"ok"`
	// Findings use the same shape as the presentation ones. Problem is one of
	// "weak signature", "weak key", "no SAN", "precertificate", "unhandled
	// critical extension" or, from validate only, "insufficient SCTs". Always
	// an array, never null.
	Findings []JSONFinding `json:"findings"`
	// CTPolicy is set by validate: "met", "not met", or "not judged:
	// <reason>", including why for a chain CT does not apply to. Absent from
	// an inspection, which judges no policy.
	CTPolicy string `json:"ctPolicy,omitempty"`
}

// NewJSONConformance renders conformance findings, ok with an empty array when
// there are none.
func NewJSONConformance(findings []ConformanceFinding) JSONConformance {
	out := JSONConformance{OK: len(findings) == 0, Findings: []JSONFinding{}}
	for _, f := range findings {
		out.Findings = append(out.Findings, JSONFinding{Problem: f.Problem, Subject: f.Subject, Detail: f.Detail})
	}
	return out
}

// JSONRevocation is the verdict on the stapled OCSP response and, with
// --check-crl, on the CRLs the path points at.
type JSONRevocation struct {
	// OK is false when any finding is present. No staple at all is ok.
	OK bool `json:"ok"`
	// Findings use the same shape as the presentation ones. Problem is one of
	// "revoked", "stale staple", "staple not yet valid", "unknown status",
	// "staple signature invalid" or "unreadable staple" for the staple, and
	// "revoked in CRL", "stale CRL", "CRL signature invalid",
	// "CRL out of scope" or "CRL unavailable" for a CRL. Always an array, never null.
	Findings []JSONFinding `json:"findings"`
	// CRL is one entry per certificate checked, anchor excluded, present only
	// with --check-crl. It says what was fetched and from where, good answers
	// included, so a consumer can tell "checked and good" from "not checked".
	CRL []JSONCRLCheck `json:"crl,omitzero"`
}

// JSONCRLCheck is what a CRL said about one certificate.
type JSONCRLCheck struct {
	Subject string `json:"subject"`
	// URL is the distribution point that answered, or the last one tried.
	// Absent when the certificate names no HTTP distribution point.
	URL string `json:"url,omitempty"`
	// Status is "good", "revoked" or "unchecked".
	Status string `json:"status"`
	// Cached reports an answer read from the on-disk cache.
	Cached     bool       `json:"cached"`
	ThisUpdate *time.Time `json:"thisUpdate,omitempty"`
	NextUpdate *time.Time `json:"nextUpdate,omitempty"`
	// RevokedAt and RevocationReason are present only for a revoked
	// certificate.
	RevokedAt        *time.Time `json:"revokedAt,omitempty"`
	RevocationReason string     `json:"revocationReason,omitempty"`
	// Error is why the certificate is unchecked.
	Error string `json:"error,omitempty"`
}

// AddCRLChecks folds CRL checks into rev, creating it for a file target that
// had no handshake to judge. Nil checks leave rev as it was.
func AddCRLChecks(rev *JSONRevocation, checks []CRLCheck, now time.Time) *JSONRevocation {
	if checks == nil {
		return rev
	}
	if rev == nil {
		rev = &JSONRevocation{OK: true, Findings: []JSONFinding{}}
	}
	rev.CRL = make([]JSONCRLCheck, 0, len(checks))
	for _, c := range checks {
		out := JSONCRLCheck{Subject: c.Subject, URL: c.URL, Status: c.Status, Cached: c.Cached}
		if !c.ThisUpdate.IsZero() {
			t := c.ThisUpdate
			out.ThisUpdate = &t
		}
		if !c.NextUpdate.IsZero() {
			t := c.NextUpdate
			out.NextUpdate = &t
		}
		if !c.RevokedAt.IsZero() {
			t := c.RevokedAt
			out.RevokedAt = &t
			out.RevocationReason = c.RevocationReason
		}
		if c.Err != nil {
			out.Error = c.Err.Error()
		}
		rev.CRL = append(rev.CRL, out)
	}
	for _, f := range CRLFindings(checks, now) {
		rev.OK = false
		rev.Findings = append(rev.Findings, JSONFinding{Problem: f.Problem, Subject: f.Subject, Detail: f.Detail})
	}
	return rev
}

// NewJSONRevocation judges a handshake for the report, or returns nil when
// there was none.
func NewJSONRevocation(result *ConnectResult, now time.Time) *JSONRevocation {
	if result == nil {
		return nil
	}
	out := &JSONRevocation{OK: true, Findings: []JSONFinding{}}
	for _, f := range StapleFindings(result, now) {
		out.OK = false
		out.Findings = append(out.Findings, JSONFinding{
			Problem: f.Problem,
			Subject: f.Subject,
			Detail:  f.Detail,
		})
	}
	return out
}

// JSONCertificate is one certificate, reduced to the fields a script is likely
// to gate on.
//
// It is deliberately not a full dump of x509.Certificate: this is an API
// contract, and every field added is a field that has to keep working.
type JSONCertificate struct {
	// Index is the position in the chain as presented, leaf first when the
	// sender got the order right.
	Index int `json:"index"`
	// Subject is the full RFC 2253 subject.
	Subject string `json:"subject"`
	// CommonName is the subject common name on its own, which is what the
	// human-readable output keys off.
	CommonName string `json:"commonName,omitempty"`
	// Issuer is the full RFC 2253 issuer.
	Issuer string `json:"issuer"`
	// SerialNumber is hex-encoded, matching how openssl and the CAs print it.
	SerialNumber string `json:"serialNumber"`
	// NotBefore and NotAfter are the validity window, in RFC 3339.
	NotBefore time.Time `json:"notBefore"`
	NotAfter  time.Time `json:"notAfter"`
	// DaysUntilExpiry counts whole days from now to NotAfter, negative once the
	// certificate has expired. This is the field an expiry monitor wants.
	DaysUntilExpiry int `json:"daysUntilExpiry"`
	// Expired reports whether NotAfter is already in the past.
	Expired bool `json:"expired"`
	// NoExpiry reports the RFC 5280 9999-12-31 sentinel: the certificate has
	// no well-defined expiration. DaysUntilExpiry and ValidityDays still carry
	// the arithmetic, so a consumer comparing them against a threshold keeps
	// working, but this is the field to read before printing them.
	NoExpiry bool `json:"noExpiry"`
	// ValidityDays is the certificate's total lifetime.
	ValidityDays int `json:"validityDays"`
	// ExceedsCABMaxLifetime reports a subscriber certificate whose lifetime is
	// longer than the CA/Browser Forum maximum that was in force when it was
	// issued -- 398 days, then 200 from March 2026, 100 from March 2027 and 47
	// from March 2029. It is judged against the certificate's own NotBefore, so
	// a compliant certificate does not become non-compliant when the next step
	// lands. CA certificates are exempt, so it is always false for them.
	ExceedsCABMaxLifetime bool `json:"exceedsCabMaxLifetime"`
	// IsCA is the basic constraints CA bit.
	IsCA bool `json:"isCa"`
	// BasicConstraints is absent when the certificate has no basic
	// constraints extension, which IsCA alone cannot tell apart from CA:no.
	BasicConstraints *JSONBasicConstraints `json:"basicConstraints,omitempty"`
	// KeyUsage and ExtKeyUsage are the usages the certificate asserts, named
	// as RFC 5280 names them. An extended key usage Go does not know is its
	// OID. A client that refuses a certificate for its usage rarely says which
	// one, so these are what to compare against.
	KeyUsage    []string `json:"keyUsage,omitempty"`
	ExtKeyUsage []string `json:"extKeyUsage,omitempty"`
	// SubjectKeyID and AuthorityKeyID are lowercase hex, like the fingerprint.
	// A child's authorityKeyId matching its parent's subjectKeyId is how
	// issuers are told apart when two share a name.
	SubjectKeyID   string `json:"subjectKeyId,omitempty"`
	AuthorityKeyID string `json:"authorityKeyId,omitempty"`
	// CAIssuers, OCSPServers and CRLDistributionPoints are the URLs the
	// certificate points clients at for its issuer and its revocation status.
	CAIssuers             []string `json:"caIssuers,omitempty"`
	OCSPServers           []string `json:"ocspServers,omitempty"`
	CRLDistributionPoints []string `json:"crlDistributionPoints,omitempty"`
	// SelfSigned reports whether the subject and issuer match.
	SelfSigned bool `json:"selfSigned"`
	// DNSNames and IPAddresses are the subject alternative names, which is what
	// hostname coverage is actually checked against.
	DNSNames    []string `json:"dnsNames,omitempty"`
	IPAddresses []string `json:"ipAddresses,omitempty"`
	// EmailAddresses and URIs are the other two forms crypto/x509 exposes. A
	// workload certificate's identity is a URI, so leaving them out made the
	// report disagree with the SANs the TUI shows.
	EmailAddresses []string `json:"emailAddresses,omitempty"`
	URIs           []string `json:"uris,omitempty"`
	// OtherNames are the subject alternative names crypto/x509 parses past
	// without exposing -- a Microsoft UPN, a Kerberos principal, an SRVName --
	// rendered as "type: value". Without them a certificate whose only
	// identity is one of these reports no names at all.
	OtherNames []string `json:"otherNames,omitempty"`
	// IDNs are the internationalized names among the subject common name and
	// dnsNames, each in both spellings.
	IDNs []JSONIDN `json:"idns,omitempty"`
	// Extensions lists every X.509v3 extension, in the order the certificate
	// carries them, so one that is not decoded anywhere else is still visible.
	Extensions []JSONExtension `json:"extensions"`
	// SCTs are the Signed Certificate Timestamps embedded in the certificate,
	// with their logs named from the bundled CT log list. Not verified, and
	// nothing is fetched. Always an array.
	SCTs []JSONSCT `json:"scts"`
	// SCTError is why the embedded SCT list could not be read in full, absent
	// when it could. It keeps a damaged list from looking like no SCTs at all;
	// SCTs still holds the ones read before the damage.
	SCTError string `json:"sctError,omitempty"`
	// KeyAlgorithm and SignatureAlgorithm name the crypto in use, so a script
	// can flag a deprecated algorithm.
	KeyAlgorithm       string `json:"keyAlgorithm"`
	SignatureAlgorithm string `json:"signatureAlgorithm"`
	// FingerprintSHA256 is the hex SHA-256 of the DER, which is how a
	// certificate is pinned and compared across runs.
	FingerprintSHA256 string `json:"fingerprintSha256"`
}

// NewJSONReport assembles the machine-readable report.
//
// report must be the analysis of the chain as presented, and result the
// verification outcome for the same chain. host is the server that was
// contacted, empty for a file or stdin.
func NewJSONReport(host string, report *ChainReport, result *VerifyResult) *JSONReport {
	out := &JSONReport{
		Host: host,
		// Findings and Chain are initialised to empty rather than left nil so
		// they marshal as [] instead of null. A consumer ranging over a null
		// gets an unhelpful surprise in most languages, and "no findings" is
		// the common case.
		Presentation: JSONPresentation{OK: true, Findings: []JSONFinding{}},
		Conformance:  JSONConformance{OK: true, Findings: []JSONFinding{}},
		Advisories:   []JSONFinding{},
		Chain:        []JSONCertificate{},
	}

	if result != nil {
		out.Trust = JSONTrust{
			Level:   result.Level.String(),
			Trusted: result.Level == TrustAnchored,
			Anchor:  result.Anchor,
		}
		if result.Err != nil {
			out.Trust.Error = result.Err.Error()
		}
	}

	if report == nil {
		return out
	}

	out.Presentation.OK = report.OK()
	for _, finding := range report.Findings {
		out.Presentation.Findings = append(out.Presentation.Findings, JSONFinding{
			Problem:   finding.Problem.String(),
			Subject:   finding.Subject,
			Detail:    finding.Detail,
			FetchURLs: finding.FetchURLs,
		})
	}

	out.Conformance = NewJSONConformance(ConformanceFindings(report.Sent))
	for _, a := range RevocationPointerAdvisories(report.Sent) {
		out.Advisories = append(out.Advisories, JSONFinding{Problem: a.Problem, Subject: a.Subject, Detail: a.Detail})
	}

	now := time.Now()
	for i, cert := range report.Sent {
		if cert == nil {
			continue
		}
		out.Chain = append(out.Chain, newJSONCertificate(i, cert, now))
	}

	return out
}

// newJSONCertificate reduces one certificate to the JSON contract.
func newJSONCertificate(index int, cert *x509.Certificate, now time.Time) JSONCertificate {
	entry := JSONCertificate{
		Index:                 index,
		Subject:               cert.Subject.String(),
		CommonName:            cert.Subject.CommonName,
		Issuer:                cert.Issuer.String(),
		NotBefore:             cert.NotBefore,
		NotAfter:              cert.NotAfter,
		DaysUntilExpiry:       daysUntil(cert.NotAfter, now),
		Expired:               cert.NotAfter.Before(now),
		NoExpiry:              HasNoExpiry(cert),
		ValidityDays:          ValidityPeriodDays(cert),
		ExceedsCABMaxLifetime: ExceedsCABMaxLifetime(cert),
		IsCA:                  cert.IsCA,
		SelfSigned:            cert.Subject.String() == cert.Issuer.String(),
		DNSNames:              cert.DNSNames,
		KeyAlgorithm:          PublicKeyAlgorithmName(cert),
		SignatureAlgorithm:    SignatureAlgorithmName(cert),
		FingerprintSHA256:     FormatFingerprint(cert),
	}

	if cert.SerialNumber != nil {
		entry.SerialNumber = cert.SerialNumber.Text(16)
	}

	if cert.BasicConstraintsValid {
		bc := &JSONBasicConstraints{CA: cert.IsCA}
		switch {
		case !cert.IsCA:
		case cert.MaxPathLenZero:
			bc.PathLen = new(int)
		case cert.MaxPathLen > 0:
			pathLen := cert.MaxPathLen
			bc.PathLen = &pathLen
		}
		entry.BasicConstraints = bc
	}
	entry.KeyUsage = KeyUsageNames(cert)
	entry.ExtKeyUsage = ExtKeyUsageNames(cert)
	if len(cert.SubjectKeyId) > 0 {
		entry.SubjectKeyID = hex.EncodeToString(cert.SubjectKeyId)
	}
	if len(cert.AuthorityKeyId) > 0 {
		entry.AuthorityKeyID = hex.EncodeToString(cert.AuthorityKeyId)
	}
	entry.CAIssuers = cert.IssuingCertificateURL
	entry.OCSPServers = cert.OCSPServer
	entry.CRLDistributionPoints = cert.CRLDistributionPoints

	entry.EmailAddresses = cert.EmailAddresses
	for _, uri := range cert.URIs {
		entry.URIs = append(entry.URIs, uri.String())
	}
	for _, other := range OtherSANs(cert) {
		entry.OtherNames = append(entry.OtherNames, other.String())
	}
	for _, ip := range cert.IPAddresses {
		entry.IPAddresses = append(entry.IPAddresses, ip.String())
	}
	for _, idn := range IDNs(cert) {
		entry.IDNs = append(entry.IDNs, JSONIDN(idn))
	}
	entry.SCTs = []JSONSCT{}
	scts, sctErr := SCTs(cert)
	if sctErr != nil {
		entry.SCTError = sctErr.Error()
	}
	for _, sct := range scts {
		js := JSONSCT{LogID: sct.LogID, Timestamp: sct.Timestamp}
		if sct.Log != nil {
			js.Log, js.Operator, js.LogState = sct.Log.Description, sct.Log.Operator, sct.Log.State
		}
		entry.SCTs = append(entry.SCTs, js)
	}
	entry.Extensions = []JSONExtension{}
	for _, ext := range Extensions(cert) {
		entry.Extensions = append(entry.Extensions, JSONExtension{OID: ext.OID, Name: ext.Name, Critical: ext.Critical})
	}

	return entry
}

// daysUntil counts whole days from now to t, rounding towards minus infinity so
// a certificate that expires in twelve hours reports 0 rather than 1.
//
// Like ValidityPeriodDays this works in Unix seconds rather than time.Duration,
// which is int64 nanoseconds and overflows at ~292 years -- well short of the
// 9999-12-31 "no expiry" convention.
func daysUntil(t, now time.Time) int {
	const secsPerDay = 24 * 60 * 60
	secs := t.Unix() - now.Unix()
	days := secs / secsPerDay
	if secs < 0 && secs%secsPerDay != 0 {
		days--
	}
	return int(days)
}
