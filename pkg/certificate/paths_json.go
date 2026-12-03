package certificate

import (
	"crypto/x509"
	"runtime"
	"time"
)

// JSONPaths is the machine-readable form of a paths run. Like the other JSON
// types it is a translation layer: verdicts and reasons cross as strings,
// never as their iota values, and every slice marshals as [], never null.
type JSONPaths struct {
	// Host is the server the chain came from, empty for a file or stdin.
	Host string `json:"host,omitempty"`
	// Time is the verification time.
	Time time.Time `json:"time"`
	// Verifier names the path builder, since a result holds for it and not
	// for every client.
	Verifier string `json:"verifier"`
	// Leaf is the certificate paths were built from.
	Leaf JSONPathCert `json:"leaf"`
	// Sent is the chain as presented.
	Sent []JSONPathCert `json:"sent"`
	// LeafFindings hold whatever the store: a lifetime over the BR limit.
	LeafFindings []JSONFinding `json:"leafFindings"`
	// Stores is one verdict per trust store, in the order asked for.
	Stores []JSONStoreResult `json:"stores"`
	// Unparsed lists the CERTIFICATE blocks the input held that could not be
	// read, and so are missing from Sent. Absent when everything parsed.
	Unparsed []JSONUnparsed `json:"unparsed,omitempty"`
}

// JSONStoreResult is one store's verdict.
type JSONStoreResult struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
	Date    string `json:"date,omitempty"`
	// Verdict is "validates", "needs intermediate" or "fails".
	Verdict string `json:"verdict"`
	// OK is true only for "validates": a chain that needs an intermediate the
	// server did not send fails curl, Go, Java and Python.
	OK       bool           `json:"ok"`
	Paths    []JSONCertPath `json:"paths"`
	Findings []JSONFinding  `json:"findings"`
}

// JSONCertPath is one certification path, leaf first, anchor last.
type JSONCertPath struct {
	UsesBundled  bool           `json:"usesBundled"`
	Certificates []JSONPathCert `json:"certificates"`
}

// JSONPathCert names a certificate. Source says where a path got it: "sent",
// "bundled", or "store" for the anchor.
type JSONPathCert struct {
	CommonName string    `json:"commonName"`
	Issuer     string    `json:"issuer"`
	SHA256     string    `json:"sha256"`
	NotBefore  time.Time `json:"notBefore"`
	NotAfter   time.Time `json:"notAfter"`
	Source     string    `json:"source,omitempty"`
}

// NewJSONPaths translates a report.
func NewJSONPaths(host string, r *PathsReport) *JSONPaths {
	out := &JSONPaths{
		Host:         host,
		Time:         r.Time.UTC(),
		Verifier:     "crypto/x509 (" + runtime.Version() + ")",
		Leaf:         newJSONPathCert(r.Leaf, ""),
		Sent:         make([]JSONPathCert, 0, len(r.Sent)),
		LeafFindings: newJSONPathFindings(r.LeafFindings),
		Stores:       make([]JSONStoreResult, 0, len(r.Results)),
	}
	for _, c := range r.Sent {
		out.Sent = append(out.Sent, newJSONPathCert(c, ""))
	}
	for _, res := range r.Results {
		js := JSONStoreResult{
			ID:       res.Store.ID,
			Name:     res.Store.Name,
			Version:  res.Store.Version,
			Date:     res.Store.Date,
			Verdict:  res.Verdict.String(),
			OK:       res.Verdict == PathValidates,
			Paths:    make([]JSONCertPath, 0, len(res.Paths)),
			Findings: newJSONPathFindings(res.Findings),
		}
		for _, p := range res.Paths {
			jp := JSONCertPath{UsesBundled: p.UsesBundled, Certificates: make([]JSONPathCert, 0, len(p.Certs))}
			for i, c := range p.Certs {
				jp.Certificates = append(jp.Certificates, newJSONPathCert(c, PathCertSource(p, i)))
			}
			js.Paths = append(js.Paths, jp)
		}
		out.Stores = append(out.Stores, js)
	}
	return out
}

// PathCertSource says where the i-th certificate of a path came from:
// "store" for the anchor, then "sent" or "bundled".
func PathCertSource(p CertPath, i int) string {
	switch {
	case i == len(p.Certs)-1:
		return "store"
	case p.Sent[i]:
		return "sent"
	default:
		return "bundled"
	}
}

func newJSONPathCert(c *x509.Certificate, source string) JSONPathCert {
	return JSONPathCert{
		CommonName: commonName(c),
		Issuer:     c.Issuer.CommonName,
		SHA256:     sha256Hex(c),
		NotBefore:  c.NotBefore.UTC(),
		NotAfter:   c.NotAfter.UTC(),
		Source:     source,
	}
}

func newJSONPathFindings(in []PathFinding) []JSONFinding {
	out := make([]JSONFinding, 0, len(in))
	for _, f := range in {
		out = append(out, JSONFinding{
			Problem:   f.Reason.String(),
			Subject:   f.Subject,
			Detail:    f.Detail,
			FetchURLs: f.FetchURLs,
		})
	}
	return out
}
