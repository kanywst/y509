package model

import (
	"crypto/x509"
	"fmt"
	"slices"
	"strings"

	"github.com/dyokto/y509/internal/textwidth"
	"github.com/dyokto/y509/internal/truststore"
	"github.com/dyokto/y509/pkg/certificate"
)

// pathsLineWidth fits a summary line inside the popup's inner width.
const pathsLineWidth = 52

// handlePathsCommand checks the loaded chain against every bundled trust store
// snapshot, one line per store. The chain is every certificate the input held,
// in the order it was served (see pathsInput), whichever one is selected:
// AnalyzePaths picks the leaf and refuses input that holds more than one
// chain. For a live chain the leaf is also checked against the server name
// that was sent, as `y509 paths host:port` does. It shares AnalyzePaths with
// that command and hands it the same input, so the two cannot disagree; the
// command shows the paths themselves.
func (m Model) handlePathsCommand() Model {
	if failure, ok := m.selectedUnparsed(); ok {
		return m.alert(unreadableMessage(failure))
	}
	if len(m.certificates) == 0 {
		return m
	}

	catalog, err := truststore.Load()
	if err != nil {
		return m.alert(fmt.Sprintf("❌  Could not load the bundled trust stores\n\n%v", err))
	}
	opts := certificate.PathsOptions{
		Intermediates: catalog.Intermediates(),
		KnownRoots:    catalog.KnownRoots(),
		DNSName:       m.pathsHost(),
	}
	for _, s := range catalog.Snapshots() {
		opts.Stores = append(opts.Stores, certificate.PathStore{
			ID:            s.ID,
			Name:          s.Name,
			Version:       s.Version,
			Date:          s.Date,
			Roots:         catalog.Roots(s),
			NotServerAuth: catalog.NotServerAuth(s),
			DistrustAfter: catalog.DistrustAfter(s),
		})
	}
	report, err := certificate.AnalyzePaths(m.pathsInput(), opts)
	if err != nil {
		return m.alert(fmt.Sprintf("❌  Could not build paths\n\n%v", err))
	}
	return m.alert(formatPathsSummary(report, opts.DNSName, len(m.unparsed)))
}

// pathsHost is the name the leaf has to be valid for: the SNI name sent when
// the chain came from a server, the same value `y509 paths` takes from the
// connection. Empty for a file or stdin, where there is no name to check.
func (m Model) pathsHost() string {
	if m.conn == nil {
		return ""
	}
	return m.conn.ServerName
}

// pathsInput is the chain in the order it was served, which is what
// AnalyzePaths reports as Sent. The list holds it sorted, so the order comes
// from the chain report; the sorted list is the fallback when there is none.
func (m Model) pathsInput() []*x509.Certificate {
	if m.chainReport != nil && len(m.chainReport.Sent) > 0 {
		return slices.Clone(m.chainReport.Sent)
	}
	chain := make([]*x509.Certificate, 0, len(m.allCertificates))
	for _, c := range m.allCertificates {
		chain = append(chain, c.Certificate)
	}
	return chain
}

// formatPathsSummary is one line per store: a mark, the store, and the verdict
// or the first reason it failed. dnsName is the name the leaf was checked
// against, empty when none was. unparsed counts the blocks the input held that
// could not be read, which the chain checked leaves out.
func formatPathsSummary(r *certificate.PathsReport, dnsName string, unparsed int) string {
	var sb strings.Builder
	leaf := certificate.NameOf(r.Leaf.Subject)
	if textwidth.Width(leaf) > pathsLineWidth-6 {
		leaf = textwidth.Truncate(leaf, pathsLineWidth-7) + "…"
	}
	sb.WriteString("Trust store paths for the loaded chain\n")
	fmt.Fprintf(&sb, "Leaf: %s\n", leaf)
	// Say whether the name was part of the question, so a pass on a file
	// does not read as a pass for some host.
	host := "not checked"
	if dnsName != "" {
		host = dnsName
		if textwidth.Width(host) > pathsLineWidth-6 {
			host = textwidth.Truncate(host, pathsLineWidth-7) + "…"
		}
	}
	fmt.Fprintf(&sb, "Host: %s\n", host)
	sb.WriteString("Go crypto/x509 with each store's roots\n\n")
	for _, res := range r.Results {
		mark, what := "✅", res.Verdict.String()
		switch res.Verdict {
		case certificate.PathValidates:
			// A pass with findings is fragile (a served CA outside its
			// validity, a distrust date read from notBefore), and the
			// popup has to say so as the command does.
			if len(res.Findings) > 0 {
				mark = "⚠️ "
				what += ", " + res.Findings[0].Reason.String()
			}
		case certificate.PathNeedsIntermediate:
			mark = "⚠️ "
		case certificate.PathFails:
			mark = "❌"
			if len(res.Findings) > 0 {
				what = res.Findings[0].Reason.String()
				if res.Findings[0].Subject != "" {
					what += " (" + res.Findings[0].Subject + ")"
				}
			}
		}
		line := fmt.Sprintf("%s %-18s %s", mark, res.Store.ID, what)
		if textwidth.Width(line) > pathsLineWidth {
			line = textwidth.Truncate(line, pathsLineWidth-1) + "…"
		}
		sb.WriteString(line + "\n")
	}
	for _, f := range r.LeafFindings {
		fmt.Fprintf(&sb, "\n⚠️  %s", f.Detail)
	}
	// The verdicts are about what could be read. Say so when that was not
	// everything, as validate does, or a pass would hide the rest.
	if unparsed > 0 {
		fmt.Fprintf(&sb, "\n⚠️  Unreadable blocks in the input: %d.\n   The chain checked leaves them out.", unparsed)
	}
	sb.WriteString("\n`y509 paths` shows every path and reason.")
	return sb.String()
}
