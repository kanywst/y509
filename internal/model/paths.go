package model

import (
	"crypto/x509"
	"fmt"
	"strings"

	"github.com/dyokto/y509/internal/textwidth"
	"github.com/dyokto/y509/pkg/certificate"
	"github.com/dyokto/y509/pkg/truststore"
)

// pathsLineWidth fits a summary line inside the popup's inner width.
const pathsLineWidth = 52

// handlePathsCommand checks the chain the selected certificate sits in against
// every bundled trust store snapshot, one line per store. It shares
// AnalyzePaths with `y509 paths` so the two cannot disagree; the command shows
// the paths themselves.
func (m Model) handlePathsCommand() Model {
	if failure, ok := m.selectedUnparsed(); ok {
		return m.alert(unreadableMessage(failure))
	}
	if len(m.certificates) == 0 {
		return m
	}

	leaf := m.certificates[m.list.Index()].Certificate
	chain := []*x509.Certificate{leaf}
	for _, c := range m.allCertificates {
		if !c.Certificate.Equal(leaf) {
			chain = append(chain, c.Certificate)
		}
	}

	catalog, err := truststore.Load()
	if err != nil {
		return m.alert(fmt.Sprintf("❌  Could not load the bundled trust stores\n\n%v", err))
	}
	opts := certificate.PathsOptions{
		Intermediates: catalog.Intermediates(),
		KnownRoots:    catalog.KnownRoots(),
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
	report, err := certificate.AnalyzePaths(chain, opts)
	if err != nil {
		return m.alert(fmt.Sprintf("❌  Could not build paths\n\n%v", err))
	}
	return m.alert(formatPathsSummary(report))
}

// formatPathsSummary is one line per store: a mark, the store, and the verdict
// or the first reason it failed.
func formatPathsSummary(r *certificate.PathsReport) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "Trust store paths for %s\n", r.Leaf.Subject.CommonName)
	sb.WriteString("Go crypto/x509 with each store's roots\n\n")
	for _, res := range r.Results {
		mark, what := "✅", res.Verdict.String()
		switch res.Verdict {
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
	sb.WriteString("\n`y509 paths` shows every path and reason.")
	return sb.String()
}
