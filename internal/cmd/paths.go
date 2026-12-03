package cmd

import (
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/dyokto/y509/internal/textwidth"
	"github.com/dyokto/y509/internal/truststore"
	"github.com/dyokto/y509/pkg/certificate"
	"github.com/spf13/cobra"
)

// maxPathsShown caps the paths printed per store in text mode. --json lists
// every one.
const maxPathsShown = 3

var pathsCmd = &cobra.Command{
	Use:   "paths [file | host:port]",
	Short: "Check a chain against versioned client trust stores",
	Long: `Build every certification path from the leaf to each bundled trust store's
roots, and say per store whether the chain validates and, if not, why.

The stores are dated snapshots bundled with y509: curl's CA bundle, Python's
certifi, Debian's ca-certificates, OpenJDK's cacerts and the Chrome Root Store,
several versions each. Nothing is fetched. --list-stores shows them.

Paths may use what the server sent and a bundled set of intermediates and
cross-signs (the ISRG and Let's Encrypt hierarchy). A store that validates only
through a bundled certificate is reported as "needs intermediate": browsers
fetch or preload it, curl, Go, Java and Python do not.

Paths are built with Go's crypto/x509, so a result means "a standards path
builder with this store's roots", not the client's own verifier.

A store's distrust-after date is compared with the leaf's notBefore, which the
issuer sets; Chrome uses the earliest SCT timestamp. A pass under such a root
is reported with a "distrust date from notBefore" finding.

The exit status is 0 when every selected store validates the chain as sent
and every certificate in the input could be read. Findings on a store that
validates (a served CA outside its validity, a distrust date read from
notBefore, a lifetime over the BR limit) are printed but do not change it;
gate on them with --json. The leaf is checked against a hostname only for a
live target or with --host; the Host line says which.

  y509 paths example.com:443
  y509 paths chain.pem --store curl,debian-12
  y509 paths chain.pem --at 2026-03-01 --json`,
	Args: cobra.MaximumNArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		catalog, err := truststore.Load()
		if err != nil {
			return err
		}
		list, err := cmd.Flags().GetBool("list-stores")
		if err != nil {
			return err
		}
		if list {
			return writeStoreList(cmd.OutOrStdout(), catalog)
		}

		opts, err := pathsOptionsFromFlags(cmd, catalog)
		if err != nil {
			return err
		}
		source, err := loadInput(cmd, args)
		if err != nil {
			return err
		}
		if opts.DNSName == "" {
			opts.DNSName = source.Host
		}
		certs := make([]*x509.Certificate, 0, len(source.Certs))
		for _, c := range source.Certs {
			certs = append(certs, c.Certificate)
		}
		report, err := certificate.AnalyzePaths(certs, opts)
		if err != nil {
			return err
		}

		asJSON, err := cmd.Flags().GetBool("json")
		if err != nil {
			return err
		}
		if asJSON {
			enc := json.NewEncoder(cmd.OutOrStdout())
			enc.SetIndent("", "  ")
			enc.SetEscapeHTML(false)
			out := certificate.NewJSONPaths(source.Host, report)
			// Nil when everything parsed, which leaves the key out, as in
			// validate.
			out.Unparsed = certificate.NewJSONUnparsed(source.Unparsed)
			if err := enc.Encode(out); err != nil {
				return fmt.Errorf("failed to write JSON: %w", err)
			}
		} else if err := writePathsText(cmd.OutOrStdout(), report, opts.DNSName, source.Unparsed); err != nil {
			return err
		}

		return pathsVerdict(report, source.Unparsed)
	},
}

// pathsVerdict turns the report into the exit status. It fails closed: a
// report with no stores in it has validated nothing, and a verdict on a chain
// that is missing a block the input held is not a verdict on what was sent,
// so both are errors rather than a pass.
func pathsVerdict(report *certificate.PathsReport, unparsed []certificate.ParseFailure) error {
	if len(report.Results) == 0 {
		return errors.New("no trust store was checked")
	}
	if notice := describeUnparsed(unparsed); notice != "" {
		return fmt.Errorf("%s, so the chain checked is not all the input held", notice)
	}
	failed := 0
	for _, r := range report.Results {
		if r.Verdict != certificate.PathValidates {
			failed++
		}
	}
	if failed > 0 {
		return fmt.Errorf("%d of %d trust stores do not validate the chain as sent", failed, len(report.Results))
	}
	return nil
}

// pathsOptionsFromFlags turns --store, --at, --host and --intermediates into
// analysis options.
func pathsOptionsFromFlags(cmd *cobra.Command, catalog *truststore.Catalog) (certificate.PathsOptions, error) {
	var opts certificate.PathsOptions

	list, err := cmd.Flags().GetString("store")
	if err != nil {
		return opts, err
	}
	var names []string
	if list != "" {
		names = strings.Split(list, ",")
	}
	snapshots, err := catalog.Select(names)
	if err != nil {
		return opts, err
	}
	for _, s := range snapshots {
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
	opts.Intermediates = catalog.Intermediates()
	opts.KnownRoots = catalog.KnownRoots()

	extra, err := cmd.Flags().GetString("intermediates")
	if err != nil {
		return opts, err
	}
	if extra != "" {
		data, err := certificate.ReadInput(extra)
		if err != nil {
			return opts, err
		}
		certs, skipped, err := truststore.ReadIntermediates(data)
		if err != nil {
			return opts, fmt.Errorf("reading intermediates from %s: %w", extra, err)
		}
		// On stderr, so --json output still parses. Skipping fails closed,
		// but a path that needed one of these would fail with no clue why.
		if skipped > 0 {
			if _, err := fmt.Fprintf(cmd.ErrOrStderr(), "Note: --intermediates %s: %d skipped as unreadable, not a CA certificate, or a malformed row\n",
				extra, skipped); err != nil {
				return opts, err
			}
		}
		opts.Intermediates = append(opts.Intermediates, certs...)
	}

	at, err := cmd.Flags().GetString("at")
	if err != nil {
		return opts, err
	}
	if opts.CurrentTime, err = parseAt(at); err != nil {
		return opts, err
	}

	opts.DNSName, err = cmd.Flags().GetString("host")
	return opts, err
}

// parseAt reads --at as RFC 3339 or a bare date (midnight UTC). Empty is now.
func parseAt(s string) (time.Time, error) {
	if s == "" {
		return time.Time{}, nil
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t, nil
	}
	t, err := time.Parse("2006-01-02", s)
	if err != nil {
		return time.Time{}, fmt.Errorf("--at %q: want RFC 3339 or YYYY-MM-DD", s)
	}
	return t, nil
}

func writeStoreList(w io.Writer, catalog *truststore.Catalog) error {
	var sb strings.Builder
	rows := [][]string{{"STORE", "VERSION", "DATE", "ROOTS", "SOURCE"}}
	for _, s := range catalog.Snapshots() {
		rows = append(rows, []string{s.ID, s.Version, s.Date, fmt.Sprint(len(s.Roots)), s.Source})
	}
	writeTable(&sb, rows)
	_, err := io.WriteString(w, sb.String())
	return err
}

// writePathsText renders the report. dnsName is the name the leaf was checked
// against, empty when none was. It is built in memory and written once,
// so a failed write is one error to return rather than one per line.
func writePathsText(w io.Writer, r *certificate.PathsReport, dnsName string, unparsed []certificate.ParseFailure) error {
	var sb strings.Builder
	fmt.Fprintf(&sb, "Leaf:     %s (issued by %s)\n", certificate.NameOf(r.Leaf.Subject), certificate.NameOf(r.Leaf.Issuer))
	sent := make([]string, 0, len(r.Sent))
	for _, c := range r.Sent {
		sent = append(sent, certificate.NameOf(c.Subject))
	}
	fmt.Fprintf(&sb, "Sent:     %s\n", strings.Join(sent, ", "))
	// Sent is only what parsed. Say so when that was not everything, or the
	// line describes a chain the input did not hold.
	if notice := describeUnparsed(unparsed); notice != "" {
		fmt.Fprintf(&sb, "Unread:   %s\n", notice)
	}
	// Say whether the name was part of the question, so a pass on a file
	// does not read as a pass for some host.
	host := dnsName
	if host == "" {
		host = "not checked (pass --host to check one)"
	}
	fmt.Fprintf(&sb, "Host:     %s\n", host)
	fmt.Fprintf(&sb, "Time:     %s\n", r.Time.UTC().Format(time.RFC3339))
	fmt.Fprintln(&sb, "Verifier: Go crypto/x509 with each store's roots, not the client's own verifier")
	for _, f := range r.LeafFindings {
		fmt.Fprintf(&sb, "⚠️  %s: %s\n", f.Reason, f.Detail)
	}
	fmt.Fprintln(&sb)

	rows := [][]string{{"STORE", "VERSION", "RESULT"}}
	for _, res := range r.Results {
		rows = append(rows, []string{res.Store.ID, res.Store.Version, verdictCell(res)})
	}
	writeTable(&sb, rows)

	for _, res := range r.Results {
		fmt.Fprintf(&sb, "\n%s (%s %s): %s\n", res.Store.ID, res.Store.Name, res.Store.Version, res.Verdict)
		for i, p := range res.Paths {
			if i == maxPathsShown {
				fmt.Fprintf(&sb, "  ... %d more paths (--json lists all)\n", len(res.Paths)-maxPathsShown)
				break
			}
			fmt.Fprintf(&sb, "  path %d: %s\n", i+1, formatPath(p))
		}
		for _, f := range res.Findings {
			fmt.Fprintf(&sb, "  • %s: %s\n", f.Reason, f.Detail)
			for _, u := range f.FetchURLs {
				fmt.Fprintf(&sb, "    fetch from: %s\n", u)
			}
		}
	}
	_, err := io.WriteString(w, sb.String())
	return err
}

func verdictCell(res certificate.StoreResult) string {
	var reasons []string
	for _, f := range res.Findings {
		if s := f.Reason.String(); !strings.Contains(strings.Join(reasons, ","), s) {
			reasons = append(reasons, s)
		}
	}
	mark := "❌"
	switch res.Verdict {
	case certificate.PathValidates:
		mark = "✅"
	case certificate.PathNeedsIntermediate:
		mark = "⚠️ "
	}
	cell := mark + " " + res.Verdict.String()
	if len(reasons) > 0 {
		cell += ": " + strings.Join(reasons, ", ")
	}
	return cell
}

func formatPath(p certificate.CertPath) string {
	parts := make([]string, len(p.Certs))
	for i, c := range p.Certs {
		parts[i] = fmt.Sprintf("%s [%s]", certificate.NameOf(c.Subject), certificate.PathCertSource(p, i))
	}
	return strings.Join(parts, " -> ")
}

// writeTable pads columns by display width, as inventory does.
func writeTable(w *strings.Builder, rows [][]string) {
	var widths []int
	for _, row := range rows {
		for i, c := range row {
			if i >= len(widths) {
				widths = append(widths, 0)
			}
			widths[i] = max(widths[i], textwidth.Width(c))
		}
	}
	for _, row := range rows {
		var sb strings.Builder
		for i, c := range row {
			if i > 0 {
				sb.WriteString("  ")
			}
			sb.WriteString(c)
			sb.WriteString(strings.Repeat(" ", widths[i]-textwidth.Width(c)))
		}
		fmt.Fprintln(w, strings.TrimRight(sb.String(), " "))
	}
}

func init() {
	// A comma-separated string rather than a StringSlice, so it reads the same
	// as every other flag here.
	pathsCmd.Flags().String("store", "", "Trust stores to check, comma-separated IDs or families (default: all; see --list-stores)")
	pathsCmd.Flags().Bool("list-stores", false, "List the bundled trust store snapshots and exit")
	pathsCmd.Flags().Bool("json", false, "Emit the result as JSON instead of text")
	pathsCmd.Flags().String("at", "", "Verify at this time instead of now (RFC 3339 or YYYY-MM-DD)")
	pathsCmd.Flags().String("host", "", "Also check that the leaf is valid for this hostname")
	pathsCmd.Flags().String("intermediates", "",
		"Extra intermediates for path building: a PEM bundle or a CCADB CSV report with a PEM column")
	RootCmd.AddCommand(pathsCmd)
}
