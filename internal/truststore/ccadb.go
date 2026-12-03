package truststore

import (
	"bytes"
	"crypto/x509"
	"encoding/csv"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"strings"
)

// ccadbPEMColumns are the header names CCADB reports use for the certificate
// itself. PublicAllIntermediateCertsWithPEMCSV calls it "PEM Info";
// AllCertificatePEMsCSVFormat calls it "X.509 Certificate (PEM)".
var ccadbPEMColumns = []string{"PEM Info", "X.509 Certificate (PEM)"}

// ReadIntermediates reads extra intermediates for path building from a PEM
// bundle or from a CCADB CSV report with a PEM column, such as
// https://ccadb.my.salesforce-sites.com/mozilla/PublicAllIntermediateCertsWithPEMCSV.
//
// Only CA certificates are kept (RFC 5280 section 4.2.1.9: a certificate that
// is not a CA cannot issue one). A block or row that does not parse is
// skipped, since one bad row in a five-megabyte report should not cost the
// rest; skipped counts those and the certificates that are not CAs, so the
// caller can say the input was not all used. ErrNoCertificates is returned if
// nothing usable is left. The input is untrusted and is fuzzed.
func ReadIntermediates(data []byte) (certs []*x509.Certificate, skipped int, err error) {
	trimmed := bytes.TrimSpace(data)
	var pems [][]byte
	csvRows := !bytes.HasPrefix(trimmed, []byte("-----BEGIN"))
	if !csvRows {
		pems = [][]byte{trimmed}
	} else {
		if pems, skipped, err = ccadbPEMs(trimmed); err != nil {
			return nil, 0, err
		}
	}

	var out []*x509.Certificate
	seen := map[string]bool{}
	for _, chunk := range pems {
		rest := chunk
		found := false
		for {
			var block *pem.Block
			block, rest = pem.Decode(rest)
			if block == nil {
				break
			}
			if block.Type != "CERTIFICATE" {
				continue
			}
			found = true
			cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil || !cert.IsCA {
				skipped++
				continue
			}
			fp := Fingerprint(cert)
			if seen[fp] {
				continue
			}
			seen[fp] = true
			out = append(out, cert)
		}
		// A report row whose PEM column holds no certificate at all.
		if csvRows && !found {
			skipped++
		}
	}
	if len(out) == 0 {
		return nil, skipped, ErrNoCertificates
	}
	return out, skipped, nil
}

// ccadbPEMs returns the PEM column of every row of a CCADB CSV report, and
// how many rows were malformed or had no PEM column.
func ccadbPEMs(data []byte) ([][]byte, int, error) {
	r := csv.NewReader(bytes.NewReader(data))
	// CCADB rows carry a trailing comma, so the field count varies by report.
	r.FieldsPerRecord = -1
	r.LazyQuotes = true
	header, err := r.Read()
	if err != nil {
		return nil, 0, fmt.Errorf("not a PEM bundle or a CCADB CSV report: %w", err)
	}
	col := -1
	for i, name := range header {
		for _, want := range ccadbPEMColumns {
			if strings.EqualFold(strings.TrimSpace(name), want) {
				col = i
			}
		}
	}
	if col < 0 {
		return nil, 0, fmt.Errorf("not a PEM bundle or a CCADB CSV report: no %q column", ccadbPEMColumns[0])
	}

	var out [][]byte
	skipped := 0
	for {
		row, err := r.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			var perr *csv.ParseError
			if errors.As(err, &perr) {
				// A malformed row; the reader resumes at the next line.
				skipped++
				continue
			}
			return nil, 0, err
		}
		if col >= len(row) {
			skipped++
			continue
		}
		// CCADB sometimes wraps the PEM in single quotes.
		out = append(out, []byte(strings.Trim(row[col], "' ")))
	}
	return out, skipped, nil
}
