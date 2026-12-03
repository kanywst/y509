package truststore

import (
	"encoding/pem"
	"testing"
)

// FuzzReadIntermediates feeds --intermediates input: a PEM bundle or a CCADB
// CSV report, both downloaded from outside. It must never panic, and whatever
// it returns must be CA certificates.
func FuzzReadIntermediates(f *testing.F) {
	c, err := Load()
	if err != nil {
		f.Fatal(err)
	}
	inter := c.Intermediates()[0]
	pemText := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: inter.Raw})
	f.Add(pemText)
	f.Add([]byte(`"PEM Info"` + "\n" + `"'` + string(pemText) + `'"` + "\n"))
	f.Add([]byte(`"X.509 Certificate (PEM)",` + "\n" + `"` + string(pemText) + `",` + "\n"))
	f.Add([]byte(`"a","b` + "\n"))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		certs, skipped, err := ReadIntermediates(data)
		if err != nil && len(certs) != 0 {
			t.Fatal("certificates returned with an error")
		}
		if skipped < 0 {
			t.Fatal("negative skip count")
		}
		for _, cert := range certs {
			if !cert.IsCA {
				t.Fatal("a certificate that is not a CA came back")
			}
		}
	})
}
