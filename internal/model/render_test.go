package model

import (
	"strings"
	"testing"

	"charm.land/lipgloss/v2"
	"github.com/dyokto/y509/internal/textwidth"
	"github.com/dyokto/y509/pkg/certificate"
)

// sized returns a model with a viewport, since every renderer divides by the
// width and a zero-width model exercises nothing.
func sized(t *testing.T, certCount, width, height int) Model {
	t.Helper()
	m := *NewModel(createTestCertificates(certCount), loadTestConfig(t))
	m.SetDimensions(width, height)
	m.SetReady(true)
	return m
}

func TestSetDimensionsIsReadableThroughTheGetters(t *testing.T) {
	m := sized(t, 1, 120, 40)

	if m.GetWidth() != 120 || m.GetHeight() != 40 {
		t.Errorf("GetWidth()/GetHeight() = %d/%d, want 120/40", m.GetWidth(), m.GetHeight())
	}
}

func TestCertItemFilterValue(t *testing.T) {
	certs := createTestCertificates(1)

	item := certItem{info: certs[0]}
	if got := item.FilterValue(); got == "" {
		t.Error("FilterValue() is empty; the list would have nothing to filter on")
	}

	// Filtering has to stay usable for a certificate with no common name, which
	// is legal and does happen.
	certs[0].Certificate.Subject.CommonName = ""
	blank := certItem{info: certs[0]}
	if got := blank.FilterValue(); got != "(no CN)" {
		t.Errorf("FilterValue() = %q, want the placeholder for a blank CN", got)
	}
}

func TestCertDelegateUpdateIsANoOp(t *testing.T) {
	// The delegate has no state of its own; the model owns it all. If this ever
	// returns a command, something has moved.
	d := certDelegate{}
	if cmd := d.Update(nil, nil); cmd != nil {
		t.Error("certDelegate.Update returned a command")
	}
}

func TestKeyMapHelpIsPopulated(t *testing.T) {
	k := defaultKeyMap()

	short := k.ShortHelp()
	if len(short) == 0 {
		t.Error("ShortHelp() is empty; the status bar hints would be blank")
	}
	full := k.FullHelp()
	if len(full) == 0 {
		t.Fatal("FullHelp() is empty; the help overlay would be blank")
	}
	// The overlay groups bindings into columns, so every group must carry some.
	for i, group := range full {
		if len(group) == 0 {
			t.Errorf("FullHelp() group %d is empty", i)
		}
	}
	// The overlay exists to show more than the status bar hint does.
	var fullCount int
	for _, group := range full {
		fullCount += len(group)
	}
	if fullCount <= len(short) {
		t.Errorf("FullHelp() lists %d bindings against ShortHelp()'s %d; the overlay should show more",
			fullCount, len(short))
	}
}

func TestRenderHelpViewMentionsTheProgram(t *testing.T) {
	m := sized(t, 2, 100, 30)

	got := m.renderHelpView()
	if !strings.Contains(got, "y509") {
		t.Errorf("help view does not name the program:\n%s", got)
	}
	if strings.TrimSpace(got) == "" {
		t.Error("help view is blank")
	}
}

func TestRenderTwoPanesFillsTheWidth(t *testing.T) {
	m := sized(t, 3, 120, 40)

	got := m.renderTwoPanes(20)
	if strings.TrimSpace(got) == "" {
		t.Fatal("renderTwoPanes produced nothing")
	}
	// The panes are joined horizontally, so each line has to carry both.
	// The two panes are sized to divide the viewport exactly, so anything other
	// than the full width means one of them was dropped or mis-sized. A
	// less-than check would let a missing right pane through.
	if w := lipgloss.Width(got); w != m.GetWidth() {
		t.Errorf("rendered width = %d, want the full %d", w, m.GetWidth())
	}
}

func TestRenderSplashScreenAdaptsToTheTerminalSize(t *testing.T) {
	tests := []struct {
		name          string
		width, height int
	}{
		{"comfortable", 120, 40},
		{"narrow", CompactArtWidthThreshold - 1, 40},
		{"short", 120, CompactArtHeightThreshold - 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := sized(t, 1, tt.width, tt.height)

			got := m.renderSplashScreen()
			if strings.TrimSpace(got) == "" {
				t.Fatalf("splash screen is blank at %dx%d", tt.width, tt.height)
			}
			// A splash that overruns the terminal width wraps and turns into
			// noise, which is the whole reason for the compact variant.
			// Measure with lipgloss so the colour escapes do not count as width.
			for _, line := range strings.Split(got, "\n") {
				if w := lipgloss.Width(line); w > tt.width {
					t.Errorf("line is %d wide at width %d: %q", w, tt.width, line)
					break
				}
			}
		})
	}
}

func TestHandleValidateCommandOpensAnAlert(t *testing.T) {
	m := sized(t, 2, 100, 30)

	got := m.handleValidateCommand()

	// The test chain is self-signed, so the trust store will reject it. Either
	// way the user must end up looking at a popup rather than at nothing.
	if got.viewMode != ViewPopup {
		t.Errorf("viewMode = %v, want ViewPopup", got.viewMode)
	}
	if got.popupMessage == "" {
		t.Error("popupMessage is empty; the popup would render blank")
	}
}

func TestHandleValidateCommandWithNoCertificatesIsANoOp(t *testing.T) {
	m := *NewModel(nil, loadTestConfig(t))
	m.SetDimensions(100, 30)

	got := m.handleValidateCommand()

	if got.viewMode == ViewPopup {
		t.Error("opened a popup with nothing loaded")
	}
}

func TestHandleYankCommandCopiesPEMAndConfirms(t *testing.T) {
	m := sized(t, 1, 100, 30)

	got, cmd := m.handleYankCommand()

	if cmd == nil {
		t.Error("no command returned; nothing would reach the clipboard")
	}
	if got.viewMode != ViewPopup || got.popupType != PopupAlert {
		t.Errorf("viewMode/popupType = %v/%v, want ViewPopup/PopupAlert", got.viewMode, got.popupType)
	}
	// The confirmation names what was copied and how much, which is how the user
	// tells a successful yank from a silent one.
	if !strings.Contains(got.popupMessage, "Copied PEM") {
		t.Errorf("popupMessage = %q, want it to confirm the copy", got.popupMessage)
	}
	if !strings.Contains(got.popupMessage, "Bytes:") {
		t.Errorf("popupMessage = %q, want it to report the size", got.popupMessage)
	}
}

func TestHandleYankCommandWithNoCertificatesIsANoOp(t *testing.T) {
	m := *NewModel(nil, loadTestConfig(t))

	got, cmd := m.handleYankCommand()

	if cmd != nil {
		t.Error("returned a clipboard command with nothing selected")
	}
	if got.viewMode == ViewPopup {
		t.Error("opened a popup with nothing loaded")
	}
}

func TestHandlePathsCommandOpensAnAlert(t *testing.T) {
	m := sized(t, 1, 100, 30)

	got := m.handlePathsCommand()

	if got.viewMode != ViewPopup {
		t.Errorf("viewMode = %v, want ViewPopup", got.viewMode)
	}
	for _, want := range []string{"Trust store paths", "curl-2026-12-03", "chrome-45"} {
		if !strings.Contains(got.popupMessage, want) {
			t.Errorf("popup lacks %q:\n%s", want, got.popupMessage)
		}
	}
	for _, line := range strings.Split(got.popupMessage, "\n") {
		if textwidth.Width(line) > pathsLineWidth {
			t.Errorf("line wider than the popup: %q", line)
		}
	}
}

// TestHandlePathsCommandRefusesTwoChains: two unrelated certificates are two
// chains, and a verdict on one of them would hide the other.
func TestHandlePathsCommandRefusesTwoChains(t *testing.T) {
	m := sized(t, 2, 100, 30)

	got := m.handlePathsCommand()

	if !strings.Contains(got.popupMessage, "Could not build paths") ||
		!strings.Contains(got.popupMessage, "separate chains") {
		t.Errorf("popup does not refuse two chains:\n%s", got.popupMessage)
	}
}

// TestHandlePathsCommandIgnoresTheSelection: the chain checked is the loaded
// chain, so selecting the intermediate or the root must not change the leaf
// the popup reports.
func TestHandlePathsCommandIgnoresTheSelection(t *testing.T) {
	leaf, intermediate, root := testChain(t)
	m := *NewModel([]*certificate.Info{intermediate, leaf, root}, loadTestConfig(t))
	m.SetDimensions(100, 30)
	m.SetReady(true)

	for i := range m.certificates {
		m.list.Select(i)
		got := m.handlePathsCommand()
		if !strings.Contains(got.popupMessage, "Leaf: leaf.example.com") {
			t.Errorf("row %d (%s): popup does not name the leaf:\n%s",
				i, m.certificates[i].Certificate.Subject.CommonName, got.popupMessage)
		}
	}
}

// TestPathsInputKeepsTheServedOrder: the list is sorted, but Sent has to be
// the order the chain was served in, as it is for `y509 paths`.
func TestPathsInputKeepsTheServedOrder(t *testing.T) {
	leaf, intermediate, root := testChain(t)
	served := []*certificate.Info{intermediate, root, leaf}
	m := *NewModel(served, loadTestConfig(t))
	if m.allCertificates[0].Certificate.Equal(intermediate.Certificate) {
		t.Fatal("the list is not sorted; the test proves nothing")
	}

	got := m.pathsInput()
	if len(got) != len(served) {
		t.Fatalf("pathsInput holds %d certificates, want %d", len(got), len(served))
	}
	for i, c := range served {
		if !got[i].Equal(c.Certificate) {
			t.Errorf("pathsInput[%d] = %s, want %s (served order)", i,
				got[i].Subject.CommonName, c.Certificate.Subject.CommonName)
		}
	}

	// Without a chain report, the sorted list is what there is.
	m.chainReport = nil
	if got := m.pathsInput(); len(got) != 3 || !got[0].Equal(leaf.Certificate) {
		t.Errorf("fallback does not use the sorted list: %v", got)
	}
}

// TestHandlePathsCommandChecksTheServerName: a live chain whose leaf does not
// cover the name sent fails every store, as `y509 paths host:port` does, and a
// file says the name was not checked.
func TestHandlePathsCommandChecksTheServerName(t *testing.T) {
	leaf, intermediate, root := testChain(t)
	m := *NewModel([]*certificate.Info{leaf, intermediate, root}, loadTestConfig(t))
	m.SetDimensions(100, 30)
	m.SetReady(true)

	if host := m.pathsHost(); host != "" {
		t.Errorf("pathsHost for a file = %q, want empty", host)
	}
	if got := m.handlePathsCommand(); !strings.Contains(got.popupMessage, "Host: not checked") {
		t.Errorf("a file's popup does not say the name was not checked:\n%s", got.popupMessage)
	}

	m.SetConnection(&certificate.ConnectResult{Address: "other.example.com:443", ServerName: "other.example.com"})
	if host := m.pathsHost(); host != "other.example.com" {
		t.Errorf("pathsHost = %q, want the SNI name", host)
	}
	got := m.handlePathsCommand()
	if !strings.Contains(got.popupMessage, "Host: other.example.com") {
		t.Errorf("popup does not name the host checked:\n%s", got.popupMessage)
	}
	if strings.Contains(got.popupMessage, "✅") || !strings.Contains(got.popupMessage, "hostname mismatch") {
		t.Errorf("a leaf for another name must fail on the hostname:\n%s", got.popupMessage)
	}
}

// TestHandlePathsCommandNotesUnreadableBlocks: a pass on what parsed must not
// read as a pass on the whole input.
func TestHandlePathsCommandNotesUnreadableBlocks(t *testing.T) {
	m := sized(t, 1, 100, 30)
	if got := m.handlePathsCommand(); strings.Contains(got.popupMessage, "Unreadable") {
		t.Errorf("notice shown though everything parsed:\n%s", got.popupMessage)
	}

	m.SetUnparsed([]certificate.ParseFailure{failureFixture()})
	m.list.Select(0)
	got := m.handlePathsCommand()
	if !strings.Contains(got.popupMessage, "Unreadable blocks in the input: 1.") {
		t.Errorf("popup does not admit the unreadable block:\n%s", got.popupMessage)
	}
	for _, line := range strings.Split(got.popupMessage, "\n") {
		if textwidth.Width(line) > pathsLineWidth {
			t.Errorf("line wider than the popup: %q", line)
		}
	}
}

// TestPathsSummaryMarksAFragilePass: a store that validates with a finding is
// not a plain ✅.
func TestPathsSummaryMarksAFragilePass(t *testing.T) {
	leaf, _, _ := testChain(t)
	r := &certificate.PathsReport{Leaf: leaf.Certificate, Results: []certificate.StoreResult{
		{Store: certificate.PathStore{ID: "fragile"}, Verdict: certificate.PathValidates,
			Findings: []certificate.PathFinding{{Reason: certificate.ReasonDistrustDateApprox}}},
		{Store: certificate.PathStore{ID: "clean"}, Verdict: certificate.PathValidates},
	}}
	got := formatPathsSummary(r, "", 0)
	if !strings.Contains(got, "⚠️  fragile") || !strings.Contains(got, "validates, distrust date") {
		t.Errorf("fragile pass not marked:\n%s", got)
	}
	if !strings.Contains(got, "✅ clean") {
		t.Errorf("clean pass lost its ✅:\n%s", got)
	}
}

func TestHandlePathsCommandWithNoCertificatesIsANoOp(t *testing.T) {
	m := *NewModel(nil, loadTestConfig(t))
	m.SetDimensions(100, 30)

	if got := m.handlePathsCommand(); got.viewMode == ViewPopup {
		t.Error("opened a popup with nothing loaded")
	}
}
