Output demo.gif

Set FontSize 16
Set Width 1200
Set Height 800
Set Padding 20
Set TypingSpeed 75ms
Set Theme "Catppuccin Mocha"
Set WindowBar Colorful
Set WindowBarSize 40
Set BorderRadius 10

# Build and generate fresh certificates, all hidden. Each step waits for an
# explicit marker rather than a fixed sleep: on a cold module cache the first go
# command downloads every dependency, which took far longer than the old Sleeps
# and spilled the download log into the visible recording. The generous
# timeouts cover a cold cache without assuming anything about how long it takes.
# The marker is split with quotes ("TAPE""_x") so the string only appears in the
# command's output, never in the typed command line -- otherwise Wait would
# match the moment it was typed, before the command had run.
Hide
Type `go mod download && echo "TAPE""_DL"`
Enter
Wait+Screen@300s /TAPE_DL/
Type `go run scripts/gen_demo_certs.go && echo "TAPE""_GEN"`
Enter
Wait+Screen@120s /TAPE_GEN/
Type `go build -o y509 ./cmd/y509 && export PATH="$PWD:$PATH" && echo "TAPE""_BUILD"`
Enter
Wait+Screen@120s /TAPE_BUILD/
Ctrl+L
Show

# Launch
Type "y509 testdata/demo/certs.pem"
Sleep 500ms
Enter
Sleep 2s

# 1. Navigate certificate list
Type "j"
Sleep 400ms
Type "j"
Sleep 400ms
Type "j"
Sleep 400ms
Type "k"
Sleep 400ms

# 2. Switch to details pane and browse tabs, ending on Findings: the demo
# bundle is sent out of order with the root included, which is what the
# tab is for
Type "]"
Sleep 1s
Type "]"
Sleep 1s
Type "]"
Sleep 1s
Type "]"
Sleep 1500ms
Type "]"
Sleep 3s

# 3. Search
Type "/"
Sleep 500ms
Type "root"
Sleep 500ms
Enter
Sleep 1.5s
Escape
Sleep 500ms

# 4. Filter
Type "f"
Sleep 500ms
Type "expired"
Sleep 500ms
Enter
Sleep 1.5s
Escape
Sleep 500ms

# 5. Validate
Type "v"
Sleep 2.5s
Enter
Sleep 500ms

# 6. Yank current cert as PEM (OSC52)
Type "y"
Sleep 1800ms
Enter
Sleep 500ms

# 7. Export via huh form (Filename + Format select), submit and dismiss
Type "e"
Sleep 1s
Type "demo-cert"
Sleep 800ms
Enter
Sleep 600ms
Down
Sleep 600ms
Enter
Sleep 1500ms
Enter
Sleep 600ms

# 8. Help (auto-generated from key.Binding)
Type "?"
Sleep 2s
Escape
Sleep 500ms

# Quit
Type "q"
