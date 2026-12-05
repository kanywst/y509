# The README demo. Render with demo/render.sh (vhs v0.12.1); the theme and
# shared settings come from demo/style/. Set lines go first: vhs ignores a
# Set that comes after any other command.
Set Width 1200
Set Height 800
Require go

# Build y509 and write the demo bundle out of sight. The marker is split with
# quotes so it only appears in the command's output, never in the typed line,
# or Wait would match the moment it was typed. A cold module cache downloads
# every dependency first, hence the long timeout. A failed setup never prints
# the marker, so the render fails.
Hide
Type `source demo/setup.sh && echo "SETUP""_OK"`
Enter
Wait+Screen@300s /SETUP_OK/
Type "clear"
Enter
Sleep 300ms
Show

# The bundle a server sends: three leaves, the intermediate and the root, out
# of order and with the root included.
Type "y509 testdata/demo/certs.pem"
Sleep 500ms
Enter
Sleep 2s

# Walk the list: sorted leaf-first, one leaf expired, one about to.
Type "j"
Sleep 500ms
Type "j"
Sleep 500ms
Type "j"
Sleep 500ms
Type "j"
Sleep 800ms
Type "k"
Sleep 400ms
Type "k"
Sleep 400ms
Type "k"
Sleep 400ms
Type "k"
Sleep 800ms

# Validate the valid leaf: the chain links up to a root that is not in the
# system trust store.
Type "v"
Sleep 3.5s
Enter
Sleep 600ms

# Cycle the details pane to Findings: how the chain was served (out of
# order, root included), which a plain verify does not report.
Type "]"
Sleep 600ms
Type "]"
Sleep 600ms
Type "]"
Sleep 600ms
Type "]"
Sleep 600ms
Type "]"
Sleep 5s

# Quit out of sight, so the last frame is the findings.
Hide
Type "q"
Wait
Type "demo_cleanup"
Enter
Wait
