# Settings shared by every dyokto README demo. Keep in sync with
# dyokto/.github demo-kit; change a demo's size in its own demo.tape.
Set Shell bash
Set FontFamily "JetBrains Mono"
Set FontSize 16
Set LineHeight 1.25
Set Width 1200
Set Height 640
Set Padding 28
Set CursorBlink false
Set TypingSpeed 40ms
# At the default 50 fps vhs v0.12.1 drops frames and the GIF plays up to three
# times too fast (charmbracelet/vhs#88). Measured on a 1280x920 tape: 50 fps
# gave 3.3 s for 11.5 s of script, 25 fps gave 11.4 s.
Set Framerate 25
Set WaitTimeout 30s
# setup.sh sets PS1 to an orange "$ ". Plain Wait then means "the command
# finished and the prompt is back" (vhs trims the trailing space).
Set WaitPattern /^\$\s*$/
