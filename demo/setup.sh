# shellcheck shell=bash
# Sourced, hidden, at the start of demo/demo.tape: builds y509 into a
# throwaway directory and writes the demo bundle with
# scripts/gen_demo_certs.go. The bundle is dated from the start of the UTC day
# with fixed keys, so the story never changes and a render is repeatable
# within a day. Nothing leaves the machine.
# Build output goes to build.log: on a cold module cache "go: downloading"
# lines would scroll the SETUP_OK marker out of what the tape waits on.
demo_dir=$(mktemp -d "${TMPDIR:-/tmp}/y509-demo.XXXXXX")
go build -o "$demo_dir/y509" ./cmd/y509 >>"$demo_dir/build.log" 2>&1 || { tail -20 "$demo_dir/build.log"; return 1; }
go run scripts/gen_demo_certs.go 2>/dev/null || return 1
export PATH="$demo_dir:$PATH"

# y509's default theme is Catppuccin Mocha, made for dark terminals. Ask the
# terminal for its background (OSC 11) and, on a light one, set Catppuccin
# Latte through the theme config, as a user would in ~/.y509.yaml.
demo_bg=
printf '\e]11;?\a' >/dev/tty
IFS= read -rs -t 2 -d '\' demo_bg </dev/tty || true
case $demo_bg in
*rgb:[89a-fA-F]*)
  export Y509_THEME_TEXT='#4c4f69' Y509_THEME_BORDER='#9ca0b0' \
    Y509_THEME_BORDER_FOCUS='#1e66f5' Y509_THEME_BACKGROUND='#eff1f5' \
    Y509_THEME_STATUS_BAR='#e6e9ef' Y509_THEME_STATUS_BAR_TEXT='#4c4f69' \
    Y509_THEME_COMMAND_BAR='#ccd0da' Y509_THEME_COMMAND_BAR_TEXT='#4c4f69' \
    Y509_THEME_ERROR='#d20f39' Y509_THEME_HIGHLIGHT='#1e66f5' \
    Y509_THEME_HIGHLIGHT_TEXT='#eff1f5' Y509_THEME_HIGHLIGHT_DIM='#ccd0da' \
    Y509_THEME_STATUS_VALID='#40a02b' Y509_THEME_STATUS_WARNING='#df8e1d' \
    Y509_THEME_STATUS_EXPIRED='#d20f39' Y509_THEME_TITLE='#04a5e5' \
    Y509_THEME_SECTION_TITLE='#7287fd' Y509_THEME_DETAIL_KEY='#7c7f93' \
    Y509_THEME_LIST_ROW_ALT='#e6e9ef'
  ;;
esac

export PS1='\[\e[38;2;255;91;20m\]$\[\e[0m\] '
demo_cleanup() { rm -rf "$demo_dir"; }
