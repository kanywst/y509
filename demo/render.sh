#!/usr/bin/env bash
# Renders demo/demo.tape into the README demo GIFs, once per theme:
#   demo/demo-dark.gif   shown when GitHub is in dark mode
#   demo/demo-light.gif  shown otherwise
#
# Needs vhs v0.12.1 (and its ttyd, ffmpeg and Chrome). gifsicle is used when
# present to shrink the GIFs losslessly. Copied from dyokto/.github demo-kit;
# change this repository's demo in demo/demo.tape and demo/setup.sh only.
#
#   demo/render.sh          both themes
#   demo/render.sh dark     one theme
set -euo pipefail
cd "$(dirname "$0")/.."

want_vhs=v0.12.1
command -v vhs >/dev/null || { echo "render.sh: vhs not found (want $want_vhs)" >&2; exit 1; }
have_vhs=$(vhs --version | awk '{print $3}')
if [ "$have_vhs" != "$want_vhs" ]; then
  echo "render.sh: vhs $have_vhs, demos are pinned to $want_vhs" >&2
  # vhs v0.12.0 played whole tapes and exited 0 without writing the GIF, so
  # an unpinned vhs is an error where nobody looks at the output.
  [ -z "${CI:-}" ] || exit 1
fi

vhs validate demo/demo.tape

themes=("$@")
[ ${#themes[@]} -gt 0 ] || themes=(dark light)

for theme in "${themes[@]}"; do
  [ -f "demo/style/$theme.tape" ] || { echo "render.sh: no theme $theme" >&2; exit 1; }
  # vhs reads Source paths from the working directory, so the wrapper tape
  # stays in demo/ and the repository root stays the working directory.
  wrapper="demo/.render-$theme.tape"
  trap 'rm -f demo/.render-*.tape' EXIT
  {
    echo "Output demo/demo-$theme.gif"
    echo "Source demo/style/common.tape"
    echo "Source demo/style/$theme.tape"
    echo "Source demo/demo.tape"
  } >"$wrapper"
  gif="demo/demo-$theme.gif"
  # Remove the old GIF first: vhs can print "Creating ..." and exit 0 having
  # written nothing, and a stale file would then pass the checks below.
  rm -f "$gif"
  vhs "$wrapper"
  if [ ! -s "$gif" ] || [ "$(head -c 4 "$gif")" != "GIF8" ] || [ "$(tail -c 1 "$gif")" != ";" ]; then
    echo "render.sh: vhs did not write a complete $gif" >&2
    exit 1
  fi
  if command -v gifsicle >/dev/null; then
    gifsicle -O3 --batch "$gif"
  fi
  ls -l "$gif"
done
