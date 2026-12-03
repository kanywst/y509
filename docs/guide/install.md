# Install

```bash
# Homebrew (macOS)
brew install kanywst/tap/y509

# FreeBSD
pkg install y509

# Go 1.27+
go install github.com/dyokto/y509/cmd/y509@latest
```

```powershell
# Windows
scoop bucket add kanywst https://github.com/kanywst/scoop-bucket
scoop install kanywst/y509
```

The repository moved from `kanywst/y509` to `dyokto/y509`. Releases up to v1.17.1 use the module path `github.com/kanywst/y509`; from v1.18.0 on it is `github.com/dyokto/y509`. If `go install github.com/kanywst/y509/cmd/y509@latest` fails with "module declares its path as", switch to the line above. Homebrew and Scoop stay on `kanywst/tap` and `kanywst/scoop-bucket`.

[Releases](https://github.com/dyokto/y509/releases) also ship binaries for macOS, Linux and Windows, `.deb` and `.rpm` packages, checksums, cosign signatures and an SBOM.

- **Windows:** without Scoop, unzip and put `y509.exe` on your `PATH`. Use Windows Terminal or any ANSI terminal. Completion: `y509 completion powershell`.
- **FreeBSD:** maintained as the [`security/y509`](https://www.freshports.org/security/y509/) port. If the binary package has not reached your repo yet: `make -C /usr/ports/security/y509 install clean`.

Then try the [quick start](../quickstart.md).
