# Releasing

Releases are cut by pushing a `v*` tag. `.github/workflows/release.yml` runs GoReleaser, signs the checksums with cosign (keyless, GitHub OIDC), attests build provenance, and updates the Homebrew cask in `kanywst/homebrew-tap`.

## Unreleased: module path change

The repository moved from `kanywst/y509` to `dyokto/y509`, and `main` now declares `module github.com/dyokto/y509`. v1.17.0 is the last release under `github.com/kanywst/y509`. `go install github.com/kanywst/y509/cmd/y509@latest` keeps resolving to the highest `kanywst` version, so the next release has to go in this order.

1. Cut a patch release (v1.17.1) from a branch off `v1.17.0` whose `go.mod` keeps the old path and marks it deprecated:

    ```text
    // Deprecated: moved to github.com/dyokto/y509
    module github.com/kanywst/y509
    ```

    `go install github.com/kanywst/y509/cmd/y509@latest` then prints the deprecation message pointing at the new path. Cherry-pick the commit that pins every action to a full SHA (`ci: pin all actions to full commit SHAs`) onto that branch first; the `dyokto` org rejects workflows with unpinned actions, so the v1.17.0 release workflow would not start. Tag it on that branch, not on `main`.

2. Cut the first release with the new path from `main` (v1.18.0). Start the release notes with:

    ```text
    go install github.com/dyokto/y509/cmd/y509@latest
    ```

    followed by a note for packagers: the Go module path changed to `github.com/dyokto/y509`, and the `-X` ldflags paths changed to `github.com/dyokto/y509/internal/version.Version`, `.GitCommit` and `.BuildDate`.

Homebrew (`kanywst/tap`) and Scoop (`kanywst/scoop-bucket`) do not change.

## Verifying a release

Releases after v1.17.0 (the v1.17.1 deprecation release included) are built in `dyokto/y509` and signed by `https://github.com/dyokto/y509/.github/workflows/release.yml@refs/tags/<tag>`. Releases up to v1.17.0 carry the `kanywst/y509` identity. See "Verifying releases" in the README for both commands.
