<img src="https://raw.githubusercontent.com/dyokto/.github/main/assets/projects/y509.png" width="96" alt="y509">

# y509

[![Go Report Card](https://goreportcard.com/badge/github.com/dyokto/y509)](https://goreportcard.com/report/github.com/dyokto/y509)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)
[![Built with Bubble Tea](https://img.shields.io/badge/Built%20with-Bubble%20Tea-B7A0E8.svg)](https://github.com/charmbracelet/bubbletea)

A TUI for X.509 certificate chains. It checks whether a chain verifies, and separately whether it was *served* correctly: missing intermediates, redundant roots, wrong order. That second check explains "works in the browser, breaks in `curl`".

Built on the [Charm](https://charm.sh) v2 stack: [Bubble Tea](https://charm.land/bubbletea/v2), [Lip Gloss](https://charm.land/lipgloss/v2), [Bubbles](https://charm.land/bubbles/v2), [huh](https://charm.land/huh/v2).

![y509 Demo](demo.gif?v=2)

## Install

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

## Usage

```bash
y509 cert-chain.pem                       # a file (PEM, DER or PKCS#7)
y509 example.com:443                      # a live server
y509 smtp.example.com:587 --starttls smtp # ...behind STARTTLS
cat chain.pem | y509                      # stdin
kubectl get secret tls -o json | y509     # a Kubernetes TLS secret
```

PKCS#7 (`.p7b`, `.p7c`), PKCS#12 (`.p12`, `.pfx`) and Kubernetes TLS secrets are detected by content, so pipes work too. A secret is read from `tls.crt`, then `ca.crt`.

PKCS#12 is tried without a password first. If one is needed, it comes from `Y509_PKCS12_PASSWORD`, `--password-file`, or a prompt. Never a flag, since flags show up in `ps`. Private keys are ignored.

### Live servers

```bash
y509 example.com:443
y509 --connect 10.0.0.1:8443 --servername api.internal
y509 db.example.com:5432 --starttls postgres
y509 ldap.example.com:389 --starttls ldap
y509 db.example.com:3306 --starttls mysql
```

An existing file path is read as a file; anything else is an address. `--connect` forces an address. `--starttls` supports `smtp`, `lmtp`, `imap`, `nntp`, `ftp`, `ldap`, `mysql` and `postgres` (aliases: `mariadb`, `postgresql`).

The TUI handshake verifies nothing on purpose, so you can inspect a broken chain. Certificates are shown **in the order the server sent them**.

### Comparing two chains

```bash
y509 diff before.pem after.pem
y509 diff node1.example.com:443 node2.example.com:443
```

```text
Chain differences:
  - leaf.example.com
  + leaf.example.com
    Example Intermediate CA

The leaf was replaced:
  • serial: 8149... -> 9e2c...
  • not after: 2026-09-30 -> 2026-12-29
  • dns names: example.com -> example.com, www.example.com
```

Certificates are matched by SHA-256 of their DER, not by subject, since a renewal keeps the name. Exit 0 if identical, 1 if different, like `diff(1)`. Useful for spotting a rotation, or two CDN nodes serving different chains.

### Validating from a script

`validate` checks against the system trust store and exits non-zero on anything a TLS client would reject:

```bash
y509 validate chain.pem                        # 0 = trusted
y509 validate example.com:443                  # also checks the hostname
y509 validate chain.pem --roots internal-ca.pem
```

| Outcome | Exit | Meaning |
| :--- | :--: | :--- |
| trusted | 0 | verifies against the trust anchors |
| self-anchored | 1 | links up, but its root is not trusted (an internal PKI, or a missing root) |
| broken | 1 | does not link up: expired, bad signature, missing issuer, wrong hostname |

Multiple targets are all checked before exiting; the exit is non-zero if any failed. With `--json`, a single target gives the usual object and several give `{"targets": [...]}`.

```bash
y509 validate www.example.com:443 api.example.com:443 smtp.example.com:587
```

`--policy fips` also checks the verified chain, root included, against the FIPS 140-3 approved algorithms, as a client in FIPS-only mode (`GODEBUG=fips140=only`, OpenSSL's FIPS provider) enforces them: RSA or ECDSA over SHA-256, SHA-384 or SHA-512, Ed25519, ML-DSA or SLH-DSA; ECDSA keys on P-256, P-384 or P-521; RSA keys of at least 2048 bits, an even size, with an odd public exponent above 65536. A trusted chain that breaks it exits 1.

`--policy pqc` requires post-quantum algorithms throughout the same chain: ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) signatures, and ML-DSA, SLH-DSA or ML-KEM (FIPS 203) keys. Composite ML-DSA fails it. Go cannot verify an SLH-DSA signature, so a chain signed with one is reported broken.

```bash
y509 validate example.com:443 --policy fips
y509 validate chain.pem --roots root.pem --policy pqc
```

`--check-crl` fetches the CRL each certificate in the verified path points at, trust anchor excluded, checks it is signed by that certificate's issuer, and reports a certificate it lists. It is the only check that fetches something the server did not send, so it is opt-in, and it fills no gap: the chain is still judged as sent. Only HTTP and HTTPS distribution points are fetched, so `revocation.ok` means no finding rather than every certificate checked; `revocation.crl[].status` says which were. CRLs are cached under the user cache directory for up to an hour, never past their `nextUpdate`. Like a revoked staple, a revoked certificate does not change the exit status; gate on `revocation.ok`.

```bash
y509 validate example.com:443 --check-crl
```

### How the chain was served

Browsers fetch a missing intermediate from the AIA URL; `curl`, Go and Java do not. So a chain can verify and still be broken for clients. y509 reports that from what the server actually sent:

```text
$ y509 validate incomplete-chain.badssl.com:443
✅ Certificate chain is valid.
Trust anchor: ISRG Root X1

Chain as presented:
  • missing issuer: *.badssl.com
    the chain stops at a certificate that is not a CA; its issuer "YR2" was
    never sent, so a client that does not chase AIA (curl, Go, Java) cannot
    build a chain
    fetch from: http://yr2.i.lencr.org/
```

The chain verified (the macOS verifier fetched the intermediate) but is still misconfigured. y509 also reports redundant roots, wrong order, duplicates and unrelated certificates.

### Will it validate on that client?

`validate` answers for the machine you run it on. `paths` answers for clients with older or different trust stores: it builds every certification path from the leaf to each bundled store's roots, cross-signs included, and says per store whether the chain validates and why not.

```bash
y509 paths example.com:443
y509 paths chain.pem --store curl,debian-12 --at 2026-04-01
y509 paths chain.pem --json | jq -r '.stores[] | "\(.id) \(.verdict)"'
y509 paths --list-stores
```

```text
$ y509 paths letsencrypt.org:443 --store curl-2021-10-26,curl-2026-12-03,debian-12
Leaf:     letsencrypt.org (issued by YE2)
Sent:     letsencrypt.org, YE2, Root YE, ISRG Root X2
Time:     2026-12-03T15:18:29Z
Verifier: Go crypto/x509 with each store's roots, not the client's own verifier

STORE            VERSION           RESULT
curl-2021-10-26  2021-10-26        ✅ validates
curl-2026-12-03  2026-12-03        ✅ validates
debian-12        20230311+deb12u1  ✅ validates

curl-2021-10-26 (curl CA bundle (Mozilla) 2021-10-26): validates
  path 1: letsencrypt.org [sent] -> YE2 [sent] -> Root YE [sent] -> ISRG Root X2 [sent] -> ISRG Root X1 [store]

curl-2026-12-03 (curl CA bundle (Mozilla) 2026-12-03): validates
  path 1: letsencrypt.org [sent] -> YE2 [sent] -> Root YE [sent] -> ISRG Root X2 [store]
  path 2: letsencrypt.org [sent] -> YE2 [sent] -> Root YE [sent] -> ISRG Root X2 [sent] -> ISRG Root X1 [store]
...
```

The 2021 store predates ISRG Root X2, so it only validates because the server also sends X2 cross-signed by X1. Drop that certificate and the 2021 store reports `needs intermediate`; drop the Root YE cross-sign too and every store reports `needs intermediate`, because none of them has the Generation Y roots yet.

| Verdict | Exit | Meaning |
| :--- | :--: | :--- |
| validates | 0 | a path exists from what the server sent |
| needs intermediate | 1 | a path exists only through a bundled intermediate or cross-sign the server did not send; browsers fetch or preload it, curl, Go, Java and Python do not |
| fails | 1 | no path to this store's roots |

The exit status is 0 only when every selected store validates. Each failure carries a reason: `root absent` (with the root the path would end at), `root not trusted for serverAuth`, `root distrusted` (Chrome's cut-off dates), `missing intermediate`, `unknown issuer` (with the AIA URL), `CA outside validity` (an expired or not-yet-valid intermediate or cross-sign on the only path), `EKU mismatch`, `name constraints`, `hostname mismatch`, `expired`. A validating store can still report `served invalid CA`: the server sent an expired cross-sign that a path builder routes around and a client that follows the order sent does not. `lifetime exceeds BR limit` is reported once for a leaf any store trusts whose validity exceeds the CA/Browser Forum Baseline Requirements section 6.3.2 maximum for its `notBefore` (398 days before 2026-03-15, 200 from then, 100 from 2027-03-15, 47 from 2029-03-15).

The stores are dated snapshots, bundled and listed in [`pkg/truststore/data/PROVENANCE.md`](pkg/truststore/data/PROVENANCE.md) with source URL, version, date and SHA-256:

| Family | Snapshots | Source | Licence |
| :--- | :--- | :--- | :--- |
| `curl` | 2021-10-26, 2023-01-10, 2025-12-02, 2026-12-03 | `curl.se/ca/cacert-<date>.pem` | MPL-2.0 |
| `certifi` | 2021.10.8, 2025.1.31, 2026.11.20 | PyPI wheels | MPL-2.0 |
| `debian` | 12 (20230311+deb12u1), 13 (20250419+deb13u1) | `certdata.txt` and `blacklist.txt` of the source package | MPL-2.0 |
| `openjdk` | 17.0.21, 21.0.13 | `cacerts` at the GA tag | GPL-2.0 with Classpath exception; fingerprints only, not redistributed |
| `chrome` | 45 | `root_store.textproto` at a pinned Chromium commit | BSD-3-Clause |

Also bundled for path building: ISRG Root YE and YR, the Generation Y intermediates YE1-3 and YR1-3, the cross-signs YE by X2, YR by X1 and X2 by X1, and Let's Encrypt R10-R14 and E5-E9 with their X1 cross-signs. `--intermediates` adds more from a PEM bundle or a [CCADB](https://www.ccadb.org/resources) CSV report with a PEM column. `make trust-stores` regenerates everything from the pinned sources; the output is byte-identical unless a source changed.

The data adds 544,768 bytes to the linux/amd64 binary (15,941,792 to 16,486,560, +3.4%) and 513,840 to darwin/arm64 (15,203,394 to 15,717,234), of which 346,287 bytes are the embedded `certs.der.gz` (274 certificates) and `stores.json`. Measured with `CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" ./cmd/y509` on go1.27.4, on 28555f8 (v1.18.0) and on the commit that added `paths`.

Where this departs from the clients it models:

- **The verifier is Go's.** Paths are built by `crypto/x509`, which departs from a strict reading of RFC 5280 section 6 in edge cases (see [golang/go#65085](https://github.com/golang/go/issues/65085)) and differs from OpenSSL, NSS, Java PKIX and the platform verifiers in which path it prefers and what it tolerates. A result means "a standards path builder with this store's roots", not "this client".
- **Chrome constraints** are evaluated for the newest Chrome. `sct_not_after` is compared with the leaf's `notBefore`, not with its SCT timestamps.
- **Distrust dates in NSS** (`CKA_NSS_SERVER_DISTRUST_AFTER`) are not modelled: curl and certifi bundles do not carry them, and Debian ignores them. Firefox enforces them.
- **OpenJDK's distrust policies** (`jdk.security.caDistrustPolicies`) are not modelled. Every `cacerts` entry is trusted for every purpose.
- **Revocation** is not checked: no CRL, OCSP, OneCRL or CRLSets.
- **Trust bits** beyond serverAuth exist only for Debian, which is rebuilt from `certdata.txt` with the selection rule of its `certdata2pem.py` rather than read from the binary package. curl and certifi ship serverAuth roots only.
- **Roots Go cannot parse** (one with a negative serial number in the 2021 bundles) are left out. Go could not anchor a path at them either.
- **Time** is now, or `--at`. A snapshot's date says which store a client has, not when it runs.

### Machine-readable output

`y509 <target> --json` prints the chain without a trust verdict:

```bash
y509 chain.pem --json | jq '.chain[0].otherNames'
```

`validate --json` prints the full result to stdout and nothing else. Errors go to stderr, so the output always parses. Exit codes are unchanged.

```bash
y509 validate example.com:443 --json | jq .
```

```json
{
  "host": "example.com",
  "trust": {
    "level": "self-anchored",
    "trusted": false,
    "anchor": "Internal Root CA",
    "error": "x509: certificate signed by unknown authority"
  },
  "presentation": {
    "ok": false,
    "findings": [
      {
        "problem": "missing issuer",
        "subject": "*.example.com",
        "detail": "the chain stops at a certificate that is not a CA; its issuer \"YR2\" was never sent, so a client that does not chase AIA (curl, Go, Java) cannot build a chain",
        "fetchUrls": ["http://yr2.i.lencr.org/"]
      }
    ]
  },
  "chain": [{ "index": 0, "commonName": "*.example.com", "daysUntilExpiry": 43, "…": "…" }],
  "connection": {
    "tlsVersion": "TLS 1.3",
    "cipherSuite": "TLS_AES_128_GCM_SHA256",
    "ocspStapled": true,
    "ocspStaple": {
      "status": "good",
      "serialNumber": "03d8…",
      "producedAt": "2026-09-14T09:00:00Z",
      "thisUpdate": "2026-09-14T09:00:00Z",
      "nextUpdate": "2026-09-21T08:59:59Z",
      "expired": false,
      "verified": true
    }
  },
  "conformance": { "ok": true, "findings": [] },
  "revocation": { "ok": true, "findings": [] },
  "advisories": []
}
```

- `chain` is in the order **presented**, not sorted.
- `level` and `problem` are strings; `findings` is always an array, never `null`.
- `connection` exists only for a live server, not a file or stdin.
- `ocspStaple` is what the server stapled. Nothing is fetched. No staple is not a finding.
  - `verified: false` on its own means the issuer was not in the chain. With `verifyError`, the issuer was there and the response did not verify.
  - No `nextUpdate` means the responder gave none: do not cache it.
  - If the staple was unreadable, `ocspStapleError` replaces `ocspStaple`. Only one of the two is ever present.
- `revocation` judges that staple, with its own `ok` so `presentation.ok` keeps its meaning. Present alongside `connection`, and for files too with `--check-crl`.
  - `problem` is one of `revoked`, `stale staple`, `staple not yet valid`, `unknown status`, `staple signature invalid`, `unreadable staple`, and with `--check-crl` `revoked in CRL`, `stale CRL`, `CRL signature invalid`, `CRL out of scope`, `CRL unavailable`.
  - `crl` is present only with `--check-crl`: one `{subject, url, status, cached, thisUpdate, nextUpdate, revokedAt, revocationReason, error}` per certificate checked, `status` being `good`, `revoked` or `unchecked` (with `error`). Empty when the chain is not trusted, since a CRL signature needs a trusted issuer to check against.
  - A signature left unchecked because the issuer was not sent is not a finding here. That is `missing issuer` under `presentation`.
- `conformance` checks each certificate against rules clients enforce on their own, with its own `ok`. Present for files too.
  - `problem` is one of `weak signature` (SHA-1 or MD5, except a genuine SHA-1 self-signature, which no client checks), `weak key` (RSA under 2048 bits), `no SAN` (a server certificate with a common name but no DNS, IP or URI SAN), `precertificate` (a CT precertificate was served), `unhandled critical extension` (a critical extension Go does not process), `insufficient SCTs` (below Chrome's CT policy).
  - `insufficient SCTs` counts only SCTs whose signature verifies against the log's bundled key, as Chrome does. It is judged by `validate` only, for a chain trusted through the system store that carries at least one SCT, embedded or sent in the TLS handshake. A certificate with none is not judged, because an enterprise root in the system store looks the same as a public one. Nor is one that falls short only by SCTs from logs the bundled list does not know, which could close the gap, or any chain once that list is more than 70 days old, which is when Chrome stops enforcing CT too. A scheduled workflow refreshes the list twice a month.
  - `conformance.ctPolicy` says how that went: `met`, `not met`, or `not judged: <reason>`, including why for a chain CT does not apply to, such as one trusted through `--roots`. `conformance.ok` is not affected by a check that was not judged, so a gate that must not pass an unjudged chain reads `ctPolicy` (the Action exposes it as `ct-policy`).
- `advisories` are notes on missing pointers, judged without verifying anything. They have no `ok` and fail no gate. Present for files too.
  - `problem` is `no AIA` (no CA Issuers URL) or `no CRL pointer` (neither a CRL distribution point nor an OCSP URL, on a certificate that is not short-lived). A missing OCSP URL alone is never reported. Self-signed certificates are skipped.
- `policy` is present only with `--policy`, as `{name, ok, findings}`. `problem` is `unapproved signature` or `unapproved key`.
- `chain[].noExpiry` is true for the RFC 5280 `9999-12-31` sentinel, a certificate with no well-defined expiration. `daysUntilExpiry` and `validityDays` still carry the real arithmetic, so read `noExpiry` before printing them.
- `chain[].scts` lists the embedded SCTs as `{logId, log, operator, logState, timestamp}`, with logs named from a bundled copy of Google's CT log list (`make ct-logs` refreshes it). Nothing is verified or fetched. `log`, `operator` and `logState` are absent for a log the list does not know. If the list is damaged, `sctError` says why and `scts` keeps what was read before the damage.
- `chain[].extensions` lists every extension as `{oid, name, critical}`. `name` is absent for one y509 does not know.
- `chain[].keyUsage` and `chain[].extKeyUsage` name the usages as RFC 5280 does (`digitalSignature`, `serverAuth`). An extended key usage y509 does not know is its OID. Absent when the certificate has none.
- `chain[].basicConstraints` is `{ca, pathLen}`. `pathLen` is absent when there is no limit and `0` when the CA may not issue further CAs. The whole object is absent when the certificate has no basic constraints extension.
- `chain[].subjectKeyId` and `chain[].authorityKeyId` are lowercase hex. A certificate's `authorityKeyId` matches its issuer's `subjectKeyId`.
- `chain[].caIssuers`, `chain[].ocspServers` and `chain[].crlDistributionPoints` are the AIA, OCSP and CRL URLs the certificate carries. Nothing is fetched.
- `chain[].idns` lists the internationalized names among the common name and `dnsNames` as `{ascii, unicode}`. For a name that fails IDNA validation, only the spelling the certificate carries is present and `error` says why. Absent when there are none.

The exit code alone cannot tell `self-anchored` from `broken`, or say anything about how the chain was served. JSON can:

```bash
# Fail the build on a chain that verifies but is mis-served.
y509 validate example.com:443 --json | jq -e '.presentation.ok'

# Warn 30 days out, without parsing prose.
y509 validate example.com:443 --json | jq '.chain[0].daysUntilExpiry < 30'

# Fail on a SHA-1 signature, a short RSA key, or a CN-only certificate.
y509 validate example.com:443 --json | jq -e '.conformance.ok'

# Fail on anything a FIPS-mode client would reject.
y509 validate example.com:443 --policy fips --json | jq -e '.policy.ok'

# Fail on any signature or key that is not post-quantum.
y509 validate example.com:443 --policy pqc --json | jq -e '.policy.ok'

# Fail on a revoked or stale stapled OCSP response.
y509 validate example.com:443 --json | jq -e '.revocation.ok'

# Find anything still negotiating below TLS 1.2.
y509 validate example.com:443 --json | jq -e '.connection.tlsVersion | test("1\\.[23]$")'
```

### Taking an inventory

`inventory` lists what you have, without verifying anything. It exits 0 for anything it could read:

```bash
y509 inventory www.example.com:443 api.example.com:443
y509 inventory chain.pem --csv > inventory.csv
```

```text
TARGET                   SUBJECT           KEY        SIGNATURE            EXPIRES     DAYS
www.example.com:443      www.example.com   ECDSA 256  ECDSA-SHA256         2026-11-02  49
www.example.com:443      R11               RSA 2048   SHA256-RSA           2027-03-12  179
```

Good for PCI DSS 4.0.1 inventories or finding RSA keys ahead of a post-quantum migration. `--json` adds fingerprints and lifetimes.

### GitHub Actions

Downloads a release binary, verifies its checksum, and fails the job on the findings you pick:

```yaml
- uses: dyokto/y509@v1
  with:
    target: example.com:443
    fail-on: untrusted,mis-served,expiring
    expiry-days: 30
```

To pin the action to a commit instead of the moving `v1` tag:

```yaml
- uses: dyokto/y509@ce93d2f247ad8906c5ba7ce4467c2d2cba58241a # v1.17.0
```

`mis-served` is the one other tools miss: a chain that verifies but breaks `curl`, Go and Java.

| Input | Default | |
| :--- | :--- | :--- |
| `target` |  | host, `host:port`, or a PEM/DER path in the workspace |
| `version` | `latest` | a release tag; pin it for a reproducible check |
| `fail-on` | `untrusted,mis-served` | any of `untrusted`, `mis-served`, `expiring`, `revocation`, `conformance`, `policy`, or `none` |
| `expiry-days` | `30` | threshold for `expiring` |
| `starttls` |  | `smtp`, `imap`, `ftp`, `ldap`, `mysql`, `postgres` |
| `servername` |  | SNI name, when it differs from the host dialled |
| `roots` |  | PEM file of extra trust anchors, for an internal PKI |
| `no-system-roots` | `false` | trust only `roots` |
| `policy` |  | `fips` or `pqc`, passed to `--policy` |
| `check-crl` | `false` | fetch and check CRLs, passed to `--check-crl` |
| `summary` | `true` | write a report to the job summary |

`revocation` fails on a stapled OCSP response that is revoked, stale, dated in the future, unknown, badly signed or unreadable, and with `check-crl` on a certificate a CRL lists or a CRL that is stale, badly signed, out of scope or unreachable. No staple passes. `conformance` fails on a SHA-1 or MD5 signature, an RSA key under 2048 bits, a host name only in the common name, a served precertificate, a critical extension Go does not process, or too few SCTs for Chrome's CT policy. `advisories` never fail the step.

Outputs: `trust-level`, `trusted`, `presentation-ok`, `days-until-expiry`, `problems`, `revocation-ok`, `conformance-ok`, `ct-policy`, `policy-ok`, and `report` (path to the full JSON).

Findings not in `fail-on` still show up as warnings, so `fail-on: none` makes a monitor:

```yaml
on:
  schedule:
    - cron: "0 6 * * *"

jobs:
  certificates:
    runs-on: ubuntu-latest
    strategy:
      matrix:
        host: [www.example.com, api.example.com, smtp.example.com:587]
    steps:
      - uses: dyokto/y509@v1
        with:
          target: ${{ matrix.host }}
          fail-on: untrusted,mis-served,expiring
```

## Keybindings

|     Key     | Action                                         |
| :---------: | :--------------------------------------------- |
| `↑/k` `↓/j` | Navigate list                                  |
| `←/h` `→/l` | Focus list / details                           |
|    `tab`    | Switch pane                                    |
|   `[` `]`   | Cycle through the details tabs                 |
|   `K` `J`   | Scroll the details                             |
|     `/`     | Search                                         |
|     `f`     | Filter (expired, expiring, valid, self-signed) |
|     `v`     | Validate certificate                           |
|     `p`     | Check against every bundled trust store        |
|     `r`     | Redial the server (live connections only)      |
|     `e`     | Export certificate (filename + format form)    |
|     `y`     | Copy selected certificate as PEM (OSC52)       |
|    `esc`    | Clear filter / close popup                     |
|     `?`     | Help                                           |
|     `q`     | Quit                                           |

## Configuration

`~/.y509.yaml`. Catppuccin Mocha by default.

```yaml
# Max "expiring soon" window in days (default 30). The actual window is the
# smaller of this and a third of the certificate's lifetime, so a 6-day
# certificate warns at 2 days left.
expiry_warning_days: 30

theme:
  text: "#cdd6f4"
  border: "#45475a"
  border_focus: "#89b4fa"
  background: "#1e1e2e"
  status_bar: "#181825"
  status_bar_text: "#cdd6f4"
  command_bar: "#313244"
  command_bar_text: "#cdd6f4"
  error: "#f38ba8"
  highlight: "#89b4fa"
  highlight_text: "#1e1e2e"
  highlight_dim: "#313244"
  status_valid: "#a6e3a1"
  status_warning: "#f9e2af"
  status_expired: "#f38ba8"
  title: "#89dceb"
  section_title: "#b4befe"
  detail_key: "#9399b2"
  list_row_alt: "#181825"
```

## Development

```bash
make build       # Build with version info
make test        # Run tests
make lint        # Run golangci-lint
make vulncheck   # Run govulncheck
```

See [ROADMAP.md](ROADMAP.md) for plans and non-goals, and [CONTRIBUTING.md](CONTRIBUTING.md) before sending a patch.

## Verifying releases

Releases include Sigstore-signed checksums, a CycloneDX SBOM and SLSA build provenance.

Releases after v1.17.0 are signed by `https://github.com/dyokto/y509/.github/workflows/release.yml@refs/tags/<tag>`.

Provenance:

```bash
gh attestation verify y509-<version>-<os>-<arch>.tar.gz -R dyokto/y509
```

Checksums (signed keyless via GitHub OIDC, bundled in `y509-<version>-checksums.txt.sigstore.json`):

```bash
TAG=v<version>
gh release download "$TAG" -R dyokto/y509 -p '*-checksums.txt*'

cosign verify-blob \
  --bundle "y509-${TAG#v}-checksums.txt.sigstore.json" \
  --certificate-identity-regexp '^https://github.com/dyokto/y509/.github/workflows/release.yml@refs/tags/' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  "y509-${TAG#v}-checksums.txt"

sha256sum -c "y509-${TAG#v}-checksums.txt" --ignore-missing
```

Releases up to v1.17.0 were built before the move. Download them with `-R kanywst/y509` (GitHub redirects either name) and verify them against the old identity:

```bash
gh attestation verify y509-<version>-<os>-<arch>.tar.gz -R kanywst/y509

cosign verify-blob \
  --bundle "y509-${TAG#v}-checksums.txt.sigstore.json" \
  --certificate-identity-regexp '^https://github.com/kanywst/y509/.github/workflows/release.yml@refs/tags/' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  "y509-${TAG#v}-checksums.txt"
```

v1.0.2 and earlier ship a `.sig` and `.pem` instead. Verify those with `--signature` and `--certificate` on cosign 2.x (3.x dropped both flags).

## License

Apache License 2.0
