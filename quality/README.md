# Quality metrics

CI (`.github/workflows/quality.yml`) measures every language in the repository and compares the
numbers with **main as main last measured itself**: the `quality-metrics` artifact of the last
successful Quality run on `main` (`scripts/quality/fetch-baseline.sh`). Old debt does not block a
change; new debt does not get in. Nobody edits a baseline file in a pull request.

| When | What runs | On a regression |
|---|---|---|
| Pull request | The areas the change touches (`scripts/quality/changed-areas.sh`), without coverage or advisories, against main's run for the PR's base commit | The PR fails |
| Push to `main` | Every area, with Rust and Scala coverage, against main's previous successful run | The run is red; "Main status" opens "main is red" |
| Nightly, 02:00 UTC | The advisory scans (below), against the previous night | An issue is opened (or commented on), once per new advisory |
| Monday, 06:00 UTC | Report: last release tag against `main` | — (artifact and job summary) |
| Manual, `base` + `head` | Report for any two refs | — |
| Manual, `accept` | As a push to main, but a regression does not fail: the run becomes the baseline | — |
| Manual, `advisories` | The advisory scans, now, against the last night's numbers | — (the run is red; no issue, never a baseline) |

| File | What it is |
|---|---|
| `baseline.json` | The floor recorded at the last release; used only when no run on main has an artifact (first run, expired artifacts) |
| `reports/` | Release-to-release comparisons (`scripts/quality-report.sh`) |
| `../scripts/quality/metrics.json` | Every metric: label, direction, gated or not, tolerance |
| `../scripts/quality/tools.txt` | Pinned tool versions and sha256 sums |

## Running it locally

```bash
scripts/quality/install-tools.sh ~/.cache/rutli-quality-tools
QUALITY_TOOLS_DIR=~/.cache/rutli-quality-tools scripts/quality/collect.sh --out /tmp/current.json
scripts/quality/render.sh quality/baseline.json /tmp/current.json      # or a run's current.json
scripts/quality/ratchet.sh quality/baseline.json /tmp/current.json
```

`--only rust,shell,...` runs a subset. `QUALITY_COVERAGE=0` skips the coverage runs and
`QUALITY_SCALA_BUILD=0` the sbt build (it needs the Canton artifacts, see `CONTRIBUTING.md`). A
metric that could not be measured is `null`, with the reason under `notes`; one that was turned
off for the run is listed under `skipped`.

## The ratchet

- Counts (warnings, findings, unsafe uses, unformatted files, advisories) must not grow: no
  tolerance. typos findings are reported, not gated: most are identifiers and encoded data.
- Coverage may drop by up to 0.5 percentage points, the rustqual score by 0.1.
- A gated metric that has no value now (tool failed, build broken), an area that crashed, a gated
  metric this run measured that the baseline lacks, or a baseline key `metrics.json` does not know:
  all fail.
- More critical or high findings in the released image are printed as `REPORT` and do not fail the
  run (`"on_worse": "report"` in `metrics.json`): the image does not change, only the advisory data
  does, and the fix is a release. The nightly run still puts them into the issue. A scan that gives
  no value fails like any other.
- Areas a run did not cover, and metrics it skipped, are not compared.
- Tests, lines of code, `clippy::pedantic` and the rustqual dimensions are reported, not gated.

## Advisory scans

Their counts move when an advisory is published, not when the code changes, so they run nightly and
not on pull requests. A dependency added with a known advisory is caught on the pull request only
for Rust (`cargo deny` in CI); for the driver the next nightly run reports it.

| Metrics | What is counted | Gate |
|---|---|---|
| `audit.vulnerabilities`, `audit.warnings` | `cargo audit` on `frost/Cargo.lock`: the cosigner, the dealer and their tools | vulnerabilities |
| `audit.fuzz.vulnerabilities`, `audit.fuzz.warnings` | `cargo audit` on `frost/fuzz/Cargo.lock`, the fuzz harness. A workspace of its own, so `cargo deny` and the first audit do not read it | vulnerabilities |
| `image.trivy.critical`, `.high`, `.medium`, `.low` | trivy on the released cosigner image: OS packages and the Rust binaries ([image-vulnerabilities.md](../docs/image-vulnerabilities.md)) | critical, high: reported, does not fail the run |
| `driver.trivy.critical`, `.high`, `.medium`, `.low` | trivy on the JVM dependencies bundled into `rutli-driver.jar`, as of the last release tag | critical, high |
| `driver.tree.trivy.critical`, `.high`, `.medium`, `.low` | the same for the tree (`main` in the nightly run), which differs from the release once a dependency is bumped | critical, high |

- **The fuzz harness is test tooling and is not shipped**, so its counts are kept apart from the
  released code's. Vulnerabilities are gated all the same: it builds the same cryptographic crates
  and runs in CI every night, and a count nobody is told about is not watched. A gate
  in the nightly run blocks nothing; it opens or comments on the issue once.
- **The driver's dependencies** are read from `driver/THIRD-PARTY-LICENSES.txt`, the Maven
  coordinates of every jar in the fat jar, which CI keeps equal to sbt's runtime classpath
  (`scripts/third-party-licenses.sh --check jvm`). The release SBOM `rutli-driver-<version>.spdx.json`
  is not what is scanned: it is made from the Maven metadata inside the assembled jar and names only
  the jars that carry it (12 of 37 dependencies in 0.5.0-rc.2; gRPC, protobuf-java, BouncyCastle and
  scala-library are not among them).
- The driver scan says what the jar contains, not what a participant runs. Canton's jar is ahead of
  the driver's on the participant's classpath, so classes both jars hold (guava,
  `opentelemetry-api`, gRPC, BouncyCastle) are loaded from Canton's jar there. The bundled copies
  are on the classpath of the tools run from the driver jar. `build.sbt` names the two versions
  that are held above what gRPC and Canton's `kms-driver-api` ask for because of an advisory.
- trivy matches a jar by its own coordinates. Code that a dependency shades in (Netty inside
  `grpc-netty-shaded`) is found only through advisories filed against that dependency.
- A scan that matches nothing would also report zero. Each driver scan therefore carries one extra
  component with known advisories; if trivy does not report it, the metrics are `null` (a failed
  gate), not `0`.
- "The last release" is the last release tag reachable from the tree, without pre-releases, for the
  image and for the driver alike. `QUALITY_IMAGE` and `QUALITY_DRIVER_REF` name another one.

```bash
scripts/quality/install-tools.sh ~/.cache/rutli-quality-tools cargo-audit trivy
QUALITY_TOOLS_DIR=~/.cache/rutli-quality-tools scripts/quality/collect.sh --only audit,image,driver
```

Upstream releases that no advisory announces are a separate, weekly report with no gate: the
workflow "Upstream releases" (`scripts/upstream-releases.sh`) lists the pinned Canton, Splice,
`frost-ed25519`, `ed25519-dalek` and `curve25519-dalek` versions next to the latest upstream ones
in its job summary.

## How the baseline moves

- **An improvement** locks itself in: after the merge, main's run measures the better number and the
  next pull request is compared with it. Nothing to edit.
- **A deliberate regression** (a new dependency with an advisory, a breaking proto change, an
  accepted drop in coverage): say why in the PR. A maintainer merges it despite the red check, then
  runs the Quality workflow by hand on `main` with `accept` ticked. That run is green and becomes
  the baseline.
- **Main went red** because something got in that the pull request run could not see (coverage is
  measured on main only): fix it, or accept it as above. Until then pull requests are compared with
  the last good run on main.
- **At a release** the floor in `quality/baseline.json` moves to the release, from the artifacts of a
  run on main and of a nightly run (the advisory scans):

```bash
scripts/quality/update-baseline.sh main-current.json nightly-current.json
```

A run with coverage also puts the driver's scoverage report into the artifact
(`scoverage.xml.gz`: every statement with its file, line and hit count), for a look at what the
tests do not reach.

A local run lacks what needs CI's toolchain (coverage, the sbt build), so do not use one. At each
release the baseline moves to the release (`docs/release-process.md`).

## Release reports

```bash
scripts/quality-report.sh v0.4.0 v0.5.0-rc.1 --json report.json >report.md
```

or the Quality workflow run by hand with `base` and `head` set, which measures every metric with
CI's toolchain. Reports go to `quality/reports/`.
