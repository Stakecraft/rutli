<!--
Copyright 2026 StakeCraft LLC
SPDX-License-Identifier: Apache-2.0
-->

# Vulnerabilities in the cosigner image

What the scanner (trivy, `scripts/quality/image.sh`) reports for `ghcr.io/stakecraft/rutli-cosigner`,
where it comes from, what uses the affected packages, and what 0.5.0 does about it. Numbers are
distinct advisory ids by severity, from scans of the linux/amd64 images on 2026-12-01 (trivy 0.76.1).
They move by themselves as advisories are published and rated.

| Image | critical | high | medium | low | of these with a Debian fix |
|---|---:|---:|---:|---:|---|
| 0.4.0, 0.4.1 (the base as pulled) | 0 | 15 | 51 | 42 | 2 high, 14 medium, 1 low |
| 0.5.0-rc.1, 0.5.0-rc.2 (Debian's updates applied at build) | 0 | 13 | 37 | 41 | none |

Everything that Debian has a fix for is fixed in the 0.5.0 candidates. What is left has no fix in
Debian 13 (status `affected` or `fix_deferred` in the Debian tracker).

## Where it comes from

All of it is in the Debian packages of the runtime base (`debian:stable-slim`, trixie). The scan reads
the OS package database only: the image carries no Rust dependency metadata, so the crates in the
binary are covered by `cargo deny` and `cargo audit` in CI, not by this table.

Since 0.5.0 the runtime stage of `frost/Dockerfile` runs `apt-get upgrade` on top of the pinned base,
so a release image has every fix that Debian had published on its build day, whatever the digest. A
newer base digest therefore does not change the counts. It changes how much the upgrade step has to
replace: on the digest of 2026-11-04 that 0.5.0-rc.2 was built from, nine packages (libc, zlib,
OpenSSL, zstd and others); on the digest of 2026-11-23, three (libzstd1, passwd, login.defs), and the
resulting package set is the same.

## What uses the affected packages

Checked on the 0.5.0-rc.2 image, for the amd64 and the arm64 binary.

| Used by | Debian source packages | high | medium | low |
|---|---|---:|---:|---:|
| The daemon | glibc, gcc-14 | 0 | 11 | 10 |
| The Helm chart's shell lines and helper containers | dash, coreutils, tar; loaded with them: acl, attr, openssl | 3 | 12 | 13 |
| Nothing that Rütli ships | util-linux, sqlite3, perl, ncurses, systemd, pam, bzip2, shadow, apt, bash, diffutils, sysvinit | 10 | 14 | 18 |

**The daemon.** `rutli-cosigner` links `libc.so.6`, `libm.so.6` and `libgcc_s.so.1` and nothing else;
TLS is compiled in (rustls, aws-lc-rs), so OpenSSL is not a dependency. It imports no function that
starts a process (`fork`, `exec*`, `posix_spawn`), so it cannot run the shell or any other program in
the image.

- glibc (5 medium, 9 low): the findings are in character set conversion (`iconv`), the wide-character
  `scanf` family, regular expressions, `glob`, message catalogues chosen by an environment variable,
  and the `ldd` script. The binary imports none of these functions and never calls `setlocale`, so no
  catalogue is loaded. Three of the low entries describe limits of glibc's stack and address
  randomisation in threaded programs; they hold for every program on glibc, and its maintainers do not
  treat them as vulnerabilities.
- gcc-14 (6 medium, 1 low): all in the C++ standard library (`libstdc++6`), which the daemon does not
  load. They are counted for `libgcc-s1` because it is built from the same source package; the daemon
  uses it for stack unwinding only.

**The Helm chart and `deploy/k8s`.** They use the image's shell and tools around the daemon. In the
default `perNode` topology the daemon is started directly, and the backup sidecar is a shell loop
with coreutils, findutils, sed, grep and `tar -c`; a node in maintenance runs `sleep`. In the
`legacy` topology the entrypoint and the readiness probe are `/bin/sh -c 'exec rutli-cosigner …'`
and the `tls-select` init container copies three files with `cat` and `chmod`. None of this reads
input from the network: the scripts come from the chart's ConfigMap, and the files are the node's
own (key ids are `[A-Za-z0-9_-]`). The sidecar only creates archives; the tar findings are about
extracting a crafted one and about tar's remote tape helper. `cp`, `mv`, `tar` and `sed` load libacl
and libattr, and `cksum` loads OpenSSL's libcrypto although it computes its CRC without it; the two
high OpenSSL findings are in its QUIC code, which nothing here calls.

**The rest** is in the image because the slim base ships it: `mount`, `login`, `su` and the other
util-linux programs with their libraries, SQLite, perl, PAM, systemd's libraries, apt, bash. No
Rütli component starts or loads them. The chart and the manifests run every container as uid 10001
with all capabilities dropped, `allowPrivilegeEscalation: false` and a read-only root filesystem, so
a setuid program in the image gains nothing. An operator who opens a shell with `kubectl exec` can
run them by hand.

## What 0.5.0 does

- It stays on `debian:stable-slim`, pinned by digest, with Debian's updates applied at build. The
  digest moves when Dependabot proposes it.
- The findings without a Debian fix (13 high, 37 medium, 41 low on 2026-12-01) are accepted for
  0.5.0, for the reasons above: none is in code the daemon runs, the helper scripts handle the
  node's own files only, and the rest is never started.
- The nightly quality run scans the released image and reports a new critical or high finding in the
  issue "Quality: new advisories", with its id, package and whether a fix exists. Such a finding
  alone does not fail the run. Until 0.5.0 is tagged that scan reads the 0.4.0 image.
- When Debian publishes a fix for a high or critical finding in a library the daemon links (glibc,
  libgcc), the image is rebuilt in a patch release ([SECURITY.md](../SECURITY.md), "Supported
  versions"). Fixes for lower severities come with the next regular release.

## Reproducibility

The `apt-get upgrade` takes whatever Debian's security repository holds on the day of the build, so
two builds of the same commit can differ in a few packages; before, the digest pin made the base the
same every time. The release image is the thing that is identified (its digest, with the SBOM and
the provenance attached by the release job, which list the package versions that went in), not the
Dockerfile. If bit-for-bit rebuilds matter more than the few packages, the alternative is to
bump the base digest when a fix lands (Dependabot proposes it monthly) and leave `upgrade` out.

## What would remove the rest

Only a runtime base that does not ship these packages: a distroless `cc` image (glibc and libgcc, no
shell, no package manager), which leaves the first row of the table, or a static build on an empty
base. Both change the image contract: no shell for the helper containers, the `legacy` entrypoint
and probe, and `kubectl exec`; the uid and the ownership of `/data` have to be kept by hand. That is a decision
for 0.6 with its own tests, tracked in [#377](https://github.com/Stakecraft/rutli/issues/377); 0.5.0
does not change the base.

## Checking

`Image build check` scans the amd64 image it builds on every pull request that touches `frost/` and
prints the counts in the job summary (report only, it does not fail the build). To scan a released
image by hand:

```bash
scripts/quality/install-tools.sh "$HOME/.cache/rutli-quality-tools" trivy
QUALITY_IMAGE=ghcr.io/stakecraft/rutli-cosigner:0.5.0-rc.2 scripts/quality/collect.sh --only image
```

For the per-package list, run `trivy image --scanners vuln --format json` on the image and group
`.Results[].Vulnerabilities[]` by `.PkgName`. What the binary links is in its dynamic section
(`objdump -p /usr/local/bin/rutli-cosigner | grep NEEDED`).
