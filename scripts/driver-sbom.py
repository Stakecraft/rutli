#!/usr/bin/env python3
# Copyright 2026 StakeCraft LLC
# SPDX-License-Identifier: Apache-2.0
"""The SBOM of the driver jar, from the list of the jars bundled into it.

  driver-sbom.py write LICENSES OUT VERSION   SPDX 2.3 JSON with one package per bundled jar
  driver-sbom.py purls LICENSES               the package URL of every entry, sorted, one per line

LICENSES is driver/THIRD-PARTY-LICENSES.txt. CI keeps it equal to sbt's runtime classpath of the
driver (scripts/third-party-licenses.sh --check jvm), so it names every jar that goes into
rutli-driver.jar, with its Maven coordinates. A scan of the assembled jar finds only the jars that
kept their META-INF/maven metadata (12 of 37 in 0.5.0-rc.2); this list does not depend on that.
"""
import datetime
import hashlib
import json
import re
import sys
from pathlib import Path

# "  group:artifact:version  [SPDX-id]" between "Components" and the first blank line.
ENTRY = re.compile(r"^  ([^\s:]+):([^\s:]+):([^\s:]+)  \[([^\]]+)\]$")


def read_entries(path):
    lines = Path(path).read_text(encoding="utf-8").splitlines()
    try:
        start = lines.index("Components") + 2  # the dashes under the heading
    except ValueError:
        sys.exit(f"{path}: no Components section")
    entries = []
    for line in lines[start:]:
        if not line.strip():
            break
        m = ENTRY.match(line)
        if not m:
            sys.exit(f"{path}: cannot read the component line {line!r}")
        entries.append(m.groups())
    if not entries:
        sys.exit(f"{path}: the Components section is empty")
    if len({e[:3] for e in entries}) != len(entries):
        sys.exit(f"{path}: a component is listed twice")
    return entries


def purl(group, artifact, version):
    return f"pkg:maven/{group}/{artifact}@{version}"


def spdx_id(group, artifact, version):
    return "SPDXRef-Package-" + re.sub(r"[^A-Za-z0-9.-]", "-", f"{group}-{artifact}-{version}")


def document(entries, version):
    now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    digest = hashlib.sha256("\n".join(sorted(purl(*e[:3]) for e in entries)).encode()).hexdigest()
    root = "SPDXRef-rutli-driver"
    packages = [
        {
            "SPDXID": root,
            "name": "rutli-driver",
            "versionInfo": version,
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": False,
            "licenseConcluded": "Apache-2.0",
            "licenseDeclared": "Apache-2.0",
            "copyrightText": "NOASSERTION",
        }
    ]
    relationships = [
        {"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES", "relatedSpdxElement": root}
    ]
    for group, artifact, ver, lic in entries:
        sid = spdx_id(group, artifact, ver)
        packages.append(
            {
                "SPDXID": sid,
                "name": f"{group}:{artifact}",
                "versionInfo": ver,
                "downloadLocation": "NOASSERTION",
                "filesAnalyzed": False,
                "licenseConcluded": "NOASSERTION",
                # The identifier of the license list is SPDX-valid only for the ones that are on it.
                "licenseDeclared": lic if lic != "Bouncy-Castle" else "LicenseRef-Bouncy-Castle",
                "copyrightText": "NOASSERTION",
                "externalRefs": [
                    {
                        "referenceCategory": "PACKAGE-MANAGER",
                        "referenceType": "purl",
                        "referenceLocator": purl(group, artifact, ver),
                    }
                ],
            }
        )
        relationships.append({"spdxElementId": root, "relationshipType": "CONTAINS", "relatedSpdxElement": sid})
    doc = {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": f"rutli-driver-{version}",
        "documentNamespace": f"https://github.com/Stakecraft/rutli/spdx/rutli-driver-{version}-{digest}",
        "creationInfo": {
            "created": now,
            "creators": ["Tool: rutli-scripts/driver-sbom.py"],
            "comment": "Built from driver/THIRD-PARTY-LICENSES.txt, the jars bundled into rutli-driver.jar.",
        },
        "packages": packages,
        "relationships": relationships,
    }
    if any(e[3] == "Bouncy-Castle" for e in entries):
        doc["hasExtractedLicenseInfos"] = [
            {
                "licenseId": "LicenseRef-Bouncy-Castle",
                "name": "Bouncy Castle Licence (MIT-style)",
                "extractedText": "See the Bouncy Castle licence in THIRD-PARTY-LICENSES.txt inside rutli-driver.jar.",
            }
        ]
    return doc


def main():
    if len(sys.argv) == 3 and sys.argv[1] == "purls":
        for p in sorted(purl(*e[:3]) for e in read_entries(sys.argv[2])):
            print(p)
    elif len(sys.argv) == 5 and sys.argv[1] == "write":
        doc = document(read_entries(sys.argv[2]), sys.argv[4])
        Path(sys.argv[3]).write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()
