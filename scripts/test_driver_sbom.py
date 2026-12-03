#!/usr/bin/env python3
# Copyright 2026 StakeCraft LLC
# SPDX-License-Identifier: Apache-2.0
"""Tests for scripts/driver-sbom.py. Run: python3 -I scripts/test_driver_sbom.py"""

import importlib.util
import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
LICENSES = HERE.parent / "driver" / "THIRD-PARTY-LICENSES.txt"
spec = importlib.util.spec_from_file_location("driver_sbom", HERE / "driver-sbom.py")
sbom = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sbom)

SAMPLE = """THIRD-PARTY SOFTWARE NOTICES AND LICENSES

Components
----------
  io.grpc:grpc-api:1.82.1  [Apache-2.0]
  org.bouncycastle:bcprov-jdk18on:1.85  [Bouncy-Castle]
  org.scala-lang:scala-library:2.13.18  [Apache-2.0]

  Source code of something: https://example.org

Apache License 2.0
"""


class DriverSbom(unittest.TestCase):
    def write(self, text):
        d = tempfile.mkdtemp()
        p = Path(d) / "L.txt"
        p.write_text(text, encoding="utf-8")
        return p

    def test_entries_of_a_sample(self):
        e = sbom.read_entries(self.write(SAMPLE))
        self.assertEqual([x[1] for x in e], ["grpc-api", "bcprov-jdk18on", "scala-library"])

    def test_document_has_a_package_and_a_purl_for_every_entry(self):
        e = sbom.read_entries(self.write(SAMPLE))
        doc = sbom.document(e, "1.2.3")
        self.assertEqual(doc["spdxVersion"], "SPDX-2.3")
        purls = [r["referenceLocator"] for p in doc["packages"] for r in p.get("externalRefs", [])]
        self.assertEqual(purls, ["pkg:maven/io.grpc/grpc-api@1.82.1",
                                 "pkg:maven/org.bouncycastle/bcprov-jdk18on@1.85",
                                 "pkg:maven/org.scala-lang/scala-library@2.13.18"])
        ids = [p["SPDXID"] for p in doc["packages"]]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertIn("hasExtractedLicenseInfos", doc)

    def test_a_malformed_or_duplicate_line_stops(self):
        with self.assertRaises(SystemExit):
            sbom.read_entries(self.write(SAMPLE.replace("1.82.1  [", "1.82.1 [")))
        with self.assertRaises(SystemExit):
            sbom.read_entries(self.write(SAMPLE.replace("scala-library:2.13.18", "grpc-api:1.82.1").replace("org.scala-lang", "io.grpc")))

    def test_the_real_list_is_read_completely(self):
        n = len(re.findall(r"^  \S+:\S+:\S+  \[[^\]]+\]$", LICENSES.read_text(encoding="utf-8"), re.M))
        self.assertEqual(len(sbom.read_entries(LICENSES)), n)
        self.assertGreater(n, 30)

    def test_cli_write_and_purls_agree(self):
        out = Path(tempfile.mkdtemp()) / "o.json"
        subprocess.run([sys.executable, "-I", str(HERE / "driver-sbom.py"), "write", str(LICENSES), str(out), "9.9.9"], check=True)
        purls = subprocess.run([sys.executable, "-I", str(HERE / "driver-sbom.py"), "purls", str(LICENSES)],
                               check=True, capture_output=True, text=True).stdout.split()
        doc = json.loads(out.read_text())
        got = sorted(r["referenceLocator"] for p in doc["packages"] for r in p.get("externalRefs", []))
        self.assertEqual(got, purls)


if __name__ == "__main__":
    unittest.main()
