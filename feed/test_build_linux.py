import gzip
import io
import json
import tempfile
import unittest
from pathlib import Path

import build_linux as bl

OVAL = """<oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5" xmlns:u="u" xmlns:i="i" xmlns:l="l">
<definitions>
 <definition id="d0" class="inventory"><metadata><title>x</title></metadata><criteria><criterion test_ref="t0"/></criteria></definition>
 <definition id="d1" class="patch"><metadata><title>USN-1-1 -- OpenSSL</title><advisory>
   <cve priority="medium" public="20240221" cvss_score="7.5">CVE-2024-0001</cve><cve public="20240301">CVE-2024-0002</cve></advisory></metadata>
   <criteria><extend_definition definition_ref="d0"/><criterion test_ref="t1" comment="openssl source package"/></criteria></definition>
 <definition id="d2" class="patch"><metadata><title>USN-2-1 -- kernel</title><advisory><cve public="20240501" cvss_score="5.5">CVE-2024-0003</cve></advisory></metadata>
   <criteria><extend_definition definition_ref="d0"/><criteria operator="OR"><criteria operator="AND">
     <criterion test_ref="t2" comment="Is kernel 'linux' running?"/><criterion test_ref="t3" comment="'linux' kernel"/></criteria></criteria></criteria></definition>
 <definition id="d3" class="patch"><metadata><title>LSN-1-1 -- Livepatch</title><advisory><cve public="20240501">CVE-2024-0004</cve></advisory></metadata>
   <criteria><criterion test_ref="t1"/></criteria></definition>
 <definition id="d4" class="patch"><metadata><title>USN-4-1 -- cjson</title><advisory><cve public="20240501">CVE-2024-0005</cve></advisory></metadata>
   <criteria><criterion test_ref="t4"/></criteria></definition>
</definitions>
<tests>
 <l:dpkginfo_test id="t1"><l:object object_ref="o1"/><l:state state_ref="s1"/></l:dpkginfo_test>
 <u:uname_test id="t2"><u:object object_ref="o2"/><u:state state_ref="s2"/></u:uname_test>
 <i:variable_test id="t3"><i:object object_ref="o3"/><i:state state_ref="s3"/></i:variable_test>
 <l:dpkginfo_test id="t4"><l:object object_ref="o4"/><l:state state_ref="s4"/></l:dpkginfo_test>
</tests>
<objects>
 <l:dpkginfo_object id="o1" comment="The 'openssl' package binaries"><l:name var_ref="v1"/></l:dpkginfo_object>
 <l:dpkginfo_object id="o4" comment="The 'cjson' package binaries"><l:name var_ref="v4"/></l:dpkginfo_object>
</objects>
<states>
 <l:dpkginfo_state id="s1"><l:evr operation="less than">3.0.13-0ubuntu3.1</l:evr></l:dpkginfo_state>
 <u:uname_state id="s2"><u:os_release operation="pattern match">6\\.8\\.0\\-\\d+(\\-generic)</u:os_release></u:uname_state>
 <i:variable_state id="s3"><i:value operation="less than">0:6.8.0-35</i:value></i:variable_state>
 <l:dpkginfo_state id="s4"><l:evr operation="less than">1.7-1~esm2</l:evr></l:dpkginfo_state>
</states>
<variables>
 <constant_variable id="v1"><value>libssl3t64</value><value>openssl</value></constant_variable>
 <constant_variable id="v4"><value>libcjson1</value></constant_variable>
</variables></oval_definitions>"""

TRACKER = {
    "openssl": {
        "CVE-2024-0001": {"description": "A flaw", "releases": {"trixie": {"status": "resolved", "fixed_version": "3.5.1-1+deb13u1", "urgency": "medium"}}},
        "CVE-2024-0002": {"releases": {"trixie": {"status": "resolved", "fixed_version": "0", "urgency": "unimportant"}}},
        "CVE-2025-0006": {"releases": {"trixie": {"status": "open", "urgency": "not yet assigned"}}},
        "CVE-2025-0007": {"releases": {"trixie": {"status": "open", "urgency": "unimportant"}}},
        "CVE-2010-0001": {"releases": {"trixie": {"status": "resolved", "fixed_version": "1.0-1", "urgency": "low"}}},
        "CVE-2010-0002": {"releases": {"trixie": {"status": "resolved", "fixed_version": "3.5.1-1+deb13u2", "urgency": "low"}}},
        "TEMP-0000-ABC": {"releases": {"trixie": {"status": "open", "urgency": "low"}}},
    }
}
KEV = {"catalogVersion": "2026.12.26", "vulnerabilities": [{"cveID": "CVE-2024-0001", "dateAdded": "2024-03-01", "vendorProject": "OpenSSL", "product": "OpenSSL", "vulnerabilityName": "x"}]}
EPSS = gzip.compress(b"#model_version:v1,score_date:2026-12-26T00:00:00Z\ncve,epss,percentile\nCVE-2024-0001,0.5,0.9\n")


class Ubuntu(unittest.TestCase):
    def test_fixes_kernels_and_scores(self):
        fixes, kernels, cves = bl.parse_oval(io.BytesIO(OVAL.encode()))
        self.assertEqual(fixes, [
            {"s": "cjson", "b": ["libcjson1"], "f": "1.7-1~esm2", "c": ["CVE-2024-0005"], "pro": True},
            {"s": "openssl", "b": ["libssl3t64", "openssl"], "f": "3.0.13-0ubuntu3.1", "c": ["CVE-2024-0001", "CVE-2024-0002"]}])
        self.assertEqual(kernels, [{"r": r"6\.8\.0\-\d+(\-generic)", "f": "6.8.0-35", "c": ["CVE-2024-0003"]}])
        self.assertEqual(cves["CVE-2024-0001"], {"p": "2024-02-21", "s": 7.5})


class Debian(unittest.TestCase):
    def test_fixed_open_and_old(self):
        fixes, waiting = bl.debian_release(TRACKER, "trixie", "13", 2023)
        self.assertEqual(fixes, [{"s": "openssl", "f": "3.5.1-1+deb13u1", "c": ["CVE-2024-0001"]}, {"s": "openssl", "f": "3.5.1-1+deb13u2", "c": ["CVE-2010-0002"]}])
        self.assertEqual(waiting, {"openssl": 1})


class Output(unittest.TestCase):
    def setUp(self):
        self.minimum, bl.MIN_FIXES = bl.MIN_FIXES, {"ubuntu": 1, "debian": 1}
        self.folder = tempfile.TemporaryDirectory()
        self.root = Path(self.folder.name)

    def tearDown(self):
        bl.MIN_FIXES = self.minimum
        self.folder.cleanup()

    def build(self, name, previous=None, oval=OVAL, tracker=TRACKER):
        def load_oval(code):
            if oval is None:
                raise OSError("down")
            return io.BytesIO(oval.encode())

        def load_tracker():
            if tracker is None:
                raise OSError("down")
            return tracker
        return bl.build(self.root / name, previous, {"CVE-2024-0002": {"p": "2024-03-01", "d": "From NVD", "s": 9.8}}, load_oval, load_tracker, KEV, EPSS)

    def read(self, folder, distro):
        return json.loads(gzip.decompress((self.root / folder / f"{distro}.json.gz").read_bytes()))

    def test_everything_is_joined(self):
        manifest = self.build("a")
        data = self.read("a", "ubuntu-24.04")
        self.assertEqual(data["cves"]["CVE-2024-0001"], {"d": "A flaw", "p": "2024-02-21", "s": 7.5, "k": "2024-03-01", "kn": "OpenSSL OpenSSL: x", "e": 0.5})
        self.assertEqual(data["cves"]["CVE-2024-0002"], {"d": "From NVD", "p": "2024-03-01", "s": 9.8})
        self.assertEqual(self.read("a", "debian-13")["open"], {"openssl": 1})
        self.assertIn("rules.json", manifest["files"])
        self.assertEqual(manifest["counts"]["kev"], 1)

    def test_a_failed_source_keeps_the_last_file(self):
        self.build("a")
        manifest = self.build("b", self.root / "a", oval=None)
        self.assertEqual((self.root / "a" / "ubuntu-24.04.json.gz").read_bytes(), (self.root / "b" / "ubuntu-24.04.json.gz").read_bytes())
        self.assertTrue(manifest["sources"]["problems"])
        with self.assertRaises(RuntimeError):
            self.build("c", None, oval=None, tracker=None)

    def test_a_suspiciously_small_result_is_refused(self):
        self.build("a")
        small = {"openssl": {k: v for k, v in list(TRACKER["openssl"].items())[:1]}}
        self.build("b", self.root / "a", tracker=small)
        self.assertEqual(self.read("b", "debian-13")["cves"].keys(), self.read("a", "debian-13")["cves"].keys())

    def test_rules_are_valid(self):
        import re
        rules = json.loads((bl.HERE / "linux" / "rules.json").read_text("utf-8"))
        for rule in rules["rules"]:
            self.assertTrue(rule["groups"] and rule["score"] < 50 and rule["verdict"] == "suspicious", rule["id"])
            for group in rule["groups"]:
                self.assertLessEqual(group["min"], len(group["any"]))
                for pattern in group["any"]:
                    re.compile(pattern)


if __name__ == "__main__":
    unittest.main()
