import datetime as dt
import gzip
import hashlib
import json
import tempfile
import unittest
from pathlib import Path

import build_feed as bf


def cpe(product, version="*", part="a", update="*", edition="*", target="*"):
    return f"cpe:2.3:{part}:{product}:{version}:{update}:*:*:{edition}:{target}:*:*"


def config(*matches, operator=None):
    nodes = [{"cpeMatch": [m]} for m in matches]
    return [{"operator": operator, "nodes": nodes}] if operator else [{"nodes": nodes}]


def match(criteria, vulnerable=True, **bounds):
    return {"criteria": criteria, "vulnerable": vulnerable, **bounds}


class NvdTests(unittest.TestCase):
    def affected(self, *args, **kw):
        return bf.nvd_affected(config(*args, **kw))[0]

    def test_range(self):
        got = self.affected(match(cpe("google:chrome"), versionStartIncluding="1.0", versionEndExcluding="2.0"))
        self.assertEqual(got, {"google:chrome": [">=1.0,<2.0"]})

    def test_exact_version(self):
        self.assertEqual(self.affected(match(cpe("7-zip:7-zip", "24.08"))), {"7-zip:7-zip": ["=24.08"]})

    def test_unbounded_entry_is_dropped(self):
        self.assertEqual(self.affected(match(cpe("videolan:vlc_media_player"))), {})
        self.assertEqual(self.affected(match(cpe("videolan:vlc_media_player"), versionStartIncluding="3.0")), {})

    def test_escaped_names(self):
        got = self.affected(match(cpe(r"notepad-plus-plus:notepad\+\+"), versionEndIncluding="8.5"))
        self.assertEqual(got, {"notepad-plus-plus:notepad++": ["<=8.5"]})

    def test_escaped_colon_does_not_shift_fields(self):
        got = self.affected(match(cpe(r"a:b\:c"), versionEndExcluding="2"))
        self.assertEqual(got, {"a:b:c": ["<2"]})

    def test_other_platforms_are_dropped(self):
        self.assertEqual(self.affected(match(cpe("zoom:zoom", target="android"), versionEndExcluding="5")), {})
        linux = match(cpe("linux:linux_kernel", part="o"), vulnerable=False)
        self.assertEqual(self.affected(match(cpe("google:chrome"), versionEndExcluding="5"), linux, operator="AND"), {})

    def test_windows_evidence(self):
        windows = match(cpe("microsoft:windows", part="o"), vulnerable=False)
        _, seen = bf.nvd_affected(config(match(cpe("a:b"), versionEndExcluding="5"), windows, operator="AND"))
        self.assertEqual(seen, {"a:b"})

    def test_windows_build(self):
        got = self.affected(match(cpe("microsoft:windows_11_23h2", part="o"), versionEndExcluding="10.0.22631.6199"))
        self.assertEqual(got, {"microsoft:windows_11_23h2": ["<10.0.22631.6199"]})

    def test_firefox_esr_is_separate(self):
        got = self.affected(match(cpe("mozilla:firefox", edition="esr"), versionEndExcluding="140.6"))
        self.assertEqual(got, {"mozilla:firefox@esr": ["<140.6"]})

    def test_rejected_records_are_reported(self):
        blob = gzip.compress(json.dumps({"vulnerabilities": [
            {"cve": {"id": "CVE-2024-0001", "vulnStatus": "Rejected"}}]}).encode())
        self.assertEqual(bf.parse_nvd(blob), ({}, set(), ["CVE-2024-0001"]))


    def test_items_split_across_chunks(self):
        items = [{"cve": {"id": f"CVE-2024-{i:05}", "descriptions": [{"lang": "en", "value": "漏洞 }],[ " * 40}]}}
                 for i in range(20000)]
        blob = gzip.compress(json.dumps({"format": "NVD_CVE", "vulnerabilities": items}, ensure_ascii=False, indent=1).encode())
        self.assertEqual(len(bf.parse_nvd(blob)[0]), 20000)

    def test_truncated_file_is_an_error(self):
        blob = gzip.compress(b'{"vulnerabilities": [{"cve": {"id": "CVE-1"')
        with self.assertRaises(ValueError):
            bf.parse_nvd(blob)


class CveOrgTests(unittest.TestCase):
    def ranges(self, **version):
        return bf.cna_ranges([{"status": "affected", **version}])

    def test_forms(self):
        self.assertEqual(self.ranges(version="1.0", lessThan="1.5"), [">=1.0,<1.5"])
        self.assertEqual(self.ranges(version="0", lessThanOrEqual="1.5"), ["<=1.5"])
        self.assertEqual(self.ranges(version="unspecified", lessThan="1.5"), ["<1.5"])
        self.assertEqual(self.ranges(version="1.2.3"), ["=1.2.3"])
        self.assertEqual(self.ranges(version=">= 1.0, < 1.5"), [">=1.0,<1.5"])
        self.assertEqual(self.ranges(version="<= 7.6"), ["<=7.6"])
        self.assertEqual(self.ranges(version="prior to 7.1"), ["<7.1"])

    def test_chrome_style_start_equals_end(self):
        self.assertEqual(self.ranges(version="143.0.1", lessThan="143.0.1"), ["<143.0.1"])

    def test_wildcard_uses_the_fix_version(self):
        self.assertEqual(self.ranges(version="8.0", lessThan="8.*",
                                     changes=[{"at": "8.4", "status": "unaffected"}]), [">=8.0,<8.4"])
        self.assertEqual(self.ranges(version="8.0", lessThan="*"), [])

    def test_unusable_versions(self):
        for text in ("n/a", "*", "all versions", "Windows 7", ""):
            self.assertEqual(self.ranges(version=text), [], text)
        self.assertEqual(self.ranges(version="abc123", lessThan="def456", versionType="git"), [])

    def test_keys(self):
        self.assertEqual(bf.cna_key("Google", "Chrome"), "google:chrome")
        self.assertEqual(bf.cna_key("Microsoft", "Windows 11 version 23H2"), "microsoft:windows_11_23h2")
        self.assertEqual(bf.cna_key("Mozilla", "Firefox ESR"), "mozilla:firefox@esr")
        self.assertIsNone(bf.cna_key("n/a", "n/a"))


class MergeTests(unittest.TestCase):
    def test_nvd_ranges_win(self):
        db = {}
        bf.merge_nvd(db, {"C": {"d": "x", "n": 1, "a": {"a:b": ["<2"]}}})
        bf.merge_cve_org(db, {"C": {"d": "y", "a": {"a:b": ["<9"]}, "s": 5.0}})
        self.assertEqual(db["C"]["a"], {"a:b": ["<2"]})
        self.assertEqual(db["C"]["s"], 5.0)

    def test_cve_org_fills_the_gap_and_survives_an_unanalysed_nvd_update(self):
        db = {}
        bf.merge_nvd(db, {"C": {"d": "x"}})
        bf.merge_cve_org(db, {"C": {"d": "y", "a": {"a:b": ["<9"]}}})
        bf.merge_nvd(db, {"C": {"d": "x2"}})
        self.assertEqual(db["C"]["a"], {"a:b": ["<9"]})

    def test_kev_is_refreshed_and_always_kept(self):
        db = {"OLD": {"d": "", "k": "2020-01-01", "a": {"x:y": ["<1"]}}}
        kev = {"vulnerabilities": [{"cveID": "CVE-1", "dateAdded": "2026-01-01", "vendorProject": "V",
                                    "product": "P", "vulnerabilityName": "N", "knownRansomwareCampaignUse": "Known"}]}
        bf.apply_kev(db, kev)
        out = bf.prune(db, set())
        self.assertEqual(list(out), ["CVE-1"])
        self.assertEqual(out["CVE-1"]["kr"], 1)

    def test_epss(self):
        db = {"CVE-1": {}}
        date = bf.apply_epss(db, gzip.compress(b"#model_version:v1,score_date:2026-12-24T00:00:00Z\ncve,epss,percentile\nCVE-1,0.51234,0.9\nCVE-2,0.1,0.1\n"))
        self.assertEqual((db, date), ({"CVE-1": {"e": 0.5123}}, "2026-12-24"))


class StateTests(unittest.TestCase):
    def test_newest_delta_per_day(self):
        def rel(name):
            return {"assets": [{"name": name}]}
        rels = [rel("2026-12-23_delta_CVEs_at_2300Z.zip"), rel("2026-12-24_delta_CVEs_at_0100Z.zip"),
                rel("2026-12-24_delta_CVEs_at_end_of_day.zip"), rel("2026-12-25_delta_CVEs_at_0500Z.zip")]
        got = [a["name"][:22] for a in bf.pick_deltas(rels, "2026-12-24")]
        self.assertEqual(got, ["2026-12-24_delta_CVEs_", "2026-12-25_delta_CVEs_"])

    def test_previous_state_checks(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            self.assertIsNone(bf.load_previous(folder))
            blob = gzip.compress(b'{"cves":{},"products":[]}')
            manifest = {"schema": bf.SCHEMA, "sources": {"nvdFull": bf.now()},
                        "files": {"vulndb.json.gz": {"sha256": hashlib.sha256(blob).hexdigest()}}}
            (folder / "vulndb.json.gz").write_bytes(blob)
            (folder / "manifest.json").write_text(json.dumps(manifest))
            self.assertIsNotNone(bf.load_previous(folder))
            old = dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=8)
            manifest["sources"]["nvdFull"] = old.strftime("%Y-%m-%dT%H:%M:%SZ")
            (folder / "manifest.json").write_text(json.dumps(manifest))
            self.assertIsNone(bf.load_previous(folder))
            (folder / "vulndb.json.gz").write_bytes(blob[:-4])
            self.assertIsNone(bf.load_previous(folder))

    def test_catalog_and_rules_are_valid(self):
        import re
        catalog = json.loads((bf.HERE / "catalog.json").read_text("utf-8"))
        for product in catalog["products"]:
            re.compile(product["name"])
            for key in product["keys"]:
                self.assertEqual(key, key.lower())
                self.assertIn(":", key)
        rules = json.loads((bf.HERE / "rules.json").read_text("utf-8"))
        for rule in rules["rules"]:
            for group in rule["groups"]:
                self.assertLessEqual(group["min"], len(group["any"]))
                [re.compile(p) for p in group["any"]]


if __name__ == "__main__":
    unittest.main()
