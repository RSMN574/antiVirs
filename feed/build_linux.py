#!/usr/bin/env python3
"""Build the Linux part of the feed: which package version fixes which CVE, for each Ubuntu and Debian release.

Standard library only. Ubuntu publishes OVAL files, Debian its security tracker as JSON. Both say which version
of a package contains the fix, including fixes copied back to older versions, which plain version numbers do not show.

A distribution whose source cannot be read keeps its last published file. The Windows feed does not depend on this.
"""
from __future__ import annotations

import argparse
import bz2
import datetime as dt
import gzip
import hashlib
import io
import json
import re
import sys
import urllib.request
import xml.etree.ElementTree as ET
from collections import defaultdict
from pathlib import Path

import build_feed as bf

SCHEMA = 1
MIN_FIXES = {"ubuntu": 20, "debian": 300}
HERE = Path(__file__).resolve().parent

OVAL = "https://security-metadata.canonical.com/oval/com.ubuntu.{}.usn.oval.xml.bz2"
TRACKER = "https://security-tracker.debian.org/tracker/data/json"

# Release, code name, end of the free security support.
UBUNTU = [("22.04", "jammy", "2027-05-31"), ("24.04", "noble", "2029-05-31"), ("25.10", "questing", "2026-07-09"),
          ("26.04", "resolute", "2031-05-29"), ("26.10", "stonking", "2027-07-15")]
# Release, code name, end of support, first year of CVEs to list. Older ones were fixed before the release came out.
DEBIAN = [("12", "bookworm", "2028-06-30", 2021), ("13", "trixie", "2030-06-30", 2023), ("14", "forky", None, 2024), ("sid", "sid", None, 2024)]

CVE_RX = re.compile(r"^CVE-(\d{4})-\d{4,}$")


# --------------------------------------------------------------------------- Ubuntu

def tag(element) -> str:
    return element.tag.rsplit("}", 1)[-1]


def parse_oval(stream):
    """Return (fixes, kernels, {cve: record}). The file is read in pieces; it is 65 MB of XML."""
    definitions, tests, names, states, objects, cves = [], {}, {}, {}, {}, {}
    for _, e in ET.iterparse(stream):
        kind = tag(e)
        if kind == "definition":
            title = next((c.text or "" for c in e.iter() if tag(c) == "title"), "")
            found = []
            for c in e.iter():
                if tag(c) == "cve" and CVE_RX.match((c.text or "").strip()):
                    cid = c.text.strip()
                    found.append(cid)
                    public = c.get("public", "")
                    record = {"p": f"{public[:4]}-{public[4:6]}-{public[6:8]}" if len(public) >= 8 else ""}
                    if c.get("cvss_score"):
                        record["s"] = float(c.get("cvss_score"))
                    cves[cid] = record
            # LSN: fixes for the running kernel by Livepatch. The package version does not show them.
            if e.get("class") == "patch" and found and not title.startswith("LSN-"):
                criteria = next(c for c in e if tag(c) == "criteria")
                pairs, single = [], []
                collect(criteria, pairs, single)
                definitions.append((found, pairs, single))
            e.clear()
        elif kind.endswith("_test"):
            link = {tag(c): c.get("object_ref") or c.get("state_ref") for c in e}
            tests[e.get("id")] = (kind, link.get("object"), link.get("state"))
        elif kind == "dpkginfo_object":
            objects[e.get("id")] = next(c.get("var_ref") or c.text for c in e if tag(c) == "name")
            objects["name:" + e.get("id")] = re.sub(r"^The '(.*?)' package.*$", r"\1", e.get("comment", ""))
        elif kind == "constant_variable":
            names[e.get("id")] = [c.text for c in e if tag(c) == "value"]
        elif kind in ("dpkginfo_state", "uname_state", "variable_state"):
            states[e.get("id")] = next((c.text for c in e if tag(c) in ("evr", "os_release", "value") and c.get("operation") in ("less than", "pattern match")), None)

    fixes, kernels = defaultdict(set), defaultdict(set)
    for found, pairs, single in definitions:
        for a, b in pairs:
            release, version = states.get(tests[a][2]), states.get(tests[b][2])
            if release and version:
                kernels[(release, version.removeprefix("0:"))].update(found)
        for ref in single:
            kind, obj, state = tests.get(ref, ("", None, None))
            if kind != "dpkginfo_test" or not states.get(state):
                continue
            source = objects["name:" + obj]
            binaries = tuple(names.get(objects[obj]) or [objects[obj]])
            fixes[(source, binaries, states[state])].update(found)
    return ([{"s": s, "b": list(b), "f": v, "c": sorted(c), **({"pro": True} if "esm" in v else {})} for (s, b, v), c in sorted(fixes.items())],
            [{"r": r, "f": v, "c": sorted(c)} for (r, v), c in sorted(kernels.items())], cves)


def collect(criteria, pairs: list, single: list) -> None:
    """Kernel checks come as a pair: this kernel is running AND it is older than the fix."""
    refs = [c.get("test_ref") for c in criteria if tag(c) == "criterion"]
    comments = [c.get("comment", "") for c in criteria if tag(c) == "criterion"]
    if criteria.get("operator") == "AND" and len(refs) == 2 and comments[0].startswith("Is kernel "):
        pairs.append(refs)
    else:
        single.extend(refs)
    for c in criteria:
        if tag(c) == "criteria":
            collect(c, pairs, single)


# --------------------------------------------------------------------------- Debian

def debian_release(tracker: dict, release: str, number: str, first_year: int):
    """Return (fixes, {source: number of CVEs without a fix}). Versions are those of the source package."""
    fixes, waiting = defaultdict(set), defaultdict(int)
    for source, entries in tracker.items():
        for cid, entry in entries.items():
            year = CVE_RX.match(cid)
            state = entry.get("releases", {}).get(release)
            if not year or not state:
                continue
            fixed = state.get("fixed_version")
            if state.get("status") == "open":
                if state.get("urgency") not in ("unimportant", "end-of-life") and int(year.group(1)) >= first_year:
                    waiting[source] += 1
            elif state.get("status") == "resolved" and fixed and fixed != "0":
                if int(year.group(1)) >= first_year or f"+deb{number}u" in fixed or f"~deb{number}u" in fixed:
                    fixes[(source, fixed)].add(cid)
    return [{"s": s, "f": v, "c": sorted(c)} for (s, v), c in sorted(fixes.items())], dict(sorted(waiting.items()))


# --------------------------------------------------------------------------- output

def assemble(distro: str, until: str | None, fixes: list, kernels: list, waiting: dict, known: dict) -> dict:
    ids = sorted({c for f in fixes + kernels for c in f["c"]})
    return {"schema": SCHEMA, "distro": distro, "supportedUntil": until, "cves": {c: known.get(c, {"p": "", "d": ""}) for c in ids},
            "fixes": fixes, "kernels": kernels, "open": waiting}


def pack(data: dict) -> bytes:
    return gzip.compress(json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode("utf-8"), 9, mtime=0)


def check(data: dict, previous: bytes | None) -> None:
    family = data["distro"].split("-")[0]
    if len(data["fixes"]) < MIN_FIXES[family]:
        raise RuntimeError(f"{data['distro']}: only {len(data['fixes'])} fixes")
    if previous:
        before = len(json.loads(gzip.decompress(previous))["cves"])
        if len(data["cves"]) < before * 0.6:
            raise RuntimeError(f"{data['distro']}: {len(data['cves'])} CVEs, {before} before")


def details(tracker: dict, main_feed: dict, oval: dict, kev: dict, epss: bytes) -> dict:
    """What to show for each CVE. NVD's text first, then Debian's. Scores from NVD, then Ubuntu."""
    known: dict[str, dict] = {}
    for cid, record in oval.items():
        known[cid] = {"d": "", **record}
    for entries in tracker.values():
        for cid, entry in entries.items():
            if CVE_RX.match(cid):
                record = known.setdefault(cid, {"p": "", "d": ""})
                record["d"] = record["d"] or bf.shorten(entry.get("description", ""))
    for cid, better in main_feed.items():
        record = known.setdefault(cid, {"p": "", "d": ""})
        for field in ("p", "d", "s"):
            if better.get(field):
                record[field] = better[field]
    bf.apply_kev(known, kev)
    bf.apply_epss(known, epss)
    return known


def build(out: Path, previous: Path | None, main_feed: dict, load_oval, load_tracker, kev: dict, epss: bytes) -> dict:
    problems, oval, parsed = [], {}, {}
    for number, code, until in UBUNTU:
        try:
            fixes, kernels, cves = parse_oval(load_oval(code))
            parsed[f"ubuntu-{number}"] = (until, fixes, kernels, {})
            for cid, record in cves.items():
                oval[cid] = {**oval.get(cid, {}), **{k: v for k, v in record.items() if v}} if cid in oval else record
        except Exception as e:                              # one broken source must not take the others down
            problems.append(f"ubuntu-{number}: {e!r}")
    tracker = {}
    try:
        tracker = load_tracker()
        for number, code, until, year in DEBIAN:
            fixes, waiting = debian_release(tracker, code, number, year)
            parsed[f"debian-{number}"] = (until, fixes, [], waiting)
    except Exception as e:
        problems.append(f"debian: {e!r}")

    known = details(tracker, main_feed, oval, kev, epss)
    files, everything = {}, set()
    for distro in [f"ubuntu-{u[0]}" for u in UBUNTU] + [f"debian-{d[0]}" for d in DEBIAN]:
        name = distro + ".json.gz"
        old = previous / name if previous else None
        old = old.read_bytes() if old and old.exists() else None
        try:
            if distro not in parsed:
                raise RuntimeError("no data")
            data = assemble(distro, *parsed[distro], known)
            check(data, old)
            files[name] = pack(data)
            everything |= data["cves"].keys()
        except RuntimeError as e:
            problems.append(f"{distro}: {e}")
            if old:
                files[name] = old
                everything |= json.loads(gzip.decompress(old))["cves"].keys()
    if not files:
        raise RuntimeError("nothing to publish: " + "; ".join(problems))
    files["rules.json"] = (HERE / "linux" / "rules.json").read_bytes()

    out.mkdir(parents=True, exist_ok=True)
    for name, data in files.items():
        (out / name).write_bytes(data)
    manifest = {
        "schema": SCHEMA, "generated": bf.now(),
        "counts": {"cves": len(everything), "kev": sum("k" in known.get(c, {}) for c in everything), "products": 0},
        "sources": {"kev": kev["catalogVersion"], "epss": re.search(r"score_date:(\d{4}-\d\d-\d\d)", gzip.decompress(epss)[:200].decode()).group(1),
                    "linux": bf.now(), "problems": problems},
        "files": {n: {"sha256": hashlib.sha256(d).hexdigest(), "size": len(d)} for n, d in files.items()},
    }
    (out / "manifest.json").write_text(json.dumps(manifest, indent=1), "utf-8")
    return manifest


def fetch_tracker() -> dict:
    request = urllib.request.Request(TRACKER, headers={"User-Agent": "vulnerability-feed-builder/1.0", "Accept-Encoding": "gzip"})
    with urllib.request.urlopen(request, timeout=300) as response:
        data = response.read(1 << 29)
        return json.loads(gzip.decompress(data) if response.headers.get("Content-Encoding") == "gzip" else data)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--previous", type=Path, help="folder with the last published Linux files")
    parser.add_argument("--main", type=Path, help="vulndb.json.gz of this run, for descriptions and scores")
    parser.add_argument("--cache", type=Path, help="read <code name>.bz2 and debian.json from here instead of downloading")
    args = parser.parse_args()
    cached = (lambda name: args.cache / name if args.cache and (args.cache / name).exists() else None)

    def load_oval(code):
        path = cached(code + ".bz2")
        return bz2.open(path if path else io.BytesIO(bf.fetch(OVAL.format(code), 50 << 20)))

    def load_tracker():
        path = cached("debian.json")
        return json.loads(path.read_bytes()) if path else fetch_tracker()

    main_feed = json.loads(gzip.decompress(args.main.read_bytes()))["cves"] if args.main and args.main.exists() else {}
    manifest = build(args.out, args.previous, main_feed, load_oval, load_tracker, json.loads(bf.fetch(bf.KEV)), bf.fetch(bf.EPSS))
    print(json.dumps(manifest, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
