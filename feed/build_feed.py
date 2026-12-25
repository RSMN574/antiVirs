#!/usr/bin/env python3
"""Build the antiVirs vulnerability feed from NVD, CVE.org, CISA KEV and FIRST EPSS.

Standard library only. The published database doubles as the state for the next run:

  * incremental run: previous vulndb + NVD "modified" feed + CVE.org hourly deltas
  * full rebuild:    all NVD yearly feeds + the complete CVE.org archive

Only versions that can be checked are kept. An entry without an upper version bound is
dropped, because a match on it would flag every version ever released.
"""
from __future__ import annotations

import argparse
import codecs
import csv
import datetime as dt
import gzip
import hashlib
import io
import json
import os
import re
import sys
import tempfile
import urllib.request
import zipfile
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
from pathlib import Path

SCHEMA = 1
FULL_REBUILD_DAYS = 7          # NVD's "modified" feed covers the last 8 days
MIN_CVES = 1000                # refuse to publish something obviously broken
DESC_LIMIT = 180
MAX_JSON = 2_000_000_000

NVD = "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-{}"
KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
CVE_RELEASES = "https://api.github.com/repos/CVEProject/cvelistV5/releases?per_page=100&page={}"

HERE = Path(__file__).resolve().parent
CVE_RX = re.compile(r"^CVE-\d{4}-\d{4,}$")
VERSION_RX = re.compile(r"^v?\d+(?:[.\-_+][0-9A-Za-z]+)*[A-Za-z]?$")
OP_RX = re.compile(r"(<=|>=|<|>|=)\s*v?(\d[0-9A-Za-z.\-_+]*)")
PRIOR_RX = re.compile(r"^(?:before|prior to|up to \(excluding\))\s+v?(\d[0-9A-Za-z.\-_+]*)$", re.I)
WINDOWS_OS_RX = re.compile(r"^windows_1[01](?:_\d\dh\d|_\d{4})?$")
WINDOWS_CNA_RX = re.compile(r"^windows_1[01]_version_(\d\dh\d|\d{4})$")


# --------------------------------------------------------------------------- normalising

def norm(text: str) -> str:
    """CPE-style token: lower case, no escapes, spaces as underscores."""
    text = re.sub(r"\\(.)", r"\1", text or "").strip().lower()
    return re.sub(r"\s+", "_", text)


def clean_version(text) -> str | None:
    text = re.sub(r"\\(.)", r"\1", str(text or "")).strip()
    if text.lower() in ("", "*", "-", "n/a", "na", "unspecified", "unknown", "none", "next"):
        return None
    if len(text) > 40 or not VERSION_RX.match(text):
        return None
    return text.lstrip("vV")


def make_range(start=None, start_op=">=", end=None, end_op="<") -> str | None:
    """`>=1.0,<2.0`, `<2.0`, or None when there is no upper bound to check against."""
    if not end:
        return None
    if start in (None, "0", "0.0", "0.0.0") or start == end and end_op == "<":
        return f"{end_op}{end}"
    return f"{start_op}{start},{end_op}{end}"


def shorten(text: str) -> str:
    text = re.sub(r"\s+", " ", text or "").strip()
    return text if len(text) <= DESC_LIMIT else text[: DESC_LIMIT - 1].rstrip() + "…"


# --------------------------------------------------------------------------- NVD

def split_cpe(cpe: str) -> list[str]:
    return re.split(r"(?<!\\):", cpe)


def nvd_score(metrics: dict):
    for name in ("cvssMetricV31", "cvssMetricV40", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(name) or []
        entries = sorted(entries, key=lambda e: e.get("type") != "Primary")
        for entry in entries:
            score = entry.get("cvssData", {}).get("baseScore")
            if score:
                return score
    return None


def nvd_affected(configurations):
    """Return ({product key: [ranges]}, {keys with evidence of running on Windows})."""
    affected: dict[str, list[str]] = {}
    windows: set[str] = set()
    for config in configurations or []:
        matches = [m for node in config.get("nodes", []) if not node.get("negate")
                   for m in node.get("cpeMatch", [])]
        parsed = [(m, split_cpe(m.get("criteria", ""))) for m in matches]
        parsed = [(m, c) for m, c in parsed if len(c) >= 13]
        systems = [c for _, c in parsed if c[2] == "o"]
        on_windows = any("windows" in c[4] for c in systems)
        needs_other_os = (config.get("operator") == "AND" and systems and not on_windows)
        for match, cpe in parsed:
            if not match.get("vulnerable"):
                continue
            part, vendor, product = cpe[2], norm(cpe[3]), norm(cpe[4])
            if part == "o":
                if vendor != "microsoft" or not WINDOWS_OS_RX.match(product):
                    continue
            elif part != "a" or needs_other_os:
                continue
            target = norm(cpe[10])
            if target not in ("*", "-", "windows", "") or cpe[6] not in ("*", "-"):
                continue
            key = f"{vendor}:{product}"
            if norm(cpe[9]) == "esr":
                key += "@esr"
            end, end_op = match.get("versionEndExcluding"), "<"
            if not end:
                end, end_op = match.get("versionEndIncluding"), "<="
            start, start_op = match.get("versionStartIncluding"), ">="
            if not start:
                start, start_op = match.get("versionStartExcluding"), ">"
            if end:
                end = clean_version(end)
                rng = make_range(clean_version(start), start_op, end, end_op)
            else:
                exact = clean_version(cpe[5])
                rng = f"={exact}" if exact and not start else None
            if part == "o" or target == "windows" or on_windows:
                windows.add(key)
            if rng and rng not in affected.setdefault(key, []):
                affected[key].append(rng)
    return {k: v for k, v in affected.items() if v}, windows


def iter_vulnerabilities(blob: bytes):
    """Yield the items one by one. The yearly files are up to 700 MB of JSON, too big to load whole."""
    decoder, utf8 = json.JSONDecoder(), codecs.getincrementaldecoder("utf-8")()
    skip = re.compile(r"[\s,]*")
    text, pos, started = "", 0, False
    with gzip.open(io.BytesIO(blob)) as stream:
        while True:
            chunk = stream.read(4 << 20)
            text, pos = text[pos:] + utf8.decode(chunk, final=not chunk), 0
            if not started:
                head = re.search(r'"vulnerabilities"\s*:\s*\[', text)
                if not head:
                    if not chunk:
                        raise ValueError("no vulnerabilities array")
                    continue
                pos, started = head.end(), True
            while True:
                pos = skip.match(text, pos).end()
                if text[pos:pos + 1] == "]":
                    return
                try:
                    item, pos = decoder.raw_decode(text, pos)
                except json.JSONDecodeError:
                    if not chunk:
                        raise
                    break                       # the item continues in the next chunk
                yield item


def parse_nvd(blob: bytes) -> tuple[dict, set, list]:
    """Parse one gzipped NVD file into (records, keys seen on Windows, rejected ids)."""
    records, windows, rejected = {}, set(), []
    for item in iter_vulnerabilities(blob):
        cve = item["cve"]
        cid = cve["id"]
        if cve.get("vulnStatus") == "Rejected":
            rejected.append(cid)
            continue
        affected, win = nvd_affected(cve.get("configurations"))
        windows |= win
        desc = next((d["value"] for d in cve.get("descriptions", []) if d["lang"] == "en"), "")
        record = {"p": cve.get("published", "")[:10], "d": shorten(desc)}
        score = nvd_score(cve.get("metrics", {}))
        if score:
            record["s"] = score
        if affected:
            record["a"] = affected
        if cve.get("configurations"):
            record["n"] = 1        # NVD has analysed it, so its ranges win over CVE.org's
        records[cid] = record
    return records, windows, rejected


# --------------------------------------------------------------------------- CVE.org

def cna_ranges(versions) -> list[str]:
    out: list[str] = []
    for item in versions or []:
        if item.get("status") != "affected" or item.get("versionType") in ("git", "original_commit_for_fix"):
            continue
        raw = str(item.get("version", "")).strip()
        end, end_op = item.get("lessThan"), "<"
        if not end:
            end, end_op = item.get("lessThanOrEqual"), "<="
        if end and "*" in str(end):          # "8.*" or "*": the fix is listed in "changes", if at all
            fixed = [c.get("at") for c in item.get("changes") or [] if c.get("status") == "unaffected"]
            end, end_op = (fixed[0], "<") if fixed else (None, "<")
            if not end:
                continue
        rng = None
        if end:
            rng = make_range(clean_version(raw), ">=", clean_version(end), end_op)
        elif OP_RX.search(raw):
            ops = dict((op, clean_version(v.rstrip(".,"))) for op, v in OP_RX.findall(raw))
            upper = "<" if ops.get("<") else "<="
            lower = ">=" if ops.get(">=") else ">"
            if ops.get(upper):
                rng = make_range(ops.get(lower), lower, ops[upper], upper)
            elif ops.get("="):
                rng = f"={ops['=']}"
        elif PRIOR_RX.match(raw):
            rng = make_range(end=clean_version(PRIOR_RX.match(raw).group(1)))
        else:
            exact = clean_version(raw)
            rng = f"={exact}" if exact else None
        if rng and rng not in out:
            out.append(rng)
    return out


def cna_key(vendor: str, product: str) -> str | None:
    vendor, product = norm(vendor), norm(product)
    if not vendor or not product or "n/a" in (vendor, product):
        return None
    if vendor == "microsoft":
        system = WINDOWS_CNA_RX.match(product)
        if system:
            product = f"windows_{product.split('_')[1]}_{system.group(1)}"
        product = re.sub(r"_\(chromium-based\)$", "_chromium", product)
    if vendor == "mozilla" and product.endswith("_esr"):
        return f"mozilla:{product[:-4]}@esr"
    return f"{vendor}:{product}"


def parse_cve_record(doc: dict):
    """Return (id, record or None when rejected, keys seen on Windows)."""
    meta = doc.get("cveMetadata", {})
    cid = meta.get("cveId", "")
    if not CVE_RX.match(cid):
        return None
    if meta.get("state") != "PUBLISHED":
        return cid, None, set()
    containers = doc.get("containers", {})
    cna = containers.get("cna", {})
    affected: dict[str, list[str]] = {}
    windows: set[str] = set()
    for item in cna.get("affected") or []:
        platforms = [str(p).lower() for p in item.get("platforms") or []]
        on_windows = any("windows" in p or "x64-based" in p for p in platforms)
        named = any(w in p for p in platforms for w in ("linux", "mac", "android", "ios"))
        if named and not on_windows:
            continue
        key = cna_key(item.get("vendor", ""), item.get("product", ""))
        if not key:
            continue
        if on_windows:
            windows.add(key)
        ranges = cna_ranges(item.get("versions"))
        if ranges:
            merged = affected.setdefault(key, [])
            merged.extend(r for r in ranges if r not in merged)
    desc = next((d.get("value", "") for d in cna.get("descriptions") or []
                 if d.get("lang", "").lower().startswith("en")), "")
    record = {"p": (meta.get("datePublished") or "")[:10], "d": shorten(desc)}
    score = None
    for box in [cna] + list(containers.get("adp") or []):
        for metric in box.get("metrics") or []:
            for name in ("cvssV3_1", "cvssV4_0", "cvssV3_0"):
                score = score or (metric.get(name) or {}).get("baseScore")
    if score:
        record["s"] = score
    if affected:
        record["a"] = affected
    return cid, record, windows


def parse_cve_members(job) -> tuple[dict, set, list]:
    path, names = job
    records, windows, rejected = {}, set(), []
    with zipfile.ZipFile(path) as archive:
        for name in names:
            parsed = parse_cve_record(json.loads(archive.read(name)))
            if not parsed:
                continue
            cid, record, win = parsed
            if record is None:
                rejected.append(cid)
            else:
                records[cid] = record
                windows |= win
    return records, windows, rejected


def cve_zip_members(path: Path) -> list[str]:
    with zipfile.ZipFile(path) as archive:
        return [n for n in archive.namelist() if re.search(r"CVE-\d{4}-\d+\.json$", n)]


def unwrap_zip(path: Path, folder: Path) -> Path:
    """The full archive is a zip inside a zip."""
    with zipfile.ZipFile(path) as archive:
        names = archive.namelist()
        if len(names) == 1 and names[0].endswith(".zip"):
            target = folder / "cves_inner.zip"
            with archive.open(names[0]) as src, open(target, "wb") as dst:
                while chunk := src.read(1 << 20):
                    dst.write(chunk)
            return target
    return path


# --------------------------------------------------------------------------- merging

def merge_nvd(db: dict, records: dict) -> None:
    for cid, new in records.items():
        old = db.get(cid)
        if old and "n" not in new and old.get("a"):
            new = {**new, "a": old["a"]}       # not analysed by NVD yet: keep CVE.org's ranges
        if old and "s" not in new and "s" in old:
            new = {**new, "s": old["s"]}
        db[cid] = new


def merge_cve_org(db: dict, records: dict) -> None:
    for cid, new in records.items():
        old = db.get(cid)
        if not old:
            db[cid] = new
            continue
        if "n" not in old:
            if "a" in new:
                old["a"] = new["a"]
            else:
                old.pop("a", None)
        if "s" not in old and "s" in new:
            old["s"] = new["s"]
        if not old.get("d"):
            old["d"] = new["d"]


def apply_kev(db: dict, kev: dict) -> int:
    for record in db.values():
        for field in ("k", "kr", "kn"):
            record.pop(field, None)
    for item in kev["vulnerabilities"]:
        record = db.setdefault(item["cveID"], {"p": "", "d": shorten(item.get("shortDescription", ""))})
        record["k"] = item["dateAdded"]
        record["kn"] = shorten(f"{item['vendorProject']} {item['product']}: {item['vulnerabilityName']}")
        if item.get("knownRansomwareCampaignUse") == "Known":
            record["kr"] = 1
    return len(kev["vulnerabilities"])


def apply_epss(db: dict, blob: bytes) -> str:
    text = gzip.decompress(blob).decode("utf-8")
    date = re.search(r"score_date:(\d{4}-\d\d-\d\d)", text[:200])
    body = "\n".join(line for line in text.splitlines() if not line.startswith("#"))
    for row in csv.DictReader(io.StringIO(body)):
        record = db.get(row["cve"])
        if record is not None:
            record["e"] = round(float(row["epss"]), 4)
    return date.group(1) if date else ""


def prune(db: dict, wanted: set[str]) -> dict:
    """Keep products that run on Windows, plus every KEV entry."""
    out = {}
    for cid, record in db.items():
        affected = {k: v for k, v in record.get("a", {}).items() if k in wanted}
        if not affected and "k" not in record:
            continue
        record = {k: v for k, v in record.items() if k != "a"}
        if affected:
            record["a"] = affected
        out[cid] = record
    return out


# --------------------------------------------------------------------------- downloads

def fetch(url: str, limit: int = MAX_JSON) -> bytes:
    headers = {"User-Agent": "vulnerability-feed-builder/1.0"}
    token = os.environ.get("GITHUB_TOKEN")
    if token and url.startswith("https://api.github.com/"):
        headers["Authorization"] = f"Bearer {token}"
    error = None
    for _ in range(3):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=120) as res:
                data = res.read(limit + 1)
            if len(data) > limit:
                raise ValueError(f"{url}: larger than {limit} bytes")
            return data
        except OSError as exc:
            error = exc
    raise RuntimeError(f"{url}: {error}")


def fetch_to(url: str, path: Path) -> Path:
    if not path.exists():
        path.write_bytes(fetch(url))
    return path


def fetch_nvd(name: str, folder: Path | None = None) -> bytes:
    """Download one NVD file and check it against the SHA-256 NVD publishes."""
    meta = dict(line.split(":", 1) for line in fetch(NVD.format(name) + ".meta").decode().split() if ":" in line)
    for attempt in range(2):
        cached = folder / f"nvdcve-2.0-{name}.json.gz" if folder else None
        if cached and cached.exists() and attempt == 0:
            blob = cached.read_bytes()
        else:
            blob = fetch(NVD.format(name) + ".json.gz")
            if cached:
                cached.write_bytes(blob)
        digest = hashlib.sha256()
        with gzip.open(io.BytesIO(blob)) as stream:
            while chunk := stream.read(4 << 20):
                digest.update(chunk)
        if digest.hexdigest().upper() == meta["sha256"].upper():
            return blob
    raise RuntimeError(f"NVD {name}: checksum mismatch")


def list_cve_releases(pages: int) -> list[dict]:
    releases = []
    for page in range(1, pages + 1):
        releases += json.loads(fetch(CVE_RELEASES.format(page)))
    return sorted(releases, key=lambda r: r["published_at"])


def pick_deltas(releases: list[dict], since_date: str) -> list[dict]:
    """The newest delta of each day from `since_date` on. A delta covers midnight up to its hour."""
    newest: dict[str, dict] = {}
    for release in releases:
        for asset in release["assets"]:
            found = re.match(r"(\d{4}-\d\d-\d\d)_delta_CVEs_at_", asset["name"])
            if found and found.group(1) >= since_date:
                newest[found.group(1)] = asset
    return [newest[day] for day in sorted(newest)]


# --------------------------------------------------------------------------- runs

def catalog_keys(catalog: dict) -> set[str]:
    return {key for product in catalog["products"] for key in product["keys"]}


def full_build(folder: Path, workers: int) -> tuple[dict, set, dict]:
    year = dt.datetime.now(dt.timezone.utc).year
    names = [str(y) for y in range(2002, year + 1)] + ["modified"]
    db: dict = {}
    windows: set = set()
    releases = list_cve_releases(1)
    archive = next(a for r in reversed(releases) for a in r["assets"] if "all_CVEs_at_midnight" in a["name"])
    with ThreadPoolExecutor(4) as pool:
        cve_job = pool.submit(fetch_to, archive["browser_download_url"], folder / "cvelist_all.zip")
        blobs = dict(zip(names, pool.map(lambda n: fetch_nvd(n, folder), names)))
        inner = unwrap_zip(cve_job.result(), folder)
    rejected: set[str] = set()
    with ProcessPoolExecutor(workers) as pool:
        for records, win, bad in pool.map(parse_nvd, [blobs.pop(n) for n in names]):
            merge_nvd(db, records)
            windows |= win
            rejected |= set(bad)
        members = cve_zip_members(inner)
        jobs = [(str(inner), members[i:i + 4000]) for i in range(0, len(members), 4000)]
        for records, win, bad in pool.map(parse_cve_members, jobs):
            merge_cve_org(db, records)
            windows |= win
            rejected |= set(bad)
    for cid in rejected:
        db.pop(cid, None)
    day = re.match(r"\d{4}-\d\d-\d\d", archive["name"]).group(0)
    return db, windows, {"nvdFull": now(), "cveOrgDay": day}


def now() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def days_since(stamp: str) -> float:
    then = dt.datetime.strptime(stamp, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.timezone.utc)
    return (dt.datetime.now(dt.timezone.utc) - then).total_seconds() / 86400


def load_previous(folder: Path | None):
    """Previous output as (manifest, vulndb), or None when a full rebuild is needed."""
    try:
        manifest = json.loads((folder / "manifest.json").read_text("utf-8"))
        blob = (folder / "vulndb.json.gz").read_bytes()
        if manifest["schema"] != SCHEMA or hashlib.sha256(blob).hexdigest() != manifest["files"]["vulndb.json.gz"]["sha256"]:
            return None
        if days_since(manifest["sources"]["nvdFull"]) > FULL_REBUILD_DAYS:
            return None
        return manifest, json.loads(gzip.decompress(blob))
    except (OSError, KeyError, ValueError, TypeError):
        return None


def build(out: Path, previous: Path | None, cache: Path, workers: int) -> dict:
    catalog_text = (HERE / "catalog.json").read_bytes()
    catalog = json.loads(catalog_text)
    loaded = load_previous(previous)
    # A new catalogue may ask for products the previous database has already dropped.
    if loaded and loaded[0]["sources"].get("catalog") != hashlib.sha256(catalog_text).hexdigest():
        loaded = None
    if loaded:
        manifest, old = loaded
        db, windows, sources = old["cves"], set(old["products"]), dict(manifest["sources"])
        print(f"incremental: starting from {len(db)} CVEs")
    else:
        print("full rebuild")
        db, windows, sources = full_build(cache, workers)

    meta = fetch(NVD.format("modified") + ".meta").decode().strip()
    if not loaded or meta != sources.get("nvdMeta"):
        records, win, bad = parse_nvd(fetch_nvd("modified"))
        merge_nvd(db, records)
        windows |= win
        for cid in bad:
            db.pop(cid, None)
        sources["nvdMeta"] = meta
    sources["nvd"] = re.search(r"lastModifiedDate:(\S+)", meta).group(1)

    gap = (dt.datetime.now(dt.timezone.utc).date() - dt.date.fromisoformat(sources["cveOrgDay"])).days
    for asset in pick_deltas(list_cve_releases(min(3, 1 + gap // 3)), sources["cveOrgDay"]):
        with tempfile.TemporaryDirectory() as tmp:
            path = fetch_to(asset["browser_download_url"], Path(tmp) / "delta.zip")
            records, win, bad = parse_cve_members((str(path), cve_zip_members(path)))
        merge_cve_org(db, records)
        windows |= win
        for cid in bad:
            db.pop(cid, None)
        sources["cveOrgDay"] = asset["name"][:10]
        sources["cveOrg"] = asset["name"].split("_at_")[1].split(".")[0]

    kev = json.loads(fetch(KEV))
    sources["kev"] = kev["catalogVersion"]
    kev_count = apply_kev(db, kev)
    sources["epss"] = apply_epss(db, fetch(EPSS))
    sources["catalog"] = hashlib.sha256(catalog_text).hexdigest()
    wanted = windows | catalog_keys(catalog)
    db = prune(db, wanted)
    if len(db) < MIN_CVES or kev_count < MIN_CVES:
        raise RuntimeError(f"refusing to publish: only {len(db)} CVEs and {kev_count} KEV entries")
    return publish(out, db, sorted(windows), catalog_text, sources, kev_count)


def publish(out: Path, db: dict, windows: list, catalog_text: bytes, sources: dict, kev_count: int) -> dict:
    out.mkdir(parents=True, exist_ok=True)
    body = json.dumps({"schema": SCHEMA, "products": windows, "cves": dict(sorted(db.items()))},
                      ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    files = {
        "vulndb.json.gz": gzip.compress(body, 9, mtime=0),   # mtime=0: same data, same hash
        "catalog.json": catalog_text,
        "rules.json": (HERE / "rules.json").read_bytes(),
    }
    for name, data in files.items():
        (out / name).write_bytes(data)
    manifest = {
        "schema": SCHEMA,
        "generated": now(),
        "counts": {"cves": len(db), "kev": kev_count, "products": len({k for r in db.values() for k in r.get("a", {})})},
        "sources": sources,
        "files": {n: {"sha256": hashlib.sha256(d).hexdigest(), "size": len(d)} for n, d in files.items()},
    }
    (out / "manifest.json").write_text(json.dumps(manifest, indent=1), "utf-8")
    return manifest


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--previous", type=Path, help="folder with the last published feed")
    parser.add_argument("--cache", type=Path, help="keep bulk downloads here")
    parser.add_argument("--workers", type=int, default=2)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        cache = args.cache or Path(tmp)
        cache.mkdir(parents=True, exist_ok=True)
        manifest = build(args.out, args.previous, cache, args.workers)
    print(json.dumps({"counts": manifest["counts"], "sources": manifest["sources"], "files": manifest["files"]}, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
