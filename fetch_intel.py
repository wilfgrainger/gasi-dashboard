#!/usr/bin/env python3
"""Fetch public threat data and write daily_threat_data.json for the static page.

Usage: python3 fetch_intel.py [output.json]

Each source is fetched independently. If one fails, its last good data is kept
for up to STALE_LIMIT and marked stale. A missing number is null, never 0.
Exits 1 if a configured source failed, after the file has been written.
A capped daily record goes to history.json beside the output file.
"""

import csv
import gzip
import io
import ipaddress
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from bisect import bisect
from collections import Counter
from datetime import date, datetime, timedelta, timezone
from functools import lru_cache
from pathlib import Path

SCHEMA = 2
TIMEOUT = 60
STALE_LIMIT = timedelta(days=3)
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
LISTED_PER_SEVERITY = 15
HISTORY_DAYS = 90
ORIGIN_SAMPLE = 10_000  # the most ISC returns
FIX_FIRST = 5
DEFAULT_OUT = Path(__file__).with_name("daily_threat_data.json")


class SourceError(Exception):
    """A failure whose message is safe to publish."""


def get_bytes(url, params=None, headers=None):
    if params:
        url += "?" + urllib.parse.urlencode(params)
    request = urllib.request.Request(
        url, headers={"User-Agent": "Mozilla/5.0 (compatible; threat-dashboard)", **(headers or {})}
    )
    with urllib.request.urlopen(request, timeout=TIMEOUT) as response:
        return response.read()


def get_json(url, params=None, headers=None):
    return json.loads(get_bytes(url, params, headers))


def clip(value, length):
    value = str(value or "").strip()
    return value if len(value) <= length else value[: length - 1].rstrip() + "…"


# ── Sources. Each takes (now, key), returns its data, and raises on any failure. ──

@lru_cache(maxsize=1)
def kev_catalogue():
    """Two sources need this file, so download it once per run."""
    return get_json(
        "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    )["vulnerabilities"]


def fetch_cisa_kev(now, _key):
    return summarise_kev(kev_catalogue(), now.date())


def summarise_kev(vulns, today):
    if not vulns:
        raise ValueError("empty catalogue")
    windows = [0] * 13  # 30-day periods, oldest first; the last one is current
    recent = []
    for v in vulns:
        age = (today - date.fromisoformat(v["dateAdded"])).days
        if 0 <= age < 390:
            windows[12 - age // 30] += 1
        if 0 <= age < 30:
            recent.append(v)
    recent.sort(key=lambda v: v["dateAdded"], reverse=True)
    vendors = Counter(v["vendorProject"] for v in recent)
    ransomware = Counter(v["vendorProject"] for v in recent if v.get("knownRansomwareCampaignUse") == "Known")
    return {
        "total_catalog_count": len(vulns),
        "recent_30d_count": len(recent),
        "windows_30d": windows,
        "baseline_30d": round(sum(windows[:12]) / 12, 1),
        "ransomware_30d_count": sum(ransomware.values()),
        "vendors_30d": [
            {"name": clip(n, 60), "count": c, "ransomware": ransomware[n]} for n, c in vendors.most_common(10)
        ],
        "recent": [
            {
                "cve_id": v.get("cveID", ""),
                "vendor": v.get("vendorProject", ""),
                "product": v.get("product", ""),
                "name": v.get("vulnerabilityName", ""),
                "date_added": v["dateAdded"],
                "due_date": v.get("dueDate", ""),
                "ransomware_use": v.get("knownRansomwareCampaignUse", "Unknown"),
            }
            for v in recent
        ],
    }


def fetch_nvd(now, key):
    headers = {"apiKey": key} if key else {}

    def query(start_days, end_days, **extra):
        return get_json(
            "https://services.nvd.nist.gov/rest/json/cves/2.0",
            {
                "pubStartDate": (now - timedelta(days=start_days)).strftime("%Y-%m-%dT%H:%M:%S.000"),
                "pubEndDate": (now - timedelta(days=end_days)).strftime("%Y-%m-%dT%H:%M:%S.000"),
                "noRejected": "",
                **extra,
            },
            headers,
        )

    cves, total = [], 1
    while len(cves) < total:  # the API returns at most 2,000 per page
        page = query(1, 0, startIndex=len(cves))
        total = page["totalResults"]
        if total and not page["vulnerabilities"]:
            raise ValueError("incomplete results")
        cves += [item["cve"] for item in page["vulnerabilities"]]
    week = query(7, 0, resultsPerPage=1)["totalResults"]
    prior = query(35, 7, resultsPerPage=1)["totalResults"]
    return {**summarise_cves(cves), "last_7d_count": week, "baseline_7d": round(prior / 4, 1)}


def rate_cve(cve):
    """Severity and base score, preferring CVSS v3.x, then v4.0 (often the only one), then v2."""
    for version in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2"):
        for metric in cve.get("metrics", {}).get(version, []):
            severity = metric["cvssData"].get("baseSeverity") or metric.get("baseSeverity")
            if severity in SEVERITIES:
                return severity, metric["cvssData"].get("baseScore")
    return None, None


def summarise_cves(cves):
    counts, rated = Counter(), []
    for cve in cves:
        severity, score = rate_cve(cve)
        counts[severity] += 1
        if severity:
            description = next((d["value"] for d in cve.get("descriptions", []) if d["lang"] == "en"), "")
            rated.append(
                {
                    "cve_id": cve["id"],
                    "severity": severity,
                    "base_score": score,
                    "description": clip(description, 200),
                    "published": cve.get("published", ""),
                }
            )
    rated.sort(key=lambda c: -(c["base_score"] or 0))
    return {
        "total": len(cves),
        "severity_counts": {s: counts[s] for s in SEVERITIES},
        "unrated_count": counts[None],
        "cves": [c for s in SEVERITIES for c in [r for r in rated if r["severity"] == s][:LISTED_PER_SEVERITY]],
    }


def fetch_urlhaus(now, key):
    feed = get_json("https://urlhaus-api.abuse.ch/v1/urls/recent/limit/1000/", headers={"Auth-Key": key})
    if feed["query_status"] == "no_results":
        return summarise_urls([], now)
    if feed["query_status"] != "ok":
        raise ValueError("query status: " + clip(feed["query_status"], 40))
    return summarise_urls(feed["urls"], now)


def summarise_urls(urls, now):
    cutoff = (now - timedelta(days=1)).strftime("%Y-%m-%d %H:%M:%S")
    day = [u for u in urls if u["date_added"] >= cutoff]
    tags = Counter(t.strip().lower() for u in day for t in set(u.get("tags") or []) if t.strip())
    return {
        "url_count_24h": len(day),
        "online_count_24h": sum(u.get("url_status") == "online" for u in day),
        # The API stops at 1,000 rows, so a full page inside 24h is only a lower bound.
        "is_minimum": len(urls) >= 1000 and len(day) == len(urls),
        "tags": [{"name": clip(n, 40), "count": c} for n, c in tags.most_common(20)],
    }


def fetch_otx(now, key):
    feed = get_json(
        "https://otx.alienvault.com/api/v1/pulses/subscribed",
        {"limit": 20, "modified_since": (now - timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%S")},
        {"X-OTX-API-KEY": key},
    )
    # This page is public, so only republish pulses marked for unrestricted sharing.
    public = [p for p in feed["results"] if str(p.get("tlp") or p.get("TLP") or "white").lower() in ("white", "clear")]
    return {
        "pulse_count_24h": feed["count"],
        "pulses": [
            {
                "name": clip(p.get("name"), 140),
                "author": clip(p.get("author_name"), 60),
                "indicator_count": p.get("indicator_count", len(p.get("indicators") or [])),
                "modified": p.get("modified", ""),
            }
            for p in public[:8]
        ],
    }


def fetch_isc(now, _key):
    # Today's counts are partial until midnight UTC, so use the last full day.
    day = (now - timedelta(days=1)).strftime("%Y-%m-%d")
    return summarise_ports(get_json(f"https://isc.sans.edu/api/topports/records/10/{day}?json"), day)


def summarise_ports(feed, day):
    # The API returns {"0": {...}, "1": {...}, "date": ..., "limit": ...}
    rows = [row for key, row in feed.items() if key.isdigit()]
    if feed["date"] != day or not rows:
        raise ValueError("no rows for the requested day")
    return {
        "date": day,
        "ports": [
            {"port": int(r["targetport"]), "records": int(r["records"]), "sources": int(r["sources"])}
            for r in sorted(rows, key=lambda r: int(r["rank"]))
        ],
    }


def fetch_origins(now, _key):
    # ISC ranks sources over 30 days; the date keeps those still seen since then. Starting
    # yesterday avoids a near-empty list just after midnight UTC.
    since = (now - timedelta(days=1)).strftime("%Y-%m-%d")
    rows = get_json(f"https://isc.sans.edu/api/sources/attacks/{ORIGIN_SAMPLE}/{since}?json")
    ips = one_per_network({row["ip"].strip() for row in rows})
    return count_origins(ips, parse_ranges(fetch_dbip(now)), since)


def one_per_network(ips):
    """Keep one address per /24. Scanning companies run whole blocks, which would swamp a country."""
    return set({ip.rpartition(".")[0] or ip: ip for ip in sorted(ips)}.values())


def fetch_dbip(now):
    """Download this month's DB-IP Lite file, or last month's if it is not out yet.

    DB-IP deletes older months, so a pinned file and checksum would stop working within weeks.
    parse_ranges checks the content instead.
    """
    last_month = now.replace(day=1) - timedelta(days=1)
    for month in (now, last_month):
        try:
            packed = get_bytes(f"https://download.db-ip.com/free/dbip-country-lite-{month:%Y-%m}.csv.gz")
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                continue
            raise SourceError(f"DB-IP download failed: {describe_error(exc)}") from exc
        except OSError as exc:
            raise SourceError("DB-IP download failed: no response") from exc
        limit = 200_000_000  # about six times the real size; stops a decompression bomb
        text = gzip.GzipFile(fileobj=io.BytesIO(packed)).read(limit + 1)
        if len(text) > limit:
            raise SourceError("DB-IP file is too large")
        return text.decode("ascii")
    raise SourceError("DB-IP has no recent file")


def parse_ranges(text, minimum=100_000):
    """Return sorted (first, last, country) IPv4 ranges, rejecting anything malformed."""
    ranges = []
    for first, last, country in csv.reader(io.StringIO(text)):
        if ":" in first:
            continue
        if not re.fullmatch("[A-Z]{2}", country):
            raise SourceError("DB-IP file has an invalid country")
        ranges.append((int(ipaddress.IPv4Address(first)), int(ipaddress.IPv4Address(last)), country))
    if len(ranges) < minimum:
        raise SourceError("DB-IP file is incomplete")
    if any(a[1] >= b[0] for a, b in zip(ranges, ranges[1:])):
        raise SourceError("DB-IP ranges overlap")
    return ranges


def count_origins(ips, ranges, since):
    """Count networks per country, given one address each. Only totals leave this function."""
    starts = [r[0] for r in ranges]
    counts = Counter()
    for ip in ips:
        address = ipaddress.ip_address(ip)
        value = int(address)
        i = bisect(starts, value) - 1
        found = address.version == 4 and i >= 0 and value <= ranges[i][1]
        counts[ranges[i][2] if found and ranges[i][2] != "ZZ" else None] += 1
    unmatched = counts.pop(None, 0)
    if unmatched > len(ips) / 10 or not ips:
        raise SourceError("Too few addresses matched a country")
    return {
        "since": since,
        "network_count": len(ips),
        "unmatched_count": unmatched,
        "countries": [{"code": c, "count": n} for c, n in counts.most_common()],
    }


def fetch_feodo(_now, _key):
    return summarise_botnets(get_json("https://feodotracker.abuse.ch/downloads/ipblocklist.json"))


def summarise_botnets(servers):
    if not isinstance(servers, list):
        raise ValueError("not a list")
    return {
        "server_count": len(servers),
        "online_count": sum(s["status"] == "online" for s in servers),
        "countries": [{"code": c, "count": n} for c, n in Counter(s["country"] for s in servers).most_common(10)],
        "malware": [{"name": clip(m, 40), "count": n} for m, n in Counter(s["malware"] for s in servers).most_common(5)],
    }


def fetch_epss(now, _key):
    """Get the exploit prediction score of each vulnerability added to KEV in the last 30 days."""
    try:
        recent = summarise_kev(kev_catalogue(), now.date())["recent"]
    except Exception as exc:
        raise SourceError("Needs the CISA KEV list, which failed") from exc
    ids = [v["cve_id"] for v in recent]
    rows = []
    for i in range(0, len(ids), 50):  # the API returns 100 rows unless asked for more
        rows += get_json("https://api.first.org/data/v1/epss", {"cve": ",".join(ids[i : i + 50])})["data"]
    return summarise_epss(rows, ids)


def summarise_epss(rows, ids):
    scores = {row["cve"]: float(row["epss"]) for row in rows if row["cve"] in ids}
    if ids and not scores:
        raise ValueError("no scores")
    if any(not 0 <= s <= 1 for s in scores.values()):
        raise ValueError("score out of range")
    return {"date": max((row["date"] for row in rows), default=None), "scores": scores}


def fetch_ransomware(now, key):
    """Count ransomware victims by country over the last 30 days. Names are never stored or published."""
    since = now.date() - timedelta(days=29)
    month, victims = since.replace(day=1), []
    while month <= now.date():
        feed = get_json(
            "https://api-pro.ransomware.live/victims/",
            {"year": month.year, "month": f"{month:%m}"},
            {"X-API-KEY": key, "Accept": "application/json"},
        )
        victims += feed["victims"]
        month = (month + timedelta(days=31)).replace(day=1)
    return summarise_victims(victims, since, now.date())


def summarise_victims(victims, since, today):
    # These are claims on the gangs' own leak sites. The same claim can be listed twice.
    unique = {(v["victim"], v["group"]): v for v in victims
              if since <= date.fromisoformat(v["discovered"][:10]) <= today}
    if not unique:
        raise ValueError("no victims in 30 days")
    codes = [str(v.get("country") or "").strip().upper() for v in unique.values()]
    counts = Counter("GB" if c == "UK" else c for c in codes if re.fullmatch("[A-Z]{2}", c))
    return {
        "since": since.isoformat(),
        "victim_count": len(unique),
        "unknown_country_count": len(unique) - sum(counts.values()),
        "uk_count": counts["GB"],
        "group_count": len({v["group"] for v in unique.values()}),
        "countries": [{"code": c, "count": n} for c, n in counts.most_common(10)],
    }


# name -> (fetcher, key variable, whether the key is required)
SOURCES = {
    "cisa_kev": (fetch_cisa_kev, None, False),
    "nvd": (fetch_nvd, "NVD_API_KEY", False),
    "isc": (fetch_isc, None, False),
    "origins": (fetch_origins, None, False),
    "feodo": (fetch_feodo, None, False),
    "urlhaus": (fetch_urlhaus, "URLHAUS_AUTH_KEY", True),
    "otx": (fetch_otx, "OTX_API_KEY", True),
    "epss": (fetch_epss, None, False),
    # Off until the key is set. Its terms need the owner's written approval for commercial use.
    "ransomware": (fetch_ransomware, "RANSOMWARE_LIVE_KEY", True),
}
OPTIONAL = {"ransomware"}  # no warning, and not shown on the page, while there is no key


# ── Status and fallback ──

def describe_error(exc):
    if isinstance(exc, SourceError):
        return str(exc)
    if isinstance(exc, urllib.error.HTTPError):
        hint = {401: " (key missing or rejected)", 403: " (access refused)", 429: " (rate limit)"}
        return f"HTTP {exc.code}{hint.get(exc.code, '')}"
    if isinstance(exc, (urllib.error.URLError, TimeoutError)):
        return "No response from source"
    return f"Unexpected response ({type(exc).__name__})"


def run_source(name, now, previous):
    """Return (status, data). Data is null unless it is current or a labelled last good copy."""
    fetch, key_name, key_required = SOURCES[name]
    key = os.getenv(key_name, "").strip() if key_name else ""
    if key_required and not key:
        return {"status": "no_key", "last_success": None, "error": f"{key_name} is not set"}, None
    try:
        data = fetch(now, key)
        return {"status": "ok", "last_success": now.isoformat(), "error": None}, data
    except Exception as exc:  # one bad source must not discard the others
        error = describe_error(exc)
    last_success = previous.get("sources", {}).get(name, {}).get("last_success")
    data = previous.get(name)
    if data and last_success and now - datetime.fromisoformat(last_success) <= STALE_LIMIT:
        return {"status": "stale", "last_success": last_success, "error": error}, data
    return {"status": "failed", "last_success": last_success, "error": error}, None


def load_previous(path):
    try:
        previous = json.loads(path.read_text(encoding="utf-8"))
        return previous if previous.get("schema") == SCHEMA else {}
    except (OSError, ValueError):
        return {}


# ── Score ──

def threat_score(kev, nvd):
    """0-10 against each input's own recent average: 5 is normal, 10 is double or more.

    Only inputs that publish enough history for a real baseline are scored.
    If either is missing there is no score, rather than a falsely calm one.
    """
    if not kev or not nvd or not kev["baseline_30d"] or not nvd["baseline_7d"]:
        return {"score": None, "level": None, "inputs": []}
    inputs = [
        {"source": "cisa_kev", "current": kev["recent_30d_count"], "baseline": kev["baseline_30d"], "weight": 0.7},
        {"source": "nvd", "current": nvd["last_7d_count"], "baseline": nvd["baseline_7d"], "weight": 0.3},
    ]
    for i in inputs:
        i["score"] = round(min(10, 5 * i["current"] / i["baseline"]), 1)
    score = round(sum(i["score"] * i["weight"] for i in inputs), 1)
    level = (
        "Well above normal" if score >= 7.5
        else "Above normal" if score >= 6
        else "Normal" if score >= 4
        else "Below normal"
    )
    return {"score": score, "level": level, "inputs": inputs}


# ── Fix first ──

def fix_first(kev, epss):
    """The recently exploited vulnerabilities to patch first.

    All are proven to be exploited. Known ransomware use comes first, then the chance of
    exploitation in the next 30 days. Those too new for a score go last.
    """
    if not kev or not epss:
        return None
    scored = [{**v, "epss": epss["scores"].get(v["cve_id"])} for v in kev["recent"]]
    scored.sort(key=lambda v: (v["ransomware_use"] != "Known", -(v["epss"] if v["epss"] is not None else -1)))
    return scored[:FIX_FIRST]


# ── Daily history ──

def update_history(days, output):
    """Return the daily records with this run merged in. The last good value of each day wins.

    Only sources that answered in this run are recorded, so a stale copy never looks like a new reading.
    """
    ok = {name for name, s in output["sources"].items() if s["status"] == "ok"}
    today = {}
    if "cisa_kev" in ok:
        today["kev_30d"] = output["cisa_kev"]["recent_30d_count"]
    if "nvd" in ok:
        today["cves_24h"] = output["nvd"]["total"]
        today["critical_24h"] = output["nvd"]["severity_counts"]["CRITICAL"]
    if {"cisa_kev", "nvd"} <= ok and output["threat_score"]["score"] is not None:
        today["score"] = output["threat_score"]["score"]
    if "origins" in ok:
        today["origins"] = {c["code"]: c["count"] for c in output["origins"]["countries"]}
    updates = [(output["generated_at"][:10], today)]
    if "isc" in ok:
        updates.append((output["isc"]["date"], {"ports": {str(p["port"]): p["records"] for p in output["isc"]["ports"]}}))

    by_date = {d["date"]: d for d in days}
    for day, values in updates:
        if values:
            by_date[day] = {**by_date.get(day, {"date": day}), **values}
    return [by_date[d] for d in sorted(by_date)][-HISTORY_DAYS:]


def build(now, previous):
    results = {name: run_source(name, now, previous) for name in SOURCES}
    data = {name: result[1] for name, result in results.items()}
    return {
        "schema": SCHEMA,
        "generated_at": now.isoformat(),
        "sources": {name: result[0] for name, result in results.items()},
        "threat_score": threat_score(data["cisa_kev"], data["nvd"]),
        "fix_first": fix_first(data["cisa_kev"], data["epss"]),
        **data,
    }


def report(output):
    """Print statuses; on GitHub also add annotations and a run summary."""
    lines = ["| Source | Status | Last success | Detail |", "|---|---|---|---|"]
    for name, s in output["sources"].items():
        print(f"{name}: {s['status']} {s['error'] or ''}")
        lines.append(f"| {name} | {s['status']} | {s['last_success'] or 'never'} | {s['error'] or ''} |")
        waiting = name in OPTIONAL and s["status"] == "no_key"
        if os.getenv("GITHUB_ACTIONS") and s["status"] != "ok" and not waiting:
            print(f"::{'warning' if s['status'] == 'no_key' else 'error'}::{name}: {s['status']}, {s['error']}")
    if os.getenv("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")


def main():
    path = Path(sys.argv[1]) if len(sys.argv) > 1 else DEFAULT_OUT
    output = build(datetime.now(timezone.utc), load_previous(path))
    path.write_text(json.dumps(output, indent=2) + "\n", encoding="utf-8")
    report(output)
    # An unreadable history stops here, with the main file already saved, rather than being overwritten.
    history = path.with_name("history.json")
    days = json.loads(history.read_text(encoding="utf-8")) if history.exists() else []
    lines = ",\n".join(json.dumps(d) for d in update_history(days, output))
    history.write_text(f"[\n{lines}\n]\n", encoding="utf-8")
    return int(any(s["status"] in ("stale", "failed") for s in output["sources"].values()))


if __name__ == "__main__":
    sys.exit(main())
