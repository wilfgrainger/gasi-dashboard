import gzip
import sys
import unittest
import urllib.error
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).parents[1]))
import fetch_intel as gasi

NOW = datetime(2026, 12, 23, 12, tzinfo=timezone.utc)
KEV = {"recent_30d_count": 30, "baseline_30d": 30.0, "recent": []}
NVD = {"last_7d_count": 5000, "baseline_7d": 5000.0}


def http_error(code):
    return urllib.error.HTTPError("https://example.test/?key=SECRET", code, "no", {}, None)


def run(name, result, previous=None, env=None):
    fetch, key, required = gasi.SOURCES[name]
    fake = mock.Mock(side_effect=result if isinstance(result, Exception) else None, return_value=result)
    with mock.patch.dict(gasi.SOURCES, {name: (fake, key, required)}), \
            mock.patch.dict("os.environ", env or {}, clear=True):
        return gasi.run_source(name, NOW, previous or {})


class Score(unittest.TestCase):
    def test_average_activity_is_five(self):
        self.assertEqual(gasi.threat_score(KEV, NVD)["score"], 5.0)

    def test_double_is_capped_at_ten_and_weighted(self):
        result = gasi.threat_score({**KEV, "recent_30d_count": 300}, NVD)
        self.assertEqual((result["score"], result["level"]), (8.5, "Well above normal"))

    def test_real_zero_scores_low(self):
        result = gasi.threat_score({**KEV, "recent_30d_count": 0}, NVD)
        self.assertEqual((result["score"], result["level"]), (1.5, "Below normal"))

    def test_missing_input_gives_no_score(self):
        for pair in ((None, NVD), (KEV, None), ({**KEV, "baseline_30d": 0}, NVD)):
            self.assertIsNone(gasi.threat_score(*pair)["score"])


class Status(unittest.TestCase):
    def previous(self, age):
        return {"sources": {"nvd": {"last_success": (NOW - age).isoformat()}}, "nvd": {"total": 9}}

    def test_ok_keeps_a_real_zero(self):
        status, data = run("nvd", {"total": 0})
        self.assertEqual((status["status"], data), ("ok", {"total": 0}))

    def test_missing_key(self):
        status, data = run("otx", {"unused": 1})
        self.assertEqual((status["status"], data), ("no_key", None))

    def test_rejected_key_is_failed_and_not_leaked(self):
        status, data = run("urlhaus", http_error(401), env={"URLHAUS_AUTH_KEY": "SECRET"})
        self.assertEqual((status["status"], data), ("failed", None))
        self.assertIn("401", status["error"])
        self.assertNotIn("SECRET", str(status))

    def test_failure_keeps_recent_data_as_stale(self):
        previous = self.previous(timedelta(days=2))
        status, data = run("nvd", http_error(503), previous)
        self.assertEqual((status["status"], data), ("stale", {"total": 9}))
        self.assertEqual(status["last_success"], previous["sources"]["nvd"]["last_success"])

    def test_old_data_is_dropped(self):
        status, data = run("nvd", http_error(503), self.previous(timedelta(days=4)))
        self.assertEqual((status["status"], data), ("failed", None))

    def test_one_failure_does_not_discard_the_rest(self):
        kev = mock.Mock(return_value=KEV)
        nvd = mock.Mock(side_effect=KeyError("totalResults"))
        epss = mock.Mock(return_value={"scores": {}})
        fakes = {"cisa_kev": (kev, None, False), "nvd": (nvd, None, False), "epss": (epss, None, False)}
        # Only the fakes run, so the test never touches the network.
        with mock.patch.dict(gasi.SOURCES, fakes, clear=True), \
                mock.patch.dict("os.environ", {}, clear=True):
            output = gasi.build(NOW, {})
        self.assertEqual(output["cisa_kev"], KEV)
        self.assertEqual(output["sources"]["nvd"]["status"], "failed")
        self.assertIsNone(output["threat_score"]["score"])


class Summaries(unittest.TestCase):
    def test_kev_windows(self):
        today = date(2026, 12, 23)
        ages = [0, 29, 30, 389, 390]
        result = gasi.summarise_kev([{"dateAdded": str(today - timedelta(days=a)), "vendorProject": "Acme"} for a in ages], today)
        self.assertEqual(result["windows_30d"], [1] + [0] * 10 + [1, 2])
        self.assertEqual((result["recent_30d_count"], result["total_catalog_count"]), (2, 5))
        with self.assertRaises(ValueError):
            gasi.summarise_kev([], today)

    def test_cves_use_v4_when_alone_and_count_unrated(self):
        def cve(**metrics):
            return {"id": "CVE-2026-1", "metrics": metrics}

        v4 = [{"cvssData": {"baseSeverity": "CRITICAL", "baseScore": 9.3}}]
        v3 = [{"cvssData": {"baseSeverity": "HIGH", "baseScore": 8.1}}]
        result = gasi.summarise_cves([cve(cvssMetricV40=v4), cve(cvssMetricV40=v4, cvssMetricV31=v3), cve()])
        self.assertEqual(result["severity_counts"], {"CRITICAL": 1, "HIGH": 1, "MEDIUM": 0, "LOW": 0})
        self.assertEqual((result["total"], result["unrated_count"]), (3, 1))

    def test_nvd_reads_every_page(self):
        def page(_url, params, _headers):
            if "startIndex" not in params:
                return {"totalResults": 40}
            rows = 2 if params["startIndex"] == 0 else 1
            return {"totalResults": 3, "vulnerabilities": [{"cve": {"id": "CVE-2026-1"}}] * rows}

        with mock.patch.object(gasi, "get_json", side_effect=page):
            result = gasi.fetch_nvd(NOW, "")
        self.assertEqual((result["total"], result["baseline_7d"]), (3, 10.0))

    def test_urls_only_count_the_last_day_and_flag_the_cap(self):
        new = {"date_added": "2026-12-23 01:00:00 UTC", "url_status": "online", "tags": ["Mirai"]}
        old = {"date_added": "2026-12-21 01:00:00 UTC", "tags": None}
        result = gasi.summarise_urls([new, old], NOW)
        self.assertEqual((result["url_count_24h"], result["online_count_24h"], result["is_minimum"]), (1, 1, False))
        self.assertEqual(result["tags"], [{"name": "mirai", "count": 1}])
        self.assertTrue(gasi.summarise_urls([new] * 1000, NOW)["is_minimum"])



    def test_vendors_cover_the_window_and_count_ransomware(self):
        today = date(2026, 12, 23)
        rows = [("Acme", 1, "Known"), ("Acme", 2, "Unknown"), ("Other", 3, "Known"), ("Old", 40, "Known")]
        result = gasi.summarise_kev(
            [{"dateAdded": str(today - timedelta(days=a)), "vendorProject": v, "knownRansomwareCampaignUse": r}
             for v, a, r in rows], today)
        self.assertEqual(result["ransomware_30d_count"], 2)
        self.assertEqual(result["vendors_30d"], [
            {"name": "Acme", "count": 2, "ransomware": 1}, {"name": "Other", "count": 1, "ransomware": 1}])

    def test_ports(self):
        feed = {"1": {"rank": 2, "targetport": 22, "records": 5, "targets": 1, "sources": 3},
                "0": {"rank": 1, "targetport": 443, "records": 9, "targets": 1, "sources": 4},
                "date": "2026-12-22", "limit": 2}
        self.assertEqual([p["port"] for p in gasi.summarise_ports(feed, "2026-12-22")["ports"]], [443, 22])
        for bad in ({"date": "2026-12-22", "limit": 2}, {**feed, "date": "2026-12-21"}):
            with self.assertRaises(ValueError):
                gasi.summarise_ports(bad, "2026-12-22")

    def test_botnets_allow_a_real_zero_but_not_an_error_page(self):
        self.assertEqual(gasi.summarise_botnets([])["server_count"], 0)
        server = {"status": "online", "country": "US", "malware": "QakBot"}
        result = gasi.summarise_botnets([server, {**server, "status": "offline"}])
        self.assertEqual((result["server_count"], result["online_count"]), (2, 1))
        self.assertEqual(result["countries"], [{"code": "US", "count": 2}])
        with self.assertRaises(ValueError):
            gasi.summarise_botnets({"error": "no"})


class FixFirst(unittest.TestCase):
    def test_epss_asks_in_batches_and_reads_text_scores(self):
        recent = [{"cve_id": f"CVE-2026-{1000 + i}"} for i in range(70)]
        asked = []

        def get(_url, params):
            ids = params["cve"].split(",")
            asked.append(len(ids))
            return {"data": [{"cve": c, "epss": "0.250000000", "date": "2026-12-23"} for c in ids]}

        with mock.patch.object(gasi, "kev_catalogue", return_value=[]), \
                mock.patch.object(gasi, "summarise_kev", return_value={"recent": recent}), \
                mock.patch.object(gasi, "get_json", side_effect=get):
            result = gasi.fetch_epss(NOW, "")
        self.assertEqual(asked, [50, 20])
        self.assertEqual((len(result["scores"]), result["scores"]["CVE-2026-1000"]), (70, 0.25))

    def test_bad_scores_fail(self):
        for rows in ([], [{"cve": "CVE-2026-1", "epss": "7", "date": "2026-12-23"}]):
            with self.assertRaises(ValueError):
                gasi.summarise_epss(rows, ["CVE-2026-1"])

    def test_ransomware_then_chance_then_unscored(self):
        recent = [{"cve_id": c, "ransomware_use": r} for c, r in
                  (("new", "Unknown"), ("zero", "Unknown"), ("high", "Unknown"), ("gang", "Known"))]
        scores = {"zero": 0.0, "high": 0.9, "gang": 0.1}
        self.assertEqual([v["cve_id"] for v in gasi.fix_first({"recent": recent}, {"scores": scores})],
                         ["gang", "high", "zero", "new"])
        self.assertIsNone(gasi.fix_first({"recent": recent}, None))


class Ransomware(unittest.TestCase):
    def victim(self, name, country, day="2026-12-20", group="g"):
        return {"victim": name, "group": group, "country": country, "discovered": day + " 10:00:00.000000"}

    def test_counts_by_country_without_names(self):
        rows = [self.victim("Secret Ltd", "GB"), self.victim("Secret Ltd", "GB"), self.victim("B", "uk"),
                self.victim("C", "US", group="h"), self.victim("D", ""), self.victim("Old", "US", "2026-11-23")]
        result = gasi.summarise_victims(rows, date(2026, 11, 24), date(2026, 12, 23))
        self.assertEqual((result["victim_count"], result["uk_count"], result["unknown_country_count"],
                          result["group_count"]), (4, 2, 1, 2))
        self.assertNotIn("Secret", str(result))

    def test_asks_for_every_month_in_the_window(self):
        asked = []

        def get(_url, params, _headers):
            asked.append((params["year"], params["month"]))
            return {"victims": [self.victim("A", "US", "2026-03-01")]}

        with mock.patch.object(gasi, "get_json", side_effect=get):
            gasi.fetch_ransomware(datetime(2026, 3, 1, tzinfo=timezone.utc), "k")
        self.assertEqual(asked, [(2026, "01"), (2026, "02"), (2026, "03")])


class Origins(unittest.TestCase):
    CSV = "1.0.0.0,1.0.0.255,AU\n1.0.1.0,1.0.3.255,CN\n9.0.0.0,9.0.0.255,ZZ\n2001::,2001::1,US\n"

    def ranges(self, text=CSV):
        return gasi.parse_ranges(text, minimum=1)

    def test_countries_match_at_range_edges(self):
        ips = {f"1.0.{a}.{b}" for a in (1, 2) for b in range(10)} | {"1.0.0.0", "1.0.0.255", "1.0.3.255"}
        result = gasi.count_origins(ips, self.ranges(), "2026-12-22")
        self.assertEqual(result["countries"], [{"code": "CN", "count": 21}, {"code": "AU", "count": 2}])
        self.assertEqual((result["network_count"], result["unmatched_count"]), (23, 0))

    def test_unassigned_gaps_and_ipv6_are_unmatched_not_guessed(self):
        ips = {f"1.0.1.{n}" for n in range(40)} | {"0.0.0.1", "1.0.4.0", "9.0.0.1", "2001::"}
        result = gasi.count_origins(ips, self.ranges(), "2026-12-22")
        self.assertEqual((result["unmatched_count"], result["countries"]), (4, [{"code": "CN", "count": 40}]))

    def test_a_whole_block_counts_once(self):
        block = {f"1.0.1.{n}" for n in range(256)}
        self.assertEqual(len(gasi.one_per_network(block | {"1.0.0.7", "2001::", "2001::1"})), 4)

    def test_no_address_is_published(self):
        result = gasi.count_origins({"1.0.1.7"}, self.ranges(), "2026-12-22")
        self.assertNotIn("1.0.1.7", str(result))

    def test_empty_or_unmatched_lists_fail(self):
        for ips in (set(), {"8.8.8.8"}):
            with self.assertRaises(gasi.SourceError):
                gasi.count_origins(ips, self.ranges(), "2026-12-22")

    def test_bad_files_are_rejected(self):
        for text in ("1.0.0.0,1.0.0.255,<b>\n", "1.0.0.0,1.0.0.255\n", "<html>\n",
                     "1.0.0.0,1.0.0.255,AU\n1.0.0.9,1.0.0.10,CN\n"):
            with self.assertRaises((gasi.SourceError, ValueError)):
                self.ranges(text)
        with self.assertRaises(gasi.SourceError):
            gasi.parse_ranges(self.CSV)  # far too short to be the real file

    def test_download_falls_back_one_month_then_fails(self):
        urls = []

        def get(url):
            urls.append(url)
            if "2026-12" in url:
                raise http_error(404)
            return gzip.compress(b"ok")

        with mock.patch.object(gasi, "get_bytes", side_effect=get):
            self.assertEqual(gasi.fetch_dbip(NOW), "ok")
        self.assertIn("2026-11", urls[1])
        with mock.patch.object(gasi, "get_bytes", side_effect=http_error(404)):
            with self.assertRaises(gasi.SourceError):
                gasi.fetch_dbip(NOW)

    def test_failed_download_keeps_the_last_reading_as_stale(self):
        previous = {"sources": {"origins": {"last_success": (NOW - timedelta(days=1)).isoformat()}}, "origins": {"x": 1}}
        with mock.patch.object(gasi, "get_json", return_value=[{"ip": "1.0.1.7"}]), \
                mock.patch.object(gasi, "get_bytes", side_effect=http_error(503)):
            status, data = gasi.run_source("origins", NOW, previous)
            self.assertEqual((status["status"], status["error"], data), ("stale", "DB-IP download failed: HTTP 503", {"x": 1}))
            status, data = gasi.run_source("origins", NOW, {})
            self.assertEqual((status["status"], data), ("failed", None))


class History(unittest.TestCase):
    def output(self, nvd="ok"):
        return {
            "generated_at": NOW.isoformat(),
            "sources": {"cisa_kev": {"status": "ok"}, "nvd": {"status": nvd}, "isc": {"status": "ok"},
                        "origins": {"status": "ok"}},
            "threat_score": {"score": 5.0},
            "cisa_kev": {"recent_30d_count": 30},
            "nvd": {"total": 100, "severity_counts": {"CRITICAL": 7}},
            "origins": {"countries": [{"code": "US", "count": 3}]},
            "isc": {"date": "2026-12-22", "ports": [{"port": 22, "records": 5}]},
        }

    def test_ports_go_to_their_own_day(self):
        self.assertEqual(gasi.update_history([], self.output()), [
            {"date": "2026-12-22", "ports": {"22": 5}},
            {"date": "2026-12-23", "kev_30d": 30, "cves_24h": 100, "critical_24h": 7, "score": 5.0,
             "origins": {"US": 3}}])

    def test_stale_source_is_not_recorded_and_keeps_the_earlier_reading(self):
        self.assertNotIn("cves_24h", gasi.update_history([], self.output(nvd="stale"))[-1])
        self.assertNotIn("score", gasi.update_history([], self.output(nvd="stale"))[-1])
        earlier = [{"date": "2026-12-23", "cves_24h": 90, "kev_30d": 1}]
        day = gasi.update_history(earlier, self.output(nvd="failed"))[-1]
        self.assertEqual((day["cves_24h"], day["kev_30d"]), (90, 30))

    def test_capped(self):
        old = [{"date": str(date(2026, 1, 1) + timedelta(days=i))} for i in range(200)]
        days = gasi.update_history(old, self.output())
        self.assertEqual((len(days), days[-1]["date"]), (gasi.HISTORY_DAYS, "2026-12-23"))


class Page(unittest.TestCase):
    def test_feed_text_cannot_become_markup(self):
        root = Path(__file__).parents[1]
        script = (root / "app.js").read_text(encoding="utf-8")
        for sink in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval("):
            self.assertNotIn(sink, script)
        policy = (root / "index.html").read_text(encoding="utf-8")
        self.assertIn("default-src 'none'; script-src 'self'; style-src 'self'", policy)


if __name__ == "__main__":
    unittest.main()
