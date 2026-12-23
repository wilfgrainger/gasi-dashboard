import sys
import unittest
import urllib.error
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).parents[1]))
import fetch_intel as gasi

NOW = datetime(2026, 12, 23, 12, tzinfo=timezone.utc)
KEV = {"recent_30d_count": 30, "baseline_30d": 30.0}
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
        with mock.patch.dict(gasi.SOURCES, {"cisa_kev": (kev, None, False), "nvd": (nvd, None, False)}), \
                mock.patch.dict("os.environ", {}, clear=True):
            output = gasi.build(NOW, {})
        self.assertEqual(output["cisa_kev"], KEV)
        self.assertEqual(output["sources"]["nvd"]["status"], "failed")
        self.assertIsNone(output["threat_score"]["score"])


class Summaries(unittest.TestCase):
    def test_kev_windows(self):
        today = date(2026, 12, 23)
        ages = [0, 29, 30, 389, 390]
        result = gasi.summarise_kev([{"dateAdded": str(today - timedelta(days=a))} for a in ages], today)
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
