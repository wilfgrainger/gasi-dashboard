# GASI: Global Attack Surface Index

Are cyber attackers busier than normal? GASI gives one plain answer from free public data, shows its working, and lists what to fix first. Static page, one Python script, no dependencies, free tiers only.

Built by [Graingers](https://graingers.agency/) as a showcase.

Live: https://wilfgrainger.github.io/gasi-dashboard/

## How it works

GitHub Actions runs `fetch_intel.py` every 6 hours. It reads the public sources below, writes `daily_threat_data.json`, adds a reading to `history.json` and commits both to `main`. GitHub Pages serves `index.html`, `style.css` and `app.js`, which read those two files and `world.json`, the map outlines.

| Source | Shows | Secret |
|---|---|---|
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | Vulnerabilities known to be exploited | None |
| [NIST NVD](https://nvd.nist.gov/developers/vulnerabilities) | CVEs published in the last 24 hours | `NVD_API_KEY`, optional (higher rate limit) |
| [SANS ISC](https://isc.sans.edu/api/) | Most probed ports, last full day; the most active attacking addresses | None |
| [DB-IP Lite](https://db-ip.com/db/download/ip-to-country-lite) | The country of each attacking address | None |
| [Feodo Tracker](https://feodotracker.abuse.ch/) | Botnet control servers by hosting country | None |
| [URLhaus](https://urlhaus-api.abuse.ch/) | Malware URLs added in the last 24 hours | `URLHAUS_AUTH_KEY`, required, free from [auth.abuse.ch](https://auth.abuse.ch/) |
| [AlienVault OTX](https://otx.alienvault.com/) | Threat reports from authors the account follows | `OTX_API_KEY`, required, free |
| [FIRST EPSS](https://www.first.org/epss) | Chance that each recently exploited vulnerability is attacked in the next 30 days | None |
| [Ransomware.live](https://ransomware.live) | Claimed ransomware victims by country, last 30 days | `RANSOMWARE_LIVE_KEY`, free from [my.ransomware.live](https://my.ransomware.live). Panel hidden until set |

Add secrets under **Settings → Secrets and variables → Actions**. The page works without them and says which sources have no key.

Terms to know before adding a key or reusing the data:

- **URLhaus:** free under fair use. Commercial use may need a paid plan.
- **SANS ISC:** licensed CC BY-NC-SA 4.0. Its API page also says commercial use is fine but reselling is not. It asks callers to put contact details in the User-Agent, which this script does not do.
- **DB-IP Lite:** CC BY 4.0. The page must keep its link to db-ip.com.
- **Feodo Tracker:** CC0.
- **EPSS:** free; attribution requested.
- **Ransomware.live:** commercial use needs the owner's written approval ([terms](https://www.ransomware.live/t&c), section 5.2). Get it before setting the key. Attribution with a link is required. Only country totals are published, never victim names.
- **Natural Earth:** public domain.

## Source status

Each source has a `status`, `last_success` and `error` in the JSON. Missing data is `null`, never 0.

| Status | Meaning |
|---|---|
| `ok` | Fetched in this run. A 0 is a real zero. |
| `stale` | This run failed. Showing the last good data, up to 3 days old. |
| `failed` | This run failed and there is no recent copy. |
| `no_key` | The required secret is not set. |

The page also marks data older than 24 hours as stale, in case the updater stops. When a configured source fails, the workflow commits the good sources first, then fails the run and lists the cause in its summary. A missing key is only a warning.

## Attack origins

The job takes the 10,000 most active addresses in the SANS ISC 30-day summary that were seen since the start of the previous UTC day, keeps one per block of 256 (so a scanning company that runs whole blocks cannot swamp a country), and counts those per country. Only country totals are written; addresses are never stored or published.

DB-IP Lite is downloaded on each run (about 4.5 MB) and not committed. DB-IP deletes files older than the previous month, so a pinned file and checksum would stop working. Instead the job checks the size, the format, the country codes and that ranges do not overlap. If the download or any check fails, the source is marked stale or failed.

`world.json` is built from Natural Earth by `make_map.py`, which only needs to run if the map itself changes.

## Daily history

`history.json` keeps one record per UTC day for up to 90 days: score, KEV 30-day count, CVE counts, the top ten ports and attack origins by country. The last good reading of the day wins. Failed and stale sources are not recorded, so gaps are real gaps. The page draws a trend line once a measure has 7 days.

## Fix these first

Five of the vulnerabilities added to KEV in the last 30 days. All are proven to be exploited. Known ransomware use comes first, then the EPSS chance of exploitation in the next 30 days. Any too new for an EPSS score go last.

## Threat score

Each input is scored against its own recent average: 5 is normal, 10 is double or more.

- 70%: vulnerabilities added to KEV in the last 30 days, against the previous twelve 30-day periods.
- 30%: CVEs published in the last 7 days, against the weekly average of the 4 weeks before.

The weights are a judgement. The other sources are not scored because their counts are capped or depend on account settings. If either input is missing, there is no score.

## Development

```bash
python3 -m unittest discover -s tests
python3 fetch_intel.py /tmp/gasi.json   # also writes /tmp/history.json, not the committed data
python3 -m http.server 8080             # http://localhost:8080
```

## License

MIT
