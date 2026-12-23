# GASI: Global Attack Surface Index

A one-page view of which vulnerabilities are being exploited now, and how current activity compares with normal. Static page, one Python script, no dependencies, free tiers only.

Live: https://wilfgrainger.github.io/gasi-dashboard/

## How it works

GitHub Actions runs `fetch_intel.py` every 6 hours. It reads five public sources, writes `daily_threat_data.json` and commits it to `main`. GitHub Pages serves `index.html`, `style.css` and `app.js`, which read only that file.

| Source | Shows | Secret |
|---|---|---|
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | Vulnerabilities known to be exploited | None |
| [NIST NVD](https://nvd.nist.gov/developers/vulnerabilities) | CVEs published in the last 24 hours | `NVD_API_KEY`, optional (higher rate limit) |
| [URLhaus](https://urlhaus-api.abuse.ch/) | Malware URLs added in the last 24 hours | `URLHAUS_AUTH_KEY`, required, free from [auth.abuse.ch](https://auth.abuse.ch/) |
| [AlienVault OTX](https://otx.alienvault.com/) | Threat reports from authors the account follows | `OTX_API_KEY`, required, free |
| [AbuseIPDB](https://www.abuseipdb.com/) | Most reported IPs | `ABUSEIPDB_KEY`, required, free (5 calls a day) |

Add secrets under **Settings → Secrets and variables → Actions**. The page works without them and says which sources have no key.

The URLhaus community API is free under fair use. Its terms say commercial use may need a paid plan.

## Source status

Each source has a `status`, `last_success` and `error` in the JSON. Missing data is `null`, never 0.

| Status | Meaning |
|---|---|
| `ok` | Fetched in this run. A 0 is a real zero. |
| `stale` | This run failed. Showing the last good data, up to 3 days old. |
| `failed` | This run failed and there is no recent copy. |
| `no_key` | The required secret is not set. |

The page also marks data older than 24 hours as stale, in case the updater stops. When a configured source fails, the workflow commits the good sources first, then fails the run and lists the cause in its summary. A missing key is only a warning.

## Threat score

Each input is scored against its own recent average: 5 is normal, 10 is double or more.

- 70%: vulnerabilities added to KEV in the last 30 days, against the previous twelve 30-day periods.
- 30%: CVEs published in the last 7 days, against the weekly average of the 4 weeks before.

The weights are a judgement. The other sources are not scored because their counts are capped or depend on account settings. If either input is missing, there is no score.

## Development

```bash
python3 -m unittest discover -s tests
python3 fetch_intel.py /tmp/gasi.json   # does not touch the committed data
python3 -m http.server 8080             # http://localhost:8080
```

## License

MIT
