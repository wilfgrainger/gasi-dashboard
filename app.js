'use strict';

const DAY = 864e5;
const SOURCES = {
  cisa_kev: 'CISA KEV',
  nvd: 'NIST NVD',
  urlhaus: 'URLhaus',
  otx: 'AlienVault OTX',
  abuseipdb: 'AbuseIPDB',
};
const STATUS = { ok: 'OK', stale: 'Stale', failed: 'Failed', no_key: 'No key', unknown: 'Not recorded' };

const $ = id => document.getElementById(id);
const num = n => (typeof n === 'number' && isFinite(n) ? n.toLocaleString('en-GB') : '–');
const time = iso => (iso ? new Date(iso).toLocaleString('en-GB', { dateStyle: 'medium', timeStyle: 'short', timeZone: 'UTC' }) + ' UTC' : 'never');
const defang = s => String(s ?? '').replace(/http(s?):\/\//gi, 'hxxp$1://').replace(/\.(?=\w)/g, '[.]');

// Feed text only ever enters the page here, as text nodes.
function el(tag, className, ...children) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  node.append(...children.map(c => c ?? ''));
  return node;
}

function cveLink(id) {
  if (!/^CVE-\d{4}-\d{4,}$/.test(id)) return el('span', 'id', id);
  const a = el('a', 'id', id);
  a.href = 'https://nvd.nist.gov/vuln/detail/' + id;
  return a;
}

// Files written before schema 2 recorded no source status: zeros could be failures, CVE severity
// covered only the first 100 results, and the score counted missing sources as calm.
// Delete this once the first schema 2 file is live.
function fromLegacy(old) {
  const known = { status: 'ok', last_success: old.generated_at };
  const unknown = { status: 'unknown', error: 'This file does not say whether the source answered' };
  return {
    legacy: true,
    generated_at: old.generated_at,
    sources: {
      cisa_kev: old.cisa_kev?.total_catalog_count ? known : unknown,
      nvd: old.nvd?.total ? known : unknown,
      urlhaus: unknown, otx: unknown, abuseipdb: unknown,
    },
    threat_score: { score: null, inputs: [] },
    cisa_kev: old.cisa_kev?.total_catalog_count ? old.cisa_kev : null,
    nvd: old.nvd?.total ? { total: old.nvd.total, cves: old.nvd.cves } : null,
  };
}

const why = s => ({
  no_key: 'No API key is set up for this source, so there is no count. This is not a zero.',
  failed: `The source failed and there is no recent copy. ${s.error ?? ''}.`,
  unknown: 'Not recorded in this data file. This is not a zero.',
}[s.status] ?? 'No data.');

const staleNote = s => (s.status === 'stale' ? `Stale: last good data from ${time(s.last_success)}.` : '');

function renderScore({ threat_score: score, sources, cisa_kev: kev, legacy }) {
  if (typeof score?.score === 'number') {
    $('score').textContent = score.score.toFixed(1);
    const stale = ['cisa_kev', 'nvd'].some(n => sources[n].status === 'stale');
    $('level').textContent = score.level + (stale ? ' (uses stale data)' : '');
    $('marker').style.left = Math.min(100, Math.max(0, score.score * 10)) + '%';
    $('big').hidden = $('scale').hidden = false;
  } else {
    $('level').textContent = legacy ? 'No score until the next data update' : 'No score: a scored source is missing';
  }
  $('inputs').append(...(score?.inputs ?? []).map(i => el('div', '',
    el('dt', '', i.source === 'cisa_kev' ? 'Exploited, last 30 days' : 'CVEs published, last 7 days'),
    el('dd', '', `${num(i.current)} vs average ${num(i.baseline)} = ${num(i.score)} / 10`))));

  if (!kev) {
    $('headline').textContent = why(sources.cisa_kev);
    $('chart').hidden = true;
    return;
  }
  const windows = kev.windows_30d;
  $('headline').textContent = `${num(kev.recent_30d_count)} vulnerabilities joined the exploited list in the last 30 days.`
    + (windows ? ` The average is ${num(Math.round(kev.baseline_30d))}.` : '');
  $('chart').hidden = !windows;
  if (!windows) return;
  const max = Math.max(...windows, 1);
  $('chart').append(...windows.map((n, i) => {
    const bar = el('i');
    bar.style.height = (n / max) * 9 + 'rem';
    const ago = (windows.length - 1 - i) * 30;
    const item = el('li', '', num(n), bar);
    item.title = ago ? `${ago} to ${ago + 30} days ago: ${n}` : `Last 30 days: ${n}`;
    return item;
  }));
  $('chart-note').textContent = `Thirteen 30-day periods, oldest first, current in white. ${staleNote(sources.cisa_kev)}`;
}

function renderSources(sources) {
  $('sources').append(...Object.entries(SOURCES).map(([key, name]) => {
    const s = sources[key];
    return el('li', '', el('b', '', name), el('span', 'state ' + s.status, STATUS[s.status]),
      el('p', 'note', s.status === 'unknown' ? '' : `Last success: ${time(s.last_success)}`),
      el('p', 'note', s.error));
  }));
}

function renderKev(kev, source) {
  if (!kev) return $('kev').append(el('li', '', why(source)));
  $('kev-note').textContent = `Latest ${kev.recent.length} of ${num(kev.recent_30d_count)} added in 30 days. ${num(kev.total_catalog_count)} in the catalogue. ${staleNote(source)}`;
  $('kev').append(...kev.recent.map(v => {
    const name = el('div', '', v.name || 'Unnamed vulnerability');
    if (v.ransomware_use === 'Known') name.append(el('span', 'tag', 'Ransomware'));
    name.append(el('div', 'meta', `${v.vendor}, ${v.product}`));
    return el('li', '', cveLink(v.cve_id), name, el('div', 'meta end', `Added ${v.date_added}`, el('br'), `US fix deadline ${v.due_date}`));
  }));
}

function renderNvd(nvd, source) {
  if (!nvd) return $('nvd').append(el('li', '', why(source)));
  const counts = nvd.severity_counts;
  $('nvd-note').textContent = staleNote(source);
  const stat = (label, value, className) => el('div', '', el('dt', '', label), el('dd', className, num(value)));
  $('nvd-stats').append(stat('Published', nvd.total));
  if (counts) {
    $('nvd-stats').append(stat('Critical', counts.CRITICAL, 'critical'), stat('High', counts.HIGH),
      stat('Medium', counts.MEDIUM), stat('Low', counts.LOW), stat('Not yet rated', nvd.unrated_count));
  }
  const show = () => {
    const severity = document.querySelector('[name=severity]:checked').value;
    const cves = nvd.cves.filter(c => c.severity === severity);
    const label = severity.toLowerCase();
    $('nvd-shown').textContent = counts
      ? `Showing ${cves.length} of ${num(counts[severity])} ${label} CVEs, highest score first.`
      : `Showing ${cves.length} ${label} CVEs from a partial sample. Severity totals arrive with the next data update.`;
    $('nvd').replaceChildren(...cves.map(c => el('li', '', cveLink(c.cve_id), el('div', '', c.description),
      el('div', 'meta end', el('span', severity === 'CRITICAL' ? 'critical' : '', `${label[0].toUpperCase()}${label.slice(1)} ${num(c.base_score)}`)))));
  };
  $('filter').hidden = false;
  $('filter').addEventListener('change', show);
  show();
}

// A count, a line of context and a list; or the reason there is no data.
function renderPanel(id, data, source, view) {
  if (!data) return $(id).append(el('p', 'empty', STATUS[source.status]), el('p', 'note', why(source)));
  const { count, note, items } = view(data);
  $(id).append(el('p', 'count', count), el('p', 'note', note, ' ', staleNote(source)),
    el('ul', 'list', ...items.map(([left, right]) => el('li', '', el('span', '', left), el('span', 'num', right)))));
}

function render(raw) {
  const data = raw.schema === 2 ? raw : fromLegacy(raw);
  const { sources } = data;
  const now = Date.now();
  // The updater itself can stop, so age is also checked here.
  for (const s of Object.values(sources)) {
    if (s.status === 'ok' && !(now - Date.parse(s.last_success) < DAY)) s.status = 'stale';
  }
  const age = now - Date.parse(data.generated_at);
  $('updated').textContent = `Updated ${time(data.generated_at)}`;
  const notices = [];
  if (!(age < DAY)) notices.push('This data is more than 24 hours old. The updater may have stopped.');
  if (data.legacy) notices.push('This data file predates source status reporting. The score returns with the next update.');
  $('notice').textContent = notices.join(' ');
  $('notice').hidden = !notices.length;

  renderScore(data);
  renderSources(sources);
  renderKev(data.cisa_kev, sources.cisa_kev);
  renderNvd(data.nvd, sources.nvd);
  renderPanel('urls', data.urlhaus, sources.urlhaus, d => ({
    count: num(d.url_count_24h) + (d.is_minimum ? '+' : ''),
    note: `${num(d.online_count_24h)} still online. Most common tags:`,
    items: d.tags.slice(0, 10).map(t => [defang(t.name), num(t.count)]),
  }));
  renderPanel('otx', data.otx, sources.otx, d => ({
    count: num(d.pulse_count_24h),
    note: 'Reports updated by the authors this account follows. Right: indicators.',
    items: d.pulses.map(p => [defang(p.name), num(p.indicator_count)]),
  }));
  renderPanel('ips', data.abuseipdb, sources.abuseipdb, d => ({
    count: num(d.ips.length),
    note: 'Top of the AbuseIPDB blacklist. Right: country and confidence.',
    items: d.ips.map(i => [el('span', 'id', defang(i.ip)), `${/^[A-Z]{2}$/.test(i.country) ? i.country : '??'} ${num(i.confidence)}%`]),
  }));
}

fetch('daily_threat_data.json', { cache: 'no-cache' })
  .then(r => (r.ok ? r.json() : Promise.reject(new Error('HTTP ' + r.status))))
  .then(render)
  .catch(error => {
    console.error(error);
    $('updated').textContent = 'Data unavailable';
    $('notice').textContent = 'The data file could not be loaded or read. Nothing below is current. Try reloading the page.';
    $('notice').hidden = false;
  });
