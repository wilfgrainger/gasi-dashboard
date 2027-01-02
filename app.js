'use strict';

const DAY = 864e5;
const LISTED = { kev: 6, nvd: 5 };
const MIN_TREND_DAYS = 7;
const SOURCES = {
  cisa_kev: 'CISA KEV',
  nvd: 'NIST NVD',
  isc: 'SANS ISC ports',
  origins: 'SANS ISC attack sources, DB-IP',
  feodo: 'Feodo Tracker',
  urlhaus: 'URLhaus',
  otx: 'AlienVault OTX',
  epss: 'FIRST EPSS',
  ransomware: 'Ransomware.live',
};
const STATUS = { ok: 'OK', stale: 'Stale', failed: 'Failed', no_key: 'No key', unknown: 'Not yet fetched' };
// What normally uses each port. The probes themselves may be after something else.
const SERVICES = {
  21: 'FTP', 22: 'SSH', 23: 'Telnet', 25: 'SMTP mail', 53: 'DNS', 80: 'HTTP', 81: 'HTTP, alternate',
  110: 'POP3 mail', 123: 'NTP time', 137: 'NetBIOS', 139: 'NetBIOS', 143: 'IMAP mail', 161: 'SNMP',
  443: 'HTTPS', 445: 'SMB file sharing', 1433: 'SQL Server', 1900: 'UPnP', 2222: 'SSH, alternate',
  2323: 'Telnet, alternate', 2375: 'Docker', 3128: 'Web proxy', 3306: 'MySQL', 3389: 'Remote Desktop',
  5060: 'SIP phones', 5432: 'PostgreSQL', 5555: 'Android debug', 5900: 'VNC', 6379: 'Redis',
  6881: 'BitTorrent', 7680: 'Windows Update sharing', 8080: 'HTTP, alternate', 8443: 'HTTPS, alternate',
  8728: 'MikroTik routers', 9200: 'Elasticsearch', 27017: 'MongoDB', 37215: 'Huawei routers', 51413: 'BitTorrent',
};
const countries = new Intl.DisplayNames(['en'], { type: 'region' });
const still = matchMedia('(prefers-reduced-motion: reduce)');

const $ = id => document.getElementById(id);
const num = n => (typeof n === 'number' && isFinite(n) ? n.toLocaleString('en-GB') : '–');
const time = iso => (iso ? new Date(iso).toLocaleString('en-GB', { dateStyle: 'medium', timeStyle: 'short', timeZone: 'UTC' }) + ' UTC' : 'never');
const dayMonth = iso => new Date(iso).toLocaleDateString('en-GB', { day: 'numeric', month: 'short', timeZone: 'UTC' });
const defang = s => String(s ?? '').replace(/http(s?):\/\//gi, 'hxxp$1://').replace(/\.(?=\w)/g, '[.]');
const countryName = code => (/^[A-Z]{2}$/.test(code) ? countries.of(code) : 'Unknown country');

// Feed text only ever enters the page here, as text nodes.
function el(tag, className, ...children) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  node.append(...children.map(c => c ?? ''));
  return node;
}

// Replaces the skeleton with content.
function fill(id, ...children) {
  const node = $(id);
  node.replaceChildren(...children.map(c => c ?? ''));
  arrive(node);
}

function arrive(node) {
  node.classList.add('arrive');
  node.addEventListener('animationend', () => node.classList.remove('arrive'), { once: true });
}

function cveLink(id) {
  if (!/^CVE-\d{4}-\d{4,}$/.test(id)) return el('span', 'id', id);
  const a = el('a', 'id', id);
  a.href = 'https://nvd.nist.gov/vuln/detail/' + id;
  return a;
}

// Each section animates once, when it is first seen.
const counters = new Map();
const seen = new IntersectionObserver(entries => {
  for (const { target, isIntersecting } of entries) {
    if (!isIntersecting) continue;
    seen.unobserve(target);
    if (counters.has(target)) counters.get(target)();
    else target.classList.add('seen');
  }
});

// Counts up once. Screen readers only get the final value.
function counted(value, format = num) {
  if (typeof value !== 'number' || still.matches) return format(value);
  const shown = el('span', '', format(value));
  shown.ariaHidden = 'true';
  counters.set(shown, () => {
    const start = performance.now();
    const whole = Number.isInteger(value);
    requestAnimationFrame(function step(now) {
      const t = Math.min(1, Math.max(0, now - start) / 800);
      const current = value * (1 - (1 - t) ** 3);
      shown.textContent = format(t === 1 ? value : whole ? Math.round(current) : Math.round(current * 10) / 10);
      if (t < 1) requestAnimationFrame(step);
    });
  });
  seen.observe(shown);
  return el('span', '', el('span', 'sr', format(value)), shown);
}

const why = s => ({
  no_key: 'No API key is set up for this source, so there is no count. This is not a zero.',
  failed: `The source failed and there is no recent copy. ${s.error ?? ''}.`,
  unknown: 'This arrives with the next data update. This is not a zero.',
}[s.status] ?? 'No data.');

const staleNote = s => (s.status === 'stale' ? `Stale: last good data from ${time(s.last_success)}.` : '');

// Answers from proven exploitation alone. The score also counts new CVEs, which are not attacks.
function renderAnswer(kev, source) {
  if (!kev?.baseline_30d) {
    fill('answer', 'Not known right now.');
    $('headline').textContent = why(source);
    return;
  }
  const ratio = kev.recent_30d_count / kev.baseline_30d;
  fill('answer', ratio >= 1.5 ? 'Yes, far busier.' : ratio >= 1.2 ? 'Yes, busier.' : ratio >= 0.8 ? 'No, about normal.' : 'No, quieter.');
  $('headline').textContent = `${num(kev.recent_30d_count)} software flaws joined the US government’s list of flaws under attack in the last 30 days. The usual number is ${num(Math.round(kev.baseline_30d))}. ${staleNote(source)}`;
}

function renderFix(list, kev, sources) {
  if (!list?.length) return fill('fix', el('li', '', why(['cisa_kev', 'epss'].map(n => sources[n]).find(s => s.status !== 'ok') ?? {})));
  $('fix-note').textContent = `If you use any of these, update them now. All are already being attacked. Picked from the ${num(kev.recent_30d_count)} added in 30 days: known ransomware use first, then the highest chance of attacks somewhere in the world in the next 30 days. ${staleNote(sources.epss)}`;
  fill('fix', ...list.map(v => {
    const name = el('div', '', v.product.startsWith(v.vendor) ? v.product : `${v.vendor} ${v.product}`);
    if (v.ransomware_use === 'Known') name.append(el('span', 'tag', 'Ransomware'));
    name.append(el('div', 'meta', v.name));
    return el('li', '', cveLink(v.cve_id), name,
      el('div', 'meta end', typeof v.epss === 'number' ? `${percent(v.epss)} chance of attack` : 'Too new for a prediction'));
  }));
}

const percent = p => (p < 0.01 ? 'Under 1%' : p > 0.99 ? 'Over 99%' : `${Math.round(p * 100)}%`);

// Hidden until the source has a key, so the page never advertises an empty panel.
function renderRansomware(data, source) {
  if (!source) return;
  $('ransomware-tile').hidden = false;
  $('fix-tile').classList.replace('w12', 'w7');
  renderPanel('ransomware', data, source, d => ({
    count: d.victim_count,
    note: `Claimed by ${num(d.group_count)} gangs on their own leak sites, so not all are confirmed. ${num(d.uk_count)} in the UK. Most affected:`,
    items: d.countries.slice(0, 8).map(c => [countryName(c.code), num(c.count)]),
  }));
}

function renderScore({ threat_score: score, sources, cisa_kev: kev }) {
  if (typeof score?.score === 'number') {
    $('score').replaceChildren(counted(score.score, n => n.toFixed(1)));
    const stale = ['cisa_kev', 'nvd'].some(n => sources[n].status === 'stale');
    $('level').textContent = score.level + (stale ? ' (uses stale data)' : '');
    $('marker').style.left = Math.min(100, Math.max(0, score.score * 10)) + '%';
    $('big').hidden = $('scale').hidden = false;
  } else {
    $('level').textContent = 'No score: a scored source is missing';
  }
  $('inputs').append(...(score?.inputs ?? []).map(i => el('div', '',
    el('dt', '', i.source === 'cisa_kev' ? 'Exploited, last 30 days' : 'CVEs published, last 7 days'),
    el('dd', '', `${num(i.current)} vs average ${num(i.baseline)} = ${num(i.score)} / 10`))));

  renderAnswer(kev, sources.cisa_kev);
  $('chart').hidden = !kev;
  if (!kev) {
    $('chart-note').textContent = why(sources.cisa_kev);
    return;
  }
  const windows = kev.windows_30d;
  const max = Math.max(...windows, 1);
  fill('chart', ...windows.map((n, i) => {
    const bar = el('i');
    bar.style.setProperty('--share', n / max);
    bar.style.animationDelay = i * 35 + 'ms';
    const ago = (windows.length - 1 - i) * 30;
    const item = el('li', '', num(n), bar);
    item.title = ago ? `${ago} to ${ago + 30} days ago: ${n}` : `Last 30 days: ${n}`;
    return item;
  }));
  $('chart-note').textContent = `Thirteen 30-day periods, oldest first, current in white. ${staleNote(sources.cisa_kev)}`;
}

function svgNode(tag, attributes) {
  const node = document.createElementNS('http://www.w3.org/2000/svg', tag);
  for (const [k, v] of Object.entries(attributes)) node.setAttribute(k, v);
  return node;
}

// A line through the recorded days. Days without a reading are left as gaps.
function sparkline(points, label) {
  const values = points.map(p => p.value);
  const low = Math.min(...values);
  const range = Math.max(...values) - low || 1;
  const first = Date.parse(points[0].date);
  const span = Date.parse(points.at(-1).date) - first;
  let last = 0;
  const d = points.map(p => {
    const at = Date.parse(p.date);
    const move = at - last > DAY ? 'M' : 'L';
    last = at;
    const xy = `${((at - first) / span * 100).toFixed(2)} ${(38 - (p.value - low) / range * 36).toFixed(2)}`;
    return move === 'M' ? `M${xy}l0 0` : `L${xy}`;
  }).join('');
  const svg = svgNode('svg', {
    class: 'spark', viewBox: '0 0 100 40', preserveAspectRatio: 'none', role: 'img',
    'aria-label': `${label}: ${num(values[0])} to ${num(values.at(-1))}, lowest ${num(low)}, highest ${num(low + (values.some(v => v !== low) ? range : 0))}`,
  });
  svg.append(svgNode('path', { d }));
  return svg;
}

function renderTrends(history) {
  if (!history) return fill('trends', el('li', '', 'The daily history could not be loaded.'));
  $('trends-note').textContent = `One reading a day, up to ${history.length} days. Gaps are days with no reading.`;
  fill('trends', ...[
    ['kev_30d', 'Exploited, last 30 days'],
    ['cves_24h', 'New CVEs in 24 hours'],
    ['critical_24h', 'Critical CVEs in 24 hours'],
    ['score', 'Threat score'],
  ].map(([key, label]) => {
    const points = history.filter(d => typeof d[key] === 'number').map(d => ({ date: d.date, value: d[key] }));
    const item = el('li', '', el('h3', 'note', label), el('p', 'count', counted(points.at(-1)?.value)));
    if (points.length < MIN_TREND_DAYS) {
      item.append(el('p', 'note', `${points.length ? `Reading from ${dayMonth(points.at(-1).date)}. ` : ''}${points.length} of ${MIN_TREND_DAYS} days recorded; the trend line starts at ${MIN_TREND_DAYS}.`));
    } else {
      item.append(sparkline(points, label),
        el('p', 'ends', el('span', '', dayMonth(points[0].date)), el('span', '', dayMonth(points.at(-1).date))));
    }
    follow(item);
    return item;
  }));
}

// A slight tilt and sheen that follow a mouse; CSS ignores both on touch and under reduced motion.
function follow(tile) {
  tile.addEventListener('pointermove', event => {
    const box = tile.getBoundingClientRect();
    const x = (event.clientX - box.left) / box.width;
    const y = (event.clientY - box.top) / box.height;
    tile.style.setProperty('--px', x * 100 + '%');
    tile.style.setProperty('--py', y * 100 + '%');
    tile.style.setProperty('--rx', (0.5 - y) * 2.8 + 'deg');
    tile.style.setProperty('--ry', (x - 0.5) * 2.8 + 'deg');
  });
  tile.addEventListener('pointerleave', () => {
    tile.style.setProperty('--rx', '0deg');
    tile.style.setProperty('--ry', '0deg');
  });
}

function barRow(label, value, share, trend) {
  const bar = el('i');
  bar.style.width = Math.min(100, share * 100) + '%';
  return el('li', '', el('span', '', ...label), trend, el('span', 'num', value), el('div', 'bar', bar));
}

// Opens the country panel growing from a point in the viewport. The popover itself handles Escape,
// outside clicks and returning focus.
let openAtPress = null;
document.addEventListener('pointerdown', () => {
  openAtPress = $('country').matches(':popover-open') ? $('country').dataset.code : null;
}, true);

function openCountry(trigger, code, x, y, ...content) {
  const panel = $('country');
  const again = openAtPress === code;
  openAtPress = null;
  if (again) return trigger.focus({ preventScroll: true });
  panel.dataset.code = code;
  $('country-name').textContent = countryName(code);
  $('country-body').replaceChildren(...content);
  panel.showPopover();
  const { offsetWidth: width, offsetHeight: height } = panel;
  const { clientWidth, clientHeight } = document.documentElement;
  const header = document.querySelector('.top').offsetHeight;
  const inside = (value, low, high) => Math.max(low, Math.min(high, value));
  const left = inside(x - width / 2, 8, clientWidth - width - 8);
  const below = y + 12 + height < clientHeight - 8;
  const top = inside(below ? y + 12 : y - 12 - height, header + 8, Math.max(header + 8, clientHeight - height - 8));
  panel.style.left = left + scrollX + 'px';
  panel.style.top = top + scrollY + 'px';
  panel.style.transformOrigin = `${x - left}px ${y - top}px`;
  panel.focus({ preventScroll: true });
}

function renderOrigins(origins, source, world, history) {
  if (!world) $('map').append(el('p', 'note', 'The map outlines could not be loaded. The list has the same figures.'));
  if (!origins) {
    fill('origins', el('li', '', why(source)));
    if (world) fill('map', drawMap(world, new Map()));
    return;
  }
  const { network_count: total, countries: list } = origins;
  const max = list[0].count;
  const unit = n => (n === 1 ? 'network' : 'networks');
  const share = n => (n / total < 0.001 ? 'under 0.1%' : (n / total * 100).toFixed(1) + '%');
  $('origins-note').textContent = `${num(total)} networks, from the 10,000 most active attacking addresses in the SANS ISC 30-day summary that were seen between ${dayMonth(origins.since)} and ${time(source.last_success)}. `
    + 'This is one volunteer sensor network, not all attacks. Each block of 256 addresses counts once, so one scanning company cannot swamp a country. Research scanners are still included. '
    + `Countries are estimates from DB-IP${origins.unmatched_count ? `; ${num(origins.unmatched_count)} had no match` : ''}. ${staleNote(source)}`;

  const detail = code => {
    const rank = list.findIndex(c => c.code === code);
    const points = (history ?? []).filter(d => d.origins).map(d => ({ date: d.date, value: d.origins[code] ?? 0 }));
    return [el('p', 'count', num(list[rank].count)),
      el('p', 'note', `${unit(list[rank].count)}, ${share(list[rank].count)} of ${num(total)}. Rank ${rank + 1} of ${list.length}.`),
      points.length >= MIN_TREND_DAYS ? sparkline(points, `${countryName(code)} networks per day`)
        : el('p', 'note', `${points.length} of ${MIN_TREND_DAYS} days recorded; the trend line starts at ${MIN_TREND_DAYS}.`),
      el('p', 'note', 'Where the machines are, not who runs them.')];
  };
  // Keyboard clicks have no position, so those open from the element itself.
  const pick = code => {
    const button = el('button', 'pick', countryName(code));
    button.type = 'button';
    button.ariaHasPopup = 'dialog';
    button.addEventListener('click', event => {
      const box = button.getBoundingClientRect();
      const mouse = event.detail > 0;
      openCountry(button, code, mouse ? event.clientX : box.left + 24, mouse ? event.clientY : box.bottom - 4, ...detail(code));
    });
    return button;
  };
  const rows = new Map();
  fill('origins', ...list.slice(0, 10).map(c => {
    const row = barRow([pick(c.code)], `${num(c.count)} (${share(c.count)})`, c.count / max);
    rows.set(c.code, row);
    return row;
  }));
  const others = list.slice(10);
  $('others').hidden = !others.length;
  $('others-label').textContent = `${others.length} more countries`;
  $('others-list').append(...others.map(c => el('li', '', el('span', '', pick(c.code)), el('span', 'num', `${num(c.count)} (${share(c.count)})`))));
  if (!world) return;

  const shapes = new Map();
  const labels = new Map([...world.shapes.map(([code, , x, y]) => [code, x, y]), ...world.dots].map(([code, x, y]) => [code, [x, y]]));
  let current;
  const choose = code => {
    for (const node of [shapes.get(current), rows.get(current)]) node?.classList.remove('on');
    current = code;
    for (const node of [shapes.get(code), rows.get(code)]) node?.classList.add('on');
    const c = list.find(x => x.code === code);
    $('readout').replaceChildren(countryName(code), el('span', 'num', `${num(c.count)} ${unit(c.count)}, ${share(c.count)}`));
  };
  fill('map', drawMap(world, shapes, list, max));
  // One tab stop; arrow keys then move between countries in rank order.
  const order = list.map(c => c.code).filter(code => shapes.has(code));
  order.forEach((code, i) => {
    const node = shapes.get(code);
    const c = list.find(x => x.code === code);
    for (const [k, v] of Object.entries({ role: 'button', 'aria-haspopup': 'dialog', tabindex: i ? -1 : 0, 'aria-label': `${countryName(code)}: ${num(c.count)} ${unit(c.count)}, ${share(c.count)}` })) node.setAttribute(k, v);
    node.style.animationDelay = i * 30 + 'ms';
    node.addEventListener('pointerenter', () => choose(code));
    node.addEventListener('focus', () => choose(code));
    node.addEventListener('click', event => openCountry(node, code, event.clientX, event.clientY, ...detail(code)));
    node.addEventListener('keydown', event => {
      if (event.key === 'Enter' || event.key === ' ') {
        event.preventDefault();
        const { x, y } = new DOMPoint(...labels.get(code)).matrixTransform(node.getScreenCTM());
        return openCountry(node, code, x, y, ...detail(code));
      }
      const next = { ArrowRight: i + 1, ArrowDown: i + 1, ArrowLeft: i - 1, ArrowUp: i - 1, Home: 0, End: order.length - 1 }[event.key];
      if (next === undefined) return;
      event.preventDefault();
      const target = shapes.get(order[Math.min(order.length - 1, Math.max(0, next))]);
      node.setAttribute('tabindex', -1);
      target.setAttribute('tabindex', 0);
      target.focus();
    });
  });
  for (const [code, row] of rows) if (shapes.has(code)) row.addEventListener('pointerenter', () => choose(code));
  $('mid').textContent = num(Math.round(Math.sqrt(max)));
  $('max').textContent = num(max);
  $('legend').hidden = false;
  if (order.length) choose(order[0]);
}

// Draws every outline and records the ones with a count in shapes.
function drawMap({ box, shapes: outlines, dots }, shapes, list = [], max = 1) {
  const counts = new Map(list.map(c => [c.code, c.count]));
  const svg = svgNode('svg', { viewBox: box.join(' '), role: 'group', 'aria-label': list.length ? 'World map. Arrow keys move between countries, highest count first. Enter opens details.' : 'World map, no data yet' });
  const add = (code, node) => {
    svg.append(node);
    const count = counts.get(code);
    if (!count) return;
    const level = max > 1 ? Math.log(count) / Math.log(max) : 1;
    const grey = Math.round(64 + 191 * level);
    node.classList.add('lit');
    node.style.fill = `rgb(${grey} ${grey} ${grey})`;
    shapes.set(code, node);
  };
  for (const [code, d] of outlines) add(code, svgNode('path', { d, class: 'land' }));
  for (const [code, cx, cy] of dots) if (counts.has(code)) add(code, svgNode('circle', { cx, cy, r: 9, class: 'land' }));
  return svg;
}

function renderPorts(isc, source, history) {
  if (!isc) return fill('ports', el('li', '', why(source)));
  $('ports-note').textContent = `Most reported ports, full day ${dayMonth(isc.date)} (UTC), from volunteer sensors. Right: reports. Names show the usual service. A gap in a line means the port was outside that day's top ten. ${staleNote(source)}`;
  const max = Math.max(...isc.ports.map(p => p.records), 1);
  fill('ports', ...isc.ports.map(p => {
    const points = (history ?? []).filter(d => d.ports?.[p.port]).map(d => ({ date: d.date, value: d.ports[p.port] }));
    return barRow(
      [el('span', 'num port', String(p.port)), ' ', SERVICES[p.port] ?? 'No common service'],
      num(p.records), p.records / max,
      points.length >= MIN_TREND_DAYS ? sparkline(points, `Port ${p.port} reports per day`) : '');
  }));
}

function renderVendors(kev, source) {
  if (!kev?.vendors_30d) return fill('vendors', el('li', '', why(kev ? { status: 'unknown' } : source)));
  const total = kev.recent_30d_count;
  $('vendors-note').textContent = `Share of the ${num(total)} vulnerabilities added in 30 days. ${num(kev.ransomware_30d_count)} (${total ? Math.round(kev.ransomware_30d_count / total * 100) : 0}%) are known to be used by ransomware groups; for the rest, use is unknown. ${staleNote(source)}`;
  const max = Math.max(...kev.vendors_30d.map(v => v.count), 1);
  fill('vendors', ...kev.vendors_30d.map(v => barRow(
    [v.name, v.ransomware ? el('span', 'tag', `${v.ransomware} ransomware`) : ''],
    `${v.count} (${Math.round(v.count / total * 100)}%)`, v.count / max)));
}

function renderSources(sources) {
  fill('sources', ...Object.entries(SOURCES).filter(([key]) => sources[key]).map(([key, name]) => {
    const s = sources[key];
    return el('li', '', el('b', '', name), el('span', 'state ' + s.status, STATUS[s.status]),
      el('p', 'note', s.status === 'unknown' ? 'Arrives with the next data update' : s.status === 'no_key' ? '' : `Last success: ${time(s.last_success)}`),
      el('p', 'note', s.error));
  }));
}

const query = () => $('find').value.trim().toLowerCase();
const matches = (q, ...fields) => fields.join(' ').toLowerCase().includes(q);

function renderKev(kev, source) {
  if (!kev) return fill('kev', el('li', '', why(source)));
  let all = false;
  const show = () => {
    const q = query();
    const found = q || all ? kev.recent.filter(v => matches(q, v.cve_id, v.name, v.vendor, v.product)) : kev.recent.slice(0, LISTED.kev);
    $('kev-note').textContent = (q
      ? `${found.length} of ${kev.recent.length} match.`
      : `Latest ${found.length} of ${num(kev.recent_30d_count)} added in 30 days. ${num(kev.total_catalog_count)} in the catalogue.`)
      + ' ' + staleNote(source);
    $('kev').replaceChildren(...found.map(v => {
      const name = el('div', '', v.name || 'Unnamed vulnerability');
      if (v.ransomware_use === 'Known') name.append(el('span', 'tag', 'Ransomware'));
      name.append(el('div', 'meta', `${v.vendor}, ${v.product}`));
      return el('li', '', cveLink(v.cve_id), name, el('div', 'meta end', `Added ${v.date_added}`, el('br'), `US fix deadline ${v.due_date}`));
    }));
    $('kev-more').hidden = Boolean(q) || kev.recent.length <= LISTED.kev;
    $('kev-more').textContent = all ? 'Show fewer' : `Show all ${kev.recent.length}`;
  };
  $('kev-more').addEventListener('click', () => { all = !all; show(); });
  $('find').addEventListener('input', show);
  arrive($('kev'));
  show();
}

function renderNvd(nvd, source) {
  if (!nvd) return fill('nvd', el('li', '', why(source)));
  const counts = nvd.severity_counts;
  $('nvd-note').textContent = staleNote(source);
  const stat = (label, value, className) => el('div', '', el('dt', '', label), el('dd', className, counted(value)));
  $('nvd-stats').append(stat('Published', nvd.total), stat('Critical', counts.CRITICAL, 'critical'), stat('High', counts.HIGH),
    stat('Medium', counts.MEDIUM), stat('Low', counts.LOW), stat('Not yet rated', nvd.unrated_count));
  let all = false;
  const radios = [...document.querySelectorAll('[name=severity]')];
  const show = () => {
    const q = query();
    const picked = radios.findIndex(r => r.checked);
    const severity = radios[picked].value;
    const label = severity.toLowerCase();
    $('pill').style.transform = `translateX(${picked * 100}%)`;
    const found = nvd.cves.filter(c => matches(q, c.cve_id, c.description));
    const inSeverity = found.filter(c => c.severity === severity);
    const cves = q || all ? inSeverity : inSeverity.slice(0, LISTED.nvd);
    $('nvd-more').hidden = Boolean(q) || inSeverity.length <= LISTED.nvd;
    $('nvd-more').textContent = all ? 'Show fewer' : `Show top ${inSeverity.length}`;
    $('nvd-shown').textContent = q
      ? `${cves.length} listed ${label} CVEs match, ${found.length - cves.length} in other severities. Up to 15 are listed per severity.`
      : `Showing ${cves.length} of ${num(counts[severity])} ${label} CVEs, highest score first.`;
    $('nvd').replaceChildren(...cves.map(c => el('li', '', cveLink(c.cve_id), el('div', '', c.description),
      el('div', 'meta end', el('span', severity === 'CRITICAL' ? 'critical' : '', `${label[0].toUpperCase()}${label.slice(1)} ${num(c.base_score)}`)))));
  };
  $('filter').hidden = false;
  $('nvd-more').addEventListener('click', () => { all = !all; show(); });
  $('filter').addEventListener('change', show);
  $('find').addEventListener('input', show);
  arrive($('nvd'));
  show();
}

// A count, a line of context and a list; or the reason there is no data.
function renderPanel(id, data, source, view) {
  if (!data) return fill(id, el('p', 'empty', STATUS[source.status]), el('p', 'note', why(source)));
  const { count, suffix, note, items } = view(data);
  fill(id, el('p', 'count', counted(count), suffix), el('p', 'note', note, ' ', staleNote(source)),
    el('ul', 'list', ...items.map(([left, right]) => el('li', '', el('span', '', left), el('span', 'num', right)))));
}

function render([data, history, world]) {
  if (data.schema !== 2) throw new Error('Unknown data format');
  const now = Date.now();
  const sources = {};
  for (const name of Object.keys(SOURCES)) {
    const s = sources[name] = { ...(data.sources[name] ?? { status: 'unknown' }) };
    // The updater itself can stop, so age is also checked here.
    if (s.status === 'ok' && !(now - Date.parse(s.last_success) < DAY)) s.status = 'stale';
  }
  if (['no_key', 'unknown'].includes(sources.ransomware.status)) delete sources.ransomware;
  $('updated').textContent = `Updated ${time(data.generated_at)}`;
  if (!(now - Date.parse(data.generated_at) < DAY)) notify('This data is more than 24 hours old. The updater may have stopped.');

  const good = Object.values(sources).filter(s => s.status === 'ok').length;
  $('health').textContent = `${good} of ${Object.keys(sources).length} sources OK`;
  $('health').hidden = false;

  renderScore({ ...data, sources });
  renderOrigins(data.origins, sources.origins, world, history);
  renderFix(data.fix_first, data.cisa_kev, sources);
  renderRansomware(data.ransomware, sources.ransomware);
  renderTrends(history);
  renderPorts(data.isc, sources.isc, history);
  renderVendors(data.cisa_kev, sources.cisa_kev);
  renderSources(sources);
  renderKev(data.cisa_kev, sources.cisa_kev);
  renderNvd(data.nvd, sources.nvd);
  renderPanel('urls', data.urlhaus, sources.urlhaus, d => ({
    count: d.url_count_24h,
    suffix: d.is_minimum ? '+' : '',
    note: `${num(d.online_count_24h)} still online. Most common tags:`,
    items: d.tags.slice(0, 10).map(t => [defang(t.name), num(t.count)]),
  }));
  renderPanel('otx', data.otx, sources.otx, d => ({
    count: d.pulse_count_24h,
    note: 'Reports updated by the authors this account follows. Right: indicators.',
    items: d.pulses.map(p => [defang(p.name), num(p.indicator_count)]),
  }));
  renderPanel('bots', data.feodo, sources.feodo, d => ({
    count: d.server_count,
    note: `The whole Feodo Tracker list, ${num(d.online_count)} online now. Too few to rank countries. The country is where the server is hosted, not who runs it.`,
    items: d.countries.map(c => [countryName(c.code), num(c.count)]),
  }));
}

function notify(text) {
  $('notice').textContent = text;
  $('notice').hidden = false;
}

const load = file => fetch(file, { cache: 'no-cache' }).then(r => (r.ok ? r.json() : Promise.reject(new Error(`${file}: HTTP ${r.status}`))));

const optional = file => load(file).catch(() => null);
Promise.all([load('daily_threat_data.json'), optional('history.json'), optional('world.json')])
  .then(render)
  .catch(error => {
    console.error(error);
    $('updated').textContent = 'Data unavailable';
    notify('The data could not be loaded or read. Nothing below is current. Try reloading the page.');
  })
  .finally(() => {
    document.querySelectorAll('[data-skeleton]').forEach(s => s.removeAttribute('data-skeleton'));
    document.querySelectorAll('main section').forEach(s => seen.observe(s));
  });
