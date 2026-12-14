'use strict';

const $ = id => document.getElementById(id);
const data = JSON.parse($('data').textContent);
const {events, alerts, issues, source, duplicates, ignored = 0, windows = {}} = data;
const metadata = new Map(Object.entries(windows));
const byId = new Map(events.map(e => [e.id, e]));
const names = new Map();
const key = e => JSON.stringify([e.host, e.actor]);
for (const e of events) {
  if (metadata.get(e.id) && e.action === 'account.created') names.set(key(e), e.target);
}
const account = e => names.get(key(e)) || e.actor;
const clock = t => t.slice(11,19);
const date = t => new Date(t).toLocaleDateString('en-GB', {
  day: 'numeric', month: 'short', year: 'numeric', timeZone: 'UTC'
});
const pageSize = 8;
let page = 0, logMode = false, scope = null;
const rank = {high: 0, medium: 1};
const queue = alerts.slice().sort((a,b) => rank[a.severity] - rank[b.severity]);

// Set textContent for all fields from the input, including filenames and user names.
function node(tag, text, style) {
  const el = document.createElement(tag);
  if (text !== undefined) el.textContent = text;
  if (style) el.className = style;
  return el;
}

function histogram() {
  if (!events.length) {
    $('period').textContent = 'No supported records in this file';
    return;
  }
  const first = events[0].time, last = events[events.length - 1].time;
  const sameDay = first.slice(0,10) === last.slice(0,10);
  $('period').textContent = date(first) + '  ·  ' + clock(first) + ' – ' +
    (sameDay ? '' : date(last) + '  ') + clock(last) + ' UTC';
  const start = Date.parse(first), span = Date.parse(last) - start;
  const step = Math.max(1, Math.ceil(span / 30000));
  const bins = Array(Math.max(1, Math.ceil(span / (1000 * step)))).fill(0);
  for (const e of events) {
    const i = Math.floor((Date.parse(e.time) - start) / (1000 * step));
    bins[Math.min(i, bins.length - 1)]++;
  }
  const peak = Math.max(...bins);
  bins.forEach((n, i) => {
    const bar = node('span');
    bar.style.height = 100 * n / peak + '%';
    bar.title = new Date(start + 1000 * i * step).toISOString().slice(0,19) + ' UTC · ' + n + ' events';
    $('bars').append(bar);
  });
  $('start').textContent = clock(first);
  $('end').textContent = clock(last);
  $('interval').textContent = step % 60 === 0 ? 'Per ' + step / 60 + ' min' : 'Per ' + step + ' sec';
}

function overview() {
  $('source').textContent = (source.sample ? 'Synthetic sample · ' : '') + source.name;
  $('hash').textContent = 'Source SHA-256   ' + source.sha256;
  $('events').textContent = events.length.toLocaleString();
  $('count').textContent = alerts.length;
  for (const severity of ['high', 'medium']) {
    $(severity).textContent = alerts.filter(a => a.severity === severity).length.toLocaleString();
  }
  if (issues.length || duplicates || ignored) {
    $('quality').hidden = false;
    $('quality-text').textContent = 'Input review  ·  ' + issues.length + ' rejected  ·  ' +
      duplicates + ' duplicates  ·  ' + ignored + ' outside scope';
    const label = data.windows ? 'Event ' : 'Line ';
    for (const issue of issues.slice(0, 50)) {
      $('issues').append(node('li', label + issue.line + ' — ' + issue.reason));
    }
    if (issues.length > 50) $('issues').append(node('li','See the JSON export for all rejected records.'));
    if (ignored) $('issues').append(node('li', 'Only supported Windows Security events and Administrators group changes are included.'));
    if (duplicates) $('issues').append(node('li', 'Only the first valid event per ID is retained.'));
  }
  histogram();
}

function badge(r) {
  return node('span', r.severity, 'badge ' + r.severity);
}

function detail(r) {
  const pane = $('detail');
  pane.replaceChildren();
  if (!r) {
    pane.append(node('p', 'Select a record to view the evidence.', 'empty'));
    return;
  }
  const context = metadata.get(r.id);
  const line = node('div', undefined, 'byline');
  if (r.severity) line.append(badge(r), node('span', r.rule + '  /  ' + r.id, 'mono'));
  else line.append(node('span', context ? 'Windows Event ' + context.event_id : r.id, 'mono'));
  pane.append(line, node('h2', r.title || r.action));
  if (r.summary) pane.append(node('p', r.summary.replace(r.actor, () => account(r))));
  else pane.append(node('p', r.actor + ' on ' + r.host));
  const evidence = r.evidence ? r.evidence.map(id => byId.get(id)) : [r];
  const list = node('ol', undefined, 'trail');
  pane.append(node('div', 'Evidence  ·  ' + date(r.time), 'eyebrow'), list);
  for (const e of evidence) {
    const item = node('li'), meta = metadata.get(e.id);
    const ref = meta ? 'Event ' + meta.event_id + '  ·  #' + meta.record_id : e.id;
    const day = date(e.time) === date(r.time) ? '' : date(e.time) + ' ';
    item.append(node('div', day + clock(e.time) + '  ·  ' + ref, 'mono muted'),
      node('b', e.action), node('div', e.target));
    if (meta) item.append(node('small', 'Operator · ' + (meta.operator || 'Unknown')));
    list.append(item);
  }
  const grant = evidence[evidence.length - 1];
  const review = data.access_review?.[grant.id];
  if (review) {
    const observation = node('div', undefined, 'followup');
    observation.append(node('b', review.status));
    if (review.end_id) {
      const end = byId.get(review.end_id);
      const minutes = (Date.parse(end.time) - Date.parse(grant.time)) / 60000;
      const elapsed = minutes < 1 ? 'Under 1 min' : Number(minutes.toFixed(1)) + ' min';
      observation.append(node('div', elapsed + ' after grant · ' + clock(end.time) +
        ' UTC · #' + metadata.get(end.id).record_id));
    } else {
      observation.append(node('div', 'Current access is unknown. Verify membership with the system owner.'));
    }
    pane.append(observation);
  }
  if (r.next_step) {
    const box = node('div', undefined, 'advice');
    box.append(node('b', 'Next check'), node('span', r.next_step));
    pane.append(box);
    const button = node('button', 'View related events  →', 'pivot');
    button.onclick = () => changeMode(true, r);
    pane.append(button);
  }
}

function cell(top, sub) {
  const el = node('span');
  el.append(node('b', top), node('small', sub));
  el.title = top + ' · ' + sub;
  return el;
}

function show() {
  const term = $('search').value.trim().toLowerCase();
  const priority = $('priority').value;
  const rows = (logMode ? events : queue).filter(r => {
    if (scope && key(scope) !== key(r)) return false;
    if (!logMode && priority && r.severity !== priority) return false;
    if (!term) return true;
    return [account(r), ...Object.values(r), ...Object.values(metadata.get(r.id) || {})]
      .join(' ').toLowerCase().includes(term);
  });
  const start = page * pageSize, visible = rows.slice(start,start + pageSize);
  $('range').textContent = rows.length ? (start + 1) + '–' + (start + visible.length) + ' of ' + rows.length : '0 results';
  $('prev').disabled = !page;
  $('next').disabled = start + pageSize >= rows.length;
  const list = $('records');
  list.replaceChildren();
  if (!visible.length) list.append(node('p', 'No matching records. Try a different filter or check the event log.', 'empty'));
  visible.forEach((r, i) => {
    const el = node('button', undefined, 'row');
    const meta = metadata.get(r.id);
    const id = meta ? '#' + meta.record_id : r.id;
    el.append(logMode ? cell(meta ? meta.event_id : id, meta ? id : 'Event') : badge(r),
      cell(r.title || r.action, r.rule || r.target), cell(account(r), r.host),
      node('span', clock(r.time), 'mono'));
    el.setAttribute('aria-pressed', String(i === 0));
    el.onclick = () => {
      for (const other of list.children) other.setAttribute('aria-pressed', String(other === el));
      detail(r);
      if (matchMedia('(max-width: 880px)').matches) $('detail').scrollIntoView({block: 'start'});
    };
    list.append(el);
  });
  detail(visible[0]);
}

function changeMode(log, related = null) {
  page = 0;
  logMode = log;
  scope = related;
  $('alert-tab').setAttribute('aria-pressed', String(!log));
  $('log-tab').setAttribute('aria-pressed', String(log));
  $('priority').hidden = log;
  $('search').value = '';
  $('search').placeholder = log ? 'Search events, accounts or targets' : 'Search by actor, host or rule';
  $('clear').hidden = !related;
  if (related) $('clear').textContent = account(related) + ' on ' + related.host + '  ×';
  const headings = log ? ['Event','Action / Target','Account','UTC'] : ['Priority','Alert / Rule','Account','UTC'];
  $('columns').replaceChildren(...headings.map(h => node('span', h)));
  show();
  if (related) $('log-tab').scrollIntoView({block: 'nearest'});
}

$('alert-tab').onclick = () => changeMode(false);
$('log-tab').onclick = () => changeMode(true);
$('clear').onclick = () => changeMode(true);
$('search').oninput = $('priority').onchange = () => { page = 0; show(); };
$('prev').onclick = () => { page--; show(); };
$('next').onclick = () => { page++; show(); };
$('download').onclick = () => {
  const file = new Blob([JSON.stringify(data, null, 2)], {type: 'application/json'});
  const link = node('a');
  link.href = URL.createObjectURL(file);
  link.download = 'signaldesk-report.json';
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 1000);
};
overview();
changeMode(!alerts.length && events.length > 0);
