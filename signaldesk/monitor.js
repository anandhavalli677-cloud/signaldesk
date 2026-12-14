// This script only runs in live.html. The browser reads a local file on reload.
const monitor = data.monitor;
const statusLine = node('aside');
statusLine.id = 'monitor';
statusLine.style.cssText = 'padding:12px 16px;background:#dff4ee;color:#184e46;margin-top:18px;' +
  'display:flex;flex-wrap:wrap;align-items:center;gap:8px 16px;border-radius:8px';
document.querySelector('main').prepend(statusLine);
document.querySelector('.local').textContent = 'Local monitor';
const state = node('strong');
const updated = new Date(monitor.checked);
const checked = node('span', 'Checked ' + updated.toISOString().slice(0,19).replace('T',' ') + ' UTC');
statusLine.append(state, checked, node('span', monitor.new_alerts.length + ' new alerts'));
if (source.pending_line) statusLine.append(node('span', 'Waiting for a complete line'));
const recordsRead = events.length + issues.length + duplicates + ignored;
if (data.windows && recordsRead >= 5000) statusLine.append(node('strong', 'Limited to the latest 5,000 records'));

const toggle = node('button');
toggle.style.cssText = 'padding:5px 10px;border-radius:5px;background:#144d47;color:white;margin-left:auto';
statusLine.append(toggle);
let timer;
function pause() {
  if (!timer) return;
  clearTimeout(timer);
  timer = null;
  state.textContent = 'Refresh paused';
  toggle.textContent = 'Resume';
}

const stale = () => Date.now() - updated.getTime() > Math.max(30000, monitor.interval * 3000);
function warn() {
  state.textContent = 'Stale snapshot · check the monitor';
  statusLine.style.background = '#fff1d6';
  toggle.textContent = 'Reload';
  timer = null;
}
toggle.onclick = () => timer ? pause() : location.reload();
if (monitor.state !== 'watching') {
  state.textContent = monitor.state === 'stopped' ? 'Monitor stopped' : 'Single snapshot';
  toggle.textContent = 'Reload';
} else if (stale()) {
  warn();
} else {
  state.textContent = 'Auto-refresh every ' + monitor.interval + 's';
  toggle.textContent = 'Pause';
  timer = setTimeout(() => stale() ? warn() : location.reload(), monitor.interval * 1000);
  // Hold the selected evidence steady while the analyst works.
  for (const type of ['pointerdown', 'keydown', 'input']) {
    document.querySelector('.work').addEventListener(type, pause);
  }
  $('quality').addEventListener('toggle', pause);
}
