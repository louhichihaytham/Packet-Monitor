const $ = id => document.getElementById(id);
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const css = n => getComputedStyle(document.documentElement).getPropertyValue(n).trim();

const fmtBytes = n => { const u = ['B','KB','MB','GB','TB']; let i = 0; while (n >= 1024 && i < 4) { n /= 1024; i++; } return (i ? n.toFixed(1) : n) + ' ' + u[i]; };
const fmtBits = n => { const u = ['bps','Kbps','Mbps','Gbps']; let i = 0; while (n >= 1000 && i < 3) { n /= 1000; i++; } return (i ? n.toFixed(1) : Math.round(n)) + ' ' + u[i]; };
const fmtTime = t => { const d = new Date(t * 1000); return d.toLocaleTimeString([], {hour12: false}) + '.' + String(d.getMilliseconds()).padStart(3, '0'); };
const hash = (s, seed = 0) => { let h = seed; for (const c of String(s)) h = (h * 31 + c.charCodeAt(0)) >>> 0; return h; };
const hueFor = name => document.documentElement.dataset.theme === 'hacker' ? 85 + hash(name) % 110 : hash(name) % 360;
const avatar = name => `<span class="av" style="--h:${hueFor(name)}">${esc(String(name).trim().charAt(0).toUpperCase() || '?')}</span>`;
const DIR = {in: ['↓', 'Incoming'], out: ['↑', 'Outgoing'], local: ['↔', 'Local (this machine)'], transit: ['·', 'Other devices'], '': ['', '']};
const TITLES = {dash: 'Dashboard', apps: 'Apps', net: 'Network', pkts: 'Packets', alerts: 'Alerts'};

let selApp = '', stats = null, packets = [], lastId = 0, follow = true, selectedPkt = null;
let appNames = [], view = 'dash', bpfInit = false;
const seenProto = new Set(), seenIface = new Set();

function toast(msg) { const t = $('toast'); t.textContent = msg; t.classList.add('show'); clearTimeout(toast.t); toast.t = setTimeout(() => t.classList.remove('show'), 2600); }

/* ---------------- canvas helpers ---------------- */
function prep(c) {
  const r = devicePixelRatio || 1, w = c.clientWidth, h = c.clientHeight;
  if (c.width !== Math.round(w * r) || c.height !== Math.round(h * r)) { c.width = Math.round(w * r); c.height = Math.round(h * r); }
  const x = c.getContext('2d'); x.setTransform(r, 0, 0, r, 0, 0); x.clearRect(0, 0, w, h);
  return [x, w, h];
}
const glow = () => parseFloat(css('--glowpx')) || 0;

function drawRing(c, frac, big, small) {
  const [x, w, h] = prep(c); if (!w) return;
  const cx = w / 2, cy = h / 2, R = Math.min(w, h) / 2 - 6;
  const acc = css('--accent'), edge = css('--edge'), track = css('--track'), text = css('--text'), mute = css('--mute');
  frac = Math.max(0.015, Math.min(1, frac));
  for (let i = 0; i < 60; i++) {
    const a = i / 60 * 2 * Math.PI - Math.PI / 2, long = i % 5 === 0, r1 = R - (long ? 9 : 5);
    x.strokeStyle = i / 60 <= frac ? acc : edge; x.lineWidth = long ? 2 : 1;
    x.beginPath(); x.moveTo(cx + Math.cos(a) * r1, cy + Math.sin(a) * r1); x.lineTo(cx + Math.cos(a) * R, cy + Math.sin(a) * R); x.stroke();
  }
  x.lineCap = 'round'; x.lineWidth = 8; x.strokeStyle = track;
  x.beginPath(); x.arc(cx, cy, R - 22, 0, 7); x.stroke();
  x.strokeStyle = acc; x.shadowColor = acc; x.shadowBlur = glow();
  x.beginPath(); x.arc(cx, cy, R - 22, -Math.PI / 2, -Math.PI / 2 + 2 * Math.PI * frac); x.stroke(); x.shadowBlur = 0;
  x.textAlign = 'center'; x.fillStyle = text; x.font = '700 ' + Math.round(R / (big.length > 6 ? 4.8 : 3.4)) + 'px system-ui';
  x.fillText(big, cx, cy + 4);
  x.fillStyle = mute; x.font = '10px system-ui'; x.fillText(small, cx, cy + 20);
}

function drawSpark(id, vals) {
  const [x, w, h] = prep($(id)); if (!w) return;
  const max = Math.max(1, ...vals), acc = css('--accent');
  const px = i => w * i / (vals.length - 1), py = v => h - 2 - (h - 4) * v / max;
  x.beginPath(); vals.forEach((v, i) => i ? x.lineTo(px(i), py(v)) : x.moveTo(px(i), py(v)));
  x.strokeStyle = acc; x.lineWidth = 1.5; x.stroke();
  x.lineTo(w, h); x.lineTo(0, h); x.closePath(); x.globalAlpha = .15; x.fillStyle = acc; x.fill(); x.globalAlpha = 1;
}

function drawChart(tl) {
  const [x, w, h] = prep($('chart')); if (!w) return;
  const L = 84, R = 12, T = 8, B = 22, acc = css('--accent'), cool = css('--cool'), edge = css('--edge'), mute = css('--mute');
  const down = tl.map(p => p[4] * 8), up = tl.map(p => p[3] * 8), max = Math.max(1000, ...down, ...up);
  x.font = '11px system-ui';
  for (let i = 0; i <= 4; i++) {
    const y = T + (h - T - B) * i / 4;
    x.strokeStyle = edge; x.lineWidth = 1; x.beginPath(); x.moveTo(L, y); x.lineTo(w - R, y); x.stroke();
    x.fillStyle = mute; x.textAlign = 'right'; x.fillText(fmtBits(max * (1 - i / 4)), L - 8, y + 4);
  }
  const px = i => L + (w - L - R) * i / (tl.length - 1), py = v => T + (h - T - B) * (1 - v / max);
  const path = vals => { x.beginPath(); vals.forEach((v, i) => i ? x.lineTo(px(i), py(v)) : x.moveTo(px(i), py(v))); };
  path(down); x.lineTo(px(down.length - 1), h - B); x.lineTo(px(0), h - B); x.closePath();
  const g = x.createLinearGradient(0, T, 0, h - B); g.addColorStop(0, acc + '66'); g.addColorStop(1, acc + '00');
  x.fillStyle = g; x.fill();
  x.strokeStyle = acc; x.lineWidth = 2; x.shadowColor = acc; x.shadowBlur = glow(); path(down); x.stroke(); x.shadowBlur = 0;
  x.strokeStyle = cool; x.setLineDash([6, 4]); path(up); x.stroke(); x.setLineDash([]);
  x.fillStyle = mute; x.textAlign = 'left'; x.fillText('90s ago', L, h - 6); x.textAlign = 'right'; x.fillText('now', w - R, h - 6);
}

function drawPulse(tl) {
  const [x, w, h] = prep($('pulse')); if (!w) return;
  const vals = tl.slice(-60).map(r => r[1]), max = Math.max(1, ...vals), acc = css('--accent'), dim = css('--accent-dim');
  const bw = w / vals.length, mid = h / 2;
  vals.forEach((v, i) => {
    const hh = Math.max(1.5, v / max * (mid - 3));
    x.fillStyle = i > vals.length - 8 ? acc : dim;
    x.fillRect(i * bw + 1, mid - hh, Math.max(1, bw - 2), hh * 2);
  });
}

/* animated radar: remote hosts appear as blips, placed by a hash of their address */
let lastRadar = 0;
const reduce = matchMedia('(prefers-reduced-motion: reduce)').matches;
function radarFrame(t) {
  requestAnimationFrame(radarFrame);
  if (view !== 'dash' || document.hidden || t - lastRadar < 42) return;
  lastRadar = t;
  const [x, w, h] = prep($('radar')); if (!w) return;
  const cx = w / 2, cy = h / 2, R = Math.min(w, h) / 2 - 14;
  const acc = css('--accent'), edge = css('--edge'), mute = css('--mute'), text = css('--text');
  const sweep = reduce ? 0.8 : (t / 4200) % 1 * 2 * Math.PI;
  x.lineWidth = 1; x.strokeStyle = edge;
  [.25, .5, .75, 1].forEach(f => { x.beginPath(); x.arc(cx, cy, R * f, 0, 7); x.stroke(); });
  x.beginPath(); x.moveTo(cx - R, cy); x.lineTo(cx + R, cy); x.moveTo(cx, cy - R); x.lineTo(cx, cy + R); x.stroke();
  for (let i = 0; i < 120; i++) {
    const a = i / 120 * 2 * Math.PI, len = i % 10 === 0 ? 9 : 4;
    x.beginPath(); x.moveTo(cx + Math.cos(a) * R, cy + Math.sin(a) * R); x.lineTo(cx + Math.cos(a) * (R + len * .6), cy + Math.sin(a) * (R + len * .6)); x.stroke();
  }
  for (let k = 0; k < 36; k++) {                       // fading sweep wedge
    x.globalAlpha = (1 - k / 36) * .26; x.fillStyle = acc;
    x.beginPath(); x.moveTo(cx, cy); x.arc(cx, cy, R, sweep - (k + 1) * .028, sweep - k * .028); x.closePath(); x.fill();
  }
  x.globalAlpha = 1; x.strokeStyle = acc; x.lineWidth = 1.5;
  x.beginPath(); x.moveTo(cx, cy); x.lineTo(cx + Math.cos(sweep) * R, cy + Math.sin(sweep) * R); x.stroke();

  const hosts = (stats && stats.remote) || [], maxB = Math.max(1, ...hosts.map(r => r[1]));
  x.font = '10px ui-monospace,Consolas,monospace';
  hosts.forEach(([ip, bytes], i) => {
    const ang = (hash(ip) % 3600) / 3600 * 2 * Math.PI, rad = R * (.28 + .62 * ((hash(ip, 7) % 100) / 100));
    const bx = cx + Math.cos(ang) * rad, by = cy + Math.sin(ang) * rad;
    let diff = (sweep - ang) % (2 * Math.PI); if (diff < 0) diff += 2 * Math.PI;
    const lit = diff < 1.6 ? 1 - diff / 1.6 : 0, size = 3 + 5 * Math.log(1 + bytes) / Math.log(1 + maxB);
    x.globalAlpha = .35 + .65 * lit; x.fillStyle = acc; x.shadowColor = acc; x.shadowBlur = glow() * (.4 + lit);
    x.beginPath(); x.arc(bx, by, size, 0, 7); x.fill(); x.shadowBlur = 0;
    if (i < 2 || lit > .75) { x.globalAlpha = .45 + .55 * lit; x.fillStyle = text; x.textAlign = bx > cx ? 'left' : 'right'; x.fillText(ip, bx + (bx > cx ? 10 : -10), by + 3); }
  });
  x.globalAlpha = 1;
  const g = x.createRadialGradient(cx, cy, 0, cx, cy, R * .22);
  g.addColorStop(0, acc); g.addColorStop(.35, acc + '88'); g.addColorStop(1, acc + '00');
  x.fillStyle = g; x.beginPath(); x.arc(cx, cy, R * .22, 0, 7); x.fill();
  x.fillStyle = css('--bg'); x.beginPath(); x.arc(cx, cy, R * .09, 0, 7); x.fill();
  x.strokeStyle = acc; x.lineWidth = 2; x.stroke();
  x.fillStyle = mute; x.textAlign = 'center'; x.font = '10px system-ui';
  x.fillText(stats ? stats.pps + ' pkt/s' : '', cx, cy + R * .2 + 12);
}
requestAnimationFrame(radarFrame);

/* ---------------- lists ---------------- */
const empty = '<div class="empty">Waiting for traffic…</div>';
function rows(el, items, name, value, share) {
  if (!items.length) { $(el).innerHTML = empty; return; }
  const max = Math.max(...items.map(share));
  $(el).innerHTML = items.map(i => `<div class="row"><span class="n mono" title="${esc(name(i))}">${esc(name(i))}</span><span class="v">${esc(value(i))}</span></div>
    <div class="meter"><i style="width:${Math.max(2, 100 * share(i) / max)}%"></i></div>`).join('');
}
function appsTable(apps) {
  if (!apps.length) { $('appRows').innerHTML = '<tr><td colspan="7" class="empty">Waiting for traffic…</td></tr>'; return; }
  const max = Math.max(1, ...apps.map(a => a.bytes));
  $('appRows').innerHTML = apps.map(a => `<tr tabindex="0" data-app="${esc(a.name)}" class="${a.name === selApp ? 'sel' : ''}">
    <td>${avatar(a.name)}<span class="apptxt" title="${esc(a.exe)}">${esc(a.name)}${a.pids > 1 ? `<small>${a.pids} processes</small>` : ''}</span></td>
    <td class="num">${a.pkts.toLocaleString()}</td><td class="num">${fmtBytes(a.down)}</td><td class="num">${fmtBytes(a.up)}</td>
    <td class="num"><b>${fmtBytes(a.bytes)}</b></td>
    <td class="share"><div class="meter" style="margin:0"><i style="width:${Math.max(2, 100 * a.bytes / max)}%"></i></div></td>
    <td class="mono">${esc(a.domain)}</td></tr>`).join('');
}
function appsTop(apps) {
  const top = apps.slice(0, 7);
  if (!top.length) { $('appsTop').innerHTML = empty; return; }
  const max = Math.max(1, top[0].bytes);
  $('appsTop').innerHTML = top.map(a => `<div class="clickrow" data-app="${esc(a.name)}"><div class="row">${avatar(a.name)}<span class="n">${esc(a.name)}</span><span class="v">${fmtBytes(a.bytes)}</span></div>
    <div class="meter"><i style="width:${Math.max(2, 100 * a.bytes / max)}%"></i></div></div>`).join('');
}
const alertHtml = a => `<div class="alert"><span class="sev ${esc(a.level)}">${esc(a.level)}</span><div><b>${esc(a.title)}</b><span>${esc(a.detail)} · ${fmtTime(a.ts)}</span></div></div>`;
const noAlerts = '<div class="empty">Nothing suspicious detected. Checks: port scans, SYN floods, ARP spoofing, DNS tunnelling.</div>';

function syncAppSelect(apps) {
  const names = apps.map(a => a.name);
  if (selApp && !names.includes(selApp)) names.push(selApp);
  if (JSON.stringify(names) === JSON.stringify(appNames)) return;
  appNames = names;
  $('appSel').innerHTML = '<option value="">All apps</option>' + names.map(n => `<option value="${esc(n)}">${esc(n)}</option>`).join('');
  $('appSel').value = selApp;
}

/* ---------------- main render ---------------- */
function renderStats(s) {
  stats = s;
  const sc = s.scope, tl = s.timeline;
  $('state').textContent = s.paused ? 'Paused' : 'Capturing';
  $('live').className = 'live' + (s.paused ? ' off' : '');
  $('pauseBtn').textContent = s.source ? 'Back to live' : s.paused ? 'Resume' : 'Pause';
  const msg = s.loading ? 'Loading capture file…'
    : s.source ? 'Viewing capture file ' + s.source + '. Press "Back to live" to return to live capture.'
    : !s.resolver.ok ? 'Traffic cannot be grouped by app right now: ' + (s.resolver.message || 'unknown reason') + '.' : '';
  const b = $('banner'); b.hidden = !msg; b.textContent = msg;
  if (!bpfInit) { $('bpf').value = s.bpf || ''; bpfInit = true; }
  $('scope').innerHTML = selApp
    ? `Showing traffic for <span class="chip">${esc(selApp)}<button id="clearApp" aria-label="Show all apps">×</button></span>`
    : 'Showing <b>all apps</b>';
  const ca = $('clearApp'); if (ca) ca.onclick = () => setApp('');
  $('navAlerts').textContent = s.alerts.length; $('navAlerts').dataset.n = s.alerts.length;

  const total = s.apps.reduce((n, a) => n + a.pkts, 0), unk = (s.apps.find(a => a.name === 'Unknown') || {pkts: 0}).pkts;
  const attr = total ? 1 - unk / total : 1, recentHigh = s.alerts.some(a => a.level === 'high' && Date.now() / 1000 - a.ts < 300);
  $('statusWord').textContent = s.paused ? 'PAUSED' : !s.resolver.ok ? 'LIMITED' : recentHigh ? 'ALERT' : 'OPTIMAL';
  $('statusSub').textContent = s.paused ? 'Capture is paused' : !s.resolver.ok ? 'App detection limited' : recentHigh ? 'Check the alerts page' : 'All systems operational';

  if (view === 'dash') {
    const bps = tl.map(r => (r[3] + r[4]) * 8), peak = Math.max(1, ...bps), cur = s.up_bps + s.down_bps;
    drawRing($('ringAttr'), attr, Math.round(attr * 100) + '%', 'DETECTED');
    drawRing($('ringOv'), cur / peak, fmtBits(cur), 'THROUGHPUT');
    $('m_down').textContent = fmtBits(s.down_bps); $('m_up').textContent = fmtBits(s.up_bps); $('m_pps').textContent = s.pps.toLocaleString();
    drawSpark('sp_down', tl.map(r => r[4])); drawSpark('sp_up', tl.map(r => r[3])); drawSpark('sp_pps', tl.map(r => r[1]));
    $('r_ifaces').textContent = s.captured.length; $('r_hosts').textContent = s.hosts.toLocaleString();
    $('r_pkts').textContent = sc.pkts.toLocaleString(); $('r_bytes').textContent = fmtBytes(sc.bytes);
    $('coreSub').textContent = s.paused ? 'paused' : 'scanning';
    appsTop(s.apps);
    const ifs = Object.entries(s.ifaces).sort((a, b) => b[1] - a[1]);
    const names = s.captured.map(n => [n, s.ifaces[n] || 0]).sort((a, b) => b[1] - a[1]);
    rows('ifacesMini', names.length ? names : ifs, i => i[0], i => fmtBytes(i[1]), i => i[1] || 0.001);
    drawPulse(tl); drawChart(tl); renderFeed();
    $('alertsMini').innerHTML = s.alerts.length ? s.alerts.slice(0, 4).map(alertHtml).join('') : noAlerts;
    const pr = Object.entries(s.protocols).sort((a, b) => b[1] - a[1]), tot = pr.reduce((n, p) => n + p[1], 0);
    $('protocols').innerHTML = pr.length ? pr.map(([k, v]) => `<div><div class="row"><span class="n">${esc(k)}</span><span class="v">${(100 * v / tot).toFixed(1)}%</span></div>
      <div class="meter"><i style="width:${Math.max(2, 100 * v / pr[0][1])}%"></i></div></div>`).join('') : empty;
  }
  if (view === 'apps') appsTable(s.apps);
  if (view === 'net') {
    const names = s.captured.map(n => [n, s.ifaces[n] || 0]).sort((a, b) => b[1] - a[1]);
    rows('ifaces', names, i => i[0], i => fmtBytes(i[1]), i => i[1] || 0.001);
    rows('remote', s.remote, i => i[0], i => fmtBytes(i[1]), i => i[1]);
    rows('ports', s.ports, p => p[0] + '/' + p[1] + (p[2] ? '  ' + p[2] : ''), p => p[3].toLocaleString() + ' pkts', p => p[3]);
    rows('convs', s.convs, c => c[0] + '  ↔  ' + c[1], c => c[2].toLocaleString() + ' pkts · ' + fmtBytes(c[3]), c => c[3]);
    rows('domains', s.domains, d => d[0], d => d[1] + '×', d => d[1]);
  }
  if (view === 'alerts') $('alertsFull').innerHTML = s.alerts.length ? s.alerts.map(alertHtml).join('') : noAlerts;
  syncAppSelect(s.apps);
  updateStatus();
}


/* ---------------- packets: Wireshark-style list, details tree and bytes ---------------- */
const MAX_ROWS = 1500, KEEP = 3000;
let dfilter = '', marks = new Set(), timeMode = 'rel', frozenId = 0, cur = null, streamData = null;
const enc = encodeURIComponent;
const lc = s => String(s || '').toLowerCase();

function rowClass(p) {
  if ((p.flags || '').includes('R')) return 'c-bad';
  if (p.flags === 'S') return 'c-syn';
  const k = lc(p.proto).replace('icmpv6', 'icmp');
  return ['tcp', 'udp', 'dns', 'http', 'tls', 'arp', 'icmp'].includes(k) ? 'c-' + k : '';
}
function timeText(p) {
  if (timeMode === 'abs') return fmtTime(p.ts);
  const t0 = stats && stats.t0 != null ? stats.t0 : p.ts;
  return (p.ts - t0).toFixed(6);
}
const rowHtml = p => `<tr data-id="${p.id}" class="${rowClass(p)}${p.id === selectedPkt ? ' sel' : ''}${marks.has(p.id) ? ' marked' : ''}">
  <td class="num mono">${p.id}</td><td class="mono">${timeText(p)}</td>
  <td class="mono">${esc(p.src || p.src_mac)}</td><td class="mono">${esc(p.dst || p.dst_mac)}</td>
  <td>${esc(p.proto)}</td><td class="num mono">${p.size}</td>
  <td>${esc((DIR[p.dir] || DIR[''])[0])} ${avatar(p.app)}<span class="apptxt">${esc(p.app)}</span></td>
  <td class="info mono" title="${esc(p.info)}">${esc(p.info)}</td></tr>`;

function updateStatus() {
  const total = stats ? stats.total_pkts : 0, shown = packets.length;
  $('wsstatus').innerHTML = `<span>Packets: ${total.toLocaleString()}</span><span>Displayed: ${shown.toLocaleString()}${shown >= KEEP ? '+' : ''}${total ? ` (${(100 * shown / total).toFixed(1)}%)` : ''}</span>`
    + `<span>Marked: ${marks.size}</span>` + (dfilter ? `<span>Filter: ${esc(dfilter)}</span>` : '')
    + (selApp ? `<span>App: ${esc(selApp)}</span>` : '');
  $('thTime').textContent = timeMode === 'rel' ? 'Time (s)' : 'Time of day';
}
function updateFollowBtn() {
  const b = $('follow');
  if (follow) { b.textContent = 'Auto-scroll: on'; b.classList.remove('paused'); }
  else {
    const n = packets.filter(p => p.id > frozenId).length;
    b.textContent = 'Scroll paused · jump to latest' + (n ? ` (${n} new)` : ''); b.classList.add('paused');
  }
  b.setAttribute('aria-pressed', follow);
}
function render(force) {                       // full rebuild of the packet list
  if (view !== 'pkts') return;
  if (!follow && !force) { updateFollowBtn(); return; }
  const w = $('tw'), keep = w.scrollTop;
  $('rows').innerHTML = packets.slice(-MAX_ROWS).map(rowHtml).join('');
  frozenId = packets.length ? packets[packets.length - 1].id : 0;
  w.scrollTop = follow ? w.scrollHeight : keep;
  updateFollowBtn(); updateStatus();
}
function appendRows(arr) {                     // cheap path while following live traffic
  if (view !== 'pkts' || !follow) { updateFollowBtn(); updateStatus(); return; }
  const tb = $('rows'), w = $('tw');
  tb.insertAdjacentHTML('beforeend', arr.map(rowHtml).join(''));
  while (tb.rows.length > MAX_ROWS) tb.deleteRow(0);
  w.scrollTop = w.scrollHeight; frozenId = lastId;
  updateFollowBtn(); updateStatus();
}
function renderFeed() {
  const list = packets.slice(-9).reverse();
  $('feed').innerHTML = list.length ? list.map(p => {
    const inc = p.dir === 'in', ip = inc ? p.src : p.dst, port = inc ? p.sport : p.dport;
    return `<div><span class="t">[${new Date(p.ts * 1000).toLocaleTimeString([], {hour12: false})}]</span> <span class="a">${esc(p.app)}</span> ${esc((DIR[p.dir] || DIR[''])[0])} <span class="d">${esc(ip)}${port != null ? ':' + port : ''}</span> ${esc(p.proto)} ${p.size}B</div>`;
  }).join('') : '<div class="empty">Waiting for traffic…</div>';
}
const listKey = () => selApp + '\u0000' + dfilter;
async function pollPackets() {
  const key = listKey();
  try {
    const r = await fetch('/api/packets?since=' + lastId + '&limit=' + (lastId ? 800 : KEEP) + '&app=' + enc(selApp) + '&filter=' + enc(dfilter));
    if (key !== listKey() || !r.ok) return;
    const arr = await r.json();
    if (arr.length) {
      arr.forEach(p => { lastId = Math.max(lastId, p.id); packets.push(p); });
      if (packets.length > KEEP) packets = packets.slice(-KEEP);
      appendRows(arr); renderFeed();
    }
  } catch (e) {}
}
async function pollStats() {
  try { renderStats(await (await fetch('/api/stats?app=' + enc(selApp))).json()); }
  catch (e) { $('state').textContent = 'Disconnected'; }
}
function resetList() { follow = true; packets = []; lastId = 0; selectedPkt = null; clearDetail(); render(true); pollPackets(); }

/* ---- display filter bar ---- */
let checkTimer;
async function checkFilter() {
  const t = $('dfilter').value.trim(), box = $('fbarWrap');
  if (!t) { box.className = 'fbar'; $('fmsg').textContent = ''; return true; }
  try {
    const r = await (await fetch('/api/filter/check?filter=' + enc(t))).json();
    box.className = 'fbar ' + (r.ok ? 'ok' : 'bad'); $('fmsg').textContent = r.ok ? '' : r.error;
    return r.ok;
  } catch (e) { return true; }
}
function history() { try { return JSON.parse(localStorage.getItem('pm-fhist') || '[]'); } catch (e) { return []; } }
function pushHistory(t) {
  if (!t) return;
  const h = [t, ...history().filter(x => x !== t)].slice(0, 25);
  try { localStorage.setItem('pm-fhist', JSON.stringify(h)); } catch (e) {}
  showHistory();
}
function showHistory() { $('dfhist').innerHTML = history().map(x => `<option value="${esc(x)}">`).join(''); }
async function applyFilter(text) {
  if (typeof text === 'string') $('dfilter').value = text;
  const t = $('dfilter').value.trim();
  if (!(await checkFilter())) return;
  dfilter = t; pushHistory(t); resetList(); updateStatus();
}
$('dfilter').addEventListener('input', () => { clearTimeout(checkTimer); checkTimer = setTimeout(checkFilter, 250); });
$('dfilter').addEventListener('keydown', e => { if (e.key === 'Enter') applyFilter(); });
$('dfApply').onclick = () => applyFilter(); $('dfClear').onclick = () => applyFilter('');
$('dfPreset').onchange = e => { if (e.target.value) applyFilter(e.target.value); e.target.selectedIndex = 0; };
showHistory();

/* ---- capture filter, files, view options ---- */
$('bpfApply').onclick = async () => {
  const f = $('bpf').value.trim();
  const r = await fetch('/api/capture', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({filter: f})});
  const j = await r.json();
  toast(r.ok ? (f ? 'Capture restarted with filter: ' + f : 'Capture restarted without a filter') : j.error);
};
$('bpf').addEventListener('keydown', e => { if (e.key === 'Enter') $('bpfApply').click(); });
async function afterOpen(r) {
  if (!r.ok) { toast((await r.json()).error || 'Could not open the file'); return; }
  toast('Loading capture file…'); selApp = ''; $('appSel').value = ''; resetList(); setTimeout(pollPackets, 500);
}
$('openBtn').onclick = () => $('fileIn').click();
$('fileIn').onchange = async e => {
  const f = e.target.files[0]; if (!f) return;
  toast('Reading ' + f.name + '…');
  afterOpen(await fetch('/api/open_pcap', {method: 'POST', headers: {'Content-Type': 'application/octet-stream'}, body: f})); e.target.value = '';
};
async function saveAs(kind) {                                   // the app writes the file to your Downloads folder
  const r = await fetch('/api/save/' + kind + '?app=' + enc(selApp) + '&filter=' + enc(dfilter), {method: 'POST'}), j = await r.json();
  toast(r.ok ? 'Saved ' + j.packets + ' packets to ' + j.path : j.error);
}
$('saveBtn').onclick = () => saveAs('pcap');
$('exportBtn').onclick = () => saveAs('csv');
$('colorBtn').onclick = () => { const on = !$('tw').classList.toggle('nocolor'); $('colorBtn').textContent = 'Colors: ' + (on ? 'on' : 'off'); $('colorBtn').setAttribute('aria-pressed', on); };
$('timeBtn').onclick = () => { timeMode = timeMode === 'rel' ? 'abs' : 'rel'; $('timeBtn').textContent = 'Time: ' + (timeMode === 'rel' ? 'since start' : 'time of day'); render(true); };

/* ---- selecting a packet: details tree + bytes ---- */
function clearDetail() {
  cur = null; $('hexv').innerHTML = '';
  $('tree').innerHTML = '<div class="empty">Select a packet to see its protocol tree. Double-click a field to use it as a filter.</div>';
}
function renderTree(p) {
  $('tree').innerHTML = p.tree.map(n => `<div class="tn"><div class="th" data-range="${n.range || ''}"><span class="tw">${n.expanded ? '▾' : '▸'}</span>${esc(n.title)}</div>
    <div class="tc"${n.expanded ? '' : ' hidden'}>${n.children.map(c => `<div class="tf" data-range="${(c.range || n.range || []).join(',')}"${c.filter ? ` data-filter="${esc(c.filter)}" title="Double-click: apply as filter"` : ''}>${esc(c.text)}</div>`).join('')}</div></div>`).join('');
}
function renderHex(hex, rng) {
  const n = hex.length / 2, out = [];
  for (let o = 0; o < n; o += 16) {
    let h = '', a = '';
    for (let i = 0; i < 16; i++) {
      const k = o + i;
      if (k < n) {
        const xx = hex.substr(k * 2, 2), b = parseInt(xx, 16), cls = rng && k >= rng[0] && k < rng[1] ? ' class="hl"' : '';
        h += `<b${cls}>${xx}</b>` + (i === 7 ? '  ' : ' ');
        a += `<i${cls}>${b >= 32 && b < 127 ? esc(String.fromCharCode(b)) : '.'}</i>`;
      } else h += '   ' + (i === 7 ? ' ' : '');
    }
    out.push(`<span class="off">${o.toString(16).padStart(4, '0')}</span>  ${h} ${a}`);
  }
  $('hexv').innerHTML = out.join('\n');
}
async function selectPacket(id) {
  selectedPkt = id;
  document.querySelectorAll('#rows tr.sel').forEach(t => t.classList.remove('sel'));
  const tr = $('rows').querySelector(`tr[data-id="${id}"]`); if (tr) tr.classList.add('sel');
  const r = await fetch('/api/packet/' + id);
  if (!r.ok) { toast('That packet has left the buffer'); clearDetail(); return; }
  cur = await r.json(); renderTree(cur); renderHex(cur.bytes, null);
}
function highlight(el) {
  document.querySelectorAll('#tree .on').forEach(x => x.classList.remove('on')); el.classList.add('on');
  const r = (el.dataset.range || '').split(',').map(Number);
  renderHex(cur.bytes, r.length === 2 && !r.some(isNaN) ? r : null);
}
$('tree').addEventListener('click', e => {
  if (!cur) return;
  const th = e.target.closest('.th'), tf = e.target.closest('.tf');
  if (th) { const tc = th.nextElementSibling; tc.hidden = !tc.hidden; th.querySelector('.tw').textContent = tc.hidden ? '▸' : '▾'; highlight(th); }
  else if (tf) highlight(tf);
});
$('tree').addEventListener('dblclick', e => { const tf = e.target.closest('.tf[data-filter]'); if (tf) applyFilter(tf.dataset.filter); });
$('rows').addEventListener('click', e => { const tr = e.target.closest('tr'); if (tr) selectPacket(+tr.dataset.id); });
$('tw').addEventListener('keydown', e => {
  if (e.key === 'm' && selectedPkt) { toggleMark(selectedPkt); return; }
  if (e.key !== 'ArrowDown' && e.key !== 'ArrowUp') return;
  e.preventDefault();
  const tr = $('rows').querySelector('tr.sel'), next = tr ? (e.key === 'ArrowDown' ? tr.nextElementSibling : tr.previousElementSibling) : $('rows').lastElementChild;
  if (next) { selectPacket(+next.dataset.id); next.scrollIntoView({block: 'nearest'}); }
});
function toggleMark(id) {
  marks.has(id) ? marks.delete(id) : marks.add(id);
  const tr = $('rows').querySelector(`tr[data-id="${id}"]`); if (tr) tr.classList.toggle('marked', marks.has(id));
  updateStatus();
}

/* ---- right-click menu ---- */
function hideCtx() { $('ctx').hidden = true; }
$('rows').addEventListener('contextmenu', e => {
  const tr = e.target.closest('tr'); if (!tr) return;
  e.preventDefault();
  const p = packets.find(x => x.id === +tr.dataset.id); if (!p) return;
  selectPacket(p.id);
  const v6 = (p.src || '').includes(':'), ip = v6 ? 'ipv6' : p.proto === 'ARP' ? 'arp' : 'ip';
  const items = [];
  if (p.src) {
    const sf = ip === 'arp' ? 'arp.src.proto_ipv4' : ip + '.src', df = ip === 'arp' ? 'arp.dst.proto_ipv4' : ip + '.dst';
    items.push([`Apply as filter: source ${p.src}`, `${sf} == ${p.src}`], [`Apply as filter: destination ${p.dst}`, `${df} == ${p.dst}`]);
    if (ip !== 'arp') items.push([`Conversation ${p.src} ↔ ${p.dst}`, `${ip}.addr == ${p.src} && ${ip}.addr == ${p.dst}`]);
  }
  if (p.l4) items.push([`Apply as filter: ${p.l4} port ${p.dport}`, `${p.l4}.port == ${p.dport}`]);
  items.push([`Apply as filter: protocol ${p.proto}`, lc(p.proto).replace('icmpv6', 'icmpv6')]);
  items.push([`Only app ${p.app}`, `app == "${p.app}"`], [`Hide app ${p.app}`, `!(app == "${p.app}")`], null);
  if (p.l4) items.push(['Follow stream', () => followStream(p.id)]);
  items.push([marks.has(p.id) ? 'Unmark packet' : 'Mark packet', () => toggleMark(p.id)],
    ['Copy summary', () => navigator.clipboard && navigator.clipboard.writeText(`${p.id}\t${timeText(p)}\t${p.src}\t${p.dst}\t${p.proto}\t${p.size}\t${p.app}\t${p.info}`)]);
  const m = $('ctx');
  m.innerHTML = items.map((it, i) => it ? `<div data-i="${i}">${esc(it[0])}</div>` : '<hr>').join('');
  m.onclick = ev => { const d = ev.target.closest('[data-i]'); if (!d) return; const act = items[+d.dataset.i][1]; hideCtx(); typeof act === 'function' ? act() : applyFilter(act); };
  m.hidden = false;
  m.style.left = Math.min(e.clientX, innerWidth - 300) + 'px'; m.style.top = Math.min(e.clientY, innerHeight - m.offsetHeight - 10) + 'px';
});
document.addEventListener('click', hideCtx);

/* ---- follow stream ---- */
function hexText(hex) {
  const out = [];
  for (let o = 0; o < hex.length / 2; o += 16) {
    const row = hex.substr(o * 2, 32); let h = '', a = '';
    for (let i = 0; i < row.length; i += 2) { const b = parseInt(row.substr(i, 2), 16); h += row.substr(i, 2) + ' '; a += b >= 32 && b < 127 ? String.fromCharCode(b) : '.'; }
    out.push(o.toString(16).padStart(8, '0') + '  ' + h.padEnd(48) + ' ' + a);
  }
  return out.join('\n');
}
function renderStream() {
  const hex = document.querySelector('input[name=smmode]:checked').value === 'hex';
  $('smBody').innerHTML = streamData.chunks.length
    ? streamData.chunks.map(c => `<span class="${c.d ? 'srv' : 'cli'}">${esc(hex ? hexText(c.hex) : c.text)}${hex ? '\n' : ''}</span>`).join('')
    : 'No payload in this stream. It may contain only handshake/ACK packets, or its data packets already left the buffer.';
}
async function followStream(id) {
  const r = await fetch('/api/stream/' + id), j = await r.json();
  if (!r.ok) { toast(j.error); return; }
  streamData = j;
  $('smTitle').textContent = `Follow ${j.proto} stream`;
  $('smMeta').textContent = `${j.client} → ${j.server} · ${j.packets} packets · client ${fmtBytes(j.client_bytes)} · server ${fmtBytes(j.server_bytes)}${j.truncated ? ' · output truncated' : ''}`;
  renderStream(); $('streamModal').hidden = false;
}
document.querySelectorAll('input[name=smmode]').forEach(r => r.addEventListener('change', renderStream));
$('smClose').onclick = () => { $('streamModal').hidden = true; };
$('smFilter').onclick = () => { $('streamModal').hidden = true; applyFilter(streamData.filter); };

/* ---- keyboard ---- */
document.addEventListener('keydown', e => {
  if (e.key === 'Escape') { hideCtx(); $('streamModal').hidden = true; }
  const typing = /INPUT|SELECT|TEXTAREA/.test((e.target.tagName || ''));
  if (view === 'pkts' && !typing && (e.key === '/' || (e.ctrlKey && e.key.toLowerCase() === 'f'))) { e.preventDefault(); $('dfilter').focus(); }
});
$('tw').addEventListener('scroll', () => {                 // scrolling up pauses, reaching the bottom resumes
  const w = $('tw'), atBottom = w.scrollHeight - w.scrollTop - w.clientHeight < 40;
  if (atBottom !== follow) { follow = atBottom; if (follow) render(true); else updateFollowBtn(); }
});
$('follow').onclick = () => { follow = !follow; if (follow) render(true); else updateFollowBtn(); };


/* ---------------- navigation, filters, theme ---------------- */
function setView(v) {
  view = v; document.body.dataset.view = v; $('viewTitle').textContent = TITLES[v].toLowerCase();
  document.querySelectorAll('#nav button').forEach(b => b.classList.toggle('on', b.dataset.view === v));
  if (stats) renderStats(stats); render(true);
}
$('nav').addEventListener('click', e => { const b = e.target.closest('button[data-view]'); if (b) setView(b.dataset.view); });

function setApp(name) { selApp = name; $('appSel').value = name; resetList(); pollStats(); }
$('appSel').onchange = e => setApp(e.target.value);
const pick = e => { const t = e.target.closest('[data-app]'); if (t) setApp(t.dataset.app === selApp ? '' : t.dataset.app); };
$('appRows').addEventListener('click', pick); $('appsTop').addEventListener('click', pick);
$('appRows').addEventListener('keydown', e => { if (e.key === 'Enter') pick(e); });

const THEMES = ['hacker', 'jarvis', 'light'], THEME_NAMES = {hacker: 'Hacker', jarvis: 'JARVIS', light: 'Light'};
function applyTheme(t) {
  document.documentElement.dataset.theme = t;
  try { localStorage.setItem('pm-theme', t); } catch (e) {}
  $('themeBtn').textContent = 'Theme: ' + THEME_NAMES[t];
  if (stats) renderStats(stats);
  render(true); renderFeed();
}
$('themeBtn').onclick = () => applyTheme(THEMES[(THEMES.indexOf(document.documentElement.dataset.theme) + 1) % THEMES.length]);
$('themeBtn').textContent = 'Theme: ' + THEME_NAMES[document.documentElement.dataset.theme];

$('pauseBtn').onclick = async () => {
  const r = await (await fetch('/api/pause', {method: 'POST'})).json();
  if (stats && stats.source) resetList();
  pollStats();
};
$('clearBtn').onclick = async () => { await fetch('/api/clear', {method: 'POST'}); resetList(); pollStats(); };
addEventListener('resize', () => stats && renderStats(stats));

function tick() { const d = new Date(); $('clock').textContent = d.toLocaleTimeString([], {hour12: false}); $('date').textContent = d.toLocaleDateString([], {weekday: 'short', day: 'numeric', month: 'short', year: 'numeric'}); }
tick(); setInterval(tick, 1000);
setInterval(pollStats, 1000); setInterval(pollPackets, 1000); pollStats(); pollPackets();
