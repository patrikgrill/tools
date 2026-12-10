import '../shared/site';
import './style.css';
import * as S from './subnet.js';

const ROW_LIMIT = 256;     // rows in the split table
const CSV_LIMIT = 65536;   // rows in the CSV export

const $ = (sel) => document.querySelector(sel);

function h(tag, attrs = {}, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k === 'class') el.className = v;
    else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else el.setAttribute(k, v === true ? '' : v);
  }
  for (const kid of kids.flat()) {
    if (kid == null || kid === false) continue;
    el.append(kid instanceof Node ? kid : String(kid));
  }
  return el;
}

function debounce(fn, ms = 120) {
  let t;
  return (...a) => { clearTimeout(t); t = setTimeout(() => fn(...a), ms); };
}

// ---------- Copy to clipboard ----------

let toastTimer;
function toast(text) {
  const t = $('#toast');
  t.textContent = text;
  t.classList.add('show');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => t.classList.remove('show'), 1500);
}

async function copy(text) {
  try {
    await navigator.clipboard.writeText(text);
  } catch {
    const ta = h('textarea', { class: 'offscreen' });
    ta.value = text;
    document.body.append(ta);
    ta.select();
    document.execCommand('copy');
    ta.remove();
  }
  toast(`Copied: ${text}`);
}

const val = (display, copyText = display) =>
  h('button', { type: 'button', class: 'val', title: 'Click to copy', onclick: () => copy(copyText) }, display);

const fmtCount = (n, exp) => (n <= 1_000_000n ? S.fmtBig(n) : `2^${exp}`);
const plural = (n, one, many = `${one}s`) => `${S.fmtBig(n)} ${n === 1n ? one : many}`;

// ---------- Tabs ----------

function selectTab(name, updateHash = true) {
  for (const t of ['calc', 'vlsm']) {
    const on = t === name;
    $(`#tab-${t}`).setAttribute('aria-selected', String(on));
    $(`#panel-${t}`).hidden = !on;
  }
  if (updateHash) {
    if (name === 'vlsm') history.replaceState(null, '', '#vlsm');
    else syncHash();
  }
  if (name === 'vlsm') runVlsm();
}

// ---------- Subnet mask drop-down ----------

let maskVersion = null;

function buildMaskOptions(version) {
  if (maskVersion === version) return;
  maskVersion = version;
  const bits = S.bitsOf(version);
  const opts = [];
  for (let p = 0; p <= bits; p++) {
    const label = version === 4
      ? `${S.fmt4(S.maskOf(p, 32))}  /${p}  (${plural(S.usableHosts(4, p), 'host')})`
      : `/${p}  (${fmtCount(1n << BigInt(128 - p), 128 - p)} addresses)`;
    opts.push(h('option', { value: p }, label));
  }
  $('#mask').replaceChildren(...opts);
}

function onMaskChange() {
  const q = $('#q');
  const p = Number($('#mask').value);
  const { addrText, maskText } = S.splitInput(q.value);
  if (!addrText) {
    const msg = $('#msg');
    msg.textContent = 'Enter an IP address first.';
    msg.className = 'msg err';
    return;
  }
  // Keep the notation the user typed: dotted mask stays dotted, otherwise /prefix
  const dotted = maskVersion === 4 && maskText && maskText.includes('.');
  q.value = dotted ? `${addrText} ${S.fmt4(S.maskOf(p, 32))}` : `${addrText}/${p}`;
  runCalc();
}

// ---------- Subnet calculator ----------

let current = null;

function syncHash() {
  const q = $('#q').value.trim();
  history.replaceState(null, '', q ? `#q=${encodeURIComponent(q)}` : location.pathname + location.search);
}

function runCalc(updateHash = true) {
  const q = $('#q').value;
  const msg = $('#msg');
  if (updateHash) syncHash();
  if (!q.trim()) {
    $('#result').hidden = true;
    msg.textContent = '';
    msg.className = 'msg';
    return;
  }
  let parsed;
  try {
    parsed = S.parseInput(q);
  } catch (e) {
    msg.textContent = e.message;
    msg.className = 'msg err';
    $('#result').hidden = true;
    return;
  }
  msg.textContent = parsed.note;
  msg.className = parsed.note ? 'msg note' : 'msg';
  buildMaskOptions(parsed.version);
  $('#mask').value = String(parsed.prefix);
  current = S.calculate(parsed.version, parsed.addr, parsed.prefix);
  renderInfo(current);
  renderBinary(current);
  setupSplit(current);
  $('#result').hidden = false;
}

function renderInfo(r) {
  const v = r.version;
  const f = (n) => S.fmt(v, n);
  const aside = (t) => h('span', { class: 'aside' }, t);
  const rows = [];
  rows.push(['Address', val(f(r.addr))]);
  if (v === 6) rows.push(['Expanded', val(S.fmt6full(r.addr))]);
  rows.push(['Network', val(`${f(r.network)}/${r.prefix}`)]);
  if (v === 4) {
    rows.push(['Subnet mask', val(S.fmt4(r.mask)), aside(`/${r.prefix}`)]);
    rows.push(['Wildcard mask', val(S.fmt4(r.hostmask))]);
    rows.push(['Broadcast', r.prefix >= 31 ? aside('– (none)') : val(f(r.last))]);
    rows.push(['First usable', val(f(r.firstHost))]);
    rows.push(['Last usable', val(f(r.lastHost))]);
    rows.push(['Total addresses', S.fmtBig(r.size)]);
    rows.push(['Usable hosts', S.fmtBig(r.usable), r.prefix === 31 ? aside('point-to-point (RFC 3021)') : null]);
    rows.push(['Network class', r.cls]);
  } else {
    rows.push(['Prefix length', `/${r.prefix}`]);
    rows.push(['First address', val(f(r.network))]);
    rows.push(['Last address', val(f(r.last))]);
    rows.push(['Total addresses', S.fmtBig(r.size), aside(`2^${128 - r.prefix}`)]);
    if (r.prefix <= 64) rows.push(['Number of /64s', S.fmtBig(1n << BigInt(64 - r.prefix))]);
  }
  rows.push(['Address type', h('span', { class: `badge ${r.type.kind}` }, r.type.label)]);
  if (v === 4) rows.push(['Hexadecimal', val(S.hex(r.addr, 32))]);
  rows.push(['PTR (reverse DNS)', val(S.ptr(v, r.addr))]);

  $('#info').replaceChildren(...rows.flatMap(([k, ...vs]) => [h('dt', {}, k), h('dd', {}, ...vs)]));
}

function bitView(n, r) {
  const g = r.version === 4 ? 8 : 16;
  const sep = r.version === 4 ? '.' : ':';
  const s = n.toString(2).padStart(r.bits, '0');
  const out = h('code', { class: 'bits' });
  for (let i = 0; i < r.bits; i += g) {
    const chunk = s.slice(i, i + g);
    const cut = Math.max(0, Math.min(g, r.prefix - i));
    const grp = h('span', { class: 'grp' });
    if (cut) grp.append(h('span', { class: 'net' }, chunk.slice(0, cut)));
    if (cut < g) grp.append(h('span', { class: 'host' }, chunk.slice(cut)));
    if (i + g < r.bits) grp.append(h('span', { class: 'sep' }, sep));
    out.append(grp);
  }
  return out;
}

function renderBinary(r) {
  const f = (n) => S.fmt(r.version, n);
  const rows = [['Address', r.addr], ['Mask', r.mask], ['Network', r.network]];
  if (r.version === 4) rows.push(['Broadcast', r.last]);
  $('#binary').replaceChildren(...rows.map(([label, n]) =>
    h('div', { class: 'binrow' },
      h('div', { class: 'binlbl' }, label, h('span', { class: 'aside' }, f(n))),
      bitView(n, r))));
}

function setupSplit(r) {
  const sel = $('#newprefix');
  sel.replaceChildren();
  if (r.prefix >= r.bits) { $('#split').hidden = true; return; }
  $('#split').hidden = false;
  const def = r.version === 4 ? r.prefix + 1 : (r.prefix < 64 ? 64 : r.prefix + 1);
  for (let p = r.prefix + 1; p <= r.bits; p++) {
    const exp = p - r.prefix;
    let label = `/${p} – ${fmtCount(1n << BigInt(exp), exp)} subnets`;
    if (r.version === 4) label += ` × ${plural(S.usableHosts(4, p), 'host')}`;
    sel.append(h('option', { value: p, selected: p === def }, label));
  }
  renderSplit();
}

function* subnets(r, p, limit) {
  const count = 1n << BigInt(p - r.prefix);
  const step = 1n << BigInt(r.bits - p);
  const n = count < BigInt(limit) ? Number(count) : limit;
  for (let i = 0; i < n; i++) yield S.calculate(r.version, r.network + BigInt(i) * step, p);
}

function renderSplit() {
  const r = current;
  const p = Number($('#newprefix').value);
  const f = (n) => S.fmt(r.version, n);
  const exp = p - r.prefix;
  const count = 1n << BigInt(exp);
  const v4 = r.version === 4;

  const head = v4
    ? ['#', 'Network', 'First usable', 'Last usable', 'Broadcast', 'Hosts']
    : ['#', 'Network', 'First address', 'Last address'];
  const tbody = h('tbody');
  let i = 0;
  for (const c of subnets(r, p, ROW_LIMIT)) {
    i++;
    const hit = r.addr >= c.network && r.addr <= c.last;
    const cells = [
      h('td', { class: 'num' }, i),
      h('td', {}, val(`${f(c.network)}/${p}`)),
      h('td', {}, val(f(c.firstHost))),
      h('td', {}, val(f(c.lastHost))),
    ];
    if (v4) {
      cells.push(h('td', {}, p >= 31 ? '–' : val(f(c.last))));
      cells.push(h('td', { class: 'num' }, S.fmtBig(c.usable)));
    }
    tbody.append(h('tr', { class: hit ? 'hit' : null, title: hit ? 'Contains the address you entered' : null }, cells));
  }
  $('#splittable').replaceChildren(
    h('thead', {}, h('tr', {}, head.map((t) => h('th', {}, t)))),
    tbody,
  );
  const total = count <= 1_000_000_000n ? S.fmtBig(count) : `2^${exp} (${S.fmtBig(count)})`;
  $('#splitinfo').textContent = `${total} subnets /${p}` +
    (count > BigInt(i) ? ` – showing the first ${i}.` : '.') +
    ' The subnet containing the address you entered is highlighted.';
}

function exportCsv() {
  const r = current;
  if (!r) return;
  const p = Number($('#newprefix').value);
  const f = (n) => S.fmt(r.version, n);
  const lines = [r.version === 4
    ? 'No;Network;Prefix;Subnet mask;First usable;Last usable;Broadcast;Hosts'
    : 'No;Network;Prefix;First address;Last address'];
  let i = 0;
  for (const c of subnets(r, p, CSV_LIMIT)) {
    i++;
    lines.push(r.version === 4
      ? [i, f(c.network), p, S.fmt4(c.mask), f(c.firstHost), f(c.lastHost), p >= 31 ? '' : f(c.last), String(c.usable)].join(';')
      : [i, f(c.network), p, f(c.firstHost), f(c.lastHost)].join(';'));
  }
  const blob = new Blob(['﻿' + lines.join('\r\n')], { type: 'text/csv;charset=utf-8' });
  const a = h('a', { href: URL.createObjectURL(blob), download: `subnets_${f(r.network).replace(/[:.]/g, '-')}_${r.prefix}_to_${p}.csv` });
  document.body.append(a);
  a.click();
  setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 0);
  toast(`Exported ${i} subnets as CSV`);
}

// ---------- VLSM ----------

function runVlsm() {
  const msg = $('#vmsg');
  const out = $('#vout');
  msg.textContent = '';
  msg.className = 'msg';
  try {
    const base = S.parseInput($('#vbase').value);
    if (base.version !== 4) throw new Error('The VLSM planner supports IPv4 only.');
    if (!base.explicit) throw new Error('Please enter the base network with a prefix, e.g. 192.168.0.0/22.');
    const reqs = S.parseRequirements($('#vreq').value);
    if (!reqs.length) throw new Error('Please enter at least one requirement, e.g. "Office 50".');
    out.replaceChildren(...renderPlan(S.planVlsm(base.addr, base.prefix, reqs)));
  } catch (e) {
    msg.textContent = e.message;
    msg.className = 'msg err';
    out.replaceChildren();
  }
}

function renderPlan(plan) {
  const pct = Number((plan.used * 10000n) / plan.total) / 100;
  const bar = h('div', { class: 'usage', role: 'img', 'aria-label': `${pct}% allocated` });
  plan.allocs.forEach((a, i) => {
    const seg = h('div', { class: `seg c${i % 6}`, title: `${a.name}: ${S.fmt4(a.network)}/${a.prefix}` });
    seg.style.width = `${(Number(a.size) / Number(plan.total)) * 100}%`;
    bar.append(seg);
  });

  const tbody = h('tbody');
  plan.allocs.forEach((a, i) => {
    tbody.append(h('tr', {},
      h('td', {}, h('span', { class: `dot c${i % 6}` }), a.name),
      h('td', { class: 'num' }, S.fmtBig(a.hosts)),
      h('td', {}, val(`${S.fmt4(a.network)}/${a.prefix}`)),
      h('td', {}, val(S.fmt4(a.mask))),
      h('td', {}, val(S.fmt4(a.firstHost))),
      h('td', {}, val(S.fmt4(a.lastHost))),
      h('td', {}, val(S.fmt4(a.last))),
      h('td', { class: 'num' }, S.fmtBig(a.usable)),
      h('td', { class: 'num' }, S.fmtBig(a.usable - BigInt(a.hosts))),
    ));
  });

  const planCard = h('div', { class: 'card' },
    h('h2', {}, 'Address plan'),
    h('p', { class: 'hint' },
      `Base network ${S.fmt4(plan.network)}/${plan.prefix} · ${S.fmtBig(plan.used)} of ${S.fmtBig(plan.total)} addresses allocated (${pct.toLocaleString(S.LOCALE)}%)`),
    bar,
    h('div', { class: 'tablewrap' }, h('table', { class: 'tbl' },
      h('thead', {}, h('tr', {}, ['Name', 'Needed', 'Subnet', 'Mask', 'First usable', 'Last usable', 'Broadcast', 'Usable', 'Spare']
        .map((t) => h('th', {}, t)))),
      tbody)),
  );

  const freeCard = h('div', { class: 'card' },
    h('h2', {}, 'Free ranges'),
    plan.free.length
      ? h('div', { class: 'freelist' }, plan.free.map((c) =>
        h('span', { class: 'freeitem' }, val(`${S.fmt4(c.network)}/${c.prefix}`),
          h('span', { class: 'aside' }, plural(1n << BigInt(32 - c.prefix), 'address', 'addresses')))))
      : h('p', { class: 'hint' }, 'The base network is fully allocated.'),
  );
  return [planCard, freeCard];
}

// ---------- Init ----------

function init() {
  const q = $('#q');
  buildMaskOptions(4);
  q.addEventListener('input', debounce(() => runCalc()));
  q.addEventListener('keydown', (e) => { if (e.key === 'Enter') runCalc(); });
  $('#mask').addEventListener('change', onMaskChange);
  document.querySelectorAll('.chip').forEach((c) =>
    c.addEventListener('click', () => { q.value = c.dataset.ex; runCalc(); q.focus(); }));
  $('#newprefix').addEventListener('change', renderSplit);
  $('#csv').addEventListener('click', exportCsv);

  $('#tab-calc').addEventListener('click', () => selectTab('calc'));
  $('#tab-vlsm').addEventListener('click', () => selectTab('vlsm'));
  $('#vbase').addEventListener('input', debounce(runVlsm, 200));
  $('#vreq').addEventListener('input', debounce(runVlsm, 200));

  applyHash();
  window.addEventListener('hashchange', applyHash);
}

function applyHash() {
  const hash = location.hash.slice(1);
  if (hash === 'vlsm') {
    selectTab('vlsm', false);
    return;
  }
  selectTab('calc', false);
  $('#q').value = hash.startsWith('q=') ? decodeURIComponent(hash.slice(2)) : '192.168.1.10/24';
  runCalc(hash.startsWith('q='));
}

init();
