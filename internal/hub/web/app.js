'use strict';
(() => {
  const $ = (id) => document.getElementById(id);
  const el = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; };
  const svgEl = (tag, attrs) => { const e = document.createElementNS('http://www.w3.org/2000/svg', tag); for (const k in attrs) e.setAttribute(k, attrs[k]); return e; };
  const osName = (o) => ({ darwin: 'macOS', windows: 'Windows', linux: 'Linux' }[o] || o);
  const fmt = (n) => (n ?? 0).toLocaleString('en-US');
  const RAMP = ['#221a47', '#3b2a80', '#5b3fc4', '#8b5cf6', '#c4b5fd'];
  const BUCKETS = [[1, 1], [2, 5], [6, 20], [21, Infinity]];
  const SEV = { critical: 'high', high: 'high', medium: 'med', low: 'low', info: 'low' };
  const SEVCOL = { high: '#f2557a', med: '#c98a1e', low: '#7c6cf0' };
  const SEVNAME = { high: 'High & critical', med: 'Medium', low: 'Low & info' };

  let names = {}, centers = {}, mapReady = false, lastOK = 0, stats = null;

  const flag = (cc) => (!cc || cc.length !== 2 || cc === 'XX') ? '🌐' :
    String.fromCodePoint(...[...cc.toUpperCase()].map((c) => 0x1f1a5 + c.charCodeAt(0)));
  const country = (cc) => names[(cc || '').toLowerCase()] || (cc === 'XX' ? 'Unknown location' : cc);
  const ago = (t) => {
    const s = Math.max(0, (Date.now() - new Date(t)) / 1000);
    if (s < 60) return 'just now';
    if (s < 3600) return Math.floor(s / 60) + 'm ago';
    if (s < 86400) return Math.floor(s / 3600) + 'h ago';
    return Math.floor(s / 86400) + 'd ago';
  };

  // ---------- tooltip ----------
  const tip = $('tip');
  function showTip(evt, title, rows, host) {
    tip.replaceChildren(el('b', null, title));
    for (const [k, v] of rows) { const d = el('div'); d.append(el('span', null, k), el('span', null, v)); tip.append(d); }
    tip.hidden = false;
    const box = host.getBoundingClientRect(), panel = tip.parentElement.getBoundingClientRect();
    let x = evt.clientX - panel.left + 14, y = evt.clientY - panel.top + 14;
    if (x + 190 > panel.width) x -= 200;
    tip.style.left = x + 'px'; tip.style.top = y + 'px';
  }
  const hideTip = () => { tip.hidden = true; };

  // ---------- KPIs ----------
  function kpis(s) {
    const ai = (s.detections.byLabel || []).filter((l) => /LLM|Agent|Browser|AI|Remote|Tunnel/i.test(l.label)).reduce((a, l) => a + l.count, 0);
    const countries = (s.countries || []).filter((c) => c.devices > 0 && c.cc !== 'XX').length;
    const items = [
      ['Devices protected', fmt(s.devices.total), fmt(s.devices.active24h) + ' active today'],
      ['Online now', fmt(s.devices.online), fmt(s.devices.learning) + ' still learning'],
      ['Countries', fmt(countries), 'country level only'],
      ['Detections', fmt(s.detections.total), fmt(s.detections.last24h) + ' in the last 24h'],
      ['AI threats caught', fmt(ai), 'agents, LLMs, remote control'],
      ['Threat indicators', fmt(s.intel?.indicators || 0), (s.intel?.sources || []).filter((x) => x.active).length + ' trusted sources live'],
    ];
    $('kpis').replaceChildren(...items.map(([label, v, small]) => { const k = el('div', 'kpi'); k.append(el('b', null, v), el('span', null, label), el('small', null, small)); return k; }));
  }

  // ---------- map ----------
  function largestCenter(d) {
    let best = null;
    for (const part of d.split('M').filter(Boolean)) {
      const nums = part.replace(/[LZ]/g, ' ').trim().split(/\s+/).map(Number);
      let x0 = Infinity, y0 = Infinity, x1 = -Infinity, y1 = -Infinity;
      for (let i = 0; i + 1 < nums.length; i += 2) {
        x0 = Math.min(x0, nums[i]); x1 = Math.max(x1, nums[i]); y0 = Math.min(y0, nums[i + 1]); y1 = Math.max(y1, nums[i + 1]);
      }
      const area = (x1 - x0) * (y1 - y0);
      if (!best || area > best.area) best = { area, x: (x0 + x1) / 2, y: (y0 + y1) / 2 };
    }
    return best;
  }

  // ---------- map ----------
  const MODES = {
    attacks: { label: 'Live attacks', sub: 'Hosts attacking, scanning and brute forcing others right now, by country (trusted feeds)', ramp: ['#2a1638', '#5c1f45', '#9c2b55', '#e0446d', '#ff8fab'], unit: 'attackers listed', blip: '#ff8fab' },
    botnets: { label: 'Botnets & C2', sub: 'Botnet command servers and criminal networks, by country', ramp: ['#2a1d10', '#5a3a12', '#9a6116', '#d4891e', '#ffc46b'], unit: 'servers & networks', blip: '#ffc46b' },
    exploits: { label: 'Exploited now', sub: 'Vulnerabilities attackers are exploiting in the wild right now (CISA KEV)', ramp: RAMP, unit: '', blip: '#c4b5fd' },
    devices: { label: 'Protected', sub: 'Mamochi devices by country, online ones glowing', ramp: RAMP, unit: 'devices', blip: '#34d399' },
    detections: { label: 'Detections', sub: 'What Mamochis caught in the last 24 hours, by country', ramp: RAMP, unit: 'detections', blip: '#f2557a' },
  };
  let mode = 'attacks', blipTimer = null, blipIdx = 0, exploitIdx = 0;

  function modeData(s, m) {
    const out = {};
    const geo = s.intel?.map?.byCountry || {};
    if (m === 'attacks') Object.assign(out, geo.attack || {});
    else if (m === 'botnets') Object.assign(out, geo.botnet || {});
    else if (m === 'devices') for (const c of s.countries || []) { if (c.devices) out[c.cc] = c.devices; }
    else if (m === 'detections') for (const c of s.countries || []) { if (c.detections) out[c.cc] = c.detections; }
    return out;
  }
  // Bands of the countries that have any value (40/70/90th percentile), so the map shows
  // contrast whether counts are tiny or huge.
  function bucketer(data) {
    const vals = Object.values(data).filter((v) => v > 0).sort((a, b) => a - b);
    if (vals.length < 4) return (v) => (v > 0 ? 3 : -1);
    const q = [0.4, 0.7, 0.9].map((f) => vals[Math.floor(f * (vals.length - 1))]);
    return (v) => (v <= 0 ? -1 : v <= q[0] ? 0 : v <= q[1] ? 1 : v <= q[2] ? 2 : 3);
  }

  function modeBar() {
    const bar = $('mapModes');
    bar.replaceChildren(...Object.entries(MODES).map(([k, m]) => {
      const b = el('button', 'mode' + (k === mode ? ' on' : ''), m.label);
      b.type = 'button'; b.setAttribute('aria-pressed', String(k === mode));
      b.addEventListener('click', () => { mode = k; blipIdx = 0; modeBar(); if (stats) map(stats); });
      return b;
    }));
  }

  async function loadMap() {
    try {
      const txt = await (await fetch('world.svg')).text();
      const doc = new DOMParser().parseFromString(txt, 'image/svg+xml');
      const svg = document.importNode(doc.documentElement, true);
      svg.setAttribute('role', 'img');
      svg.setAttribute('aria-label', 'World threat map');
      for (const p of svg.querySelectorAll('path')) {
        const t = p.querySelector('title');
        names[p.id] = t ? t.textContent : p.id.toUpperCase();
        if (t) t.remove();
        centers[p.id] = largestCenter(p.getAttribute('d'));
        p.addEventListener('mousemove', (e) => {
          const cc = p.id.toUpperCase();
          const c = (stats?.countries || []).find((x) => x.cc === cc) || { devices: 0, online: 0, detections: 0 };
          const geo = stats?.intel?.map?.byCountry || {};
          const rows = [['Attackers listed', fmt(geo.attack?.[cc] || 0)], ['Botnet servers & networks', fmt(geo.botnet?.[cc] || 0)], ['Mamochi devices', fmt(c.devices)], ['Detections (24h)', fmt(c.detections)]];
          showTip(e, flag(p.id) + ' ' + names[p.id], rows, svg);
        });
        p.addEventListener('mouseleave', hideTip);
      }
      svg.append(svgEl('g', { id: 'pulses' }), svgEl('g', { id: 'blips' }));
      $('mapWrap').replaceChildren(svg);
      mapReady = true;
      modeBar();
      if (stats) map(stats);
    } catch (e) {
      $('mapWrap').replaceChildren(el('div', 'map-loading', 'Map unavailable'));
    }
  }

  function legend(m, max) {
    const leg = $('mapLegend');
    if (mode === 'exploits') { leg.replaceChildren(); return; }
    const ramp = el('span', 'ramp');
    for (const c of m.ramp.slice(1)) { const i = el('i'); i.style.background = c; ramp.append(i); }
    const r1 = el('span'); r1.append('Fewer', ramp, max ? 'up to ' + fmt(max) + ' ' + m.unit : 'More');
    const items = [r1];
    if (mode === 'attacks') {
      const live = (stats?.intel?.map?.recent || []).some((e) => e.class === 'attack');
      const r2 = el('span'); const sw = el('i', 'sw'); sw.style.cssText = 'border-radius:50%;background:' + m.blip; r2.append(sw, live ? 'Newly listed attacker' : 'Most active attacker countries');
      items.push(r2);
    }
    leg.replaceChildren(...items);
  }

  function map(s) {
    if (!mapReady) return;
    const m = MODES[mode];
    $('mapSub').textContent = m.sub;
    const svg = $('mapWrap').querySelector('svg');
    const data = modeData(s, mode);
    const max = Math.max(0, ...Object.values(data));
    const bucket = bucketer(data);
    for (const p of svg.querySelectorAll('path')) {
      const v = data[p.id.toUpperCase()] || 0;
      const b = bucket(v);
      p.style.fill = b < 0 ? '' : m.ramp[b + 1];
    }
    svg.classList.toggle('dim', mode === 'exploits');
    legend(m, max);

    // Static pulses: online devices or today's detections.
    const g = svg.querySelector('#pulses');
    g.replaceChildren();
    const dots = {};
    if (mode === 'devices') for (const c of s.countries || []) { if (c.online) dots[c.cc.toLowerCase()] = MODES.devices.blip; }
    if (mode === 'detections') {
      for (const e of s.recent || []) {
        if (Date.now() - new Date(e.at) > 86400e3) continue;
        const sev = SEV[e.severity] || 'low', k = (e.country || '').toLowerCase();
        if (!dots[k] || sev === 'high') dots[k] = SEVCOL[sev];
      }
    }
    for (const [cc, col] of Object.entries(dots)) {
      const c = centers[cc];
      if (!c) continue;
      g.append(svgEl('circle', { class: 'pulse-ring', cx: c.x, cy: c.y, r: 6, style: 'stroke:' + col }));
      g.append(svgEl('circle', { class: 'pulse', cx: c.x, cy: c.y, r: 3, style: 'fill:' + col }));
    }
    exploits(s);
    blips();

    let empty = $('mapWrap').querySelector('.map-empty');
    const msg = (mode === 'devices' || mode === 'detections') && !s.devices.total ? 'Waiting for the first Mamochis to come online'
      : (mode === 'attacks' || mode === 'botnets') && !s.intel?.map ? 'Placing threat intel on the map…' : '';
    if (msg) {
      if (!empty) { empty = el('div', 'map-empty'); $('mapWrap').append(empty); }
      empty.textContent = msg;
    } else if (empty) empty.remove();
  }

  // Live attacks: replay newly listed attackers; between feed updates, cycle
  // through the countries with the most listed attackers.
  function blipQueue() {
    const mp = stats?.intel?.map;
    if (!mp) return [];
    const cls = mode === 'botnets' ? 'botnet' : 'attack';
    const ev = (mp.recent || []).filter((e) => e.class === cls);
    if (ev.length) return ev.map((e) => ({ cc: e.cc, text: flag(e.cc) + ' ' + country(e.cc.toLowerCase()) + ' · new ' + (cls === 'attack' ? 'attacker' : 'botnet server') + ' listed by ' + e.source + ' · ' + ago(e.at) }));
    const top = Object.entries(mp.byCountry?.[cls] || {}).sort((a, b) => b[1] - a[1]).slice(0, 25);
    return top.map(([cc, n]) => ({ cc, text: flag(cc) + ' ' + country(cc.toLowerCase()) + ' · ' + fmt(n) + ' ' + MODES[mode].unit }));
  }
  function blips() {
    const on = mode === 'attacks' || mode === 'botnets';
    const tick = $('mapTicker');
    tick.hidden = !on;
    if (!on) { clearInterval(blipTimer); blipTimer = null; const g = document.querySelector('#blips'); if (g) g.replaceChildren(); return; }
    if (blipTimer) return;
    const step = () => {
      const q = blipQueue();
      const g = document.querySelector('#blips');
      if (!q.length || !g) return;
      const item = q[blipIdx++ % q.length];
      const c = centers[item.cc.toLowerCase()];
      tick.textContent = item.text;
      if (!c) return;
      const col = MODES[mode].blip;
      const jx = (Math.random() - 0.5) * 10, jy = (Math.random() - 0.5) * 6;
      const ring = svgEl('circle', { class: 'blip', cx: c.x + jx, cy: c.y + jy, r: 2, style: 'stroke:' + col });
      const dot = svgEl('circle', { class: 'blip-dot', cx: c.x + jx, cy: c.y + jy, r: 2.2, style: 'fill:' + col });
      g.append(ring, dot);
      setTimeout(() => { ring.remove(); dot.remove(); }, 2200);
    };
    step();
    blipTimer = setInterval(step, 650);
  }

  function exploits(s) {
    const box = $('mapExploits');
    const vulns = s.intel?.vulns || [];
    if (mode !== 'exploits' || !vulns.length) { box.hidden = true; return; }
    box.hidden = false;
    const head = el('div', 'mx-head');
    head.append(el('b', null, fmt(s.intel.vulns30d) + ' exploited bugs added in 30 days'), el('span', null, fmt(s.intel.vulnTotal) + ' in the catalog · CISA KEV'));
    const list = el('ol');
    vulns.slice(0, 9).forEach((v, i) => {
      const li = el('li', i === exploitIdx % Math.min(9, vulns.length) ? 'hot' : '');
      const top = el('div'); top.append(el('code', null, v.cve), el('span', 'when', v.added));
      if (v.ransomware) top.append(el('span', 'rw', 'ransomware'));
      li.append(top, el('p', null, v.vendor + ' ' + v.product + ': ' + v.name));
      list.append(li);
    });
    box.replaceChildren(head, list);
  }
  setInterval(() => { exploitIdx++; if (mode === 'exploits' && stats) exploits(stats); }, 2500);

  // ---------- feed ----------
  let feedKey = null;
  function feed(s) {
    const items = (s.recent || []).slice(0, 40);
    const key = items.map((e) => e.at + e.label).join('|');
    if (key === feedKey) { // refresh relative times only
      for (const m of $('feed').querySelectorAll('[data-at]')) m.firstChild.textContent = ago(m.dataset.at);
      return;
    }
    feedKey = key;
    if (!items.length) { $('feed').replaceChildren(el('li', 'empty', 'No detections yet. When a Mamochi catches something, it shows up here within seconds.')); return; }
    $('feed').replaceChildren(...items.map((e) => {
      const li = el('li');
      const mid = el('div');
      const meta = el('div', 'meta');
      meta.dataset.at = e.at;
      meta.append(ago(e.at), ' · ' + country(e.country) + (e.os ? ' · ' + osName(e.os) : ''));
      mid.append(el('div', 'what', e.label), meta);
      li.append(el('span', 'flag', flag(e.country)), mid, el('span', 'chip ' + e.severity, e.severity));
      return li;
    }));
  }

  // ---------- daily chart ----------
  function daily(s) {
    const days = (s.daily || []).map((d) => {
      const b = d.bySeverity || {};
      return { date: d.date, high: (b.high || 0) + (b.critical || 0), med: b.medium || 0, low: (b.low || 0) + (b.info || 0) };
    });
    const host = $('daily');
    const W = host.clientWidth || 400, H = host.clientHeight || 210, L = 30, B = 22, T = 6;
    const max = Math.max(4, ...days.map((d) => d.high + d.med + d.low));
    const step = Math.pow(10, Math.floor(Math.log10(max))) * (max / Math.pow(10, Math.floor(Math.log10(max))) > 5 ? 2 : 1);
    const top = Math.ceil(max / step) * step;
    const y = (v) => T + (H - T - B) * (1 - v / top);
    const svg = svgEl('svg', { viewBox: `0 0 ${W} ${H}`, role: 'img', 'aria-label': 'Detections per day for the last 14 days' });
    const grid = svgEl('g', { class: 'grid' });
    for (let v = 0; v <= top; v += step) {
      grid.append(svgEl('line', { x1: L, x2: W, y1: y(v), y2: y(v) }));
      const t = svgEl('text', { x: L - 6, y: y(v) + 4, 'text-anchor': 'end' }); t.textContent = v; grid.append(t);
    }
    svg.append(grid);
    const bw = (W - L) / days.length;
    days.forEach((d, i) => {
      const x = L + i * bw + bw * 0.18, w = bw * 0.64;
      let acc = 0;
      const segs = [['high', d.high], ['med', d.med], ['low', d.low]].filter(([, v]) => v > 0);
      segs.forEach(([k, v], j) => {
        const y0 = y(acc), y1 = y(acc + v);
        const h = Math.max(1, y0 - y1 - (j < segs.length - 1 ? 2 : 0));
        const isTop = j === segs.length - 1;
        svg.append(svgEl('path', { d: roundTop(x, y1, w, h, isTop ? Math.min(4, h) : 0), fill: SEVCOL[k] }));
        acc += v;
      });
      if (i % 2 === 1 || days.length <= 7) {
        const t = svgEl('text', { x: x + w / 2, y: H - 6, 'text-anchor': 'middle' });
        t.textContent = new Date(d.date + 'T00:00:00Z').toLocaleDateString('en-US', { month: 'short', day: 'numeric', timeZone: 'UTC' });
        svg.append(t);
      }
      const hit = svgEl('rect', { class: 'hit', x: L + i * bw, y: T, width: bw, height: H - T - B });
      hit.addEventListener('mousemove', (e) => showTip(e, new Date(d.date + 'T00:00:00Z').toLocaleDateString('en-US', { weekday: 'short', month: 'short', day: 'numeric', timeZone: 'UTC' }),
        [[SEVNAME.high, fmt(d.high)], [SEVNAME.med, fmt(d.med)], [SEVNAME.low, fmt(d.low)], ['Total', fmt(d.high + d.med + d.low)]], svg));
      hit.addEventListener('mouseleave', hideTip);
      svg.append(hit);
    });
    host.replaceChildren(svg);
    const tbl = $('dailyTable');
    const head = el('tr'); for (const h of ['Date', 'High+', 'Medium', 'Low', 'Total']) head.append(el('th', null, h));
    tbl.replaceChildren(head, ...days.map((d) => { const tr = el('tr'); for (const v of [d.date, d.high, d.med, d.low, d.high + d.med + d.low]) tr.append(el('td', null, String(v))); return tr; }));
  }
  function roundTop(x, y, w, h, r) {
    return `M${x},${y + h}V${y + r}Q${x},${y} ${x + r},${y}H${x + w - r}Q${x + w},${y} ${x + w},${y + r}V${y + h}Z`;
  }

  // ---------- labels ----------
  function labels(s) {
    const ls = (s.detections.byLabel || []).slice(0, 8);
    if (!ls.length) { $('labels').replaceChildren(el('div', 'empty', 'Nothing caught yet.')); return; }
    const max = ls[0].count;
    $('labels').replaceChildren(...ls.map((l) => {
      const row = el('div', 'hbar');
      const track = el('div', 'track'), fill = el('div', 'fill');
      fill.style.width = Math.max(2, (100 * l.count) / max) + '%';
      track.append(fill);
      row.append(el('span', null, l.label), el('span', 'n', fmt(l.count)), track);
      return row;
    }));
  }

  // ---------- collective ----------
  function collective(s) {
    const c = s.collective;
    const items = [['Confirmed malicious', c.malicious], ['Swarm alerts', c.swarms], ['Hashes tracked', c.tracked], ['Open findings', s.detections.open]];
    $('coll').replaceChildren(...items.map(([k, v]) => { const d = el('div'); d.append(el('dt', null, k), el('dd', null, fmt(v))); return d; }));
    $('root').textContent = c.root || '–';
    $('collNote').textContent = `A file enters the feed after ${c.threshold} different Mamochis confirm it. One device reporting many times still counts once. The root can be anchored on Ethereum so anyone can check the list.`;
  }

  // ---------- intel ----------
  const KIND = { ip: 'Addresses', cidr: 'Networks', domain: 'Sites', address: 'Wallets', hash: 'Files', vuln: 'CVEs' };
  function intel(s) {
    const it = s.intel;
    if (!it) { $('sources').replaceChildren(); return; }
    $('intelTotal').replaceChildren(fmt(it.indicators), el('small', null, 'indicators'));
    const head = el('tr');
    for (const [h, c] of [['Source', ''], ['Watches for', ''], ['Entries', 'n'], ['Status', '']]) head.append(el('th', c, h));
    const rows = it.sources.map((x) => {
      const tr = el('tr');
      const a = el('a', null, x.name); a.href = x.home; a.rel = 'noopener';
      const name = el('td'); name.append(a, el('div', 'what', (KIND[x.kind] || x.kind) + ' · ' + x.license));
      const st = x.active ? 'updated ' + ago(x.updated) : x.needsKey ? 'needs key' : (x.error || 'starting');
      tr.append(name, el('td', null, x.detail), el('td', 'n', x.active ? fmt(x.count) : '–'), el('td', 'state ' + (x.active ? 'on' : 'off'), st));
      return tr;
    });
    $('sources').replaceChildren(head, ...rows);
    $('kevTotal').replaceChildren(fmt(it.vulnTotal), el('small', null, fmt(it.vulns30d) + ' added in 30 days'));
    if (!it.vulns.length) $('kev').replaceChildren(el('li', 'empty', 'Loading the catalog…'));
    else $('kev').replaceChildren(...it.vulns.slice(0, 7).map((v) => {
      const li = el('li');
      const top = el('div'); top.append(el('span', 'cve', v.cve), ' ', el('span', 'prod', v.vendor + ' ' + v.product));
      if (v.ransomware) top.append(el('span', 'tag', 'ransomware'));
      li.append(top, el('div', 'meta', v.name + ' · added ' + v.added));
      return li;
    }));
    const fam = it.families || [];
    if (!fam.length) { $('families').replaceChildren(el('div', 'empty', 'No families reported right now.')); return; }
    const max = fam[0].count;
    $('families').replaceChildren(...fam.slice(0, 8).map((f) => {
      const row = el('div', 'hbar'); const track = el('div', 'track'), fill = el('div', 'fill');
      fill.style.width = Math.max(2, (100 * f.count) / max) + '%'; track.append(fill);
      row.append(el('span', null, f.name), el('span', 'n', fmt(f.count)), track); return row;
    }));
  }

  // ---------- check ----------
  $('check').addEventListener('submit', async (e) => {
    e.preventDefault();
    const q = $('q').value.trim();
    const out = $('checkOut');
    if (!q) return;
    out.className = 'check-out'; out.replaceChildren(el('span', null, 'Checking…'));
    try {
      const r = await fetch('v1/lookup?q=' + encodeURIComponent(q), { cache: 'no-store' });
      if (r.status === 429) throw new Error('Too many checks, wait a minute.');
      if (!r.ok) throw new Error('The hub could not check that right now.');
      const d = await r.json();
      if (d.bad) {
        out.className = 'check-out bad';
        const ul = el('ul');
        for (const m of d.matches) ul.append(el('li', null, m.detail + ' (' + m.source + ')'));
        out.replaceChildren(el('b', null, '🚨 Known threat'), el('span', null, 'Do not open it, connect a wallet or send funds.'), ul);
      } else {
        out.className = 'check-out good';
        out.replaceChildren(el('b', null, '✅ Not on any list we follow'), el('span', null, 'That is not a guarantee. New scams appear every hour, so stay careful.'));
      }
    } catch (err) {
      out.className = 'check-out'; out.replaceChildren(el('span', null, err.message));
    }
  });

  // ---------- loop ----------
  function live() {
    const ok = Date.now() - lastOK < 20000;
    $('liveDot').className = 'dot' + (ok ? ' on' : '');
    $('liveText').textContent = ok ? 'Live · updated ' + Math.round((Date.now() - lastOK) / 1000) + 's ago' : (lastOK ? 'Reconnecting…' : 'Connecting…');
  }

  async function refresh() {
    try {
      const r = await fetch('v1/stats', { cache: 'no-store' });
      if (!r.ok) throw new Error(r.status);
      stats = await r.json();
      lastOK = Date.now();
      kpis(stats); map(stats); feed(stats); daily(stats); labels(stats); collective(stats); intel(stats);
    } catch (e) { /* keep last view */ }
    live();
  }

  async function bot() {
    try {
      const h = await (await fetch('v1/health')).json();
      if (h.bot) { const a = $('botLink'); a.href = 'https://t.me/' + encodeURIComponent(h.bot); a.hidden = false; a.rel = 'noopener'; }
    } catch (e) { /* optional */ }
  }

  async function downloads() {
    try {
      const r = await fetch('download/index.json', { cache: 'no-store' });
      if (!r.ok) return;
      const list = await r.json();
      if (!list.length) return;
      const box = $('downloads');
      box.replaceChildren(...list.map((d) => { const a = el('a', 'dl', d.label); a.href = 'download/' + encodeURIComponent(d.file); a.setAttribute('download', ''); const s = el('small', null, d.size); a.append(s); return a; }));
      box.hidden = false;
      $('goInstall').hidden = true;
      const mine = /Win/.test(navigator.platform) ? 'windows' : /Mac/.test(navigator.platform) ? 'darwin' : /Linux/.test(navigator.platform) ? 'linux' : '';
      const first = [...box.children].find((a) => mine && a.href.includes(mine)); if (first) first.classList.add('mine');
    } catch (e) { /* optional */ }
  }

  loadMap(); refresh(); bot(); downloads();
  setInterval(refresh, 5000);
  setInterval(live, 1000);
  let rt; window.addEventListener('resize', () => { clearTimeout(rt); rt = setTimeout(() => stats && daily(stats), 150); });
})();
