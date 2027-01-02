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

  const MODES = {
    attacks: { label: 'Live attacks', sub: 'Hosts attacking, scanning and brute forcing others, by country. Pulses are newly listed attackers.', ramp: ['#2a1638', '#5c1f45', '#9c2b55', '#e0446d', '#ff8fab'], unit: 'attackers listed', blip: '#ff8fab' },
    botnets: { label: 'Botnets & C2', sub: 'Botnet command servers and criminal networks, by country.', ramp: ['#2a1d10', '#5a3a12', '#9a6116', '#d4891e', '#ffc46b'], unit: 'servers & networks', blip: '#ffc46b' },
    exploits: { label: 'Exploited now', sub: 'Vulnerabilities attackers are exploiting in the wild right now (CISA KEV).', ramp: RAMP, unit: '', blip: '#c4b5fd' },
    devices: { label: 'Protected', sub: 'Mamochi devices by country. Online ones glow.', ramp: RAMP, unit: 'devices', blip: '#34d399' },
    detections: { label: 'Detections', sub: 'What Mamochis caught in the last 24 hours, by country.', ramp: RAMP, unit: 'detections', blip: '#f2557a' },
  };
  let mode = 'attacks', blipTimer = null, blipIdx = 0, exploitIdx = 0, selected = null, history = null, historyAt = 0;
  let vb0 = null, vb = null, anim = null;

  function modeData(s, m) {
    const out = {};
    const geo = s.intel?.map?.byCountry || {};
    if (m === 'attacks') Object.assign(out, geo.attack || {});
    else if (m === 'botnets') Object.assign(out, geo.botnet || {});
    else if (m === 'devices') for (const c of s.countries || []) { if (c.devices) out[c.cc] = c.devices; }
    else if (m === 'detections') for (const c of s.countries || []) { if (c.detections) out[c.cc] = c.detections; }
    return out;
  }
  // Bands of the countries that have any value (40/70/90th percentile).
  function bucketer(data) {
    const vals = Object.values(data).filter((v) => v > 0).sort((a, b) => a - b);
    if (vals.length < 4) return (v) => (v > 0 ? 3 : -1);
    const q = [0.4, 0.7, 0.9].map((f) => vals[Math.floor(f * (vals.length - 1))]);
    return (v) => (v <= 0 ? -1 : v <= q[0] ? 0 : v <= q[1] ? 1 : v <= q[2] ? 2 : 3);
  }

  function modeBar() {
    $('mapModes').replaceChildren(...Object.entries(MODES).map(([k, m]) => {
      const b = el('button', 'mode m-' + k + (k === mode ? ' on' : ''), m.label);
      b.type = 'button'; b.setAttribute('aria-pressed', String(k === mode));
      b.addEventListener('click', () => { mode = k; blipIdx = 0; modeBar(); if (stats) { map(stats); panel(stats); } });
      return b;
    }));
  }

  // ----- zoom & pan (SVG viewBox) -----
  const svgNode = () => $('mapWrap').querySelector('svg');
  function setVB(v) { vb = v; svgNode().setAttribute('viewBox', v.join(' ')); }
  function animateVB(to, ms = 650) {
    cancelAnimationFrame(anim);
    const from = vb.slice(), t0 = performance.now();
    const ease = (t) => 1 - Math.pow(1 - t, 3);
    const step = (now) => {
      const t = Math.min(1, (now - t0) / ms), e = ease(t);
      setVB(from.map((f, i) => f + (to[i] - f) * e));
      if (t < 1) anim = requestAnimationFrame(step);
    };
    anim = requestAnimationFrame(step);
  }
  function clampVB(v) {
    const [, , w0, h0] = vb0;
    let [x, y, w, h] = v;
    w = Math.min(w0, Math.max(w0 / 14, w)); h = w * h0 / w0;
    x = Math.min(vb0[0] + w0 - w, Math.max(vb0[0], x)); y = Math.min(vb0[1] + h0 - h, Math.max(vb0[1], y));
    return [x, y, w, h];
  }
  function zoomBy(f, cx, cy) {
    const [x, y, w, h] = vb;
    cx ??= x + w / 2; cy ??= y + h / 2;
    const nw = w / f, nh = h / f;
    animateVB(clampVB([cx - (cx - x) / f, cy - (cy - y) / f, nw, nh]), 300);
  }
  function zoomTo(path) {
    const b = path.getBBox();
    const [, , w0, h0] = vb0;
    let w = Math.max(b.width * 2.4, w0 / 9), h = w * h0 / w0;
    if (b.height * 2.4 > h) { h = b.height * 2.4; w = h * w0 / h0; }
    // Leave room for the side panel on wide screens.
    const shift = innerWidth > 1100 ? w * 0.16 : 0;
    animateVB(clampVB([b.x + b.width / 2 - w / 2 + shift, b.y + b.height / 2 - h / 2, w, h]));
  }
  function enablePan(svg) {
    let start = null;
    svg.addEventListener('pointerdown', (e) => { start = { x: e.clientX, y: e.clientY, vb: vb.slice(), moved: false }; });
    svg.addEventListener('pointermove', (e) => {
      if (!start || e.buttons !== 1) return;
      const dx = e.clientX - start.x, dy = e.clientY - start.y;
      if (Math.abs(dx) + Math.abs(dy) > 5) start.moved = true;
      if (!start.moved) return;
      const r = svg.getBoundingClientRect(), k = Math.max(start.vb[2] / r.width, start.vb[3] / r.height);
      setVB(clampVB([start.vb[0] - dx * k, start.vb[1] - dy * k, start.vb[2], start.vb[3]]));
    });
    svg.addEventListener('pointerup', () => { setTimeout(() => { start = null; }, 0); });
    svg.addEventListener('wheel', (e) => {
      e.preventDefault();
      const r = svg.getBoundingClientRect(), k = Math.max(vb[2] / r.width, vb[3] / r.height);
      const cx = vb[0] + (e.clientX - r.left - (r.width - vb[2] / k) / 2) * k, cy = vb[1] + (e.clientY - r.top - (r.height - vb[3] / k) / 2) * k;
      zoomBy(e.deltaY < 0 ? 1.35 : 1 / 1.35, cx, cy);
    }, { passive: false });
    return () => start && start.moved;
  }

  function select(cc) {
    selected = cc;
    for (const p of svgNode().querySelectorAll('path.sel')) p.classList.remove('sel');
    if (cc) {
      const p = svgNode().getElementById(cc.toLowerCase());
      if (p) { p.classList.add('sel'); p.parentNode.append(p); zoomTo(p); }
      loadHistory();
    } else animateVB(vb0);
    if (stats) panel(stats);
  }

  async function loadMap() {
    try {
      const txt = await (await fetch('world.svg')).text();
      const doc = new DOMParser().parseFromString(txt, 'image/svg+xml');
      const svg = document.importNode(doc.documentElement, true);
      svg.setAttribute('role', 'img');
      svg.setAttribute('aria-label', 'World threat map. Select a country for details.');
      svg.setAttribute('preserveAspectRatio', 'xMidYMid meet');
      svg.removeAttribute('width'); svg.removeAttribute('height');
      vb0 = (svg.getAttribute('viewBox') || '0 0 1010 666').split(/[\s,]+/).map(Number);
      $('mapWrap').replaceChildren(svg);
      vb = vb0.slice();
      const dragged = enablePan(svg);
      for (const p of svg.querySelectorAll('path')) {
        const t = p.querySelector('title');
        names[p.id] = t ? t.textContent : p.id.toUpperCase();
        if (t) t.remove();
        centers[p.id] = largestCenter(p.getAttribute('d'));
        p.setAttribute('tabindex', '0');
        p.setAttribute('aria-label', names[p.id]);
        p.addEventListener('mousemove', (e) => {
          const cc = p.id.toUpperCase();
          const c = (stats?.countries || []).find((x) => x.cc === cc) || { devices: 0, online: 0, detections: 0 };
          const geo = stats?.intel?.map?.byCountry || {};
          showTip(e, flag(p.id) + ' ' + names[p.id], [['Attackers listed', fmt(geo.attack?.[cc] || 0)], ['Botnet servers', fmt(geo.botnet?.[cc] || 0)], ['Mamochi devices', fmt(c.devices)], ['Detections (24h)', fmt(c.detections)]], svg);
        });
        p.addEventListener('mouseleave', hideTip);
        p.addEventListener('click', () => { if (!dragged()) { hideTip(); select(p.id.toUpperCase() === selected ? null : p.id.toUpperCase()); } });
        p.addEventListener('keydown', (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); select(p.id.toUpperCase()); } });
      }
      svg.append(svgEl('g', { id: 'pulses' }), svgEl('g', { id: 'blips' }));
      mapReady = true;
      modeBar();
      $('zoomIn').onclick = () => zoomBy(1.5);
      $('zoomOut').onclick = () => zoomBy(1 / 1.5);
      $('zoomReset').onclick = () => select(null);
      addEventListener('keydown', (e) => { if (e.key === 'Escape' && selected) select(null); });
      if (stats) { map(stats); panel(stats); }
    } catch (e) {
      console.error('map', e);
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
    if (mode === 'attacks' || mode === 'botnets') {
      const cls = mode === 'attacks' ? 'attack' : 'botnet';
      const live = (stats?.intel?.map?.recent || []).some((e) => e.class === cls);
      const r2 = el('span'); const sw = el('i', 'sw'); sw.style.cssText = 'border-radius:50%;background:' + m.blip;
      r2.append(sw, live ? 'Newly listed' : 'Most active countries');
      items.push(r2);
    }
    leg.replaceChildren(...items);
  }

  function map(s) {
    if (!mapReady) return;
    const m = MODES[mode];
    $('mapSub').textContent = m.sub;
    document.querySelector('.command').dataset.mode = mode;
    const svg = svgNode();
    const data = modeData(s, mode);
    const max = Math.max(0, ...Object.values(data));
    const bucket = bucketer(data);
    for (const p of svg.querySelectorAll('path')) {
      const b = bucket(data[p.id.toUpperCase()] || 0);
      p.style.fill = b < 0 ? '' : m.ramp[b + 1];
    }
    svg.classList.toggle('dim', mode === 'exploits');
    legend(m, max);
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

  // Live pulses: newly listed attackers; between feed updates, the most
  // active countries.
  function blipQueue() {
    const mp = stats?.intel?.map;
    if (!mp) return [];
    const cls = mode === 'botnets' ? 'botnet' : 'attack';
    const ev = (mp.recent || []).filter((e) => e.class === cls);
    if (ev.length) return ev.map((e) => ({ cc: e.cc, text: flag(e.cc) + ' ' + country(e.cc.toLowerCase()) + ' · new ' + (cls === 'attack' ? 'attacker' : 'botnet server') + ' listed by ' + e.source + ' · ' + ago(e.at) }));
    return Object.entries(mp.byCountry?.[cls] || {}).sort((a, b) => b[1] - a[1]).slice(0, 25)
      .map(([cc, n]) => ({ cc, text: flag(cc) + ' ' + country(cc.toLowerCase()) + ' · ' + fmt(n) + ' ' + MODES[mode].unit }));
  }
  function blips() {
    const on = mode === 'attacks' || mode === 'botnets';
    const tick = $('mapTicker');
    tick.hidden = !on;
    if (!on) { clearInterval(blipTimer); blipTimer = null; const g = document.querySelector('#blips'); if (g) g.replaceChildren(); return; }
    if (blipTimer) return;
    const step = () => {
      const q = blipQueue(), g = document.querySelector('#blips');
      if (!q.length || !g) return;
      const item = q[blipIdx++ % q.length];
      const c = centers[item.cc.toLowerCase()];
      tick.textContent = item.text;
      if (!c) return;
      const col = MODES[mode].blip, k = vb[2] / vb0[2];
      const jx = (Math.random() - 0.5) * 10 * k, jy = (Math.random() - 0.5) * 6 * k;
      const ring = svgEl('circle', { class: 'blip', cx: c.x + jx, cy: c.y + jy, r: 2 * k, style: 'stroke:' + col + ';--r:' + 22 * k + 'px;stroke-width:' + 1.4 * k });
      const dot = svgEl('circle', { class: 'blip-dot', cx: c.x + jx, cy: c.y + jy, r: 2.2 * k, style: 'fill:' + col });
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

  // ----- side panel -----
  async function loadHistory() {
    if (Date.now() - historyAt < 300e3) return;
    historyAt = Date.now();
    try { history = await (await fetch('v1/history')).json(); if (stats) panel(stats); } catch (e) { historyAt = 0; }
  }

  // Small line chart for a daily series. Fewer than two points shows a note.
  function spark(points, color, label) {
    const box = el('div', 'spark');
    box.append(el('div', 'spark-h', label));
    if (points.length < 2) {
      box.append(el('p', 'spark-note', points.length ? 'Daily history starts ' + points[0].date + ' and grows every day.' : 'History starts today.'));
      return box;
    }
    const W = 320, H = 70, max = Math.max(1, ...points.map((p) => p.v)), min = Math.min(...points.map((p) => p.v));
    const x = (i) => (i / (points.length - 1)) * W, y = (v) => H - 6 - ((v - min) / Math.max(1, max - min)) * (H - 14);
    const d = points.map((p, i) => (i ? 'L' : 'M') + x(i).toFixed(1) + ' ' + y(p.v).toFixed(1)).join(' ');
    const svg = svgEl('svg', { viewBox: `0 0 ${W} ${H}`, preserveAspectRatio: 'none', role: 'img', 'aria-label': label });
    svg.append(svgEl('path', { d: d + ` L${W} ${H} L0 ${H} Z`, fill: color, opacity: '.12' }), svgEl('path', { d, fill: 'none', stroke: color, 'stroke-width': '2', 'vector-effect': 'non-scaling-stroke' }));
    box.append(svg);
    const foot = el('div', 'spark-f'); foot.append(el('span', null, points[0].date), el('span', null, fmt(points[points.length - 1].v) + ' now'));
    box.append(foot);
    return box;
  }

  function bars(rows, color, label, fmtLabel) {
    const box = el('div', 'spark');
    box.append(el('div', 'spark-h', label));
    if (!rows.length) { box.append(el('p', 'spark-note', 'Loading…')); return box; }
    const W = 320, H = 80, max = Math.max(1, ...rows.map((r) => r.v)), bw = W / rows.length;
    const svg = svgEl('svg', { viewBox: `0 0 ${W} ${H}`, preserveAspectRatio: 'none', role: 'img', 'aria-label': label });
    rows.forEach((r, i) => {
      const h = Math.max(1, (r.v / max) * (H - 4));
      const rect = svgEl('rect', { x: i * bw + 1, y: H - h, width: Math.max(1, bw - 2), height: h, rx: 1.5, fill: color });
      const t = svgEl('title', {}); t.textContent = fmtLabel(r); rect.append(t);
      svg.append(rect);
    });
    box.append(svg);
    const foot = el('div', 'spark-f'); foot.append(el('span', null, rows[0].k), el('span', null, rows[rows.length - 1].k));
    box.append(foot);
    return box;
  }

  function statGrid(items) {
    const g = el('div', 'pstats');
    for (const [label, v, small, cls] of items) {
      const d = el('div', cls || ''); d.append(el('b', null, v), el('span', null, label));
      if (small) d.append(el('small', null, small));
      g.append(d);
    }
    return g;
  }

  function panel(s) {
    const box = $('panel');
    const mp = s.intel?.map || { byCountry: {}, added24h: {}, recent: [] };
    const att = mp.byCountry.attack || {}, bot = mp.byCountry.botnet || {};
    const sum = (o) => Object.values(o).reduce((a, b) => a + b, 0);
    const out = [];
    if (!selected) {
      const head = el('div', 'phead');
      head.append(el('span', 'pflag', '🌐'), el('div', null, ''));
      head.lastChild.append(el('b', null, 'World'), el('small', null, 'Select a country on the map'));
      out.push(head);
      out.push(statGrid([
        ['Attackers listed', fmt(sum(att)), fmt(mp.added24h?.attack || 0) + ' new in 24h', 'hot'],
        ['Botnet servers & networks', fmt(sum(bot)), Object.keys(bot).length + ' countries', 'warm'],
        ['Exploited CVEs, 30 days', fmt(s.intel?.vulns30d || 0), fmt(s.intel?.vulnTotal || 0) + ' all time'],
        ['Mamochi devices', fmt(s.devices.total), fmt(s.devices.online) + ' online', 'ok'],
        ['Detections, 24h', fmt(s.detections.last24h), fmt(s.detections.total) + ' all time'],
        ['Threat indicators', fmt(s.intel?.indicators || 0), (s.intel?.sources || []).filter((x) => x.active).length + ' live sources'],
      ]));
      const days = history?.days || [];
      out.push(spark(days.map((d) => ({ date: d.date, v: d.attack })), '#ff8fab', 'Attackers listed, daily'));
      out.push(bars((history?.kevMonthly || []).map((m) => ({ k: m.month, v: m.count, r: m.ransomware })), '#8b5cf6', 'Exploited vulnerabilities added per month', (r) => r.k + ': ' + r.v + ' added, ' + r.r + ' used by ransomware'));
      const src = mode === 'botnets' ? bot : att;
      const top = Object.entries(src).sort((a, b) => b[1] - a[1]).slice(0, 8);
      if (top.length) {
        const h = el('div', 'spark-h', mode === 'botnets' ? 'Most botnet servers' : 'Most attackers');
        const ol = el('ol', 'ptop');
        const mx = top[0][1];
        for (const [cc, n] of top) {
          const li = el('li'); const b = el('button', null); b.type = 'button';
          b.append(el('span', null, flag(cc) + ' ' + country(cc.toLowerCase())), el('span', 'n', fmt(n)));
          const bar = el('i'); bar.style.width = (100 * n / mx).toFixed(1) + '%'; b.append(bar);
          b.addEventListener('click', () => select(cc));
          li.append(b); ol.append(li);
        }
        out.push(h, ol);
      }
      if (history?.kevVendors?.length) {
        out.push(el('div', 'spark-h', 'Most exploited vendors, all time'));
        const p = el('p', 'pvend');
        p.textContent = history.kevVendors.slice(0, 8).map((v) => v.name + ' ' + v.count).join(' · ');
        out.push(p);
      }
    } else {
      const cc = selected, lc = cc.toLowerCase();
      const c = (s.countries || []).find((x) => x.cc === cc) || { devices: 0, online: 0, detections: 0 };
      const rank = Object.entries(att).sort((a, b) => b[1] - a[1]).findIndex(([k]) => k === cc);
      const share = sum(att) ? (100 * (att[cc] || 0) / sum(att)) : 0;
      const head = el('div', 'phead');
      const back = el('button', 'pback', '← World'); back.type = 'button'; back.addEventListener('click', () => select(null));
      const t = el('div'); t.append(el('b', null, country(lc)), el('small', null, rank >= 0 ? '#' + (rank + 1) + ' of ' + Object.keys(att).length + ' countries for attackers' : 'No listed attackers'));
      head.append(el('span', 'pflag', flag(cc)), t, back);
      out.push(head);
      const newHere = (mp.recent || []).filter((e) => e.cc === cc);
      out.push(statGrid([
        ['Attackers listed', fmt(att[cc] || 0), share ? share.toFixed(1) + '% of the world' : '', 'hot'],
        ['Botnet servers & networks', fmt(bot[cc] || 0), '', 'warm'],
        ['Newly listed, recently', fmt(newHere.length), 'from the latest feed updates'],
        ['Mamochi devices', fmt(c.devices), fmt(c.online) + ' online', 'ok'],
        ['Detections, 24h', fmt(c.detections), ''],
      ]));
      const days = (history?.days || []).map((d) => ({ date: d.date, v: d.byCountry?.[cc]?.[0] || 0 }));
      out.push(spark(days, '#ff8fab', 'Attackers listed here, daily'));
      if (newHere.length) {
        out.push(el('div', 'spark-h', 'Latest listings'));
        const ol = el('ol', 'plist');
        for (const e of newHere.slice(-6).reverse()) { const li = el('li'); li.append(el('span', null, (e.class === 'attack' ? 'Attacker' : 'Botnet server') + ' · ' + e.source), el('span', 'meta', ago(e.at))); ol.append(li); }
        out.push(ol);
      }
      const dets = (s.recent || []).filter((e) => e.country === cc).slice(0, 6);
      out.push(el('div', 'spark-h', 'Mamochi detections here'));
      if (dets.length) {
        const ol = el('ol', 'plist');
        for (const e of dets) { const li = el('li'); li.append(el('span', null, e.label), el('span', 'chip ' + e.severity, e.severity)); ol.append(li); }
        out.push(ol);
      } else out.push(el('p', 'spark-note', c.devices ? 'Nothing caught here in the last day.' : 'No Mamochis here yet. Be the first.'));
      const cta = el('a', 'btn small', 'Protect a computer here'); cta.href = '#install';
      out.push(cta);
    }
    box.replaceChildren(...out);
  }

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
      kpis(stats); map(stats); panel(stats); feed(stats); daily(stats); labels(stats); collective(stats); intel(stats);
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
      box.replaceChildren(...list.map((d) => { const a = el('a', 'dl', d.label); a.href = 'download/' + encodeURIComponent(d.file) + (d.v ? '?v=' + encodeURIComponent(d.v) : ''); a.setAttribute('download', ''); const s = el('small', null, d.size); a.append(s); return a; }));
      box.hidden = false;
      $('goInstall').hidden = true;
      const mine = /Win/.test(navigator.platform) ? 'windows' : /Mac/.test(navigator.platform) ? 'darwin' : /Linux/.test(navigator.platform) ? 'linux' : '';
      const first = [...box.children].find((a) => mine && a.href.includes(mine)); if (first) first.classList.add('mine');
    } catch (e) { /* optional */ }
  }

  // mobile menu
  $('menuBtn').addEventListener('click', () => {
    const open = document.body.classList.toggle('nav-open');
    $('menuBtn').setAttribute('aria-expanded', String(open));
  });
  for (const a of document.querySelectorAll('#nav a')) a.addEventListener('click', () => { document.body.classList.remove('nav-open'); $('menuBtn').setAttribute('aria-expanded', 'false'); });

  // keep overlays below the title and mode buttons, whatever their height
  const cmd = document.querySelector('.command'), modesEl = $('mapModes');
  if (cmd && modesEl && 'ResizeObserver' in window) {
    const fit = () => cmd.style.setProperty('--cmdtop', Math.round(document.querySelector('.cmd-top').getBoundingClientRect().bottom - cmd.getBoundingClientRect().top) + 'px');
    new ResizeObserver(fit).observe(document.querySelector('.cmd-top'));
    addEventListener('resize', fit); fit();
  }

  loadMap(); refresh(); bot(); downloads(); loadHistory();
  setInterval(loadHistory, 300e3);
  setInterval(refresh, 5000);
  setInterval(live, 1000);
  let rt; window.addEventListener('resize', () => { clearTimeout(rt); rt = setTimeout(() => stats && daily(stats), 150); });
})();
