/* FRP-watcher 站点前端：纯原生 JS，无外部依赖。
 * 数据源：server_routing/analysis/analysis_data.json（每日聚合）
 *        server_routing/{ICMPv6,TCP80,TCP443,UDP53}/..._<YYYYMMDD>.txt（当日前缀明细，按需加载）
 */
(() => {
  'use strict';

  const PROTOCOLS = [
    { key: 'ICMPv6', label: 'ICMPv6', color: '#4e79a7',
      path: d => `server_routing/ICMPv6/ICMPv6results_${d}.txt` },
    { key: 'TCP80', label: 'TCP/80', color: '#59a14f',
      path: d => `server_routing/TCP80/80results_${d}.txt` },
    { key: 'TCP443', label: 'TCP/443', color: '#e15759',
      path: d => `server_routing/TCP443/443results_${d}.txt` },
    { key: 'UDP53', label: 'UDP/53', color: '#d9a41c',
      path: d => `server_routing/UDP53/53results_${d}.txt` },
  ];

  const METRICS = {
    count: { label: '每日新增前缀数', fmt: n => fmtInt(n) },
    size: { label: '每日新增地址空间', fmt: n => fmtAddr(n) },
    unique_total: { label: '累计前缀数（去重）', fmt: n => fmtInt(n) },
    cumulative_size: { label: '累计地址空间（去重）', fmt: n => fmtAddr(n) },
  };

  const PAGE_SIZE = 100;

  const state = {
    raw: null,
    dates: [],          // 全局日期轴（升序）
    maps: {},           // { proto: Map(date -> entry) }
    proto: 'ICMPv6',
    metric: 'count',
    index: 0,           // 当前日期在 dates 中的下标
    prefixCache: new Map(),
    prefixRows: [],
    prefixPage: 0,
    prefixFilter: '',
    playing: false,
    playTimer: null,
  };

  const $ = sel => document.querySelector(sel);
  const el = (tag, cls, text) => {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text != null) n.textContent = text;
    return n;
  };

  /* ---------- 格式化 ---------- */
  function fmtInt(n) {
    if (n == null || !isFinite(n)) return '—';
    return Math.round(n).toLocaleString('en-US');
  }
  function fmtAddr(n) {
    if (n == null || !isFinite(n) || n === 0) return '—';
    const sup = { '0': '⁰', '1': '¹', '2': '²', '3': '³', '4': '⁴',
                  '5': '⁵', '6': '⁶', '7': '⁷', '8': '⁸', '9': '⁹', '-': '⁻' };
    if (n >= 1e15 || n < 1e3) {
      const e = Math.floor(Math.log10(n));
      const m = (n / Math.pow(10, e)).toFixed(2);
      const exp = String(e).split('').map(c => sup[c]).join('');
      return `${m}×10${exp}`;
    }
    const units = [[1e12, 'T'], [1e9, 'G'], [1e6, 'M'], [1e3, 'K']];
    for (const [base, suf] of units) {
      if (n >= base) return (n / base).toFixed(n / base >= 100 ? 1 : 2) + suf;
    }
    return String(n);
  }
  const d2f = d => d.replace(/-/g, '');                       // 2026-12-09 -> 20261209
  const f2d = f => `${f.slice(0, 4)}-${f.slice(4, 6)}-${f.slice(6, 8)}`;

  function weekdayOf(iso) {
    const w = ['周日', '周一', '周二', '周三', '周四', '周五', '周六'];
    return w[new Date(iso + 'T00:00:00Z').getUTCDay()];
  }
  function daysBetween(a, b) {
    return Math.round((new Date(b + 'T00:00:00Z') - new Date(a + 'T00:00:00Z')) / 86400000);
  }

  /* ---------- 数据加载 ---------- */
  async function loadData() {
    const res = await fetch('server_routing/analysis/analysis_data.json', { cache: 'no-cache' });
    if (!res.ok) throw new Error(`analysis_data.json 加载失败：${res.status}`);
    const raw = await res.json();

    const dateSet = new Set();
    for (const p of PROTOCOLS) {
      const arr = raw[p.key] || [];
      const m = new Map();
      for (const e of arr) {
        m.set(e.date, e);
        dateSet.add(e.date);
      }
      state.maps[p.key] = m;
    }
    state.raw = raw;
    state.dates = [...dateSet].sort();
    state.index = state.dates.length - 1;
  }

  /* ---------- 协议 tab ---------- */
  function renderTabs() {
    const box = $('#tabs');
    box.innerHTML = '';
    for (const p of PROTOCOLS) {
      const b = el('button', 'tab');
      b.setAttribute('role', 'tab');
      b.setAttribute('aria-selected', String(p.key === state.proto));
      const sw = el('span', 'swatch');
      sw.style.background = p.color;
      b.appendChild(sw);
      b.appendChild(document.createTextNode(p.label));
      b.onclick = () => {
        state.proto = p.key;
        renderAll();
        syncHash();
      };
      box.appendChild(b);
    }
  }

  /* ---------- 图表 ---------- */
  function seriesFor(protoKey, metric) {
    const m = state.maps[protoKey] || new Map();
    const xs = [], ys = [];
    state.dates.forEach((d, i) => {
      const e = m.get(d);
      if (e && e[metric] != null) {
        xs.push(i);
        ys.push(e[metric]);
      }
    });
    return { xs, ys };
  }

  function renderChart() {
    const svg = $('#chart');
    const W = svg.clientWidth || 800;
    const H = svg.clientHeight || 280;
    svg.setAttribute('viewBox', `0 0 ${W} ${H}`);
    svg.innerHTML = '';

    const meta = METRICS[state.metric];
    $('#chart-title').textContent = meta.label;
    const proto = PROTOCOLS.find(p => p.key === state.proto);
    $('#chart-sub').textContent = `${proto.label} · ${state.dates[0]} ~ ${state.dates[state.dates.length - 1]}`;

    const { xs, ys } = seriesFor(state.proto, state.metric);
    if (!xs.length) return;

    const padL = 64, padR = 16, padT = 14, padB = 30;
    const plotW = W - padL - padR;
    const plotH = H - padT - padB;
    const N = state.dates.length;

    const yMinRaw = Math.min(...ys);
    const yMaxRaw = Math.max(...ys);
    const yMin = 0;
    const yMax = yMaxRaw > 0 ? yMaxRaw * 1.08 : 1;

    const xAt = i => padL + (N <= 1 ? plotW / 2 : (i / (N - 1)) * plotW);
    const yAt = v => padT + plotH - ((v - yMin) / (yMax - yMin || 1)) * plotH;

    const NS = 'http://www.w3.org/2000/svg';
    const mk = (tag, attrs) => {
      const n = document.createElementNS(NS, tag);
      for (const k in attrs) n.setAttribute(k, attrs[k]);
      return n;
    };

    // 网格与 y 轴刻度
    const ticks = 4;
    for (let t = 0; t <= ticks; t++) {
      const v = yMin + (yMax - yMin) * t / ticks;
      const y = yAt(v);
      svg.appendChild(mk('line', {
        x1: padL, x2: W - padR, y1: y, y2: y,
        stroke: 'currentColor', 'stroke-opacity': 0.12,
        'stroke-dasharray': t === 0 ? '' : '3 4',
      }));
      const lab = mk('text', {
        x: padL - 10, y: y + 4, 'text-anchor': 'end',
        'font-size': 11, fill: 'currentColor', 'fill-opacity': 0.6,
      });
      lab.textContent = meta.fmt(v);
      svg.appendChild(lab);
    }

    // x 轴日期标签
    const labelCount = 6;
    for (let k = 0; k < labelCount; k++) {
      const i = Math.round(k * (N - 1) / (labelCount - 1));
      const t = mk('text', {
        x: xAt(i), y: H - 8, 'text-anchor': k === 0 ? 'start' : (k === labelCount - 1 ? 'end' : 'middle'),
        'font-size': 11, fill: 'currentColor', 'fill-opacity': 0.6,
      });
      t.textContent = state.dates[i].slice(5);
      svg.appendChild(t);
    }

    // 面积 + 折线（按日期连续性分段，缺口断开）
    const color = proto.color;
    let dLine = '', dArea = '', prevX = null;
    for (let k = 0; k < xs.length; k++) {
      const x = xAt(xs[k]), y = yAt(ys[k]);
      const gap = prevX != null && xs[k] - prevX > 1;
      if (k === 0 || gap) {
        if (k > 0) dArea += `L${xAt(xs[k - 1])},${padT + plotH}Z`;
        dLine += `M${x},${y}`;
        dArea += `M${x},${y}`;
      } else {
        dLine += `L${x},${y}`;
        dArea += `L${x},${y}`;
      }
      prevX = xs[k];
    }
    dArea += `L${xAt(xs[xs.length - 1])},${padT + plotH}Z`;

    const gid = 'grad-' + state.proto;
    const defs = mk('defs', {});
    const grad = mk('linearGradient', { id: gid, x1: 0, y1: 0, x2: 0, y2: 1 });
    grad.appendChild(mk('stop', { offset: '0%', 'stop-color': color, 'stop-opacity': 0.28 }));
    grad.appendChild(mk('stop', { offset: '100%', 'stop-color': color, 'stop-opacity': 0.02 }));
    defs.appendChild(grad);
    svg.appendChild(defs);

    svg.appendChild(mk('path', { d: dArea, fill: `url(#${gid})`, stroke: 'none' }));
    svg.appendChild(mk('path', {
      d: dLine, fill: 'none', stroke: color, 'stroke-width': 2,
      'stroke-linejoin': 'round', 'stroke-linecap': 'round',
    }));

    // 当前日期游标
    const ci = state.index;
    const curEntry = (state.maps[state.proto] || new Map()).get(state.dates[ci]);
    if (curEntry && curEntry[state.metric] != null) {
      const cx = xAt(ci), cy = yAt(curEntry[state.metric]);
      svg.appendChild(mk('line', {
        x1: cx, x2: cx, y1: padT, y2: padT + plotH,
        stroke: color, 'stroke-opacity': 0.45, 'stroke-width': 1,
      }));
      svg.appendChild(mk('circle', {
        cx, cy, r: 4.5, fill: color, stroke: 'var(--card)', 'stroke-width': 2,
      }));
    }

    // 交互层
    const tip = $('#chart-tip');
    const hoverLine = mk('line', {
      y1: padT, y2: padT + plotH, stroke: 'currentColor',
      'stroke-opacity': 0.35, 'stroke-width': 1, 'stroke-dasharray': '4 4',
    });
    hoverLine.style.display = 'none';
    svg.appendChild(hoverLine);

    const overlay = mk('rect', {
      x: padL, y: padT, width: plotW, height: plotH, fill: 'transparent',
      style: 'cursor:crosshair',
    });
    svg.appendChild(overlay);

    const nearestIndex = evt => {
      const rect = svg.getBoundingClientRect();
      const px = evt.clientX - rect.left;
      const ratio = Math.min(1, Math.max(0, (px - padL) / plotW));
      return Math.round(ratio * (N - 1));
    };

    overlay.addEventListener('mousemove', evt => {
      const i = nearestIndex(evt);
      const e = (state.maps[state.proto] || new Map()).get(state.dates[i]);
      const x = xAt(i);
      hoverLine.style.display = '';
      hoverLine.setAttribute('x1', x);
      hoverLine.setAttribute('x2', x);

      const rect = svg.getBoundingClientRect();
      tip.hidden = false;
      tip.style.left = (x) + 'px';
      tip.style.top = (evt.clientY - rect.top - 8) + 'px';
      tip.innerHTML = '';
      const dd = el('div', 'tip-date', state.dates[i]);
      tip.appendChild(dd);
      if (e) {
        tip.appendChild(el('div', null, `${METRICS[state.metric].label}：${meta.fmt(e[state.metric])}`));
      } else {
        tip.appendChild(el('div', 'muted', '该日无数据'));
      }
    });
    overlay.addEventListener('mouseleave', () => {
      hoverLine.style.display = 'none';
      tip.hidden = true;
    });
    overlay.addEventListener('click', evt => {
      gotoIndex(nearestIndex(evt));
    });

    // 图例
    const legend = $('#legend');
    legend.innerHTML = '';
    const item = el('span', 'item');
    const sw = el('span', 'swatch');
    sw.style.background = color;
    item.appendChild(sw);
    item.appendChild(document.createTextNode(`${proto.label} · ${METRICS[state.metric].label}`));
    legend.appendChild(item);
    if (state.dates.length) {
      legend.appendChild(el('span', 'item', `共 ${N} 天`));
    }
  }

  /* ---------- 时间轴 ---------- */
  function renderTimeline() {
    const range = $('#date-range');
    range.max = String(Math.max(0, state.dates.length - 1));
    range.value = String(state.index);

    const cur = state.dates[state.index];
    $('#cur-date').textContent = cur;
    $('#cur-weekday').textContent = ' ' + weekdayOf(cur);
    $('#axis-start').textContent = state.dates[0];
    $('#axis-mid').textContent = state.dates[Math.floor((state.dates.length - 1) / 2)];
    $('#axis-end').textContent = state.dates[state.dates.length - 1];
  }

  function gotoIndex(i, { reloadPrefixes = true } = {}) {
    const clamped = Math.min(state.dates.length - 1, Math.max(0, i));
    state.index = clamped;
    syncHash();
    renderChart();
    renderTimeline();
    renderStats();
    if (reloadPrefixes && !state.playing) loadPrefixes();
  }

  /* ---------- 统计卡片 ---------- */
  function renderStats() {
    const box = $('#stats');
    box.innerHTML = '';
    const date = state.dates[state.index];
    const m = state.maps[state.proto] || new Map();
    const e = m.get(date);

    if (!e) {
      const s = el('div', 'stat');
      s.appendChild(el('div', 'k', '当日数据'));
      s.appendChild(el('div', 'v', '—'));
      s.appendChild(el('div', 'd', '该日无此协议结果'));
      box.appendChild(s);
      return;
    }

    // 前一个可用日期（用于环比）
    let prev = null;
    for (let i = state.index - 1; i >= 0; i--) {
      const pe = m.get(state.dates[i]);
      if (pe) { prev = { date: state.dates[i], e: pe }; break; }
    }

    const mk = (k, v, d, cls) => {
      const s = el('div', 'stat');
      s.appendChild(el('div', 'k', k));
      s.appendChild(el('div', 'v', v));
      const dd = el('div', 'd' + (cls ? ' ' + cls : ''), d);
      s.appendChild(dd);
      box.appendChild(s);
    };

    mk('当日新增前缀数', fmtInt(e.count),
       prev ? deltaText(prev.e.count, e.count) : '',
       prev && e.count >= prev.e.count ? 'up' : 'down');

    mk('当日新增地址空间', fmtAddr(e.size),
       prev ? deltaText(prev.e.size, e.size) : '',
       prev && e.size >= prev.e.size ? 'up' : 'down');

    mk('累计前缀数（去重）', fmtInt(e.unique_total), `截至 ${date}`);

    mk('累计地址空间', fmtAddr(e.cumulative_size), `截至 ${date}`);

    const prevTxt = prev
      ? `较上次 ${prev.date}（间隔 ${daysBetween(prev.date, date)} 天）`
      : '无更早数据可比';
    const s = el('div', 'stat');
    s.appendChild(el('div', 'k', '数据连续性'));
    const gapDays = prev ? daysBetween(prev.date, date) : null;
    s.appendChild(el('div', 'v', gapDays == null ? '—' : `${gapDays} 天`));
    s.appendChild(el('div', 'd', prevTxt));
    box.appendChild(s);
  }

  function deltaText(prev, cur) {
    if (!prev) return '';
    const pct = ((cur - prev) / prev) * 100;
    const sign = pct > 0 ? '+' : '';
    return `环比 ${sign}${pct.toFixed(1)}%`;
  }

  /* ---------- 当日前缀 ---------- */
  async function loadPrefixes() {
    const date = state.dates[state.index];
    const proto = PROTOCOLS.find(p => p.key === state.proto);
    const fileDate = d2f(date);
    const url = proto.path(fileDate);
    const cacheKey = `${state.proto}:${date}`;

    $('#prefix-raw').href = `https://github.com/THUNAME/FRP-watcher/blob/main/${url}`;

    if (!state.maps[state.proto]?.get(date)) {
      state.prefixRows = [];
      state.prefixPage = 0;
      renderPrefixes('该日无此协议结果');
      return;
    }

    let rows = state.prefixCache.get(cacheKey);
    if (!rows) {
      $('#pager').textContent = '加载中…';
      const tbody = $('#prefix-body');
      tbody.innerHTML = '';
      try {
        const res = await fetch(url, { cache: 'force-cache' });
        if (!res.ok) throw new Error(String(res.status));
        const text = await res.text();
        rows = text.split('\n').map(s => s.trim()).filter(Boolean);
        state.prefixCache.set(cacheKey, rows);
      } catch (err) {
        state.prefixRows = [];
        state.prefixPage = 0;
        renderPrefixes(`前缀文件加载失败（${err.message}），可点“原始文件”查看`);
        return;
      }
    }
    state.prefixRows = rows;
    state.prefixPage = 0;
    renderPrefixes();
  }

  function renderPrefixes(emptyText) {
    const tbody = $('#prefix-body');
    tbody.innerHTML = '';
    const pager = $('#pager');
    pager.innerHTML = '';

    const f = state.prefixFilter.trim().toLowerCase();
    const rows = f ? state.prefixRows.filter(p => p.toLowerCase().includes(f)) : state.prefixRows;

    if (!rows.length) {
      const tr = el('tr');
      const td = el('td', 'muted', emptyText || (f ? '没有匹配的前缀' : '该日无数据'));
      td.colSpan = 3;
      td.style.textAlign = 'center';
      td.style.padding = '28px';
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }

    const totalPages = Math.max(1, Math.ceil(rows.length / PAGE_SIZE));
    state.prefixPage = Math.min(state.prefixPage, totalPages - 1);
    const start = state.prefixPage * PAGE_SIZE;
    const slice = rows.slice(start, start + PAGE_SIZE);

    const frag = document.createDocumentFragment();
    slice.forEach((p, k) => {
      const tr = el('tr');
      tr.appendChild(el('td', null, String(start + k + 1)));
      tr.appendChild(el('td', null, p));
      const slash = p.lastIndexOf('/');
      tr.appendChild(el('td', 'muted', slash >= 0 ? p.slice(slash) : ''));
      frag.appendChild(tr);
    });
    tbody.appendChild(frag);

    const info = el('span', null,
      `${fmtInt(rows.length)} 条${f ? `（过滤自 ${fmtInt(state.prefixRows.length)}）` : ''} · 第 ${state.prefixPage + 1}/${totalPages} 页`);
    pager.appendChild(info);

    const mkBtn = (label, delta, disabled) => {
      const b = el('button', 'ghost', label);
      b.disabled = disabled;
      b.onclick = () => {
        state.prefixPage += delta;
        renderPrefixes();
        $('.table-wrap').scrollTop = 0;
      };
      return b;
    };
    pager.appendChild(mkBtn('上一页', -1, state.prefixPage === 0));
    pager.appendChild(mkBtn('下一页', 1, state.prefixPage >= totalPages - 1));
  }

  /* ---------- 播放 ---------- */
  function togglePlay() {
    state.playing = !state.playing;
    const btn = $('#play-btn');
    btn.textContent = state.playing ? '暂停' : '播放';
    if (state.playing) {
      state.playTimer = setInterval(() => {
        if (state.index >= state.dates.length - 1) {
          togglePlay();
          loadPrefixes();
          return;
        }
        gotoIndex(state.index + 1, { reloadPrefixes: false });
      }, 180);
    } else {
      clearInterval(state.playTimer);
      state.playTimer = null;
      loadPrefixes();
    }
  }

  /* ---------- hash 同步 ---------- */
  function syncHash() {
    const date = state.dates[state.index];
    const h = `#d=${d2f(date)}&p=${state.proto}`;
    if (location.hash !== h) history.replaceState(null, '', h);
  }
  function readHash() {
    const m = location.hash.match(/d=(\d{8})/);
    const pm = location.hash.match(/p=([A-Za-z0-9]+)/);
    if (m) {
      const target = f2d(m[1]);
      const i = state.dates.indexOf(target);
      if (i >= 0) state.index = i;
    }
    if (pm && PROTOCOLS.some(p => p.key === pm[1])) state.proto = pm[1];
  }

  /* ---------- 汇总渲染 ---------- */
  function renderAll() {
    renderTabs();
    renderChart();
    renderTimeline();
    renderStats();
    loadPrefixes();
  }

  /* ---------- 主题 ---------- */
  function initTheme() {
    const saved = localStorage.getItem('frp-theme');
    if (saved) document.documentElement.setAttribute('data-theme', saved);
    $('#theme-btn').onclick = () => {
      const cur = document.documentElement.getAttribute('data-theme') === 'dark' ? 'light' : 'dark';
      if (cur === 'dark') document.documentElement.setAttribute('data-theme', 'dark');
      else document.documentElement.removeAttribute('data-theme');
      localStorage.setItem('frp-theme', cur);
    };
  }

  /* ---------- 事件绑定 ---------- */
  function bind() {
    $('#date-range').addEventListener('input', e => {
      gotoIndex(Number(e.target.value));
    });
    $('#prev-day').onclick = () => gotoIndex(state.index - 1);
    $('#next-day').onclick = () => gotoIndex(state.index + 1);
    $('#play-btn').onclick = togglePlay;
    $('#metric').onchange = e => {
      state.metric = e.target.value;
      renderChart();
      renderStats();
    };
    let filterTimer = null;
    $('#prefix-filter').addEventListener('input', e => {
      clearTimeout(filterTimer);
      filterTimer = setTimeout(() => {
        state.prefixFilter = e.target.value;
        state.prefixPage = 0;
        renderPrefixes();
      }, 150);
    });
    document.addEventListener('keydown', e => {
      if (e.target.matches('input, select, textarea')) return;
      if (e.key === 'ArrowLeft') { e.preventDefault(); gotoIndex(state.index - 1); }
      if (e.key === 'ArrowRight') { e.preventDefault(); gotoIndex(state.index + 1); }
      if (e.key === ' ') { e.preventDefault(); togglePlay(); }
    });
    let rid = null;
    window.addEventListener('resize', () => {
      cancelAnimationFrame(rid);
      rid = requestAnimationFrame(renderChart);
    });
  }

  /* ---------- 启动 ---------- */
  async function main() {
    initTheme();
    bind();
    try {
      await loadData();
    } catch (err) {
      $('#chart-sub').textContent = err.message;
      return;
    }
    readHash();
    renderAll();
  }

  main();
})();