/* FRP-watcher 站点前端：纯原生 JS，无外部依赖。
 * 数据源：server_routing/analysis/{protocols,daily_totals,as_stats,analysis_data}.json
 *        server_routing/<协议>/<结果前缀>results_<YYYYMMDD>.txt（当日前缀明细，按需加载）
 */
(() => {
  'use strict';

  const PRIMARY_KEYS = ['ICMPv6', 'TCP80', 'TCP443', 'UDP53'];
  const CORE_COLORS = {
    ICMPv6: '#4e79a7', TCP80: '#59a14f', TCP443: '#e15759', UDP53: '#d9a41c',
  };
  let PROTOCOLS = [];

  function protocolColor(key) {
    if (CORE_COLORS[key]) return CORE_COLORS[key];
    let hash = 2166136261;
    for (let i = 0; i < key.length; i++) {
      hash = Math.imul(hash ^ key.charCodeAt(i), 16777619) >>> 0;
    }
    return `hsl(${hash % 360}, 46%, 45%)`;
  }

  function buildProtocols(rows) {
    return rows.map(r => ({
      key: r.key, prefix: r.prefix, label: r.label || r.key,
      group: r.group || 'other', color: protocolColor(r.key),
      path: d => `server_routing/${r.key}/${r.prefix}results_${d}.txt`,
    }));
  }

  async function loadProtocols() {
    const fallback = [
      { key: 'ICMPv6', prefix: 'ICMPv6', label: 'ICMPv6', group: 'core' },
      { key: 'TCP80', prefix: '80', label: 'TCP/80', group: 'core' },
      { key: 'TCP443', prefix: '443', label: 'TCP/443', group: 'core' },
      { key: 'UDP53', prefix: '53', label: 'UDP/53', group: 'core' },
    ];
    try {
      const res = await fetch('server_routing/analysis/protocols.json', { cache: 'no-cache' });
      if (!res.ok) throw new Error(String(res.status));
      const rows = await res.json();
      PROTOCOLS = buildProtocols(Array.isArray(rows) && rows.length ? rows : fallback);
    } catch (_) {
      PROTOCOLS = buildProtocols(fallback);
    }
  }

  const PAGE_SIZE = 100;

  const state = {
    raw: null,
    lang: 'en',
    dates: [],          // 全局日期轴（升序）
    maps: {},           // { proto: Map(date -> entry) }
    proto: 'ICMPv6',
    scope: 'daily',    // daily=当日全量 | new=每日新增 | cumulative=累计去重
    totals: {},        // { proto: Map(date -> {prefixes, space}) }
    valid: {},         // { proto: Set(date) } 当日是否有“有效”扫描结果
    asStats: {},       // { proto: Map(date -> {as_count, ...}) }
    asMeta: null,      // as_stats.json 的 _meta
    distributions: {}, // { proto: Map(date -> 固定层值的数组) }
    distSeries: {},    // { proto: { key: { labels } } }
    distPromises: {},
    distErrors: {},
    viewStart: 0,
    viewEnd: 0,        // 分布图当前可见日期区间（含端点）
    spotlights: {},    // { seriesKey: 要高亮的原始 label }
    index: 0,           // 当前日期在 dates 中的下标
    prefixCache: new Map(),
    prefixRows: [],
    prefixPage: 0,
    prefixFilter: '',
    playing: false,
    playTimer: null,
  };

  /* ---------- 国际化 ---------- */
  const I18N = {
    zh: {
      'page.title': 'FRP-watcher · IPv6 全响应前缀长期观测',
      'brand.sub': 'IPv6 全响应前缀长期观测',
      'nav.docs': '说明',
      'nav.theme': '主题',
      'intro.text': '拖动下方时间轴查看任意一天、任意协议与端口的探测结果；上方图表展示每日 FRP 数量、地址空间与涉及 AS 数，可在“每日全量 / 每日新增 / 累计”之间切换口径。',
      'metric.count': '每日新增前缀数',
      'metric.both': '每日 FRP 数量与地址空间',
      'chart.title': '每日 FRP 数量与地址空间',
      'chart.count': '每日 FRP 数量',
      'chart.space': '每日地址空间',
      'chart.as': '每日涉及的 AS 数',
      'chart.as_cumulative': '累计 AS 数',
      'as.note': '（AS 归属基于 {date} 的 BGP 表快照）',
      'scope.daily': '每日全量',
      'scope.new': '每日新增（去重）',
      'scope.cumulative': '累计（去重）',
      'scope.label': '口径',
      'metric.size': '每日新增地址空间',
      'metric.unique_total': '累计前缀数（去重）',
      'metric.cumulative_size': '累计地址空间（去重）',
      'btn.play': '播放',
      'btn.pause': '暂停',
      'btn.prev_title': '前一天',
      'btn.next_title': '后一天',
      'prefix.title': '当日扫描命中的全部前缀',
      'prefix.note': '该日结果文件中的全部前缀，与上方“每日全量”曲线一致；每日新增/累计口径见上方下拉。',
      'prefix.filter': '过滤前缀，如 2001: or /48',
      'prefix.raw': '原始文件',
      'prefix.th_index': '#',
      'prefix.th_prefix': '前缀',
      'prefix.th_length': '掩码',
      'prefix.loading': '加载中…',
      'prefix.failed': '前缀文件加载失败（{msg}），可点“原始文件”查看',
      'prefix.empty_no_proto': '该日无此协议结果',
      'prefix.empty_filter': '没有匹配的前缀',
      'prefix.empty_day': '该日无数据',
      'pager.summary': '{n} 条（过滤自 {total}）· 第 {page}/{pages} 页',
      'pager.summary_simple': '{n} 条 · 第 {page}/{pages} 页',
      'pager.prev': '上一页',
      'pager.next': '下一页',
      'stat.date': '当日数据',
      'stat.total_count': '当日 FRP 数量',
      'stat.total_size': '当日地址空间',
      'stat.as_count': '当日 AS 数',
      'stat.as_cumulative': '累计 AS 数',
      'stat.count': '当日新增前缀数',
      'stat.size': '当日新增地址空间',
      'stat.unique_total': '累计前缀数（去重）',
      'stat.cumulative_size': '累计地址空间',
      'stat.continuity': '数据连续性',
      'stat.estimated': '无实测，按相邻日期插值',
      'stat.asof': '截至 {date}',
      'stat.delta': '环比 {sign}{pct}%',
      'stat.no_prev': '无更早数据可比',
      'stat.vs_prev': '较上次 {date}（间隔 {days} 天）',
      'stat.no_proto': '该日无此协议结果',
      'stat.gap': '{days} 天',
      'stat.gap_one': '{days} 天',
      'metric.aria': '指标',
      'legend.days': '共 {n} 天',
      'chart.nodata': '该日无数据',
      'chart.value': '{label}：{value}',
      'chart.gap': '该日无实测数据',
      'chart.estimated': '（相邻日期插值）',
      'gap.head': '数据缺口（断联）：',
      'gap.item': '{from} ~ {to} · {days} 天无数据',
      'gap.legend': '灰色区域为无数据日期（含扫描异常偏低的日期），虚线为相邻日期插值',
      'topas.title': '当日前缀最多的 AS：',
      'topas.unmatched': '另有 {n} 个前缀未匹配到 AS',
      'topas.unmatched_short': '{n} 个前缀未匹配 AS',
      'dist.title': 'FRP 的 AS 与组织分布',
      'dist.note': '按整个观测期总量选取固定 Top 10，逐日堆叠至当日全量高度；Unmatched 独立表示 BGP 未匹配，其余合并为 Other。',
      'dist.all': '全部日期',
      'dist.start': '开始',
      'dist.end': '结束',
      'dist.range': '{days} 天',
      'dist.interaction': '在图上拖动可框选时间区间，双击恢复全部；点击图例可高亮对应图层。Unmatched 表示 BGP 最长前缀匹配未找到 AS。',
      'dist.legend_hint': '点击图层高亮，再次点击恢复',
      'dist.unmatched_hint': '该前缀通过 BGP 最长前缀匹配找不到 AS；不是 Other。',
      'dist.layers': '图层（Top 10 + Unmatched + Other）',
      'dist.total': '当日全量',
      'dist.as_prefix': 'AS · 前缀数量',
      'dist.as_space': 'AS · 地址空间',
      'dist.org_prefix': '组织 · 前缀数量',
      'dist.org_space': '组织 · 地址空间',
      'dist.other': 'Other（其余合并）',
      'dist.unmatched': 'BGP 未匹配',
      'dist.loading': '分布数据加载中…',
      'dist.empty': '该日无分布数据',
      'dist.failed': '分布数据加载失败（{msg}）',
      'dist.meta': '{date} · {as} 个 AS · {org} 个组织',
      'cite.title': '引用',
      'cite.intro': '如果您在研究中用到这些论文，请引用。',
      'cite.bibtex': 'BibTeX',
      'foot.source': '数据来源：每日 BGP IPv6 路由前缀扫描（ICMPv6 与 Nmap Top20 TCP / Top20 UDP 常见端口，共 41 项），由 analysis_data.json、daily_totals.json、protocols.json 与逐日前缀文件驱动。',
      'foot.cadence': '每日北京时间 13:17 扫描，次日 10:26 自动发布。本页为纯静态页面，无第三方依赖。',
      'data.failed': 'analysis_data.json 加载失败（{status}）',
      'proto.more': '更多协议 / 端口…',
      'proto.tcp': 'TCP 端口',
      'proto.udp': 'UDP 端口',
    },
    en: {
      'page.title': 'FRP-watcher · Long-term IPv6 Fully Responsive Prefix Monitoring',
      'brand.sub': 'Long-term IPv6 FRP monitoring',
      'nav.docs': 'Docs',
      'nav.theme': 'Theme',
      'intro.text': 'Drag the timeline to inspect any day, protocol or port. The charts above show daily FRP count, address space and ASes involved; switch between daily totals, daily additions (dedup) and cumulative (dedup) figures.',
      'metric.count': 'Daily new prefixes',
      'metric.both': 'Daily FRP count and address space',
      'chart.title': 'Daily FRP count and address space',
      'chart.count': 'Daily FRP count',
      'chart.space': 'Daily address space',
      'chart.as': 'ASes involved per day',
      'chart.as_cumulative': 'Cumulative ASes',
      'as.note': ' (AS attribution based on the BGP snapshot of {date})',
      'scope.daily': 'Daily totals',
      'scope.new': 'Daily additions (dedup)',
      'scope.cumulative': 'Cumulative (dedup)',
      'scope.label': 'Scope',
      'metric.size': 'Daily new address space',
      'metric.unique_total': 'Cumulative prefixes (dedup)',
      'metric.cumulative_size': 'Cumulative address space (dedup)',
      'btn.play': 'Play',
      'btn.pause': 'Pause',
      'btn.prev_title': 'Previous day',
      'btn.next_title': 'Next day',
      'prefix.title': 'All prefixes that responded that day',
      'prefix.note': 'Every prefix in that day\'s result file; matches the “Daily totals” curve above. Switch the scope selector for daily-addition or cumulative figures.',
      'prefix.filter': 'Filter prefixes, e.g. 2001: or /48',
      'prefix.raw': 'Raw file',
      'prefix.th_index': '#',
      'prefix.th_prefix': 'Prefix',
      'prefix.th_length': 'Length',
      'prefix.loading': 'Loading…',
      'prefix.failed': 'Failed to load prefix file ({msg}); see the raw file link',
      'prefix.empty_no_proto': 'No result for this protocol on this day',
      'prefix.empty_filter': 'No matching prefixes',
      'prefix.empty_day': 'No data for this day',
      'pager.summary': '{n} entries (filtered from {total}) · page {page}/{pages}',
      'pager.summary_simple': '{n} entries · page {page}/{pages}',
      'pager.prev': 'Prev',
      'pager.next': 'Next',
      'stat.date': 'Data for the day',
      'stat.total_count': 'FRP count that day',
      'stat.total_size': 'Address space that day',
      'stat.as_count': 'ASes that day',
      'stat.as_cumulative': 'Cumulative ASes',
      'stat.count': 'New prefixes that day',
      'stat.size': 'New address space that day',
      'stat.unique_total': 'Cumulative prefixes (dedup)',
      'stat.cumulative_size': 'Cumulative address space',
      'stat.continuity': 'Data continuity',
      'stat.estimated': 'interpolated from adjacent days',
      'stat.asof': 'as of {date}',
      'stat.delta': 'vs prev {sign}{pct}%',
      'stat.no_prev': 'No earlier data to compare',
      'stat.vs_prev': 'vs {date} ({days}-day gap)',
      'stat.no_proto': 'No result for this protocol on this day',
      'stat.gap': '{days} days',
      'stat.gap_one': '{days} day',
      'metric.aria': 'Metric',
      'legend.days': '{n} days',
      'chart.nodata': 'no data',
      'chart.value': '{label}: {value}',
      'chart.gap': 'No measurement that day',
      'chart.estimated': ' (interpolated from adjacent days)',
      'gap.head': 'Data gaps (outage): ',
      'gap.item': '{from} ~ {to} · {days} days missing',
      'gap.legend': 'Shaded bands mark days without usable data (including abnormally low scans); dashed lines bridge adjacent days',
      'topas.title': 'Top ASes that day: ',
      'topas.unmatched': '{n} prefixes without an AS match',
      'topas.unmatched_short': '{n} prefixes unmatched',
      'dist.title': 'FRP distribution by AS and organization',
      'dist.note': 'Stable top-10 layers selected by whole-timeline volume are stacked to daily totals. Unmatched is shown separately from Other; address space is the sum of prefix sizes.',
      'dist.all': 'Full range',
      'dist.start': 'Start',
      'dist.end': 'End',
      'dist.range': '{days} days',
      'dist.interaction': 'Drag on a chart to zoom into a time range; double-click to reset. Click a legend layer to spotlight it. Unmatched means no AS was found by BGP longest-prefix matching.',
      'dist.legend_hint': 'Click to spotlight; click again to restore',
      'dist.unmatched_hint': 'No AS was found for this prefix by BGP longest-prefix matching; this is not Other.',
      'dist.layers': 'Layers (Top 10 + Unmatched + Other)',
      'dist.total': 'Daily total',
      'dist.as_prefix': 'AS · Prefix count',
      'dist.as_space': 'AS · Address space',
      'dist.org_prefix': 'Organization · Prefix count',
      'dist.org_space': 'Organization · Address space',
      'dist.other': 'Other (all remaining)',
      'dist.unmatched': 'BGP unmatched',
      'dist.loading': 'Loading distribution…',
      'dist.empty': 'No distribution data for this day',
      'dist.failed': 'Failed to load distribution ({msg})',
      'dist.meta': '{date} · {as} ASes · {org} organizations',
      'cite.title': 'Citation',
      'cite.intro': 'If you find these papers useful in your research, please cite them.',
      'cite.bibtex': 'BibTeX',
      'foot.source': 'Data source: daily BGP IPv6 prefix scans (ICMPv6 plus the Nmap Top20 TCP and Top20 UDP ports, 41 protocol-port entries), driven by analysis_data.json, daily_totals.json, protocols.json and the daily prefix files.',
      'foot.cadence': 'Scanned daily at 13:17 UTC+8 and published the next day at 10:26 UTC+8. Pure static page, no third-party dependencies.',
      'data.failed': 'Failed to load analysis_data.json ({status})',
      'proto.more': 'More protocols / ports…',
      'proto.tcp': 'TCP ports',
      'proto.udp': 'UDP ports',
    },
  };

  function t(key, vars) {
    const dict = I18N[state.lang] || I18N.zh;
    let s = dict[key] != null ? dict[key] : key;
    if (vars) {
      for (const k in vars) s = s.replace(new RegExp(`\\{${k}\\}`, 'g'), vars[k]);
    }
    return s;
  }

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
    const zh = ['周日', '周一', '周二', '周三', '周四', '周五', '周六'];
    const en = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];
    const i = new Date(iso + 'T00:00:00Z').getUTCDay();
    return state.lang === 'en' ? en[i] : zh[i];
  }
  function daysBetween(a, b) {
    return Math.round((new Date(b + 'T00:00:00Z') - new Date(a + 'T00:00:00Z')) / 86400000);
  }

  /* ---------- 数据加载 ---------- */
  async function loadData() {
    const res = await fetch('server_routing/analysis/analysis_data.json', { cache: 'no-cache' });
    if (!res.ok) throw new Error(t('data.failed', { status: res.status }));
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

    // 全量口径（当日结果文件中的全部前缀数与地址空间），由 build_daily_totals.py 生成
    try {
      const tres = await fetch('server_routing/analysis/daily_totals.json', { cache: 'no-cache' });
      if (tres.ok) {
        const totals = await tres.json();
        for (const p of PROTOCOLS) {
          const tm = new Map();
          for (const e of (totals[p.key] || [])) {
            tm.set(e.date, e);
            dateSet.add(e.date);
          }
          state.totals[p.key] = tm;
          // 原四协议使用 analysis_data.json 的 legacy 新增/累计口径；
          // 新增协议直接从 daily_totals.json 的去重字段构造同结构 Map。
          if (!state.maps[p.key] || state.maps[p.key].size === 0) {
            const dm = new Map();
            for (const e of (totals[p.key] || [])) {
              dm.set(e.date, {
                date: e.date,
                count: e.new_prefixes != null ? e.new_prefixes : e.prefixes,
                size: e.new_space != null ? e.new_space : e.space,
                cumulative_size: e.cumulative_space != null ? e.cumulative_space : e.space,
                unique_total: e.cumulative_prefixes != null ? e.cumulative_prefixes : e.prefixes,
              });
            }
            state.maps[p.key] = dm;
          }
        }
        
        // 判定每天的扫描结果是否有效：文件存在但内容几乎为空（掉线/中途中断）也算无效。
        // 阈值：低于该协议非零前缀数中位数的 10%（且至少 5 个）。
        for (const p of PROTOCOLS) {
          const tot = state.totals[p.key] || new Map();
          const vals = [...tot.values()].map(r => r.prefixes).filter(v => v > 0).sort((a, b) => a - b);
          const median = vals.length ? vals[Math.floor(vals.length / 2)] : 0;
          const minValid = Math.max(5, median * 0.1);
          const valid = new Set();
          for (const [date, r] of tot) {
            if (r.prefixes >= minValid) valid.add(date);
          }
          state.valid[p.key] = valid;
        }
      }
    } catch (err) {
      state.totals = {};
    }

    // AS 归属统计（build_as_stats.py 生成，口径为当日全量前缀）
    try {
      const ares = await fetch('server_routing/analysis/as_stats.json', { cache: 'no-cache' });
      if (ares.ok) {
        const asd = await ares.json();
        state.asMeta = asd._meta || null;
        for (const p of PROTOCOLS) {
          const am = new Map();
          for (const e of (asd[p.key] || [])) am.set(e.date, e);
          state.asStats[p.key] = am;
        }
      }
    } catch (err) {
      state.asStats = {};
    }

    // 完整日历轴：断联造成的缺失日期也要占位，才能在图上标出缺口
    // （若只用有数据的日子，曲线会把缺口压缩掉，看不出断联）
    const known = [...dateSet].sort();
    const axis = [];
    const startMs = new Date(known[0] + 'T00:00:00Z').getTime();
    const endMs = new Date(known[known.length - 1] + 'T00:00:00Z').getTime();
    for (let ms = startMs; ms <= endMs; ms += 86400000) {
      axis.push(new Date(ms).toISOString().slice(0, 10));
    }
    state.dates = axis.length ? axis : known;
    state.index = state.dates.length - 1;
    state.viewStart = 0;
    state.viewEnd = state.dates.length - 1;
  }

  /* 分布文件按协议拆分，只有切换到该协议时才加载。 */
  async function ensureDistribution(proto) {
    if (state.distributions[proto] || state.distPromises[proto]) return;
    state.distPromises[proto] = (async () => {
      try {
        const res = await fetch(`server_routing/analysis/distribution_${proto}.json`,
                                { cache: 'no-cache' });
        if (!res.ok) throw new Error(String(res.status));
        const raw = await res.json();
        const days = new Map();
        for (const [date, entry] of Object.entries(raw.days || {})) days.set(date, entry);
        state.distributions[proto] = days;
        state.distSeries[proto] = raw.series || {};
        delete state.distErrors[proto];
      } catch (err) {
        state.distErrors[proto] = err.message;
      } finally {
        delete state.distPromises[proto];
        if (state.proto === proto) renderDistribution();
      }
    })();
  }

  /* 按前后实测点线性插值（用于缺口日期的 tooltip 与卡片） */
  function interpAt(xs, ys, i) {
    let a = -1, b = -1;
    for (let k = 0; k < xs.length; k++) {
      if (xs[k] < i) a = k;
      else if (xs[k] > i) { b = k; break; }
    }
    if (a < 0 || b < 0) return null;
    const t2 = (i - xs[a]) / (xs[b] - xs[a]);
    return ys[a] + (ys[b] - ys[a]) * t2;
  }

  /* 当前协议在 [首个有效日, 末个有效日] 内的缺口区间（下标闭区间） */
  function gapsFor() {
    const valid = state.valid[state.proto] || new Set();
    const pts = [];
    state.dates.forEach((d, i) => {
      if (valid.has(d)) pts.push(i);
    });
    const gaps = [];
    for (let k = 1; k < pts.length; k++) {
      if (pts[k] - pts[k - 1] > 1) gaps.push([pts[k - 1] + 1, pts[k] - 1]);
    }
    return gaps;
  }

  /* ---------- 协议 tab 与更多端口选择器 ---------- */
  function setViewForProto(key) {
    const valid = state.valid[key] || new Set();
    const idx = [];
    state.dates.forEach((d, i) => { if (valid.has(d)) idx.push(i); });
    if (!idx.length) {
      state.viewStart = 0;
      state.viewEnd = Math.max(0, state.dates.length - 1);
      return;
    }
    state.viewStart = idx[0];
    state.viewEnd = idx[idx.length - 1];
  }

  function switchProto(key) {
    if (!PROTOCOLS.some(p => p.key === key)) return;
    state.proto = key;
    state.spotlights = {};
    setViewForProto(key);
    renderAll();
    syncHash();
  }

  function renderTabs() {
    const box = $('#tabs');
    box.innerHTML = '';
    const core = PRIMARY_KEYS.map(k => PROTOCOLS.find(p => p.key === k)).filter(Boolean);
    const extras = PROTOCOLS.filter(p => !PRIMARY_KEYS.includes(p.key));
    for (const p of core) {
      const b = el('button', 'tab');
      b.setAttribute('role', 'tab');
      b.setAttribute('aria-selected', String(p.key === state.proto));
      const sw = el('span', 'swatch');
      sw.style.background = p.color;
      b.appendChild(sw);
      b.appendChild(document.createTextNode(p.label));
      b.onclick = () => switchProto(p.key);
      box.appendChild(b);
    }
    if (extras.length) {
      const sel = el('select', 'proto-more');
      sel.id = 'proto-more';
      sel.setAttribute('aria-label', t('proto.more'));
      const placeholder = el('option', null, t('proto.more'));
      placeholder.value = '';
      sel.appendChild(placeholder);
      for (const [group, labelKey] of [['tcp', 'proto.tcp'], ['udp', 'proto.udp']]) {
        const items = extras.filter(p => (p.group || 'other') === group);
        if (!items.length) continue;
        const og = document.createElement('optgroup');
        og.label = t(labelKey);
        for (const p of items) {
          const opt = el('option', null, p.label);
          opt.value = p.key;
          og.appendChild(opt);
        }
        sel.appendChild(og);
      }
      sel.value = PRIMARY_KEYS.includes(state.proto) ? '' : state.proto;
      sel.onchange = () => { if (sel.value) switchProto(sel.value); };
      box.appendChild(sel);
    }
  }

/* ---------- 图表 ---------- */
  const SIZE_COLOR = '#7c5cd6';
  const AS_COLOR = '#2f9e8f';

  /* 从某个 Map(date -> entry) 中取出 (全局日期下标, 值) 序列（跳过无有效数据的日期） */
  function seriesFor(map, key) {
    const xs = [], ys = [];
    const valid = state.valid[state.proto];
    state.dates.forEach((d, i) => {
      const e = map && map.get(d);
      if (e && e[key] != null && (!valid || valid.has(d))) {
        xs.push(i);
        ys.push(e[key]);
      }
    });
    return { xs, ys };
  }

  /* 当前口径下“数量”“地址空间”两条序列的来源 */
  function currentSeries() {
    const an = state.maps[state.proto] || new Map();
    const to = state.totals[state.proto] || new Map();
    if (state.scope === 'new') {
      return { count: seriesFor(an, 'count'), space: seriesFor(an, 'size') };
    }
    if (state.scope === 'cumulative') {
      return { count: seriesFor(an, 'unique_total'), space: seriesFor(an, 'cumulative_size') };
    }
    return { count: seriesFor(to, 'prefixes'), space: seriesFor(to, 'space') };
  }

  /* 画一张单轴折线图（面积 + 折线 + 常驻游标 + hover） */
  function drawChart(svgSel, tipSel, data, opts) {
    const svg = $(svgSel);
    const tip = $(tipSel);
    const W = svg.clientWidth || 800;
    const H = svg.clientHeight || 190;
    svg.setAttribute('viewBox', `0 0 ${W} ${H}`);
    svg.innerHTML = '';
    tip.hidden = true;

    const xs = data.xs, ys = data.ys;
    if (!xs.length) return;

    const padL = 64, padR = 16, padT = 12, padB = opts.showXAxis ? 26 : 8;
    const plotW = W - padL - padR;
    const plotH = H - padT - padB;
    const N = state.dates.length;

    const max = Math.max(...ys, ...((opts.secondary && opts.secondary.ys) || [0]));
    const yMax = max > 0 ? max * 1.08 : 1;
    const xAt = i => padL + (N <= 1 ? plotW / 2 : (i / (N - 1)) * plotW);
    const yAt = v => padT + plotH - (v / yMax) * plotH;

    const NS = 'http://www.w3.org/2000/svg';
    const mk = (tag, attrs) => {
      const n = document.createElementNS(NS, tag);
      for (const k in attrs) n.setAttribute(k, attrs[k]);
      return n;
    };

    // 面积最先画：把曲线到 X 轴（基线）之间的区域整块铺色，网格线再压在上面
    // 每段闭合时必须走「右下 → 底边水平 → 左边垂直」，否则 Z 会从底部斜切回起点，
    // 把面积切出三角形空白（旧版就是这个 bug）
    let dArea = '', segStartX = null, prevX = null;
    for (let k = 0; k < xs.length; k++) {
      const x = xAt(xs[k]), y = yAt(ys[k]);
      if (k === 0) {
        dArea += `M${x},${y}`;
        segStartX = x;
        prevX = x;
        continue;
      }
      if (xs[k] - xs[k - 1] === 1) {
        dArea += `L${x},${y}`;
      } else {
        // 缺口：闭合上一段后，从新段起点重新开一个多边形
        dArea += `L${prevX},${padT + plotH}L${segStartX},${padT + plotH}Z`;
        dArea += `M${x},${y}`;
        segStartX = x;
      }
      prevX = x;
    }
    dArea += `L${prevX},${padT + plotH}L${segStartX},${padT + plotH}Z`;
    svg.appendChild(mk('path', {
      d: dArea, fill: opts.color, 'fill-opacity': 0.16, stroke: 'none',
    }));

    // y 轴刻度与网格
    const ticks = 4;
    for (let t = 0; t <= ticks; t++) {
      const v = yMax * t / ticks;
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
      lab.textContent = opts.fmt(v);
      svg.appendChild(lab);
    }

    // x 轴日期（只在下面那张图显示，两图共用同一条时间轴）
    if (opts.showXAxis) {
      const labelCount = 6;
      for (let k = 0; k < labelCount; k++) {
        const i = Math.round(k * (N - 1) / (labelCount - 1));
        const tx = mk('text', {
          x: xAt(i), y: H - 8,
          'text-anchor': k === 0 ? 'start' : (k === labelCount - 1 ? 'end' : 'middle'),
          'font-size': 11, fill: 'currentColor', 'fill-opacity': 0.6,
        });
        tx.textContent = state.dates[i].slice(5);
        svg.appendChild(tx);
      }
    }

    // 缺口灰带：断联造成的无数据区间，直接标在图上
    if (opts.gaps && opts.gaps.length && N > 1) {
      const stepX = plotW / (N - 1);
      for (const [a, b] of opts.gaps) {
        const x1 = Math.max(padL, xAt(a) - stepX / 2);
        const x2 = Math.min(W - padR, xAt(b) + stepX / 2);
        svg.appendChild(mk('rect', {
          x: x1, y: padT, width: Math.max(1.5, x2 - x1), height: plotH,
          fill: 'currentColor', 'fill-opacity': 0.07,
        }));
      }
    }

    // 实测段实线；跨缺口段用虚线连接（表示按相邻日期插值）
    let dSolid = '', dDash = '';
    for (let k = 0; k < xs.length; k++) {
      const x = xAt(xs[k]), y = yAt(ys[k]);
      if (k === 0) {
        dSolid += `M${x},${y}`;
        continue;
      }
      const px = xAt(xs[k - 1]), py = yAt(ys[k - 1]);
      if (xs[k] - xs[k - 1] === 1) {
        dSolid += `L${x},${y}`;
      } else {
        dDash += `M${px},${py}L${x},${y}`;
        dSolid += `M${x},${y}`;
      }
    }

    svg.appendChild(mk('path', {
      d: dSolid, fill: 'none', stroke: opts.color, 'stroke-width': 2,
      'stroke-linejoin': 'round', 'stroke-linecap': 'round',
    }));
    if (dDash) {
      svg.appendChild(mk('path', {
        d: dDash, fill: 'none', stroke: opts.color, 'stroke-width': 1.5,
        'stroke-dasharray': '5 4', 'stroke-opacity': 0.85,
      }));
    }

    // 次要序列（如累计 AS 数）：虚线，无面积
    if (opts.secondary && opts.secondary.xs.length) {
      let d2 = '';
      opts.secondary.xs.forEach((i, k) => {
        const x = xAt(i), y = yAt(opts.secondary.ys[k]);
        d2 += (k === 0 ? `M${x},${y}` : `L${x},${y}`);
      });
      svg.appendChild(mk('path', {
        d: d2, fill: 'none', stroke: opts.secondary.color, 'stroke-width': 1.6,
        'stroke-dasharray': '5 4', 'stroke-opacity': 0.9,
      }));
    }

    // 当前日期游标
    const curK = xs.indexOf(state.index);
    if (curK >= 0) {
      const cx = xAt(state.index);
      svg.appendChild(mk('line', {
        x1: cx, x2: cx, y1: padT, y2: padT + plotH,
        stroke: opts.color, 'stroke-opacity': 0.45, 'stroke-width': 1,
      }));
      svg.appendChild(mk('circle', {
        cx, cy: yAt(ys[curK]), r: 4.5, fill: opts.color, stroke: 'var(--card)', 'stroke-width': 2,
      }));
      if (opts.secondary) {
        const k2 = opts.secondary.xs.indexOf(state.index);
        if (k2 >= 0) {
          svg.appendChild(mk('circle', {
            cx, cy: yAt(opts.secondary.ys[k2]), r: 3.5,
            fill: 'var(--card)', stroke: opts.secondary.color, 'stroke-width': 1.6,
          }));
        }
      }
    }

    // 交互层：hover 竖线 + tooltip + 点击跳转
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

    const nearest = evt => {
      const rect = svg.getBoundingClientRect();
      const px = evt.clientX - rect.left;
      const ratio = Math.min(1, Math.max(0, (px - padL) / plotW));
      return Math.round(ratio * (N - 1));
    };

    overlay.addEventListener('mousemove', evt => {
      const i = nearest(evt);
      const x = xAt(i);
      hoverLine.style.display = '';
      hoverLine.setAttribute('x1', x);
      hoverLine.setAttribute('x2', x);

      const rect = svg.getBoundingClientRect();
      tip.hidden = false;
      tip.style.left = x + 'px';
      tip.style.top = (evt.clientY - rect.top - 8) + 'px';
      tip.innerHTML = '';
      tip.appendChild(el('div', 'tip-date', state.dates[i]));
      const k = xs.indexOf(i);
      if (k >= 0) {
        tip.appendChild(el('div', null, t('chart.value', { label: opts.label, value: opts.fmt(ys[k]) })));
      } else {
        const v = interpAt(xs, ys, i);
        tip.appendChild(el('div', 'muted', t('chart.gap')));
        if (v != null) {
          tip.appendChild(el('div', null, t('chart.value', { label: opts.label, value: opts.fmt(v) }) + t('chart.estimated')));
        }
      }
      if (opts.secondary) {
        const k2 = opts.secondary.xs.indexOf(i);
        if (k2 >= 0) {
          tip.appendChild(el('div', 'muted', t('chart.value', {
            label: opts.secondary.label,
            value: (opts.secondary.fmt || opts.fmt)(opts.secondary.ys[k2]),
          })));
        }
      }
    });
    overlay.addEventListener('mouseleave', () => {
      hoverLine.style.display = 'none';
      tip.hidden = true;
    });
    overlay.addEventListener('click', evt => gotoIndex(nearest(evt)));
  }

  /* 上下两张图：数量、地址空间，共享时间轴与游标 */
  function renderCharts() {
    const proto = PROTOCOLS.find(p => p.key === state.proto);
    const series = currentSeries();

    // 缺口按“当日是否有有效扫描结果”判定，与曲线口径无关
    const gaps = gapsFor();

    $('#chart-title').textContent = t('chart.title');
    const validDates = state.dates.filter(d => (state.valid[state.proto] || new Set()).has(d));
    const subRange = validDates.length
      ? (validDates.length === 1 ? validDates[0] : `${validDates[0]} ~ ${validDates[validDates.length - 1]}`)
      : t('chart.nodata');
    $('#chart-sub').textContent = `${proto.label} · ${subRange}`;
    $('#swatch-count').style.background = proto.color;
    $('#swatch-space').style.background = SIZE_COLOR;

    drawChart('#chart-count', '#tip-count', series.count, {
      color: proto.color, fmt: fmtInt, gid: 'count',
      showXAxis: false, label: t('chart.count'), gaps,
    });
    drawChart('#chart-space', '#tip-space', series.space, {
      color: SIZE_COLOR, fmt: fmtAddr, gid: 'space',
      showXAxis: true, label: t('chart.space'), gaps,
    });

    // 第三张图：AS 维度（当日涉及的 AS 数 + 累计 AS 数）
    const asMap = state.asStats[state.proto] || new Map();
    const asSeries = seriesFor(asMap, 'as_count');
    const asCum = seriesFor(asMap, 'cumulative_as');
    $('#swatch-as').style.background = AS_COLOR;
    $('#as-note').textContent = (state.asMeta && state.asMeta.mapping_mtime)
      ? t('as.note', { date: state.asMeta.mapping_mtime })
      : '';
    drawChart('#chart-as', '#tip-as', asSeries, {
      color: AS_COLOR, fmt: fmtInt, gid: 'as', showXAxis: false,
      label: t('chart.as'), gaps,
      secondary: {
        xs: asCum.xs, ys: asCum.ys, color: AS_COLOR,
        label: t('chart.as_cumulative'), fmt: fmtInt,
      },
    });

    // 当日 Top AS
    const validSet = state.valid[state.proto];
    const asEntry = (validSet && !validSet.has(state.dates[state.index]))
      ? null : asMap.get(state.dates[state.index]);
    const topas = $('#topas');
    topas.innerHTML = '';
    if (asEntry && asEntry.top && asEntry.top.length) {
      topas.appendChild(el('span', 'topas-head', t('topas.title')));
      for (const [asn, cnt] of asEntry.top) {
        const chip = el('span', 'as-chip', `AS${asn} `);
        chip.appendChild(el('b', null, fmtInt(cnt)));
        topas.appendChild(chip);
      }
      if (asEntry.unmatched) {
        topas.appendChild(el('span', 'muted', t('topas.unmatched', { n: fmtInt(asEntry.unmatched) })));
      }
    }

    // 缺口备注：断联造成的无数据区间（图标灰带），曲线用虚线跨接相邻日期
    const gapBox = $('#gaps');
    gapBox.innerHTML = '';
    if (gaps.length) {
      gapBox.appendChild(el('span', 'gap-head', t('gap.head')));
      for (const [a, b] of gaps) {
        gapBox.appendChild(el('span', 'gap-item', t('gap.item', {
          from: state.dates[a], to: state.dates[b], days: b - a + 1,
        })));
      }
      gapBox.appendChild(el('span', 'muted', t('gap.legend')));
    }

    const legend = $('#legend');
    legend.innerHTML = '';
    const add = (color, text) => {
      const item = el('span', 'item');
      const sw = el('span', 'swatch');
      sw.style.background = color;
      item.appendChild(sw);
      item.appendChild(document.createTextNode(text));
      legend.appendChild(item);
    };
    add(proto.color, `${proto.label} · ${t('chart.count')}`);
    add(SIZE_COLOR, `${proto.label} · ${t('chart.space')}`);
    add(AS_COLOR, `${proto.label} · ${t('chart.as')} / ${t('chart.as_cumulative')}`);
    legend.appendChild(el('span', 'item', t('legend.days', { n: state.dates.length })));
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
    // 主时间轴移到缩放窗口之外时，平移分布图窗口而不是丢掉当前游标。
    if (state.viewEnd > 0 && (clamped < state.viewStart || clamped > state.viewEnd)) {
      const span = state.viewEnd - state.viewStart;
      state.viewStart = Math.max(0, Math.min(state.dates.length - 1 - span,
        clamped - Math.floor(span / 2)));
      state.viewEnd = state.viewStart + span;
    }
    syncHash();
    renderCharts();
    renderTimeline();
    renderStats();
    renderDistribution();
    if (reloadPrefixes && !state.playing) loadPrefixes();
  }

  /* ---------- 统计卡片 ---------- */
  function renderStats() {
    const box = $('#stats');
    box.innerHTML = '';
    const date = state.dates[state.index];
    const an = state.maps[state.proto] || new Map();
    const to = state.totals[state.proto] || new Map();
    const valid = state.valid[state.proto];
    const cur = valid && valid.has(date) ? to.get(date) : null;
    const cum = an.get(date);

    // 该日无实测（断联缺口）时，用相邻日期线性插值给一个参考值
    let estCount = null, estSpace = null;
    if (!cur) {
      const cSer = seriesFor(to, 'prefixes');
      const sSer = seriesFor(to, 'space');
      estCount = interpAt(cSer.xs, cSer.ys, state.index);
      estSpace = interpAt(sSer.xs, sSer.ys, state.index);
    }

    if (!cur && !cum && estCount == null && estSpace == null) {
      const s = el('div', 'stat');
      s.appendChild(el('div', 'k', t('stat.date')));
      s.appendChild(el('div', 'v', '—'));
      s.appendChild(el('div', 'd', t('stat.no_proto')));
      box.appendChild(s);
      return;
    }

    // 前一个可用日期（环比按当日全量口径）
    let prev = null;
    for (let i = state.index - 1; i >= 0; i--) {
      const pe = to.get(state.dates[i]);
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

    const est = !cur && (estCount != null || estSpace != null);

    mk(t('stat.total_count'),
       cur ? fmtInt(cur.prefixes) : (estCount != null ? fmtInt(estCount) : '—'),
       est ? t('stat.estimated') : (prev && cur ? deltaText(prev.e.prefixes, cur.prefixes) : ''),
       est ? '' : (prev && cur && cur.prefixes >= prev.e.prefixes ? 'up' : 'down'));

    mk(t('stat.total_size'),
       cur ? fmtAddr(cur.space) : (estSpace != null ? fmtAddr(estSpace) : '—'),
       est ? t('stat.estimated') : (prev && cur ? deltaText(prev.e.space, cur.space) : ''),
       est ? '' : (prev && cur && cur.space >= prev.e.space ? 'up' : 'down'));

    const asE = (state.asStats[state.proto] || new Map()).get(date);
    const asValid = !valid || valid.has(date);
    mk(t('stat.as_count'), asE && asValid ? fmtInt(asE.as_count) : '—',
       asE && asValid ? t('topas.unmatched_short', { n: fmtInt(asE.unmatched) }) : '');

    mk(t('stat.as_cumulative'), asE && asValid ? fmtInt(asE.cumulative_as) : '—',
       asE && asValid ? t('stat.asof', { date }) : '');

    mk(t('stat.unique_total'), cum ? fmtInt(cum.unique_total) : '—', t('stat.asof', { date }));

    mk(t('stat.cumulative_size'), cum ? fmtAddr(cum.cumulative_size) : '—', t('stat.asof', { date }));

    const prevTxt = prev
      ? t('stat.vs_prev', { date: prev.date, days: daysBetween(prev.date, date) })
      : t('stat.no_prev');
    const s = el('div', 'stat');
    s.appendChild(el('div', 'k', t('stat.continuity')));
    const gapDays = prev ? daysBetween(prev.date, date) : null;
    const gapTxt = gapDays == null
      ? '—'
      : (gapDays === 1 ? t('stat.gap_one', { days: gapDays }) : t('stat.gap', { days: gapDays }));
    s.appendChild(el('div', 'v', gapTxt));
    s.appendChild(el('div', 'd', prevTxt));
    box.appendChild(s);
  }

  function deltaText(prev, cur) {
    if (!prev) return '';
    const pct = ((cur - prev) / prev) * 100;
    const sign = pct > 0 ? '+' : '';
    return t('stat.delta', { sign, pct: pct.toFixed(1) });
  }

  /* ---------- 当日前缀 ---------- */
  async function loadPrefixes() {
    const date = state.dates[state.index];
    const proto = PROTOCOLS.find(p => p.key === state.proto);
    const fileDate = d2f(date);
    const url = proto.path(fileDate);
    const cacheKey = `${state.proto}:${date}`;

    $('#prefix-raw').href = `https://github.com/THUNAME/FRP-watcher/blob/main/${url}`;

    const totalMap = state.totals[state.proto];
    const hasDay = totalMap ? totalMap.has(date) : Boolean(state.maps[state.proto]?.get(date));
    if (!hasDay || (state.valid[state.proto] && !state.valid[state.proto].has(date))) {
      state.prefixRows = [];
      state.prefixPage = 0;
      renderPrefixes(t('prefix.empty_no_proto'));
      return;
    }

    let rows = state.prefixCache.get(cacheKey);
    if (!rows) {
      $('#pager').textContent = t('prefix.loading');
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
        renderPrefixes(t('prefix.failed', { msg: err.message }));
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
      const td = el('td', 'muted', emptyText || (f ? t('prefix.empty_filter') : t('prefix.empty_day')));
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

    const info = el('span', null, f
      ? t('pager.summary', { n: fmtInt(rows.length), total: fmtInt(state.prefixRows.length), page: state.prefixPage + 1, pages: totalPages })
      : t('pager.summary_simple', { n: fmtInt(rows.length), page: state.prefixPage + 1, pages: totalPages }));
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
    pager.appendChild(mkBtn(t('pager.prev'), -1, state.prefixPage === 0));
    pager.appendChild(mkBtn(t('pager.next'), 1, state.prefixPage >= totalPages - 1));
  }

  /* ---------- AS / 组织堆叠面积图 ---------- */
  function distLabel(label) {
    if (label === '__OTHER__') return t('dist.other');
    if (label === '__UNMATCHED__') return t('dist.unmatched');
    return label;
  }

  function stackColor(colorKey, label, emphasis = false) {
    if (label === '__OTHER__') return emphasis ? '#7b858f' : '#a5adb6';
    if (label === '__UNMATCHED__') return emphasis ? '#3f4a56' : '#66717d';
    // 莫兰迪式多色相：保留可区分色相，但把饱和度压到 22~31%。
    let hash = 2166136261;
    for (let i = 0; i < colorKey.length; i++) {
      hash = Math.imul(hash ^ colorKey.charCodeAt(i), 16777619) >>> 0;
    }
    const hue = hash % 360;
    const sat = emphasis ? 52 + (hash >>> 9) % 9 : 22 + (hash >>> 9) % 10;
    const dark = document.documentElement.getAttribute('data-theme') === 'dark';
    const light = emphasis ? (dark ? 64 : 44) :
      (dark ? 60 : 54) + (hash >>> 15) % 8;
    return `hsl(${hue}, ${sat}%, ${light}%)`;
  }

  function drawStacked(svgSel, tipSel, legendSel, days, series, key, metric, showXAxis) {
    const svg = $(svgSel), tip = $(tipSel), legend = $(legendSel);
    const W = svg.clientWidth || 520, H = svg.clientHeight || 220;
    svg.setAttribute('viewBox', `0 0 ${W} ${H}`);
    svg.innerHTML = '';
    tip.hidden = true;
    const labels = series.labels || [];
    const colorKeys = series.color_keys || labels;
    const N = state.dates.length;
    const start = state.viewStart, end = state.viewEnd;
    const span = end - start + 1;
    const spotlight = state.spotlights[key];
    const valid = state.valid[state.proto] || new Set();
    const order = labels.length ? [labels.length - 1,
      ...Array.from({ length: labels.length - 1 }, (_, i) => i)] : [];
    const layers = order.map(source => ({
      source, label: labels[source],
      color: stackColor(colorKeys[source] || labels[source], labels[source], spotlight === labels[source]),
      active: spotlight === labels[source],
      dimmed: Boolean(spotlight && spotlight !== labels[source]),
      lower: Array(N).fill(0), upper: Array(N).fill(0), values: Array(N).fill(0),
    }));
    const totals = Array(N).fill(0), present = Array(N).fill(false);
    let maxTotal = 0;
    state.dates.slice(start, end + 1).forEach((date, offset) => {
      const i = start + offset;
      const entry = days.get(date);
      if (!entry || (valid.size && !valid.has(date)) || !entry[key]) return;
      present[i] = true;
      let base = 0;
      for (const layer of layers) {
        const value = Number(entry[key][layer.source] || 0);
        layer.values[i] = value;
        layer.lower[i] = base;
        base += value;
        layer.upper[i] = base;
      }
      totals[i] = base;
      if (base > maxTotal) maxTotal = base;
    });

    legend.innerHTML = '';
    labels.forEach((label, i) => {
      const active = spotlight === label;
      const item = el('span', 'layer' + (active ? ' active' : (spotlight ? ' dimmed' : '')));
      item.title = (label === '__UNMATCHED__' ? t('dist.unmatched_hint') : distLabel(label))
        + '\n' + t('dist.legend_hint');
      item.onclick = () => {
        if (state.spotlights[key] === label) delete state.spotlights[key];
        else state.spotlights[key] = label;
        renderDistribution();
      };
      const sw = el('span', 'layer-swatch');
      sw.style.background = stackColor(colorKeys[i] || label, label, active);
      item.appendChild(sw);
      item.appendChild(el('span', 'layer-name', distLabel(label)));
      legend.appendChild(item);
    });
    if (!maxTotal || !layers.length) return;

    const padL = 64, padR = 14, padT = 12, padB = showXAxis ? 26 : 10;
    const plotW = W - padL - padR, plotH = H - padT - padB;
    const yMax = maxTotal * 1.08;
    const xAt = i => padL + (span <= 1 ? plotW / 2 : (i - start) / (span - 1) * plotW);
    const yAt = v => padT + plotH - v / yMax * plotH;
    const NS = 'http://www.w3.org/2000/svg';
    const mk = (tag, attrs) => {
      const n = document.createElementNS(NS, tag);
      for (const k in attrs) n.setAttribute(k, attrs[k]);
      return n;
    };
    const fmt = metric === 'space' ? fmtAddr : fmtInt;
    const segments = () => {
      const result = [];
      let current = [];
      for (let i = start; i <= end + 1; i++) {
        if (i <= end && present[i]) current.push(i);
        else if (current.length) { result.push(current); current = []; }
      }
      return result;
    };
    const segs = segments();

    // Other 在最底层，其余 Top10 依次堆叠；每一段在断联处独立闭合。
    for (const layer of layers) {
      for (const seg of segs) {
        if (seg.length === 1) {
          const i = seg[0];
          if (layer.upper[i] > layer.lower[i]) {
            const barW = Math.max(3, Math.min(18, plotW * 0.04));
            svg.appendChild(mk('rect', {
              x: xAt(i) - barW / 2, y: yAt(layer.upper[i]), width: barW,
              height: Math.max(0.5, yAt(layer.lower[i]) - yAt(layer.upper[i])),
              fill: layer.color, 'fill-opacity': layer.dimmed ? 0.07 : (layer.active ? 0.96 : 0.84),
            }));
          }
          continue;
        }
        let d = '';
        seg.forEach((i, k) => { d += `${k ? 'L' : 'M'}${xAt(i)},${yAt(layer.upper[i])}`; });
        for (let k = seg.length - 1; k >= 0; k--) {
          const i = seg[k];
          d += `L${xAt(i)},${yAt(layer.lower[i])}`;
        }
        d += 'Z';
        svg.appendChild(mk('path', {
          d, fill: layer.color, 'fill-opacity': layer.dimmed ? 0.07 : (layer.active ? 0.96 : 0.84),
          stroke: layer.active ? 'var(--fg)' : 'none', 'stroke-width': 0.45, 'stroke-linejoin': 'round',
        }));
      }
    }

    // 总高度轮廓，便于和原“每日全量”折线直接对照。
    for (const seg of segs) {
      let d = '';
      seg.forEach((i, k) => { d += `${k ? 'L' : 'M'}${xAt(i)},${yAt(totals[i])}`; });
      svg.appendChild(mk('path', {
        d, fill: 'none', stroke: 'var(--fg)', 'stroke-opacity': 0.24, 'stroke-width': 0.8,
      }));
    }

    const ticks = 4;
    for (let t = 0; t <= ticks; t++) {
      const value = yMax * t / ticks, y = yAt(value);
      svg.appendChild(mk('line', {
        x1: padL, x2: W - padR, y1: y, y2: y,
        stroke: 'currentColor', 'stroke-opacity': 0.12,
        'stroke-dasharray': t === 0 ? '' : '3 4',
      }));
      svg.appendChild(mk('line', {
        x1: padL - 4, x2: padL, y1: y, y2: y,
        stroke: 'currentColor', 'stroke-opacity': 0.42,
      }));
      const text = mk('text', {
        x: padL - 8, y: y + 4, 'text-anchor': 'end',
        'font-size': 10.5, fill: 'currentColor', 'fill-opacity': 0.62,
      });
      text.textContent = fmt(value);
      svg.appendChild(text);
    }
    // 明确的 X/Y 坐标轴；缩放后刻度随当前日期窗口重新计算。
    svg.appendChild(mk('line', {
      x1: padL, x2: padL, y1: padT, y2: padT + plotH,
      stroke: 'currentColor', 'stroke-opacity': 0.42,
    }));
    svg.appendChild(mk('line', {
      x1: padL, x2: W - padR, y1: padT + plotH, y2: padT + plotH,
      stroke: 'currentColor', 'stroke-opacity': 0.42,
    }));
    if (showXAxis) {
      const tickCount = span <= 1 ? 1 : 5;
      for (let k = 0; k < tickCount; k++) {
        const i = tickCount === 1 ? start : start + Math.round(k * (span - 1) / 4);
        svg.appendChild(mk('line', {
          x1: xAt(i), x2: xAt(i), y1: padT + plotH, y2: padT + plotH + 4,
          stroke: 'currentColor', 'stroke-opacity': 0.42,
        }));
        const text = mk('text', {
          x: xAt(i), y: H - 7,
          'text-anchor': tickCount === 1 ? 'middle' : (k === 0 ? 'start' : (k === 4 ? 'end' : 'middle')),
          'font-size': 10.5, fill: 'currentColor', 'fill-opacity': 0.62,
        });
        text.textContent = state.dates[i].slice(5);
        svg.appendChild(text);
      }
    }

    const gaps = gapsFor();
    if (gaps.length && span > 1) {
      const stepX = plotW / (span - 1);
      for (const [ga, gb] of gaps) {
        const a = Math.max(start, ga), b = Math.min(end, gb);
        if (a > b) continue;
        const x1 = Math.max(padL, xAt(a) - stepX / 2);
        const x2 = Math.min(W - padR, xAt(b) + stepX / 2);
        svg.appendChild(mk('rect', {
          x: x1, y: padT, width: Math.max(1.5, x2 - x1), height: plotH,
          fill: 'currentColor', 'fill-opacity': 0.055,
        }));
      }
    }

    if (state.index >= start && state.index <= end) {
      const cursorX = xAt(state.index);
      svg.appendChild(mk('line', {
        x1: cursorX, x2: cursorX, y1: padT, y2: padT + plotH,
        stroke: 'var(--accent)', 'stroke-opacity': 0.55, 'stroke-width': 1,
      }));
    }
    const hoverLine = mk('line', {
      y1: padT, y2: padT + plotH, stroke: 'currentColor',
      'stroke-opacity': 0.35, 'stroke-dasharray': '4 4',
    });
    hoverLine.style.display = 'none';
    svg.appendChild(hoverLine);
    const overlay = mk('rect', {
      x: padL, y: padT, width: plotW, height: plotH,
      fill: 'transparent', style: 'cursor:crosshair; touch-action:none',
    });
    svg.appendChild(overlay);
    const selection = mk('rect', {
      y: padT, height: plotH, fill: 'var(--accent)', 'fill-opacity': 0.16,
      'pointer-events': 'none',
    });
    selection.style.display = 'none';
    svg.insertBefore(selection, overlay);
    const nearest = evt => {
      const rect = svg.getBoundingClientRect();
      const px = evt.clientX - rect.left;
      const ratio = Math.min(1, Math.max(0, (px - padL) / plotW));
      return start + Math.round(ratio * (span - 1));
    };
    const showTooltip = (evt, i) => {
      const x = xAt(i);
      hoverLine.style.display = '';
      hoverLine.setAttribute('x1', x);
      hoverLine.setAttribute('x2', x);
      const rect = svg.getBoundingClientRect();
      tip.hidden = false;
      tip.style.left = x + 'px';
      tip.style.top = (evt.clientY - rect.top - 8) + 'px';
      tip.innerHTML = '';
      tip.appendChild(el('div', 'tip-date', state.dates[i]));
      if (!present[i]) {
        tip.appendChild(el('div', 'muted', t('chart.gap')));
        return;
      }
      const yValue = (padT + plotH - (evt.clientY - rect.top)) / plotH * yMax;
      const layer = layers.find(l => yValue >= l.lower[i] && yValue <= l.upper[i]) || layers[layers.length - 1];
      const value = layer.values[i], pct = totals[i] ? value / totals[i] * 100 : 0;
      const layerLine = el('div', 'tip-layer');
      const swatch = el('span', 'tip-swatch');
      swatch.style.background = layer.color;
      layerLine.appendChild(swatch);
      layerLine.appendChild(el('span', null, `${distLabel(layer.label)}: ${fmt(value)} (${pct.toFixed(1)}%)`));
      tip.appendChild(layerLine);
      tip.appendChild(el('div', 'muted', `${t('dist.total')}: ${fmt(totals[i])}`));
    };
    const updateSelection = (a, b) => {
      const x1 = xAt(Math.min(a, b)), x2 = xAt(Math.max(a, b));
      selection.style.display = '';
      selection.setAttribute('x', x1);
      selection.setAttribute('width', Math.max(2, x2 - x1));
    };
    let drag = null;
    overlay.addEventListener('pointerdown', evt => {
      if (evt.button !== 0) return;
      evt.preventDefault();
      const i = nearest(evt);
      drag = { start: i, current: i };
      overlay.setPointerCapture(evt.pointerId);
      tip.hidden = true;
      hoverLine.style.display = 'none';
      updateSelection(drag.start, drag.current);
    });
    overlay.addEventListener('pointermove', evt => {
      const i = nearest(evt);
      if (drag) {
        drag.current = i;
        updateSelection(drag.start, drag.current);
      } else {
        showTooltip(evt, i);
      }
    });
    overlay.addEventListener('pointerup', evt => {
      if (!drag) return;
      const a = drag.start, b = nearest(evt);
      drag = null;
      selection.style.display = 'none';
      try { overlay.releasePointerCapture(evt.pointerId); } catch (_) {}
      if (Math.abs(a - b) >= 2) {
        state.viewStart = Math.min(a, b);
        state.viewEnd = Math.max(a, b);
        renderDistribution();
      } else {
        gotoIndex(b);
      }
    });
    overlay.addEventListener('pointercancel', () => { drag = null; selection.style.display = 'none'; });
    overlay.addEventListener('pointerleave', () => {
      if (!drag) { hoverLine.style.display = 'none'; tip.hidden = true; }
    });
    overlay.addEventListener('dblclick', evt => { evt.preventDefault(); resetDistZoom(); });
  }

  function resetDistZoom() {
    state.viewStart = 0;
    state.viewEnd = state.dates.length - 1;
    renderDistribution();
  }

  function renderDistZoomControls() {
    const last = state.dates.length - 1;
    const start = $('#dist-zoom-start'), end = $('#dist-zoom-end');
    const single = state.viewStart === state.viewEnd;
    start.max = String(single ? last : Math.max(0, last - 1));
    end.max = String(last);
    end.min = String(single ? 0 : Math.min(1, last));
    start.value = String(state.viewStart);
    end.value = String(state.viewEnd);
    $('#dist-start-date').textContent = state.dates[state.viewStart];
    $('#dist-end-date').textContent = state.dates[state.viewEnd];
    $('#dist-zoom-label').textContent = t('dist.range', {
      days: state.viewEnd - state.viewStart + 1,
    });
    const track = $('#dist-zoom-track');
    const denom = Math.max(1, last);
    track.style.setProperty('--range-start', (state.viewStart / denom * 100) + '%');
    track.style.setProperty('--range-end', (state.viewEnd / denom * 100) + '%');
  }

  function renderDistribution() {
    renderDistZoomControls();
    const proto = state.proto, date = state.dates[state.index];
    const days = state.distributions[proto], series = state.distSeries[proto];
    const entry = days && days.get(date);
    $('#dist-meta').textContent = entry ? t('dist.meta', {
      date, as: fmtInt(entry.as_count), org: fmtInt(entry.org_count),
    }) : (state.distErrors[proto] ? t('dist.failed', { msg: state.distErrors[proto] })
      : (days && days.size === 0 ? t('dist.empty') : date));
    const charts = [
      ['#stack-as-prefix', '#stack-tip-as-prefix', '#stack-legend-as-prefix', 'as_prefix', 'prefix', true],
      ['#stack-as-space', '#stack-tip-as-space', '#stack-legend-as-space', 'as_space', 'space', true],
      ['#stack-org-prefix', '#stack-tip-org-prefix', '#stack-legend-org-prefix', 'org_prefix', 'prefix', true],
      ['#stack-org-space', '#stack-tip-org-space', '#stack-legend-org-space', 'org_space', 'space', true],
    ];
    for (const [svg, tip, legend, key, metric, showX] of charts) {
      $(svg).innerHTML = '';
      $(legend).innerHTML = '';
      $(legend).dataset.key = '';
      $(tip).hidden = true;
      if (days && days.size && series && series[key]) {
        drawStacked(svg, tip, legend, days, series[key], key, metric, showX);
      }
    }
  }

  /* ---------- 播放 ---------- */
  function togglePlay() {
    state.playing = !state.playing;
    const btn = $('#play-btn');
    btn.textContent = state.playing ? t('btn.pause') : t('btn.play');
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
    renderCharts();
    renderTimeline();
    renderStats();
    renderDistribution();
    ensureDistribution(state.proto);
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
      if (state.dates.length) renderDistribution();
    };
  }

  /* ---------- 语言 ---------- */
  function initLang() {
    // 官网默认英文；用户手动切换过则以 localStorage 为准
    const saved = localStorage.getItem('frp-lang');
    state.lang = (saved === 'zh' || saved === 'en') ? saved : 'en';
  }

  function applyI18n() {
    document.documentElement.lang = state.lang === 'zh' ? 'zh-CN' : 'en';
    document.title = t('page.title');
    document.querySelectorAll('[data-i18n]').forEach(n => { n.textContent = t(n.dataset.i18n); });
    document.querySelectorAll('[data-i18n-title]').forEach(n => { n.title = t(n.dataset.i18nTitle); });
    document.querySelectorAll('[data-i18n-placeholder]').forEach(n => { n.placeholder = t(n.dataset.i18nPlaceholder); });
    document.querySelectorAll('[data-i18n-aria]').forEach(n => { n.setAttribute('aria-label', t(n.dataset.i18nAria)); });
    $('#docs-link').href = state.lang === 'zh' ? 'README.zh.md' : 'README.md';
    $('#lang-btn').textContent = state.lang === 'zh' ? 'EN' : '中文';
    $('#play-btn').textContent = state.playing ? t('btn.pause') : t('btn.play');
  }

  /* ---------- 事件绑定 ---------- */
  function bind() {
    $('#lang-btn').onclick = () => {
      state.lang = state.lang === 'zh' ? 'en' : 'zh';
      localStorage.setItem('frp-lang', state.lang);
      applyI18n();
      renderAll();
    };
    $('#date-range').addEventListener('input', e => {
      gotoIndex(Number(e.target.value));
    });
    $('#prev-day').onclick = () => gotoIndex(state.index - 1);
    $('#next-day').onclick = () => gotoIndex(state.index + 1);
    $('#play-btn').onclick = togglePlay;
    $('#scope').onchange = e => {
      state.scope = e.target.value;
      renderCharts();
    };
    $('#dist-zoom-reset').onclick = resetDistZoom;
    // 单击会重绘 SVG，dblclick 绑定在稳定的父容器上才能可靠恢复全区间。
    document.querySelectorAll('.stack-box').forEach(box => {
      box.addEventListener('dblclick', evt => { evt.preventDefault(); resetDistZoom(); });
    });
    $('#dist-zoom-start').addEventListener('input', e => {
      state.viewStart = Math.min(Number(e.target.value), state.viewEnd);
      renderDistribution();
    });
    $('#dist-zoom-end').addEventListener('input', e => {
      state.viewEnd = Math.max(Number(e.target.value), state.viewStart);
      renderDistribution();
    });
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
      rid = requestAnimationFrame(() => { renderCharts(); renderDistribution(); });
    });
  }

  /* ---------- 启动 ---------- */
  async function main() {
    initTheme();
    initLang();
    applyI18n();
    bind();
    try {
      await loadProtocols();
      await loadData();
    } catch (err) {
      $('#chart-sub').textContent = err.message;
      return;
    }
    readHash();
    if (!PRIMARY_KEYS.includes(state.proto)) setViewForProto(state.proto);
    renderAll();
  }

  main();
})();