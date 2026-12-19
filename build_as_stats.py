#!/usr/bin/env python3
"""统计每日 FRP 前缀所属 AS 的变化，输出 server_routing/analysis/as_stats.json。

口径说明（务必与页面文案一致）：
- AS 归属用 pyasn 对 BGP 表快照做最长前缀匹配，映射文件为
  /data/wct/Routingprefix_Longterm/BGPprefix/latestv6.dat（随每日 RIB 更新）；
- 统计的是“当日结果文件全量前缀”的归属，与 daily_totals.json 同一批前缀；
- as_count = 当日出现前缀的不同 AS 数；new_as = 相对历史累计 AS 集合的新增；
  cumulative_as = 截至当日累计出现过的 AS 数；unmatched = 匹配不到 AS 的前缀数；
- 每次都全量重算（补扫历史日期时累计值才正确），约 1-3 分钟。
- 另外按协议输出 distribution_<协议>.json：AS/组织 × 前缀数/地址空间四种
  时间序列；按整个观测期总量选取固定 Top 10 个真实 AS/组织，Unmatched
  独立占位，每日其余项合并为 Other。series.color_keys 让 AS 使用所属组织颜色。
  供页面绘制可缩放、可高亮的堆叠面积图，按需加载。
- 输出 cloudflare_frp_latest.csv/.txt：最新日期所有 Cloudflare ASN 的 FRP 并集。
"""

import csv
import ipaddress
import json
import os
import re
import sys
import time
from collections import Counter

BASE = os.path.dirname(os.path.abspath(__file__))
SR = os.path.join(BASE, 'server_routing')
OUT = os.path.join(SR, 'analysis', 'as_stats.json')
BGP_DAT = '/data/wct/Routingprefix_Longterm/BGPprefix/latestv6.dat'
ORG_CSV = '/data/wct/IP_locate/as2org.csv'
SCAN_CONFIG = os.environ.get(
    'FRP_SCAN_CONFIG', '/data/wct/Routingprefix_Longterm/scan_ports.conf')


def load_protocol_dirs():
    """按 scan_ports.conf 顺序返回协议目录名；无清单时回退到现有协议目录。"""
    dirs = []
    seen = set()
    if os.path.exists(SCAN_CONFIG):
        with open(SCAN_CONFIG, encoding='utf-8') as f:
            for raw in f:
                line = raw.strip()
                if not line or line.startswith('#'):
                    continue
                parts = line.split('|')
                name = parts[0].strip() if parts else ''
                if name and name not in seen and os.path.isdir(os.path.join(SR, name)):
                    dirs.append(name)
                    seen.add(name)
    if not dirs:
        for name in sorted(os.listdir(SR)):
            if name not in ('raw', 'analysis') and os.path.isdir(os.path.join(SR, name)):
                dirs.append(name)
    return tuple(dirs)


PROTO_DIRS = load_protocol_dirs()
DATE_RE = re.compile(r'(\d{8})\.txt$')
TOP_N = 8
DIST_N = 10


def load_asn_db():
    import pyasn
    if not os.path.exists(BGP_DAT):
        raise SystemExit('BGP 映射文件不存在: %s' % BGP_DAT)
    return pyasn.pyasn(BGP_DAT)


def load_org_db():
    orgs = {}
    with open(ORG_CSV, encoding='utf-8') as f:
        for row in csv.DictReader(f):
            orgs[int(row['as'])] = row['org_name'].strip()
    return orgs


def scan_day(asn_db, path, cache):
    """返回 AS 前缀数/地址空间计数、未匹配数/空间、总数。"""
    asns = Counter()
    spaces = Counter()
    unmatched = 0
    unmatched_space = 0
    total = 0
    with open(path, 'r', errors='ignore') as f:
        for line in f:
            prefix = line.strip()
            if not prefix:
                continue
            total += 1
            plen = int(prefix.rsplit('/', 1)[1]) if '/' in prefix else 128
            space = 1 << (128 - plen)
            asn = cache.get(prefix)
            if asn is None:
                addr = prefix.split('/')[0]
                asn, _ = asn_db.lookup(addr)
                cache[prefix] = asn if asn is not None else 0
            if asn:
                asns[asn] += 1
                spaces[asn] += space
            else:
                unmatched += 1
                unmatched_space += space
    return asns, spaces, unmatched, unmatched_space, total


def org_label(asn, orgs):
    if not asn:
        return '__UNMATCHED__'
    return orgs.get(asn) or 'AS%d (organization unmapped)' % asn


SERIES_KEYS = ('as_prefix', 'as_space', 'org_prefix', 'org_space')


def make_distribution(asns, spaces, unmatched, unmatched_space, total, orgs):
    """保留当日完整计数，随后按全时间轴总量选定稳定的 Top10 层。"""
    as_p = Counter(asns)
    as_s = Counter(spaces)
    if unmatched:
        as_p[0] = unmatched
        as_s[0] = unmatched_space
    org_p = Counter()
    org_s = Counter()
    for asn, count in as_p.items():
        org_p[org_label(asn, orgs)] += count
    for asn, space in as_s.items():
        org_s[org_label(asn, orgs)] += space
    return {
        'as_prefix': as_p, 'as_space': as_s,
        'org_prefix': org_p, 'org_space': org_s,
        'prefixes': total, 'space': sum(as_s.values()),
        'as_count': len(asns), 'org_count': len(org_p),
    }


def top_keys(values, key):
    # Unmatched 是独立解释层，不占用“Top 10 个真实 AS/组织”的名额。
    special = 0 if key.startswith('as_') else '__UNMATCHED__'
    items = [(k, v) for k, v in values.items() if k != special]
    return [k for k, _ in sorted(items, key=lambda kv: (-kv[1], str(kv[0])))[:DIST_N]]


def unmatched_key(key, values):
    special = 0 if key.startswith('as_') else '__UNMATCHED__'
    return special if special in values else None


def series_label(key, value):
    if key.startswith('as_'):
        return '__UNMATCHED__' if not value else 'AS%d' % value
    return value


def stack_values(values, keys, key, include_unmatched, stringify=False):
    """Top10 → Unmatched → Other；值顺序与 labels/color_keys 完全对齐。"""
    selected = [values.get(k, 0) for k in keys]
    special = 0 if key.startswith('as_') else '__UNMATCHED__'
    # 是否保留这一层由全时间轴决定；当日为 0 也必须占位，否则数组会错位。
    if include_unmatched:
        selected.append(values.get(special, 0))
    selected.append(sum(values.values()) - sum(selected))
    return [str(v) if stringify else v for v in selected]


def write_cloudflare_latest(asn_db, cache, orgs, latest_iso):
    """按前缀取全部协议并集，protocols 列保留命中协议。"""
    records = {}
    ds = latest_iso.replace('-', '')
    for proto in PROTO_DIRS:
        directory = os.path.join(SR, proto)
        for name in os.listdir(directory):
            if ds not in name or not DATE_RE.search(name):
                continue
            with open(os.path.join(directory, name), errors='ignore') as f:
                for line in f:
                    prefix = line.strip()
                    if not prefix:
                        continue
                    asn = cache.get(prefix)
                    if asn is None:
                        asn, _ = asn_db.lookup(prefix.split('/')[0])
                        cache[prefix] = asn if asn is not None else 0
                    org = orgs.get(asn, '')
                    if 'cloudflare' not in org.lower():
                        continue
                    row = records.setdefault(prefix, {
                        'asn': asn, 'org': org, 'protocols': set(),
                    })
                    row['protocols'].add(proto)
    ordered = sorted(records, key=lambda p: (
        records[p]['asn'], int(ipaddress.IPv6Network(p).network_address),
        ipaddress.IPv6Network(p).prefixlen))
    csv_path = os.path.join(SR, 'analysis', 'cloudflare_frp_latest.csv')
    txt_path = os.path.join(SR, 'analysis', 'cloudflare_frp_latest.txt')
    with open(csv_path, 'w', encoding='utf-8', newline='') as f:
        writer = csv.writer(f, lineterminator='\n')
        writer.writerow(['date', 'prefix', 'prefix_length', 'address_space',
                         'asn', 'org_name', 'protocols'])
        for prefix in ordered:
            row = records[prefix]
            plen = int(prefix.rsplit('/', 1)[1])
            protocols = '|'.join(p for p in PROTO_DIRS if p in row['protocols'])
            writer.writerow([latest_iso, prefix, plen, 1 << (128 - plen),
                             row['asn'], row['org'], protocols])
    with open(txt_path, 'w') as f:
        for prefix in ordered:
            f.write(prefix + '\n')
    per_proto = {p: sum(p in r['protocols'] for r in records.values()) for p in PROTO_DIRS}
    per_proto = {p: v for p, v in per_proto.items() if v}
    per_as = Counter(r['asn'] for r in records.values())
    total_space = sum(1 << (128 - int(p.rsplit('/', 1)[1])) for p in ordered)
    print('Cloudflare %s: 并集 %d 前缀，协议 %s，ASN %s，空间 %d' % (
        latest_iso, len(ordered), per_proto, dict(sorted(per_as.items())), total_space))


def main():
    t0 = time.time()
    asn_db = load_asn_db()
    orgs = load_org_db()
    cache = {}
    result = {
        '_meta': {
            'mapping': os.path.basename(BGP_DAT),
            'mapping_mtime': time.strftime('%Y-%m-%d',
                                           time.localtime(os.path.getmtime(BGP_DAT))),
            'generated': time.strftime('%Y-%m-%d %H:%M'),
            'note': 'AS attribution by longest-prefix match against the BGP snapshot; '
                    'historical days use the same mapping and may drift as BGP changes.',
        }
    }

    for proto in PROTO_DIRS:
        d = os.path.join(SR, proto)
        if not os.path.isdir(d):
            continue
        files = []
        for name in os.listdir(d):
            m = DATE_RE.search(name)
            if m and os.path.getsize(os.path.join(d, name)) > 0:
                ds = m.group(1)
                files.append(('%s-%s-%s' % (ds[:4], ds[4:6], ds[6:]), name))
        files.sort()

        seen = set()
        rows = []
        raw_days = {}
        totals = {key: Counter() for key in SERIES_KEYS}
        for iso, name in files:
            asns, spaces, unmatched, unmatched_space, total = scan_day(
                asn_db, os.path.join(d, name), cache)
            raw_days[iso] = make_distribution(
                asns, spaces, unmatched, unmatched_space, total, orgs)
            for key in SERIES_KEYS:
                totals[key].update(raw_days[iso][key])
            as_count = len(asns)
            new_as = len(set(asns) - seen)
            seen |= set(asns)
            rows.append({
                'date': iso,
                'as_count': as_count,
                'new_as': new_as,
                'cumulative_as': len(seen),
                'unmatched': unmatched,
                'total': total,
                'top': [[asn, cnt] for asn, cnt in asns.most_common(TOP_N)],
            })
        result[proto] = rows
        selected = {key: top_keys(totals[key], key) for key in SERIES_KEYS}
        series = {}
        for key in SERIES_KEYS:
            special = unmatched_key(key, totals[key])
            keys = list(selected[key]) + ([] if special is None else [special])
            series[key] = {
                'labels': [series_label(key, k) for k in keys] + ['__OTHER__'],
                # AS 与组织图使用同一 color_key：同一组织在两张图中颜色一致。
                'color_keys': [org_label(k, orgs) if key.startswith('as_') else k
                               for k in keys] + ['__OTHER__'],
            }
        distribution = {}
        for iso, raw in raw_days.items():
            distribution[iso] = {
                'prefixes': raw['prefixes'], 'space': str(raw['space']),
                'as_count': raw['as_count'], 'org_count': raw['org_count'],
            }
            for key in SERIES_KEYS:
                distribution[iso][key] = stack_values(
                    raw[key], selected[key], key,
                    unmatched_key(key, totals[key]) is not None,
                    stringify=key.endswith('_space'))
        dist_out = os.path.join(SR, 'analysis', 'distribution_%s.json' % proto)
        with open(dist_out, 'w') as f:
            json.dump({'_meta': result['_meta'], 'top_scope': 'whole_timeline',
                       'series': series, 'days': distribution}, f,
                      separators=(',', ':'))
        if rows:
            print('%s: %d 天，最后一天 AS=%d 累计=%d unmatched=%d，分布文件 %.1f KB' % (
                proto, len(rows), rows[-1]['as_count'], rows[-1]['cumulative_as'],
                rows[-1]['unmatched'], os.path.getsize(dist_out) / 1024.0))
        else:
            print('%s: 无数据（已生成空分布文件）' % proto)

    latest = max(result[p][-1]['date'] for p in PROTO_DIRS if result.get(p))
    write_cloudflare_latest(asn_db, cache, orgs, latest)

    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    with open(OUT, 'w') as f:
        json.dump(result, f, separators=(',', ':'))
    size = os.path.getsize(OUT)
    print('写入 %s（%.1f KB），耗时 %.1f s' % (OUT, size / 1024.0, time.time() - t0))
    return 0


if __name__ == '__main__':
    sys.exit(main())