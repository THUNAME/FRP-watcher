#!/usr/bin/env python3
"""统计每日 FRP 前缀所属 AS 的变化，输出 server_routing/analysis/as_stats.json。

口径说明（务必与页面文案一致）：
- AS 归属用 pyasn 对 BGP 表快照做最长前缀匹配，映射文件为
  /data/wct/Routingprefix_Longterm/BGPprefix/latestv6.dat（随每日 RIB 更新）；
- 统计的是“当日结果文件全量前缀”的归属，与 daily_totals.json 同一批前缀；
- as_count = 当日出现前缀的不同 AS 数；new_as = 相对历史累计 AS 集合的新增；
  cumulative_as = 截至当日累计出现过的 AS 数；unmatched = 匹配不到 AS 的前缀数；
- 每次都全量重算（补扫历史日期时累计值才正确），约 1-3 分钟。
"""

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
PROTO_DIRS = ('ICMPv6', 'TCP80', 'TCP443', 'UDP53')
DATE_RE = re.compile(r'(\d{8})\.txt$')
TOP_N = 8


def load_asn_db():
    import pyasn
    if not os.path.exists(BGP_DAT):
        raise SystemExit('BGP 映射文件不存在: %s' % BGP_DAT)
    return pyasn.pyasn(BGP_DAT)


def scan_day(asn_db, path, cache):
    """返回 (Counter(asn -> 前缀数), unmatched, total)。cache 缓存前缀->ASN。"""
    asns = Counter()
    unmatched = 0
    total = 0
    with open(path, 'r', errors='ignore') as f:
        for line in f:
            prefix = line.strip()
            if not prefix:
                continue
            total += 1
            asn = cache.get(prefix)
            if asn is None:
                addr = prefix.split('/')[0]
                asn, _ = asn_db.lookup(addr)
                cache[prefix] = asn if asn is not None else 0
            if asn:
                asns[asn] += 1
            else:
                unmatched += 1
    return asns, unmatched, total


def main():
    t0 = time.time()
    asn_db = load_asn_db()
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
        for iso, name in files:
            asns, unmatched, total = scan_day(asn_db, os.path.join(d, name), cache)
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
        print('%s: %d 天，最后一天 AS=%d 累计=%d unmatched=%d' % (
            proto, len(rows), rows[-1]['as_count'], rows[-1]['cumulative_as'],
            rows[-1]['unmatched']) if rows else '%s: 无数据' % proto)

    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    with open(OUT, 'w') as f:
        json.dump(result, f, separators=(',', ':'))
    size = os.path.getsize(OUT)
    print('写入 %s（%.1f KB），耗时 %.1f s' % (OUT, size / 1024.0, time.time() - t0))
    return 0


if __name__ == '__main__':
    sys.exit(main())