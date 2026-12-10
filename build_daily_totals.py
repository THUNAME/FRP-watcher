#!/usr/bin/env python3
"""统计每个协议每天的“全量”FRP 数量与地址空间，写入
server_routing/analysis/daily_totals.json。

与 analyze_prefixes.py 的口径区别（务必分清）：
- analyze_prefixes.py 的 count/size 是“当日新增（相对历史累计去重集合）”，
  大多数日子只有个位数到几十个；
- 本脚本的 prefixes/space 是“当日结果文件全量”（当天扫到的所有前缀），
  正常在数千个前缀、约 10^32 量级地址空间。

增量更新：daily_totals.json 中已有的日期直接跳过，可反复执行。
"""

import json
import os
import re
import sys

BASE = os.path.dirname(os.path.abspath(__file__))
SR = os.path.join(BASE, 'server_routing')
OUT = os.path.join(SR, 'analysis', 'daily_totals.json')
PROTO_DIRS = ('ICMPv6', 'TCP80', 'TCP443', 'UDP53')
DATE_RE = re.compile(r'(\d{8})\.txt$')


def prefix_space(prefix):
    """单个前缀覆盖的地址数：2^(128 - 掩码长度)。"""
    try:
        return 2 ** (128 - int(prefix.rsplit('/', 1)[1]))
    except (ValueError, IndexError):
        return 0


def scan_file(path):
    count = 0
    space = 0
    with open(path, 'r', errors='ignore') as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            count += 1
            space += prefix_space(line)
    return count, space


def main():
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    data = {}
    if os.path.exists(OUT):
        with open(OUT) as f:
            data = json.load(f)

    added = 0
    for proto in PROTO_DIRS:
        d = os.path.join(SR, proto)
        if not os.path.isdir(d):
            continue
        rows = data.setdefault(proto, [])
        have = {r['date'] for r in rows}
        for name in sorted(os.listdir(d)):
            m = DATE_RE.search(name)
            if not m:
                continue
            ds = m.group(1)
            iso = '%s-%s-%s' % (ds[:4], ds[4:6], ds[6:])
            if iso in have:
                continue
            count, space = scan_file(os.path.join(d, name))
            rows.append({'date': iso, 'prefixes': count, 'space': space})
            added += 1
        rows.sort(key=lambda r: r['date'])

    with open(OUT, 'w') as f:
        json.dump(data, f, separators=(',', ':'))

    summary = ', '.join('%s %d 天' % (k, len(v)) for k, v in data.items())
    print('daily_totals.json: 新增 %d 条，总计 %s' % (added, summary))
    return 0


if __name__ == '__main__':
    sys.exit(main())