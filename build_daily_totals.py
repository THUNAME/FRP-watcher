#!/usr/bin/env python3
"""统计每个协议每天的 FRP 全量、去重新增与累计值，写入：
- server_routing/analysis/daily_totals.json
- server_routing/analysis/protocols.json（页面协议清单）

口径说明：
- prefixes/space 是“当日结果文件全量”；
- new_prefixes/new_space 是相对历史已出现前缀集合的当日新增（去重）；
- cumulative_prefixes/cumulative_space 是截至当日的去重累计值；
- 每次全量重算，保证补扫历史日期后累计值正确，并自动覆盖全部已配置协议。
"""

import json
import os
import re

BASE = os.path.dirname(os.path.abspath(__file__))
SR = os.path.join(BASE, 'server_routing')
OUT = os.path.join(SR, 'analysis', 'daily_totals.json')
MANIFEST_OUT = os.path.join(SR, 'analysis', 'protocols.json')
SCAN_CONFIG = os.environ.get(
    'FRP_SCAN_CONFIG', '/data/wct/Routingprefix_Longterm/scan_ports.conf')
DATE_RE = re.compile(r'(\d{8})\.txt$')
CORE = ('ICMPv6', 'TCP80', 'TCP443', 'UDP53')


def protocol_specs():
    """返回 [(目录名, 结果文件前缀), ...]；优先按扫描清单顺序。"""
    specs = []
    seen = set()
    if os.path.exists(SCAN_CONFIG):
        with open(SCAN_CONFIG, encoding='utf-8') as f:
            for raw in f:
                line = raw.strip()
                if not line or line.startswith('#'):
                    continue
                parts = line.split('|')
                if len(parts) < 4:
                    continue
                name, prefix = parts[0].strip(), parts[3].strip()
                if name and prefix and name not in seen and os.path.isdir(os.path.join(SR, name)):
                    specs.append((name, prefix))
                    seen.add(name)
    if not specs:
        for name in sorted(os.listdir(SR)):
            d = os.path.join(SR, name)
            if not os.path.isdir(d) or name in ('raw', 'analysis'):
                continue
            prefix = name
            for fn in sorted(os.listdir(d)):
                if fn.endswith('.txt') and 'results_' in fn:
                    prefix = fn.split('results_', 1)[0]
                    break
            specs.append((name, prefix))
    return specs


def protocol_label(name):
    if name.startswith('TCP') and name[3:].isdigit():
        return 'TCP/' + name[3:]
    if name.startswith('UDP') and name[3:].isdigit():
        return 'UDP/' + name[3:]
    return name


def protocol_manifest(specs):
    result = []
    for name, prefix in specs:
        if name == 'ICMPv6':
            group = 'core'
        elif name in CORE:
            group = 'core'
        elif name.startswith('TCP'):
            group = 'tcp'
        elif name.startswith('UDP'):
            group = 'udp'
        else:
            group = 'other'
        result.append({
            'key': name,
            'prefix': prefix,
            'label': protocol_label(name),
            'group': group,
        })
    return result


def prefix_space(prefix):
    """单个前缀覆盖的地址数：2^(128 - 掩码长度)。"""
    try:
        return 2 ** (128 - int(prefix.rsplit('/', 1)[1]))
    except (ValueError, IndexError):
        return 0


def scan_file(path, seen):
    """返回当日全量与前缀去重后的新增计数及累计去重计数。"""
    count = 0
    space = 0
    new_count = 0
    new_space = 0
    with open(path, 'r', errors='ignore') as f:
        for line in f:
            prefix = line.strip()
            if not prefix:
                continue
            count += 1
            size = prefix_space(prefix)
            space += size
            if prefix not in seen:
                seen.add(prefix)
                new_count += 1
                new_space += size
    return count, space, new_count, new_space, len(seen)


def main():
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    specs = protocol_specs()
    data = {}

    for proto, _prefix in specs:
        d = os.path.join(SR, proto)
        files = []
        for name in os.listdir(d):
            m = DATE_RE.search(name)
            if not m:
                continue
            ds = m.group(1)
            files.append(('%s-%s-%s' % (ds[:4], ds[4:6], ds[6:]), name))
        files.sort()

        rows = []
        seen = set()
        cumulative_space = 0
        for iso, name in files:
            count, space, new_count, new_space, cum_count = scan_file(
                os.path.join(d, name), seen)
            cumulative_space += new_space
            rows.append({
                'date': iso,
                'prefixes': count,
                'space': space,
                'new_prefixes': new_count,
                'new_space': new_space,
                'cumulative_prefixes': cum_count,
                'cumulative_space': cumulative_space,
            })
        data[proto] = rows

    with open(OUT, 'w') as f:
        json.dump(data, f, separators=(',', ':'))
    with open(MANIFEST_OUT, 'w') as f:
        json.dump(protocol_manifest(specs), f, separators=(',', ':'))

    total_rows = sum(len(v) for v in data.values())
    print('daily_totals.json: %d 个协议，%d 条日记录；protocols.json 已更新'
          % (len(data), total_rows))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
