"""Rebuild each provider strictly from its declared live and maintained inputs."""
import argparse
import datetime as dt
import graphlib
import json
import tempfile
from pathlib import Path

from .fetch import LOCAL
from .source_cache import collect, promote
from .parse import compact
from .render import (AD, AD_KEYS, IP, ROOT, adrows, path, project, read, render,
                     rows, verify, write)

SPECS = Path('config/rules.json')
RAW = 'https://raw.githubusercontent.com/rayfalling/ios_rule_script/master/'


def combine(key, spec, inputs, groups):
    if not spec['sources'] and not spec['include']:
        raise ValueError('Orphan group: ' + key)
    raw = set()
    for u in spec['sources']:
        raw.update(inputs[u, key == 'AdGuardSDNSFilter/Direct'])
    for child in spec['include']:
        raw.update(groups[child])
    denied = set().union(*(groups[k] for k in spec['exclude']))
    if key == 'ChinaMaxNoIP':
        raw = {x for x in raw if not x.startswith(IP)}
    elif key in ('ChinaIPs', 'ChinaIPsBGP', 'ChinaIPs/ChinaIPsTest', 'AmazonIP'):
        raw = {x for x in raw if x.startswith(IP[:2])}
    if key in ('Claude', 'Copilot', 'Gemini', 'Anthropic', 'CustomAI'):
        return raw - denied
    return compact(raw, set(), denied, spec['flags'])


def assemble(specs, inputs):
    order = graphlib.TopologicalSorter({k: v['include'] + v['exclude'] for k, v in specs.items()})
    groups = {}
    for k in order.static_order():
        if k not in specs:
            raise KeyError('Missing dependency: ' + k)
        groups[k] = combine(k, specs[k], inputs, groups)
    return groups


def guard(key, before, after):
    if not after:
        raise ValueError(key + ': empty')
    if before and (len(after) < len(before) * .70 or len(after) > max(len(before) * 1.5, len(before) + 10)):
        raise ValueError(f'{key}: abnormal change {len(before)} -> {len(after)}')


def docs(key, spec, data):
    links = [f'- [{path(key, v).name}]({RAW}{path(key,v).as_posix()})' for v in spec['outputs']]
    md = [f'# {key}', '', f'共 {len(data):,} 条规则。', '', '## 订阅', '', *links]
    if '_Classical.yaml' in spec['outputs']:
        md += ['', '完整列表使用 `_Classical.yaml`。按类型拆分的文件分别使用 domain 或 ipcidr。']
    for field, label in [('include','包含'), ('exclude','排除')]:
        if spec[field]:
            md += ['', '## ' + label, '', '、'.join(spec[field])]
    if spec['sources']:
        md += ['', '## 数据来源', ''] + ['- ' + (RAW + u if u.startswith(LOCAL) else u) for u in spec['sources']]
    write(ROOT/key/'README.md', '\n'.join(md) + '\n')
    if key in AD_KEYS:
        write(AD/key/'README.md', f'# {key}\n\n共 {len(adrows(data)):,} 条过滤规则。\n\n'
              f'[订阅]({RAW}rule/AdGuard/{key}/{key}.txt) · [数据来源](../../Clash/{key}/README.md)\n')


def index(base, keys):
    links = [f'- [{k}]({k}/README.md)' for k in sorted(keys, key=str.casefold)]
    write(base/'README.md', f'# {base.name}\n\n共 {len(links)} 组。\n\n' + '\n'.join(links) + '\n')


def check(specs):
    expected = {path(k, v) for k, spec in specs.items() for v in spec['outputs']}
    actual = {f for f in ROOT.rglob('*') if f.is_file() and f.suffix != '.md'}
    if actual != expected:
        raise ValueError('Unexpected files: ' + repr(actual ^ expected))
    if set(AD.rglob('*.txt')) != {AD/k/(k+'.txt') for k in AD_KEYS}:
        raise ValueError('AdGuard file inventory')
    for k, spec in specs.items():
        verify(k, spec, rows(read(path(k))))
    print(f'OK: {len(specs)} groups, {len(actual)} Clash files and {len(AD_KEYS)} AdGuard filters.')


def run(args):
    specs = json.loads(read(SPECS))
    if args.check:
        return check(specs)
    with tempfile.TemporaryDirectory() as tmp:
        inputs, fresh, fallback = collect(specs, args.offline or Path(tmp), bool(args.offline), args.cache_dir)
        groups = assemble(specs, inputs)
    changes = {}
    for key, new in groups.items():
        old = set(rows(read(path(key)))) if path(key).exists() else set()
        guard(key, old, new)
        if old != new:
            changes[key] = (len(new - old), len(old - new))
    if args.apply:
        stamp = dt.datetime.now(dt.timezone(dt.timedelta(hours=8))).strftime('%Y-%m-%d %H:%M:%S')
        for k, spec in specs.items():
            data = sorted(groups[k])
            if k in changes:
                render(k, spec, data, stamp)
            docs(k, spec, data)
        index(ROOT, specs)
        index(AD, AD_KEYS)
        check(specs)
        if fresh:
            promote(args.cache_dir, fresh)
    print(f'{len(changes)} groups changed')
    if args.report:
        report = [f'Checked {len(specs)} groups. Changed {len(changes)}.', '',
                  '|Group|Added|Removed|', '|---|---:|---:|']
        report.extend(f'|{k}|{a}|{b}|' for k,(a,b) in sorted(changes.items()))
        report += ['', f'Last verified copies used: {len(fallback)}']
        report.extend(f'- {url} ({reason})' for url, reason in fallback.items())
        write(args.report, '\n'.join(report) + '\n')


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument('--apply', action='store_true')
    modes.add_argument('--check', action='store_true')
    parser.add_argument('--offline', type=Path)
    parser.add_argument('--cache-dir', type=Path, default=Path('.source-cache/v1'))
    parser.add_argument('--report', type=Path)
    run(parser.parse_args())
