"""Reconcile trusted historical payloads with live source deltas."""
import argparse
import datetime as dt
import graphlib
import hashlib
import ipaddress
import json
import tempfile
from pathlib import Path
from urllib.parse import urlsplit

from .fetch import cache_path, fetch
from .parse import compact, parse
from .render import AD, DOM, IP, ROOT, path, read, render, rows, verify, write

STATE = Path('config/managed.json')
SPECS = Path('config/rules.json')
AD_NAMES = {'Advertising', 'AdvertisingLite', 'AdvertisingMiTV', 'AdvertisingTest',
            'BlockHttpDNS', 'Privacy'}


def digest(values):
    return hashlib.sha256('\n'.join(values).encode()).hexdigest()


def load_base(lines, state):
    if not state:
        return lines
    if digest(lines) != state['sha256']:
        raise ValueError('unexpected list changes; inspect managed.json before accepting a new baseline')
    return lines[:state['fixed']]


def restrict_networks(news, original):
    """Skip new subnets covered by a fixed network, without enumerating IPs."""
    prefixes = {}
    for line in original:
        if line.startswith(('IP-CIDR,', 'IP-CIDR6,')):
            net = ipaddress.ip_network(line.split(',')[1], strict=False)
            shift = net.max_prefixlen - net.prefixlen
            prefixes.setdefault((net.version, shift), set()).add(int(net.network_address) >> shift)
    result = set()
    for row in news:
        if row.startswith(('IP-CIDR,', 'IP-CIDR6,')):
            net = ipaddress.ip_network(row.split(',')[1])
            if any(v == net.version and shift >= net.max_prefixlen - net.prefixlen
                   and int(net.network_address) >> shift in addrs
                   for (v, shift), addrs in prefixes.items()):
                continue
        result.add(row)
    return result


def reconcile(key, spec, previous, state, inputs, inherited, excluded):
    if 'local' in spec:
        return spec['local'], None, 'current' if previous == spec['local'] else 'updated'
    fixed = load_base(previous, state)
    base = set(fixed)
    fresh = set(inherited)
    usable = []
    for url in spec['sources']:
        items = inputs.get((url, key.endswith('/Direct')))
        if not items:
            continue
        # Similar names or an unrelated replacement file must not seed a category.
        if not items.intersection(base) and not url.startswith(
                'https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/source/rule/'):
            continue
        fresh.update(items)
        usable.append(url)
    if not usable and not inherited:
        return previous, state, 'snapshot' if not spec['sources'] else 'unavailable'
    if state and set(state['sources']) - set(usable):
        return previous, state, 'missing previous source'
    if key == 'ChinaMaxNoIP':
        fresh = {r for r in fresh if not r.startswith(IP)}
    if key in AD_NAMES:
        # A suffix also covers its apex. Avoid emitting duplicate AdGuard entries.
        already = {x.split(',')[1] for x in fixed if x.startswith(DOM)}
        fresh = {x for x in fresh if not x.startswith(DOM) or x.split(',')[1] not in already}
        fresh = {x for x in fresh if not x.startswith('DOMAIN,') or 'DOMAIN-SUFFIX,' + x[7:] not in fresh}
    if all(r.startswith(IP) for r in fixed):
        fresh = {r for r in fresh if r.startswith(IP)}
    # Do not infer new broad wildcard, executable or ASN policies from untrusted feeds.
    fresh = {r for r in fresh if r.startswith(DOM + ('IP-CIDR,', 'IP-CIDR6,'))}
    extra = compact(fresh, base, excluded, spec['flags'])
    extra = restrict_networks(extra, base)
    # We cannot reproduce historical DNS results. For these sets and large deltas
    # accept new names only with corroboration by two independent source owners.
    if '移除无法解析的域名' in spec['flags'] or len(extra - set(previous)) > max(5, len(previous) // 10):
        by_owner = {}
        for url in usable:
            owner = '/'.join(url.split('/')[2:4]) if 'raw.githubusercontent.com' in url else urlsplit(url).hostname
            by_owner.setdefault(owner, set()).update(extra.intersection(inputs[url, key.endswith('/Direct')]))
        corroborated = {x for x in extra if x in inherited or sum(x in v for v in by_owner.values()) >= 2}
        if not corroborated and extra and '移除无法解析的域名' not in spec['flags']:
            return previous, state, 'change limit'
        extra = corroborated
    before = set(previous)
    after = base | extra
    if len(after - before) > max(5, len(previous) // 10) or len(before - after) > max(2, len(previous) // 20):
        return previous, state, 'change limit'
    new = fixed + sorted(extra)
    if new == previous:
        return previous, state, 'current'
    managed = dict(fixed=len(fixed), sources=usable, sha256=digest(new)) if extra else None
    return new, managed, 'updated'


def inventory(specs):
    assert len(specs) == 691 and {f.parent.relative_to(ROOT).as_posix() for f in ROOT.rglob('*.list')} == specs.keys()
    assert {f.stem for f in AD.rglob('*.txt')} == AD_NAMES
    assert sum(len(v['outputs']) for v in specs.values()) == 2200
    assert len([p for p in Path('rewrite').rglob('*') if p.is_file()]) == 111


def run(cache, offline=False, apply=False, check=False, report=None):
    specs = json.loads(read(SPECS))
    # Independent, locally maintained groups are outside the upstream historical inventory.
    for key in ('OpenRouter', 'Groq'):
        src = Path('source/rule/AI') / (key + '.list')
        rules = sorted(parse(read(src)))
        if not rules or set(rules) != set(rows(read(src))):
            raise ValueError(f'Invalid local provider: {src}')
        specs[key] = dict(sources=[], include=[], exclude=[], flags=[], local=rules,
                          outputs=['.list', '.yaml', '_No_Resolve.yaml'])
    inventory(specs)
    managed = json.loads(read(STATE))
    order = graphlib.TopologicalSorter({k: v['include'] + v['exclude'] for k, v in specs.items()})
    urls = set(u for v in specs.values() for u in v['sources'])
    if not check and not offline:
        fetch(urls, cache)
    inputs = {}
    if not check:
        for url in sorted(urls):
            source = cache_path(cache, url)
            if source.exists():
                inputs[url, False] = parse(read(source))
                if 'AdGuardSDNSFilter' in url:
                    inputs[url, True] = parse(read(source), allow=True)
    good = {u for (u, _), data in inputs.items() if data}
    if not check and len(good) < len(urls) * 0.60:
        raise RuntimeError(f'Only {len(good)}/{len(urls)} sources usable. Refusing to publish.')
    stamp = dt.datetime.now(dt.timezone(dt.timedelta(hours=8))).strftime('%Y-%m-%d %H:%M:%S')
    additions, resolved, status, changes = {}, {}, {}, {}
    references = {x for v in specs.values() for x in v['exclude']}
    for key in order.static_order():
        if key not in specs:
            if key not in {'ChinaASN', 'MOOMusic'}:
                raise KeyError(key)
            continue
        spec = specs[key]
        prev = rows(read(path(key)))
        load_base(prev, managed.get(key))
        if check:
            verify(key, spec, prev)
            continue
        # Child snapshots are already folded into the original aggregate.
        inherited = set().union(*(additions.get(k, set()) for k in spec['include']))
        excluded = set().union(*(resolved[k] for k in spec['exclude']))
        if key in ('ChinaMaxNoIP', 'ChinaMaxNoMedia'):
            excluded.update(*(resolved[k] for k in specs['ChinaMax']['exclude']))
        if key == 'AdvertisingTest':
            excluded.update(resolved['Direct'])
        new, state, flag = reconcile(key, spec, prev, managed.get(key), inputs, inherited, excluded)
        status.setdefault(flag, []).append(key)
        additions[key] = set(new[state['fixed']:]) if state else set()
        if key in references:
            resolved[key] = set(new)
        if new != prev:
            changes[key] = [len(set(new) - set(prev)), len(set(prev) - set(new))]
            if apply:
                render(key, spec, new, stamp)
                verify(key, spec, new)
            if state:
                managed[key] = state
            else:
                managed.pop(key, None)
    if check:
        print('Verified 691 Clash groups, 2200 Clash files and 6 AdGuard lists; one frozen legacy TXT.')
        return
    if apply:
        write(STATE, json.dumps(managed, sort_keys=True, indent=2, ensure_ascii=False) + '\n')
    summary = f'{len(good)}/{len(urls)} sources parsed. ' + ' · '.join(
        f'{k}: {len(v)}' for k, v in sorted(status.items()))
    print(summary, flush=True)
    if report:
        sections = [summary, '### Deltas', '|Group|Added|Removed|', '|---|---:|---:|']
        sections += [f'|{k}|{a}|{b}|' for k, (a, b) in sorted(changes.items())]
        for k, values in sorted(status.items()):
            if k not in ('current', 'updated'):
                sections.extend(['', '### ' + k, ', '.join(sorted(values))])
        sections.extend(['', '### Unavailable or unsupported sources'])
        sections.extend('- ' + x for x in sorted(urls - good))
        write(report, '\n'.join(sections) + '\n')


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument('--apply', action='store_true')
    modes.add_argument('--check', action='store_true')
    parser.add_argument('--offline', type=Path, help='Replay a previously downloaded cache')
    parser.add_argument('--report', type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        run(args.offline or Path(tmp), bool(args.offline), args.apply, args.check, args.report)
