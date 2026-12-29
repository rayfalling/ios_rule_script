"""Render providers using the archived filename conventions, including split providers."""
from collections import Counter
from pathlib import Path
import re

ROOT = Path('rule/Clash')
AD = Path('rule/AdGuard')
DOM = ('DOMAIN,', 'DOMAIN-SUFFIX,')
IP = ('IP-CIDR,', 'IP-CIDR6,', 'IP-ASN,')
REPO = 'https://github.com/rayfalling/ios_rule_script'


def path(key, suffix='.list'):
    return ROOT / key / (Path(key).name + suffix)


def read(file):
    return file.read_text(encoding='utf-8-sig')


def write(file, text):
    file.write_text(text, encoding='utf-8', newline='\n')


def rows(text):
    return [line for line in text.splitlines() if line and not line.startswith('#')]


def project(rules, variant, outputs):
    domain = variant.startswith('_Domain')
    ip = variant.startswith('_IP')
    split = variant in ('.yaml', '_No_Resolve.yaml')
    yaml = variant.endswith('.yaml')
    resolve = yaml and '_No_Resolve' not in variant
    for line in rules:
        if '_No_IPv6' in variant and (line.startswith('IP-CIDR6,') or (ip and line.startswith('IP-ASN,'))):
            continue
        if domain or ip:
            if not line.startswith(DOM if domain else IP):
                continue
            val = line.split(',')[1]
            if line.startswith('DOMAIN-SUFFIX,'):
                val = ('.' if variant == '_Domain.txt' else '+.') + val
            yield "  - '" + val + "'" if yaml else val
        else:
            if split and (('_IP.yaml' in outputs and line.startswith(IP)) or
                          ('_Domain.yaml' in outputs and line.startswith(DOM))):
                continue
            if resolve:
                line = line.removesuffix(',no-resolve')
            yield '  - ' + line if yaml else line


def adrows(rules):
    return ['||' + x.split(',')[1] + '^' for x in rules if x.startswith(DOM)]


def frozen(key, variant):
    # Only present in the July 2022 output layout. Its payload is unrelated to today's list.
    return key == 'ProxyLite' and variant == '_Domain.txt'


def verify(key, spec, rules):
    if not rules:
        raise ValueError(f'{key}: empty list')
    for variant in spec['outputs']:
        if frozen(key, variant):
            if len(rows(read(path(key, variant)))) != 24559:
                raise ValueError('frozen file changed')
            continue
        if variant == '.list':
            continue
        actual = rows(read(path(key, variant)))
        if variant.endswith('.yaml'):
            if actual[0] != 'payload:':
                raise ValueError(key + variant)
            actual = actual[1:]
        expected = list(project(rules, variant, spec['outputs']))
        if actual != expected:
            raise ValueError(f'{key}{variant} expected {len(expected)}, got {len(actual)}, '
                             f'diff {list(set(expected) ^ set(actual))[:2]}')
    ad = AD / key / (key + '.txt')
    if ad.exists():
        actual = [x for x in read(ad).splitlines() if x and not x.startswith('!')]
        if sorted(actual) != sorted(adrows(rules)):
            raise ValueError(f'AdGuard {key}')


def update_doc(folder, counts, stamp):
    f = folder / 'README.md'
    doc = read(f)
    doc = re.sub('最后更新时间：[^\\n]*', '最后更新时间：' + stamp, doc)
    table = ''.join(f'| {k} | {v}  | \n' for k, v in counts.items())
    doc = re.sub(r'(?m)(?:^\| [A-Z6-]+ \| \d+\s*?\| *\n)+', lambda _: table, doc, count=1)
    write(f, doc)


def render(key, spec, rules, stamp):
    name = read(path(key)).splitlines()[0].split(': ', 1)[-1]
    count = dict(sorted(Counter(x.partition(',')[0] for x in rules).items()))
    count['TOTAL'] = len(rules)
    header = f'# NAME: {name}\n# AUTHOR: rayfalling (based on blackmatrix7)\n# REPO: {REPO}\n# UPDATED: {stamp}\n'
    header += ''.join(f'# {k}: {v}\n' for k, v in count.items())
    for v in spec['outputs']:
        if frozen(key, v):
            continue
        payload = '\n'.join(project(rules, v, spec['outputs']))
        if not payload:
            raise ValueError(f'Empty provider {key}{v}')
        write(path(key, v), header + ('payload:\n' if v.endswith('.yaml') else '') + payload + '\n')
    update_doc(ROOT / key, count, stamp)
    out = AD / key / (key + '.txt')
    if out.exists():
        data = adrows(rules)
        head = f'! Title: {key}\n! Author: rayfalling (based on blackmatrix7)\n! Homepage: {REPO}\n'
        write(out, head + f'! Updated: {stamp}\n! Total: {len(data)}\n\n\n' + '\n'.join(data) + '\n')
        update_doc(out.parent, {'DOMAIN-SUFFIX': len(data), 'TOTAL': len(data)}, stamp)
