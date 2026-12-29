"""Only parse data rules. Ignore policies, rewrites, JS, HTML and unknown syntax."""
import ipaddress
import re
from urllib.parse import urlsplit

from .render import DOM

HOST = re.compile(r'(?=.{3,253}$)(?:[a-z0-9_][a-z0-9_-]{0,62}\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]+)$')
ALIAS = {'HOST': 'DOMAIN', 'HOST-SUFFIX': 'DOMAIN-SUFFIX', 'HOST-KEYWORD': 'DOMAIN-KEYWORD',
         'IP6-CIDR': 'IP-CIDR6', 'IP-CIDR6': 'IP-CIDR6'}


def parse_line(raw, allow=False):
    line = raw.strip().removeprefix('- ').split('#', 1)[0].strip().strip('"\'')
    if not line or line.startswith(('!', ';', '//', '[', 'payload:', '<')):
        return
    if allow != line.startswith('@@'):
        return
    line = line.removeprefix('@@')
    if line.startswith('||') and line.endswith('^'):
        kind, value = ('DOMAIN' if allow else 'DOMAIN-SUFFIX'), line[2:-1]
    elif allow:
        return
    elif '://' in line:
        if not line.startswith(('http://', 'https://', 'udp://', 'rtsp://', 'rtmp://')):
            return
        value = urlsplit(line).hostname or ''
        kind = 'IP-CIDR' if re.fullmatch(r'[0-9.]+', value) else 'DOMAIN'
    elif ',' in line:
        kind, value = (x.strip() for x in line.split(',', 2)[:2])
        kind = ALIAS.get(kind.upper(), kind.upper())
    elif '/' in line or re.fullmatch(r'[0-9.]+', line):
        kind, value = 'IP-CIDR', line
    elif line.startswith(('.', '+.', '*.')):
        kind, value = 'DOMAIN-SUFFIX', line.lstrip('+*.')
    else:
        kind, value = 'DOMAIN', line
    if kind in ('DOMAIN', 'DOMAIN-SUFFIX'):
        value = value.lower().rstrip('.')
        if not HOST.fullmatch(value):
            return
    elif kind in ('IP-CIDR', 'IP-CIDR6'):
        network = ipaddress.ip_network(value, strict=False)
        if network.prefixlen < (8 if network.version == 4 else 16) and not network.is_private:
            return
        kind = 'IP-CIDR' if network.version == 4 else 'IP-CIDR6'
        return f'{kind},{network},no-resolve'
    elif kind == 'IP-ASN' and re.fullmatch('[1-9][0-9]{0,9}', value) and int(value) < 2**32:
        return f'IP-ASN,{value},no-resolve'
    elif kind == 'PROCESS-NAME':
        if not re.fullmatch(r'[\w. +()-]{2,128}', value):
            return
    elif kind == 'DOMAIN-KEYWORD':
        if not re.fullmatch(r'[\w.-]{3,100}', value):
            return
    else:
        return
    return kind + ',' + value


def parse(text, allow=False):
    data = set()
    for line in text.splitlines():
        try:
            row = parse_line(line, allow)
            if row:
                data.add(row)
        except ValueError:
            continue
    return data


def parents(name):
    parts = name.split('.')
    for i in range(len(parts) - 1):
        yield '.'.join(parts[i:])


def compact(candidates, fixed, excluded, flags):
    """Reduce new entries without weakening or reordering historical rules."""
    candidates = candidates - fixed - excluded
    blocked = {s.split(',')[1] for s in excluded if s.startswith('DOMAIN-SUFFIX,')}
    fixed_suffix = {s.split(',')[1] for s in fixed if s.startswith('DOMAIN-SUFFIX,')}
    keywords = {s.split(',')[1] for s in candidates if s.startswith('DOMAIN-KEYWORD,')}
    denied_names = {s.split(',')[1] for s in excluded if s.startswith(DOM)}
    deny_parents = {part for name in denied_names for part in parents(name)}
    merged = set()
    networks = {4: [], 6: []}
    for row in sorted(candidates, key=lambda s: (not s.startswith('DOMAIN-SUFFIX,'), len(s))):
        kind, val = row.split(',')[:2]
        if row.startswith(DOM):
            names = list(parents(val))
            if blocked.intersection(names) or (kind == 'DOMAIN-SUFFIX' and val in deny_parents):
                continue
            merge = ('DOMAIN与DOMAIN--SUFFIX合并' if kind == 'DOMAIN' else 'DOMAIN--SUFFIX间合并')
            if merge in flags and fixed_suffix.intersection(names):
                continue
            if kind.replace('-', '--') + '与DOMAIN--KEYWORD合并' in flags:
                if any(k in val for k in keywords):
                    continue
            if kind == 'DOMAIN-SUFFIX':
                fixed_suffix.add(val)
        elif row.startswith(('IP-CIDR,', 'IP-CIDR6,')) and 'IP--CIDR(6)合并' in flags:
            net = ipaddress.ip_network(val)
            networks[net.version].append(net)
            continue
        merged.add(row)
    for version, nets in networks.items():
        label = 'IP-CIDR' if version == 4 else 'IP-CIDR6'
        for net in ipaddress.collapse_addresses(nets):
            merged.add(f'{label},{net},no-resolve')
    return merged - fixed - excluded
