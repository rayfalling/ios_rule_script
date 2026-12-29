"""Extract the recipe book from immutable Git objects. Run at repository root."""
import json
import re
import subprocess as sp
from pathlib import Path, PurePosixPath

BASE = '0b6897dc17e0c513d25449c935a9694818e32f0c'
HISTORY = [
    '24673d8b20a2a54957da3391ee2a5fcafa2b7a95',
    '4b09d31e8f32d3c41a5c85d91eada2b8912ae12f',
    'b87c8c1debb86bb53a7a7bcb350525e24b1e42aa',
    '510886274cee97a0031b656cbef374fe23f37b92',
    '0fa60782abfe70f58da510e90d9086136cf0d855',
    '9b5d31e8e7edbaa4dbf75a98893e75de695c4348',
]


def blobs(commit, suffix):
    tree = sp.check_output(['git', 'ls-tree', '-rz', commit, 'rule/Clash']).decode()
    entries = {}
    for entry in tree.split('\0'):
        if entry.endswith(suffix):
            meta, path = entry.split('\t', 1)
            entries[path] = meta.split()[-1]
    with sp.Popen(['git', 'cat-file', '--batch'], stdin=sp.PIPE, stdout=sp.PIPE) as proc:
        for path, sha in entries.items():
            proc.stdin.write((sha + '\n').encode())
            proc.stdin.flush()
            size = int(proc.stdout.readline().split()[-1])
            data = proc.stdout.read(size)
            if proc.stdout.read(1) != b'\n':
                raise RuntimeError(path)
            yield path, data.decode('utf-8-sig').replace('\r\n', '\n')
        proc.stdin.close()


def urls(doc):
    return sorted(set(re.findall(r'^- (https?://\S+)', doc, re.M)))


def table(doc, tag):
    match = re.search(r'^\|\s*' + tag + r'\s*\|.*\n\|[- |]+\n((?:\|.*\n)+)', doc, re.M)
    return sorted(x.strip() for x in match[1].split('|') if x.strip()) if match else []


def main():
    historical = {}
    for commit in HISTORY:
        for path, doc in blobs(commit, '/README.md'):
            key = path[11:-10]
            for url in urls(doc):
                historical.setdefault(key, {})[url] = commit
    sets = {}
    for path, doc in blobs(BASE, '/README.md'):
        key = path[11:-10]
        if not key:
            continue
        folder = Path('rule/Clash') / key
        name = folder.name
        assert (folder / (name + '.list')).is_file(), path
        current = urls(doc)
        variants = sorted(p.name[len(name):] for p in folder.iterdir()
                          if p.is_file() and p.suffix in ('.txt', '.yaml', '.list'))
        sets[key] = dict(sources=current, include=table(doc, '子规则'),
                         exclude=table(doc, '排除规则'), outputs=variants,
                         flags=re.findall(r'badge/-([^/]+?)-\w+\)', doc))
    assert len(sets) == 689
    for key, item in sets.items():
        for field in ('include', 'exclude'):
            for i, name in enumerate(item[field]):
                if name not in sets:
                    candidates = [k for k in sets if k.endswith('/' + name)]
                    if len(candidates) == 1:
                        item[field][i] = candidates[0]
                    elif key + '/' + name in sets:
                        item[field][i] = key + '/' + name
    retired = {k: {u: h for u, h in historical.get(k, {}).items()
                   if u not in item['sources']} for k, item in sets.items()}
    audit = dict(base=BASE, commits=HISTORY, last_seen={k: v for k, v in retired.items() if v})
    for name, obj in [('rules', sets), ('history', audit)]:
        Path('config/' + name + '.json').write_text(
            json.dumps(obj, ensure_ascii=False, indent=2, sort_keys=True) + '\n',
            encoding='utf-8', newline='\n')
    print(len(sets), 'groups,', len(audit['last_seen']), 'with retired sources')


if __name__ == '__main__':
    main()
