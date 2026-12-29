"""Last verified remote payload by exact URL. Local inputs never use this store."""
import gzip
import hashlib
import os
from pathlib import Path
import tempfile
import zlib

from .fetch import LIMIT, LOCAL, cache_path, fetch
from .parse import parse


def decode_source(url, content, needs_allow):
    if not 0 < len(content) <= LIMIT or b'\x00' in content:
        raise ValueError('invalid size or binary input')
    text = content.decode('utf-8-sig')
    if any(marker in text[:2048].lower() for marker in ('<html', '<!doctype html')):
        raise ValueError('unexpected HTML')
    result = {}
    for allow in ([False, True] if needs_allow else [False]):
        data = parse(text, allow=allow)
        if not data:
            raise ValueError('no usable entries')
        result[url, allow] = data
    return result


def snapshot(root, url):
    return cache_path(root, url).with_suffix('.gz')


def checksum(url, content):
    return hashlib.sha256(url.encode() + b'\0' + content).digest()


def restore(root, url):
    with gzip.open(snapshot(root, url), 'rb') as stream:
        digest = stream.read(32)
        content = stream.read(LIMIT + 1)
    if len(content) > LIMIT or digest != checksum(url, content):
        raise ValueError('bad cached payload')
    return content


def promote(root, fresh):
    """Only called after the complete build and format checks succeed."""
    root.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=root) as tmp:
        for url, content in fresh.items():
            dest = snapshot(root, url)
            if dest.is_file():
                try:
                    if restore(root, url) == content:
                        continue
                except (OSError, EOFError, zlib.error, ValueError):
                    pass
            stage = Path(tmp) / dest.name
            stage.write_bytes(gzip.compress(checksum(url, content) + content,
                                            compresslevel=3, mtime=0))
            os.replace(stage, dest)


def collect(specs, work, offline, root):
    urls = {u for spec in specs.values() for u in spec['sources']}
    allow_urls = set(specs.get('AdGuardSDNSFilter/Direct', {}).get('sources', []))
    remote = {u for u in urls if not u.startswith(LOCAL)}
    errors = {} if offline else fetch(remote, work)
    inputs, fresh, fallback, missing = {}, {}, {}, []
    for url in sorted(urls):
        if url not in remote:
            if '..' in Path(url).parts:
                raise ValueError('unsafe local source')
            inputs.update(decode_source(url, Path(url).read_bytes(), url in allow_urls))
            continue
        try:
            if url in errors:
                raise ValueError('download failed')
            content = cache_path(work, url).read_bytes()
            parsed = decode_source(url, content, url in allow_urls)
        except (OSError, ValueError) as exc:
            if offline:
                raise RuntimeError('Incomplete offline dataset: ' + url) from exc
            try:
                parsed = decode_source(url, restore(root, url), url in allow_urls)
            except (OSError, EOFError, ValueError, zlib.error):
                missing.append(url)
                continue
            fallback[url] = 'fetch error' if url in errors else 'invalid response'
            print('Using last verified copy:', url, fallback[url], flush=True)
        else:
            if not offline:
                fresh[url] = content
        inputs.update(parsed)
    if missing:
        raise RuntimeError('No verified cache for failed sources: ' + ', '.join(missing))
    print(f'{len(urls)} inputs verified, {len(remote)} remote, {len(fallback)} cached', flush=True)
    return inputs, fresh, fallback
