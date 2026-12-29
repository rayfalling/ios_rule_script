"""Fetch public data only. Never extract or run upstream code."""
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from pathlib import Path
from urllib.parse import unquote
import io
import subprocess
import zipfile

LOCAL = 'https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/'
RAW = 'https://raw.githubusercontent.com/'
LIMIT = 24 << 20


def download(url, limit=LIMIT):
    proc = subprocess.run([
        'curl', '-q', '-fsSL', '--proto', '=https', '--proto-redir', '=https',
        '--max-redirs', '3', '--max-filesize', str(limit), '--connect-timeout', '7',
        '--max-time', '45' if limit > LIMIT else '18', '--retry', '1', '--retry-max-time', '22',
        '--compressed', '--user-agent', 'rayfalling-rule-sync/1', '--', url],
        capture_output=True)
    if proc.returncode or not 0 < len(proc.stdout) <= limit:
        raise ValueError(proc.stderr.decode(errors='replace')[:140] or 'bad size')
    return proc.stdout


def cache_path(cache, url):
    return cache / sha256(url.encode()).hexdigest()


def fetch(urls, cache):
    cache.mkdir(parents=True, exist_ok=True)
    groups = defaultdict(dict)
    singles = []
    errors = {}

    def save(url, data):
        if len(data) > LIMIT or not data or b'\x00' in data or b'<html' in data[:2048].lower():
            raise ValueError('rejected response')
        data.decode('utf-8-sig')
        cache_path(cache, url).write_bytes(data)

    for url in sorted(urls):
        if url.startswith(LOCAL):
            path = Path(url[len(LOCAL):])
            if path.is_file() and path.as_posix().startswith('source/rule/'):
                save(url, path.read_bytes())
            else:
                errors[url] = 'missing local source'
        elif cache_path(cache, url).exists():
            continue
        elif url.startswith(RAW):
            org, repo, branch, path = url[len(RAW):].split('/', 3)
            groups[f'{org}/{repo}/zip/refs/heads/{branch}'][unquote(path)] = url
        else:
            singles.append(url)

    def bulk(pair):
        spec, paths = pair
        if len(paths) < 6:
            return list(paths.values())
        try:
            body = download('https://codeload.github.com/' + spec, 72 << 20)
            with zipfile.ZipFile(io.BytesIO(body)) as z:
                for item in z.infolist():
                    name = item.filename.partition('/')[2]
                    if name in paths and 0 < item.file_size <= LIMIT:
                        try:
                            save(paths[name], z.read(item))
                        except ValueError as exc:
                            errors[paths[name]] = str(exc)
                for url in paths.values():
                    if not cache_path(cache, url).exists():
                        errors.setdefault(url, 'not in branch archive')
            return []
        except (ValueError, zipfile.BadZipFile):
            return list(paths.values())

    def one(url):
        target = url
        if url.startswith('https://github.com/'):
            target = url.replace('https://github.com/', RAW).replace('/blob/', '/')
        try:
            save(url, download(target))
        except ValueError as exc:
            errors[url] = str(exc)

    with ThreadPoolExecutor(5) as pool:
        for remaining in pool.map(bulk, list(groups.items())):
            singles.extend(remaining)
    with ThreadPoolExecutor(10) as pool:
        list(pool.map(one, singles))
    print(f'{len(urls) - len(errors)}/{len(urls)} fetched', flush=True)
    return errors
