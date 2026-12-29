from pathlib import Path
import json
import tempfile
import unittest
from unittest.mock import patch

from generator.build import SPECS, path
from generator.fetch import cache_path
from generator.render import read, rows
from generator.source_cache import collect, promote, restore, snapshot

A = 'https://example.org/first.list'
B = 'https://example.org/second.list'
SOURCE = {'Example': {'sources': [A, B]}}


class CacheTests(unittest.TestCase):
    def setUp(self):
        area = tempfile.TemporaryDirectory()
        self.addCleanup(area.cleanup)
        self.root = Path(area.name)
        self.work = self.root / 'input'
        self.work.mkdir()
        self.cache = self.root / 'verified'
        self.old = {A: b'DOMAIN,a.example\n', B: b'DOMAIN,b.example\n'}

    def collect(self, errors=None, specs=None):
        with patch('generator.source_cache.fetch', return_value=errors or {}):
            return collect(specs or SOURCE, self.work, False, self.cache)

    def test_keep_failed_source_and_refresh_other(self):
        promote(self.cache, self.old)
        current = b'DOMAIN,fresh.example\n'
        cache_path(self.work, B).write_bytes(current)
        data, good, reused = self.collect({A: 'timeout'})
        self.assertEqual(data[A, False], {'DOMAIN,a.example'})
        self.assertEqual(data[B, False], {'DOMAIN,fresh.example'})
        self.assertEqual(good, {B: current})
        self.assertEqual(set(reused), {A})
        self.assertEqual(restore(self.cache, B), self.old[B])
        promote(self.cache, good)
        self.assertEqual(restore(self.cache, A), self.old[A])
        self.assertEqual(restore(self.cache, B), current)
        cache_path(self.work, A).write_bytes(b'DOMAIN,back.example\n')
        data, _, reused = self.collect()
        self.assertFalse(reused)
        self.assertEqual(data[A, False], {'DOMAIN,back.example'})

    def test_bad_download_does_not_poison_last_good(self):
        promote(self.cache, self.old)
        cache_path(self.work, B).write_bytes(self.old[B])
        for bad in (b'', b'# comments only', b'<html>err</html>\nexample.org', b'\xff'):
            with self.subTest(bad=bad):
                cache_path(self.work, A).write_bytes(bad)
                _, good, reused = self.collect()
                self.assertIn(A, reused)
                self.assertNotIn(A, good)
                self.assertEqual(restore(self.cache, A), self.old[A])

    def test_cold_cache_and_corruption_block_publication(self):
        cache_path(self.work, B).write_bytes(self.old[B])
        with self.assertRaisesRegex(RuntimeError, 'No verified cache'):
            self.collect({A: '404'})
        promote(self.cache, self.old)
        for invalid in (b'broken', snapshot(self.cache, B).read_bytes()):
            snapshot(self.cache, A).write_bytes(invalid)
            with self.assertRaisesRegex(RuntimeError, 'No verified cache'):
                self.collect({A: '503'})

    def test_local_supplements_and_offline_fail_closed(self):
        promote(self.cache, self.old)
        with self.assertRaises(FileNotFoundError):
            self.collect(specs={'demo': {'sources': ['source/rule/missing-for-test.list']}})
        with self.assertRaisesRegex(RuntimeError, 'Incomplete offline'):
            collect(SOURCE, self.work, True, self.cache)

    def test_maintained_supplements(self):
        specs = json.loads(read(SPECS))
        for key, folder, size in [('OpenAI', 'AI', 20), ('TencentVideo', 'TencentVideo', 50)]:
            src = Path(f'source/rule/{folder}/{key}.list')
            self.assertIn(src.as_posix(), specs[key]['sources'])
            kept = set(rows(read(src)))
            self.assertEqual(len(kept), size)
            self.assertTrue(kept.issubset(set(rows(read(path(key))))))

    def test_schedule(self):
        workflow = read(Path('.github/workflows/update.yml'))
        self.assertIn("cron: '0 20 * * *'", workflow)
        self.assertIn('actions/cache@', workflow)
        self.assertIn('path: .source-cache/v1', workflow)
