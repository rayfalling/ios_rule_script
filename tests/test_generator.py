import json
from pathlib import Path
import re
import unittest

from generator.build import assemble, guard, check, SPECS
from generator.parse import parse, compact
from generator.render import read, project, adrows


class GeneratorTests(unittest.TestCase):
    def test_known_formats(self):
        sample = """
payload:
  - 'DOMAIN,One.example'
  - '+.two.example'
HOST-SUFFIX,three.example,policy
192.0.2.5/24
IP6-CIDR,2001:db8::/32,DIRECT
||ads.example^
@@||allowed.example^
"""
        self.assertEqual(parse(sample), {
            'DOMAIN,one.example', 'DOMAIN-SUFFIX,two.example', 'DOMAIN-SUFFIX,three.example',
            'IP-CIDR,192.0.2.0/24,no-resolve', 'IP-CIDR6,2001:db8::/32,no-resolve',
            'DOMAIN-SUFFIX,ads.example'})
        self.assertEqual(parse(sample, True), {'DOMAIN,allowed.example'})

    def test_reject_unsafe_or_unknown_data(self):
        self.assertEqual(parse('IP-CIDR,0.0.0.0/0\nDOMAIN,*.com\nMATCH,DIRECT\n'
                               '||host.example^$third-party\n<script>alert(1)</script>\n'
                               'URL-REGEX,^https://bad.example,reject\nDOMAIN,../bad'), set())

    def test_compaction(self):
        values = {'DOMAIN,child.a.test', 'DOMAIN-SUFFIX,a.test',
                  'DOMAIN,deny.test', 'DOMAIN,keep.test',
                  'IP-CIDR,192.0.2.0/25,no-resolve', 'IP-CIDR,192.0.2.128/25,no-resolve'}
        self.assertEqual(compact(values, set(), {'DOMAIN-SUFFIX,deny.test'},
                                 ['DOMAIN与DOMAIN--SUFFIX合并', 'IP--CIDR(6)合并']),
                         {'DOMAIN-SUFFIX,a.test', 'DOMAIN,keep.test', 'IP-CIDR,192.0.2.0/24,no-resolve'})

    def test_projections(self):
        rules = ['DOMAIN-SUFFIX,x.example', 'DOMAIN-KEYWORD,alpha',
                 'IP-CIDR6,2001:db8::/32,no-resolve', 'IP-CIDR,192.0.2.0/24,no-resolve']
        variants = ['_Domain.yaml', '_IP.yaml', '.yaml']
        self.assertEqual(list(project(rules, '.yaml', variants)), ['  - DOMAIN-KEYWORD,alpha'])
        self.assertEqual(list(project(rules, '_Domain.yaml', variants)), ["  - '+.x.example'"])
        self.assertEqual(list(project(rules, '_IP_No_IPv6.yaml', variants)), ["  - '192.0.2.0/24'"])
        self.assertEqual(adrows(rules), ['||x.example^'])

    def test_full_refresh_and_failure(self):
        spec = {'sources': ['x'], 'include': [], 'exclude': [], 'flags': []}
        graph = {'X':spec, 'Y':dict(spec, sources=[], include=['X'])}
        for name in ('first.test', 'second.test'):
            values = {'DOMAIN,' + name}
            self.assertEqual(assemble(graph, {('x', False): values})['Y'], values)
        with self.assertRaises(ValueError):
            guard('test', set(range(100)), set(range(40)))
        with self.assertRaises(ValueError):
            guard('test', {'previous'}, set())
        with self.assertRaises(ValueError):
            assemble({'empty': dict(spec, sources=[])}, {})

    def test_local_ai(self):
        for key in ('OpenRouter', 'Groq', 'Claude', 'Copilot', 'Gemini', 'Anthropic'):
            self.assertEqual(parse(read(Path('source/rule/AI') / (key + '.list'))),
                             parse(read(Path('rule/Clash') / key / (key + '.list'))))
        for key, host in [('OpenRouter', 'openrouter.ai'), ('Groq', 'groq.com')]:
            self.assertEqual(parse(read(Path('rule/Clash') / key / (key + '.yaml'))),
                             {'DOMAIN-SUFFIX,' + host})

    def test_rewrite_assets(self):
        files = [p for p in Path('rewrite').rglob('*') if p.is_file()]
        self.assertEqual(len(files), 111)
        dependencies = set()
        for p in files:
            if p.suffix == '.md':
                continue
            text = read(p)
            self.assertNotIn('blackmatrix7/ios_rule_script/master/', text)
            for ref in re.findall(r'rayfalling/ios_rule_script/master/([\w./-]+)', text):
                self.assertTrue(Path(ref).is_file(), (p, ref))
                if ref.startswith('script/'):
                    dependencies.add(ref)
        self.assertEqual(dependencies, {p.as_posix() for p in Path('script').rglob('*.js')})
        self.assertEqual(len(dependencies), 7)

    def test_sources_and_outputs(self):
        specs = json.loads(read(SPECS))
        self.assertFalse(Path('rule/Clash/ProxyLite/ProxyLite_Domain.txt').exists())
        self.assertFalse(Path('config/history.json').exists())
        for name, spec in specs.items():
            self.assertTrue(spec['include'] or spec['sources'], name)
            self.assertFalse(set(spec['exclude'] + spec['include']) - specs.keys())
            for u in spec['sources']:
                self.assertTrue(u.startswith('https://') or (u.startswith('source/rule/') and Path(u).is_file()))
