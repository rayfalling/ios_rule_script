import json
from pathlib import Path
import re
import unittest

from generator.build import reconcile, load_base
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

    def test_state_and_failure(self):
        a, b, c = ['DOMAIN,' + x + '.example' for x in 'abc']
        spec = {'sources': ['one', 'two'], 'flags': []}

        def update(prev, state, values):
            return reconcile('Demo', spec, prev, state, values, set(), set())

        both = {('one', False): {a, b}, ('two', False): {a, c}}
        current, state, label = update([a], None, both)
        self.assertEqual(label, 'updated')
        self.assertEqual(load_base(current, state), [a])
        self.assertEqual(update(current, state, both)[2], 'current')
        self.assertEqual(update(current, state, {('one', False): {a}})[0], current)
        self.assertEqual(update(current, state, {('one', False): {a}, ('two', False): {a}})[0], [a])
        with self.assertRaises(ValueError):
            load_base([a, b], state)
        spike = {a} | {f'DOMAIN,{i}.example' for i in range(50)}
        self.assertEqual(update([a], None, {('one', False): spike})[2], 'change limit')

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

    def test_historical_recipe(self):
        spec = json.loads(read(Path('config/rules.json')))
        self.assertEqual(set(spec['Proxy']['exclude']), {'Claude', 'OpenAI', 'Advertising'})
        self.assertEqual(len(spec['ChinaMax']['sources']), 300)
        self.assertIn('Cloud/AmazonCloud', spec['Cloud/CloudGlobal']['include'])
        self.assertEqual(len(spec['OpenAI']['sources']), 2)
        evidence = json.loads(read(Path('config/history.json')))
        self.assertEqual(len(evidence['commits']), 6)
        self.assertIn('OpenAI', evidence['last_seen'])
