import json, os, re, subprocess, sys, unittest
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from data.recipes import RECIPES
from data.mappings import ATLAS, COMPONENT, OWASP

def load():
    with open(os.path.join(ROOT, 'mapping.json'), encoding='utf-8') as f: return json.load(f)['entries']

def fam(*a):
    return subprocess.run([sys.executable, os.path.join(ROOT, 'tools', 'fam.py')] + list(a), capture_output=True, text=True)

class T(unittest.TestCase):
    def test_every_entry_has_valid_recipes(self):
        e = load()
        self.assertGreater(len(e), 900)
        for x in e:
            self.assertTrue(x['recipes'], x['id'])
            self.assertFalse([r for r in x['recipes'] if r not in RECIPES], x['id'])
        self.assertEqual(len({(x['framework'], x['id']) for x in e}), len(e))

    def test_hand_mappings_reference_real_recipes(self):
        for ids in list(ATLAS.values()) + list(COMPONENT.values()) + [i['recipes'].split() for l in OWASP.values() for i in l]:
            self.assertFalse(set(ids) - set(RECIPES), ids)

    def test_owasp_lists_have_ten(self):
        for name, items in OWASP.items(): self.assertEqual(len(items), 10, name)

    def test_every_recipe_is_used(self):
        used = {r for x in load() for r in x['recipes']}
        self.assertFalse(set(RECIPES) - used)

    def test_spot_checks(self):
        by = {x['id']: x['recipes'] for x in load()}
        self.assertIn('APPLOG', by['T1190']); self.assertIn('AI-PROMPT', by['AML.T0051.000']); self.assertIn('AI-AGENT', by['ASI04'])

    def test_internal_links_resolve(self):
        files = [os.path.join(d, f) for d, _, fs in os.walk(ROOT) for f in fs if f.endswith('.md')]
        for p in files:
            with open(p, encoding='utf-8') as f: text = f.read()
            for target in re.findall(r'(?<!\\)\]\(((?!https?:)[^)\s]+)\)', text):
                path, _, anchor = target.partition('#')
                full = os.path.normpath(os.path.join(os.path.dirname(p), path)) if path else p
                self.assertTrue(os.path.exists(full), (p, target))
                if anchor and full.endswith('recipes.md'):
                    with open(full, encoding='utf-8') as f: self.assertIn('<a id="%s">' % anchor, f.read(), (p, target))

    def test_lookup_tool(self):
        r = fam('t1190', 'LLM01:2026'); self.assertEqual(r.returncode, 0, r.stderr); self.assertIn('[APPLOG]', r.stdout)
        self.assertEqual(fam('T0000').returncode, 1)
        self.assertIn('T1505.003', fam('--search', 'web shell').stdout)

if __name__ == '__main__':
    unittest.main()
