#!/usr/bin/env python3
"""Look up what to collect. Stdlib only.
  python3 tools/fam.py T1190 AML.T0051 LLM01:2026     python3 tools/fam.py --search "web shell" """
import json, os, sys
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from data.recipes import RECIPES

def main(argv):
    with open(os.path.join(ROOT, 'mapping.json'), encoding='utf-8') as f:
        entries = json.load(f)['entries']
    if argv[:1] == ['--search']:
        q = ' '.join(argv[1:]).lower()
        for e in entries:
            if q in e['name'].lower(): print(e['id'], e['name'], '[%s]' % e['framework'])
        return 0
    if not argv:
        print(__doc__); return 2
    found = []
    for a in argv:
        hit = [e for e in entries if e['id'].lower() == a.lower()]
        if not hit:
            print('unknown ID:', a, file=sys.stderr); return 1
        found += hit
    ids = []
    for e in found:
        print('%s %s [%s]' % (e['id'], e['name'], e['framework']))
        ids += e['recipes']
    for i in sorted(dict.fromkeys(ids), key=lambda i: RECIPES[i]['volatility']):
        r = RECIPES[i]
        print('\n[%s] %s (volatility %d)\n  Where: %s\n  Look for: %s\n  Preserve: %s' % (i, r['title'], r['volatility'], r['where'], r['what'], r['preserve']))
        for p, c in r['commands'].items():
            print('  %s$ %s' % (p, c.replace('\n', '\n      ')))
    return 0

if __name__ == '__main__':
    if hasattr(__import__('signal'), 'SIGPIPE'):
        import signal; signal.signal(signal.SIGPIPE, signal.SIG_DFL)
    sys.exit(main(sys.argv[1:]))
