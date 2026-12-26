#!/usr/bin/env python3
"""Generate docs/, mapping.csv and mapping.json from official ATT&CK and ATLAS releases.
Usage: python3 tools/build.py <enterprise-attack.json> <ATLAS-latest.yaml>   (needs PyYAML)"""
import csv, json, os, re, shutil, sys
import yaml
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from data.recipes import RECIPES
from data.mappings import COMPONENT, LOGSOURCE, PLATFORM_ONLY, ATLAS, OWASP, EXTRA

def cell(s): return str(s).replace('[', '\\[').replace(']', '\\]').replace('|', '\\|').replace('\n', ' ').replace('<', '&lt;')
def slug(s): return re.sub(r'[^a-z0-9]+', '-', s.lower()).strip('-')
def links(ids, depth): return ', '.join('[%s](%srecipes.md#%s)' % (i, depth, i.lower()) for i in ids)
def write(path, text):
    p = os.path.join(ROOT, path); os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, 'w', encoding='utf-8', newline='\n') as f: f.write(text)

def attack(path):
    objs = json.load(open(path, encoding='utf-8'))['objects']
    by_id = {o['id']: o for o in objs}
    live = [o for o in objs if not o.get('revoked') and not o.get('x_mitre_deprecated')]
    version = next(o['x_mitre_version'] for o in objs if o['type'] == 'x-mitre-collection')
    strategies = {r['target_ref']: by_id[r['source_ref']] for r in live if r['type'] == 'relationship'
                  and r['relationship_type'] == 'detects' and r['source_ref'].startswith('x-mitre-detection-strategy')}
    tactics = {t['x_mitre_shortname']: (t['external_references'][0]['external_id'], t['name']) for t in live if t['type'] == 'x-mitre-tactic'}
    rows = []
    for t in (o for o in live if o['type'] == 'attack-pattern'):
        ref = t['external_references'][0]; plats = t.get('x_mitre_platforms', [])
        strat = strategies.get(t['id']); sources, comps, ids = set(), set(), []
        for a in (strat or {}).get('x_mitre_analytic_refs', []):
            for l in by_id[a].get('x_mitre_log_source_references', []):
                comp = by_id[l['x_mitre_data_component_ref']]['name']
                comps.add(comp); sources.add((l['name'], l.get('channel', '')))
        for c in sorted(comps):
            ids += COMPONENT[c]           # KeyError = an unmapped component: fail loudly
        for name, _ in sorted(sources):
            for prefix, extra in LOGSOURCE.items():
                if name.startswith(prefix): ids += extra
        ids = [i for i in dict.fromkeys(ids) if i not in PLATFORM_ONLY or PLATFORM_ONLY[i] & set(plats)]
        basis = 'official log sources'
        if not ids:
            ids, basis = ['EXTERNAL'], 'no log source published'
        eid = ref['external_id']
        more = [i for i in EXTRA.get(eid, EXTRA.get(eid.split('.')[0], [])) if i not in ids]
        if more: ids, basis = ids + more, basis + ' + author additions'
        rows.append(dict(framework='ATT&CK', id=ref['external_id'], name=t['name'], url=ref['url'],
            tactics=[tactics[p['phase_name']][1] for p in t['kill_chain_phases'] if p['kill_chain_name'] == 'mitre-attack'],
            platforms=plats, recipes=ids, basis=basis,
            detection_strategy=strat['external_references'][0]['external_id'] if strat else '',
            data_components=sorted(comps), log_sources=['%s (%s)' % s if s[1] else s[0] for s in sorted(sources)]))
    return version, sorted(rows, key=lambda r: r['id'])

def atlas(path):
    a = yaml.safe_load(open(path, encoding='utf-8'))
    tactics = {k: v['name'] for k, v in a['tactics'].items()}
    used = {}
    for rel in a['relationships'].values():
        for x in rel.get('achieves', []):
            used.setdefault(x['source'], []).append(tactics.get(x['target'], x['target']))
    rows = []
    for tid, t in a['techniques'].items():
        parent = '.'.join(tid.split('.')[:2])
        ids = ATLAS[tid] if tid in ATLAS else ATLAS[parent]     # KeyError = unmapped technique
        rows.append(dict(framework='ATLAS', id=tid, name=t['name'], url='https://atlas.mitre.org/techniques/' + tid,
            tactics=used.get(tid) or used.get(parent) or ['Unassigned'], platforms=t.get('platforms', []),
            recipes=ids, basis='author mapping'))
    return a['collection']['version'], sorted(rows, key=lambda r: r['id'])

def recipes_md():
    out = ['# Collection recipes\n', 'Read [method.md](method.md) first. Replace `<placeholders>`. Set `OUT` / `$Out` to external evidence storage.\n',
           'Order of volatility: 1 = collect first.\n']
    status = {}
    p = os.path.join(ROOT, 'tests', 'command_status.json')
    if os.path.exists(p): status = json.load(open(p))
    for rid, r in RECIPES.items():
        out.append('\n<a id="%s"></a>\n\n## %s: %s\n' % (rid.lower(), rid, r['title']))
        out.append('- **Volatility:** %d\n- **Where:** %s\n- **Look for:** %s\n- **Preserve:** %s\n' % (r['volatility'], r['where'].replace('<', '&lt;'), r['what'], r['preserve']))
        for plat, cmd in r['commands'].items():
            lang = 'powershell' if plat in ('windows', 'm365') else 'text' if plat == 'cisco' else 'bash'
            out.append('\n**%s** (%s)\n\n```%s\n%s\n```\n' % (plat, status.get(rid + ':' + plat, 'not tested'), lang, cmd))
    return ''.join(out)

def main():
    av, att = attack(sys.argv[1]); lv, atl = atlas(sys.argv[2])
    shutil.rmtree(os.path.join(ROOT, 'docs', 'attack'), ignore_errors=True)
    for rows, folder, title in ((att, 'attack', 'ATT&CK Enterprise ' + av), (atl, 'atlas', 'ATLAS ' + lv)):
        groups = {}
        for r in rows:
            for t in r['tactics']: groups.setdefault(t, []).append(r)
        index = ['# %s\n\n%d techniques. A technique appears under each of its tactics.\n\n| Tactic | Entries |\n| --- | --- |\n' % (title, len(rows))]
        for t, rs in sorted(groups.items()):
            index.append('| [%s](%s.md) | %d |\n' % (t, slug(t), len(rs)))
            body = ['# %s: %s\n\n' % (title, t)]
            if folder == 'attack':
                for r in rs:
                    body.append('## %s %s\n\n[ATT&CK page](%s) · Platforms: %s · Detection strategy: %s\n\n' % (r['id'], cell(r['name']), r['url'], ', '.join(r['platforms']), r['detection_strategy'] or 'none'))
                    body.append('**Collect:** %s%s\n\n' % (links(r['recipes'], '../'), ' (mostly observable only outside your estate)' if r['basis'] == 'no log source published' else ''))
                    if r['log_sources']:
                        body.append('<details><summary>Official log sources (%d)</summary>\n\n%s\n\n</details>\n\n' % (len(r['log_sources']), '\n'.join('- ' + cell(s) for s in r['log_sources'])))
            else:
                body.append('| Technique | Collect |\n| --- | --- |\n')
                body += ['| [%s](%s) %s | %s |\n' % (r['id'], r['url'], cell(r['name']), links(r['recipes'], '../')) for r in rs]
            write('docs/%s/%s.md' % (folder, slug(t)), ''.join(body))
        write('docs/%s/README.md' % folder, ''.join(index))
    ow, owrows = ['# OWASP collection map\n'], []
    for title, items in OWASP.items():
        ow.append('\n## %s\n\n| Risk | Collect | What to prove |\n| --- | --- | --- |\n' % title)
        for i in items:
            ids = i['recipes'].split()
            ow.append('| %s %s | %s | %s |\n' % (i['id'], cell(i['name']), links(ids, ''), cell(i['look_for'])))
            owrows.append(dict(framework=title, id=i['id'], name=i['name'], tactics=[], platforms=[], recipes=ids, basis='author mapping'))
    write('docs/owasp.md', ''.join(ow))
    write('docs/recipes.md', recipes_md())
    rows = att + atl + owrows
    with open(os.path.join(ROOT, 'mapping.csv'), 'w', newline='', encoding='utf-8') as f:
        w = csv.writer(f, lineterminator='\n'); w.writerow(['framework', 'id', 'name', 'tactics', 'platforms', 'recipes', 'basis'])
        for r in rows:
            w.writerow([r['framework'], r['id'], r['name'], '; '.join(r['tactics']), '; '.join(r['platforms']), ' '.join(r['recipes']), r['basis']])
    write('mapping.json', json.dumps(dict(attack_version=av, atlas_version=lv, entries=rows), indent=1) + '\n')
    print('ATT&CK', av, len(att), '| external-only', sum(r['basis'] != 'official log sources' for r in att), '| ATLAS', lv, len(atl), '| OWASP', len(owrows), '| recipes', len(RECIPES))

if __name__ == '__main__':
    main()
