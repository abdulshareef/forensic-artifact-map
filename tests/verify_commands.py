#!/usr/bin/env python3
"""Run/parse every recipe command and record what was actually verified in command_status.json.
Run on a disposable Linux machine only. Usage: python3 tests/verify_commands.py [path-to-pwsh]"""
import json, os, re, shutil, subprocess, sys, tempfile
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from data.recipes import RECIPES

SKIP_RUN = {'MEM', 'PCAP', 'FIRMWARE', 'EXTERNAL'}  # need hardware, privileges or internet

def fixtures(base):
    def w(p, text):
        p = os.path.join(base, p); os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, 'w', encoding='utf-8') as f: f.write(text)
        return os.path.dirname(p)
    w('logs/chat.log', 'hello\u200bworld\n'); w('trace/t.json', '{"type":"tool_use"}\n'); w('mem/notes.md', 'note\n')
    w('docs/a.txt', 'doc\n'); w('model/w.pt', 'x'); w('data/train.jsonl', '{}\n'); w('gw/usage.log', 'u\n'); w('repo/mcp.json', '{}\n'); w('repo/prompt.txt', 'v1\n')
    repo = os.path.join(base, 'repo')
    for c in (['init', '-q'], ['add', '.'], ['-c', 'user.name=t', '-c', 'user.email=t@t', 'commit', '-qm', 'i']):
        subprocess.run(['git', '-C', repo] + c, check=True, capture_output=True)
    return {'<path>': base + '/docs', '<YYYY-MM-DD>': '2020-01-01', '<log-dir>': base + '/logs', '<trace-dir>': base + '/trace',
        '<memory-dir>': base + '/mem', '<document-dir>': base + '/docs', '<model-dir>': base + '/model', '<dataset-dir>': base + '/data',
        '<gateway-log-dir>': base + '/gw', '<home-or-repo>': repo, '<repo>': repo, '<prompt-file>': 'prompt.txt'}

def size(d):
    return sum(os.path.getsize(os.path.join(r, f)) for r, _, fs in os.walk(d) for f in fs if not os.path.islink(os.path.join(r, f)))

def main():
    pwsh = sys.argv[1] if len(sys.argv) > 1 else shutil.which('pwsh')
    status, failures = {}, []
    with tempfile.TemporaryDirectory() as base:
        sub = fixtures(base)
        for rid, r in RECIPES.items():
            for plat, cmd in r['commands'].items():
                key = rid + ':' + plat
                if plat == 'linux':
                    for k, v in sub.items(): cmd = cmd.replace(k, v)
                    if subprocess.run(['bash', '-n', '-c', re.sub(r'<[A-Za-z][\w/ .-]*>', 'x', cmd)], capture_output=True).returncode:
                        failures.append(key); continue
                    status[key] = 'syntax-checked, not run'
                    if rid in SKIP_RUN or '<' in cmd.replace('-newermt', ''): continue
                    out = os.path.join(base, 'out', rid); os.makedirs(out)
                    p = subprocess.run(['bash', '-c', cmd.replace('sudo ', '')], env=dict(os.environ, OUT=out), capture_output=True, text=True, timeout=300)
                    if p.returncode == 0 and size(out): status[key] = 'ran on Linux, produced output'
                    else: status[key] = 'syntax-checked, produced no output in test environment'
                elif plat in ('windows', 'm365') and pwsh:
                    text = cmd
                    for ph in ('<interface>', '<file>', '<path>', '<date>'): text = text.replace(ph, 'x')
                    src = os.path.join(base, 'c.ps1')
                    with open(src, 'w') as f: f.write(text)
                    chk = "$e=$null;$t=$null;[void][System.Management.Automation.Language.Parser]::ParseFile('%s',[ref]$t,[ref]$e);exit $e.Count" % src
                    if subprocess.run([pwsh, '-NoProfile', '-Command', chk]).returncode: failures.append(key)
                    else: status[key] = 'syntax-checked only, not run on Windows'
                elif plat == 'aws' and shutil.which('aws'):
                    text = cmd.split(' > ')[0]
                    for ph in ('<start>', '<end>'): text = text.replace(ph, '2026-01-01T00:00:00Z')
                    text = text.replace('<volume-id>', 'vol-1').replace('<id>', '1')
                    p = subprocess.run(text + ' --generate-cli-skeleton --region ap-south-1', shell=True, capture_output=True, text=True,
                                       env=dict(os.environ, AWS_ACCESS_KEY_ID='x', AWS_SECRET_ACCESS_KEY='x'))
                    if p.returncode: failures.append(key + ' ' + p.stderr[-200:])
                    else: status[key] = 'options accepted by AWS CLI, not run against an account'
                else:
                    status[key] = 'not tested'
        # assertions: planted evidence must actually be found
        for rid, f, want in (('AI-PROMPT', 'hidden_unicode.txt', 'chat.log'), ('AI-TOOLCALL', 'toolcalls.txt', 'tool_use'),
                             ('AI-AGENT', 'agent_configs.sha256', 'mcp.json'), ('AI-MODEL', 'pickle_capable.txt', 'w.pt')):
            p = os.path.join(base, 'out', rid, f)
            if not os.path.exists(p) or want not in open(p, encoding='utf-8').read(): failures.append(rid + ' missed planted evidence')
    with open(os.path.join(ROOT, 'tests', 'command_status.json'), 'w') as f: json.dump(status, f, indent=1, sort_keys=True)
    c = {}
    for v in status.values(): c[v] = c.get(v, 0) + 1
    print(json.dumps(c, indent=1)); print('failures:', failures)
    return 1 if failures else 0

if __name__ == '__main__':
    sys.exit(main())
