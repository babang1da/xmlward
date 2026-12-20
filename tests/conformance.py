#!/usr/bin/env python3
"""W3C XML Conformance Test Suite runner (well-formedness).

Usage: python3 tests/conformance.py SUITE_DIR [--cmd "BIN --noout"] [--ns-cmd "BIN --noout --strict-namespace"] [--label NAME] [--json out.json] [--fail-list out.txt]

SUITE_DIR is the extracted `xmlconf` directory from https://www.w3.org/XML/Test/xmlts20130923.tar.gz
(`tests/fetch-conformance.sh` downloads it and checks the sha256).

Which tests count (XML 1.0, 5th edition, the headline number):
  * TYPE valid / invalid  -> the document is well-formed, the parser must accept it
  * TYPE not-wf           -> the parser must reject it
  * TYPE error            -> optional behaviour, skipped
  * XML 1.1 tests (VERSION 1.1) and tests whose EDITION list excludes 5 are skipped
  * Namespaces tests (RECOMMENDATION NS1.0) are reported as a separate group
The command is run once per test with the document path appended. Exit status 0 = accepted, anything else = rejected.
Crashes (killed by a signal, or exit codes >= 100 other than the tool's own error codes) and timeouts are counted as failures
and listed separately.
"""
import sys, os, json, subprocess, shlex, collections, urllib.parse
from lxml import etree

def load_tests(suite):
    p = etree.XMLParser(load_dtd=True, resolve_entities=True, no_network=True, huge_tree=True)
    t = etree.parse(os.path.join(suite, 'xmlconf.xml'), p)
    out = []
    for e in t.iter('TEST'):
        base = e.base or (os.path.join(suite, '') )
        if base.startswith('file://'): base = urllib.parse.unquote(base[7:])
        uri = os.path.normpath(os.path.join(os.path.dirname(base) if not base.endswith('/') else base, e.get('URI')))
        if not os.path.exists(uri):  # the suite's ht-bh catalog resolves one directory too deep
            alt = os.path.join(suite, 'eduni', 'misc', os.path.basename(uri))
            if os.path.exists(alt): uri = alt
        out.append(dict(id=e.get('ID'), type=e.get('TYPE'), version=e.get('VERSION'), edition=e.get('EDITION'),
                        rec=e.get('RECOMMENDATION') or '', ns=e.get('NAMESPACE'), ents=e.get('ENTITIES'), path=uri,
                        sections=e.get('SECTIONS') or '', desc=' '.join((e.text or '').split())))
    return out

def applicable(t):
    if t['type'] not in ('valid', 'invalid', 'not-wf'): return None
    if t['version'] == '1.1' or t['rec'] in ('XML1.1', 'NS1.1'): return None
    if t['edition'] and '5' not in t['edition'].split(): return None
    return 'ns' if t['rec'].startswith('NS1.0') else 'xml'

def run(cmd, path, timeout=20):
    try:
        r = subprocess.run(cmd + [path], stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout, cwd=os.path.dirname(path))
    except subprocess.TimeoutExpired:
        return 'timeout'
    if r.returncode < 0 or r.returncode >= 100 or b'panicked' in r.stderr: return 'crash'
    return 'accept' if r.returncode == 0 else 'reject'

def main():
    a = sys.argv[1:]
    if not a: print(__doc__); return 2
    suite = os.path.abspath(a[0]); cmd = None; nscmd = None; label = 'run'; jout = None; fout = None
    i = 1
    while i < len(a):
        if a[i] == '--cmd': cmd = shlex.split(a[i+1]); i += 2
        elif a[i] == '--ns-cmd': nscmd = shlex.split(a[i+1]); i += 2
        elif a[i] == '--label': label = a[i+1]; i += 2
        elif a[i] == '--json': jout = a[i+1]; i += 2
        elif a[i] == '--fail-list': fout = a[i+1]; i += 2
        else: print('bad arg', a[i]); return 2
    tests = load_tests(suite)
    res = collections.defaultdict(lambda: collections.Counter())
    fails = []
    for t in tests:
        grp = applicable(t)
        if grp is None: continue
        c = cmd
        if grp == 'ns' and nscmd: c = nscmd  # namespace group: namespace-aware, strict
        got = run(c, t['path'])
        want = 'reject' if t['type'] == 'not-wf' else 'accept'
        ok = got == want
        key = (grp, t['type'])
        res[grp]['total'] += 1; res[grp]['pass' if ok else 'fail'] += 1
        res[key]['total'] += 1; res[key]['pass' if ok else 'fail'] += 1
        if got in ('crash', 'timeout'): res[grp][got] += 1
        if not ok: fails.append((t['id'], t['type'], got, os.path.relpath(t['path'], suite), t['desc'][:100]))
    summary = {}
    for k, v in res.items():
        name = k if isinstance(k, str) else k[0] + '/' + k[1]
        summary[name] = dict(v)
        summary[name]['pct'] = round(100.0 * v['pass'] / v['total'], 2) if v['total'] else None
    print('== %s ==' % label)
    for name in sorted(summary):
        s = summary[name]
        print('%-14s %5d tests  %5d pass  %4d fail  %6.2f%%  crashes=%d timeouts=%d' % (name, s['total'], s.get('pass',0), s.get('fail',0), s['pct'], s.get('crash', 0), s.get('timeout', 0)))
    if jout: json.dump(dict(label=label, summary=summary, failures=fails), open(jout, 'w'), indent=1)
    if fout: open(fout, 'w').write('\n'.join('\t'.join(map(str, f)) for f in fails) + '\n')
    return 0

if __name__ == '__main__': sys.exit(main())
