#!/usr/bin/env python3
"""Turn bench/results.json into bench/TABLE.md (the README tables), bench/summary-*.csv and, if the `plot` binary
(github.com/babang1da/rattle-plot) is on PATH or given as PLOT=..., bench/summary-time.png and bench/summary-mem.png."""
import json, os, subprocess, shutil
here = os.path.dirname(os.path.abspath(__file__))
d = json.load(open(os.path.join(here, 'results.json')))
rows = d['rows']; meta = d['meta']
tools = ['xmlward', 'xmllint', 'lxml', 'ElementTree']
tasks = [('parse', 'parse (build the tree, no output)'), ('stream', 'stream (no tree, count elements)'), ('format', '--format'), ('xpath', 'XPath count'), ('c14n', '--c14n')]
files = [('wiki', 'Wikipedia slice'), ('osm', 'OpenStreetMap'), ('svg', 'big SVG')]
get = lambda f, t, tool: next((r for r in rows if r['file'] == f and r['task'] == t and r['tool'] == tool), None)
out = []
out.append('Wall time in seconds (best of %d) / peak memory in MB. Files: %s. Load average before/after: %s / %s.\n' % (
    meta['n'], ', '.join('%s %.0f MB' % (k, v / 1e6) for k, v in meta.get('files', {}).items()), ', '.join('%.1f' % x for x in meta['loadavg_before']), ', '.join('%.1f' % x for x in meta['loadavg_after'])))
for f, fn in files:
    if not any(r['file'] == f for r in rows): continue
    out.append('**%s**\n' % fn)
    out.append('| task | xmlward | xmllint (libxml2) | Python lxml | ElementTree |')
    out.append('|---|---|---|---|---|')
    for t, tn in tasks:
        cells = []
        for tool in tools:
            r = get(f, t, tool)
            cells.append('-' if not r or r['rc'] != 0 else '%.2f s / %d MB' % (r['best'], r['rss_kb'] / 1024))
        out.append('| %s | %s |' % (tn, ' | '.join(cells)))
    out.append('')
open(os.path.join(here, 'TABLE.md'), 'w').write('\n'.join(out))
for kind, key in (('time', 'best'), ('mem', 'rss_kb')):
    with open(os.path.join(here, 'summary-%s.csv' % kind), 'w') as fh:
        fh.write('case,xmlward,xmllint,lxml\n')
        for f, fn in files:
            for t, tn in tasks:
                vals = []
                for tool in ('xmlward', 'xmllint', 'lxml'):
                    r = get(f, t, tool)
                    vals.append('' if not r or r['rc'] != 0 else ('%.3f' % r['best'] if key == 'best' else '%.1f' % (r['rss_kb'] / 1024)))
                if any(vals): fh.write('%s %s,%s\n' % (f, t, ','.join(vals)))
    title = 'Wall time (s, log scale), lower is better' if kind == 'time' else 'Peak memory (MB, log scale), lower is better'
    spec = 'title %s\nsubtitle xmlward vs xmllint (libxml2 2.15) vs Python lxml; real files, best of %d\ndata summary-%s.csv\nbar x=case y=xmlward,xmllint,lxml\nylog\nylabel %s\nsize 1200 560\nlegend out\nxrot 45\n' % (title, meta['n'], kind, 'seconds' if kind == 'time' else 'MB')
    open(os.path.join(here, 'summary-%s.plot' % kind), 'w').write(spec)
    plot = os.environ.get('PLOT') or shutil.which('plot')
    if plot: print(subprocess.run([plot, os.path.join(here, 'summary-%s.plot' % kind), '-o', os.path.join(here, 'summary-%s.png' % kind)], capture_output=True, text=True).stdout)
print(open(os.path.join(here, 'TABLE.md')).read())
