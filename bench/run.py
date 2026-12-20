#!/usr/bin/env python3
"""Benchmark xmlward against xmllint (libxml2), Python lxml (libxml2) and ElementTree (expat).

  python3 bench/fetch-data.py         # once: real files into bench/data/ (Wikipedia dump slice, OpenStreetMap extract, 47 MB SVG)
  python3 bench/run.py [-n 3] [--only wiki,osm,svg] [--xmllint PATH] [--xmlward PATH]

Everything runs sequentially under `nice -n 10`, one process at a time (all tools are single-threaded here). For every cell the command
is run N times; the table keeps the best and the median wall time and the largest peak RSS (wait4). Output: bench/results.json and
bench/results.csv. The load average before and after is recorded because the numbers are only comparable at similar load.
The xmlward binary must be an O3 build (scripts/build.sh); an unoptimised build is 10x slower and says nothing."""
import json, os, sys, time, shutil, platform, subprocess
here = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, here)
from measure import measure

def main():
    a = sys.argv[1:]
    n = 3; only = None
    xw = os.path.join(here, '..', 'bin', 'xmlward'); xl = os.environ.get('XMLLINT') or shutil.which('xmllint')
    i = 0
    while i < len(a):
        if a[i] == '-n': n = int(a[i + 1]); i += 2
        elif a[i] == '--only': only = a[i + 1].split(','); i += 2
        elif a[i] == '--xmllint': xl = a[i + 1]; i += 2
        elif a[i] == '--xmlward': xw = a[i + 1]; i += 2
        else: raise SystemExit('bad argument ' + a[i])
    xw = os.path.abspath(xw)
    data = os.path.join(here, 'data')
    files = [('wiki', 'wiki.xml', "count(//*[local-name()='revision'])", 'revision'),
             ('osm', 'osm.xml', "count(//tag[@k='amenity'])", 'tag'),
             ('svg', 'big.svg', "count(//*[local-name()='path'])", 'path')]
    nice = ['nice', '-n', '10']
    py = [sys.executable, os.path.join(here, 'pytool.py')]
    rows = []
    meta = dict(date=time.strftime('%Y-%m-%d %H:%M:%S %Z'), cpu=[l.split(':')[1].strip() for l in open('/proc/cpuinfo') if l.startswith('model name')][:1],
                nproc=os.cpu_count(), loadavg_before=os.getloadavg(), python=platform.python_version(), n=n)
    try:
        from lxml import etree
        meta['lxml'] = etree.__version__; meta['lxml_libxml2'] = '.'.join(map(str, etree.LIBXML_VERSION))
    except Exception: meta['lxml'] = None
    meta['xmlward'] = subprocess.run([xw, 'version'], capture_output=True, text=True).stdout.strip()
    if xl: meta['xmllint'] = subprocess.run([xl, '--version'], capture_output=True, text=True).stderr.strip().splitlines()[0] if True else ''
    def cell(file, task, tool, cmd, out=None, show=False):
        r = measure(nice + cmd, n, out)
        r.update(file=file, task=task, tool=tool, size=os.path.getsize(os.path.join(data, fname)))
        rows.append(r)
        print('%-5s %-8s %-16s best %7.3fs  median %7.3fs  peak %8.1f MB  rc=%d' % (file, task, tool, r['best'], r['median'], r['rss_kb'] / 1024, r['rc']), flush=True)
    for key, fname, xp, tag in files:
        if only and key not in only: continue
        p = os.path.join(data, fname)
        if not os.path.exists(p): print('missing', p, '(run bench/fetch-data.py)'); continue
        meta.setdefault('files', {})[key] = os.path.getsize(p)
        cell(key, 'parse', 'xmlward', [xw, '--noout', p])
        if xl: cell(key, 'parse', 'xmllint', [xl, '--noout', p])
        if meta.get('lxml'): cell(key, 'parse', 'lxml', py + ['lxml', 'parse', p])
        cell(key, 'parse', 'ElementTree', py + ['et', 'parse', p])
        cell(key, 'stream', 'xmlward', [xw, 'stream', p, '--count', tag])
        if xl: cell(key, 'stream', 'xmllint', [xl, '--noout', '--stream', p])
        if meta.get('lxml'): cell(key, 'stream', 'lxml', py + ['lxml', 'stream', p, tag])
        cell(key, 'stream', 'ElementTree', py + ['et', 'stream', p, tag])
        cell(key, 'format', 'xmlward', [xw, '--format', p], out='/dev/null')
        if xl: cell(key, 'format', 'xmllint', [xl, '--format', p], out='/dev/null')
        if meta.get('lxml'): cell(key, 'format', 'lxml', py + ['lxml', 'format', p], out='/dev/null')
        cell(key, 'format', 'ElementTree', py + ['et', 'format', p], out='/dev/null')
        cell(key, 'xpath', 'xmlward', [xw, '--xpath', xp, p])
        if xl: cell(key, 'xpath', 'xmllint', [xl, '--xpath', xp, p])
        if meta.get('lxml'): cell(key, 'xpath', 'lxml', py + ['lxml', 'xpath', p, xp])
        cell(key, 'c14n', 'xmlward', [xw, '--c14n', p], out='/dev/null')
        if xl: cell(key, 'c14n', 'xmllint', [xl, '--c14n', p], out='/dev/null')
        if meta.get('lxml'): cell(key, 'c14n', 'lxml', py + ['lxml', 'c14n', p], out='/dev/null')
    meta['loadavg_after'] = os.getloadavg()
    json.dump(dict(meta=meta, rows=rows), open(os.path.join(here, 'results.json'), 'w'), indent=1)
    with open(os.path.join(here, 'results.csv'), 'w') as f:
        f.write('file,task,tool,best_s,median_s,peak_rss_mb,exit_code\n')
        for r in rows: f.write('%s,%s,%s,%.3f,%.3f,%.1f,%d\n' % (r['file'], r['task'], r['tool'], r['best'], r['median'], r['rss_kb'] / 1024, r['rc']))
    print(json.dumps(meta))

if __name__ == '__main__': main()
