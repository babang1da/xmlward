#!/usr/bin/env python3
"""Download the real-world benchmark inputs into bench/data/ (not committed; sizes and sha256 are printed and written to bench/data/SOURCES.txt).

  wiki.xml  first ~30 MB of the compressed Simple English Wikipedia dump (20261201 pages-articles), cut at a page boundary
            https://dumps.wikimedia.org/simplewiki/20261201/   (text: CC BY-SA 4.0 / GFDL, Wikimedia Foundation)
  osm.xml   a 4x3 grid of 0.01-degree boxes of central Berlin from the OpenStreetMap API, merged into one <osm> document
            https://api.openstreetmap.org/api/0.6/map          (data: (c) OpenStreetMap contributors, ODbL 1.0)
  big.svg   File:Koppen-Geiger Map Cfc present.svg from Wikimedia Commons, CC BY 4.0 (a real 47 MB SVG)
Run: python3 bench/fetch-data.py [OUT_DIR]      Needs network access; be polite (the OSM requests are spaced out)."""
import bz2, hashlib, os, sys, time, urllib.request, urllib.parse

UA = 'xmlward-benchmark/0.1 (one-off data fetch for a benchmark)'
out = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(os.path.abspath(__file__)), 'data')
os.makedirs(out, exist_ok=True)

def get(url, headers=None, timeout=300):
    req = urllib.request.Request(url, headers=dict({'User-Agent': UA}, **(headers or {})))
    return urllib.request.urlopen(req, timeout=timeout).read()

def sha(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for b in iter(lambda: f.read(1 << 20), b''): h.update(b)
    return h.hexdigest()

def wiki():
    p = os.path.join(out, 'wiki.xml')
    if os.path.exists(p): return
    url = 'https://dumps.wikimedia.org/simplewiki/20261201/simplewiki-20261201-pages-articles.xml.bz2'
    raw = get(url, {'Range': 'bytes=0-31457279'})
    d = bz2.BZ2Decompressor()
    data = bytearray()
    try:
        data += d.decompress(raw)
    except Exception: pass
    cut = data.rfind(b'</page>')
    data = bytes(data[:cut + len(b'</page>')]) + b'\n</mediawiki>\n'
    open(p, 'wb').write(data)

def osm():
    p = os.path.join(out, 'osm.xml')
    if os.path.exists(p): return
    parts = []
    for ix in range(4):
        for iy in range(3):
            x0, y0 = 13.38 + 0.01 * ix, 52.50 + 0.01 * iy
            bbox = '%.3f,%.3f,%.3f,%.3f' % (x0, y0, x0 + 0.01, y0 + 0.01)
            for attempt in range(3):
                try:
                    parts.append(get('https://api.openstreetmap.org/api/0.6/map?bbox=' + bbox, timeout=120)); break
                except Exception as e:
                    time.sleep(10)
            time.sleep(3)
    with open(p, 'wb') as f:
        f.write(b'<?xml version="1.0" encoding="UTF-8"?>\n<osm version="0.6" generator="xmlward bench merge of OpenStreetMap API responses" copyright="OpenStreetMap and contributors" attribution="http://www.openstreetmap.org/copyright" license="http://opendatacommons.org/licenses/odbl/1-0/">\n')
        for b in parts:
            s = b.find(b'<bounds')
            e = b.rfind(b'</osm>')
            if s < 0 or e < 0: continue
            s = b.find(b'>', s) + 1
            f.write(b[s:e])
        f.write(b'</osm>\n')

def svg():
    p = os.path.join(out, 'big.svg')
    if os.path.exists(p): return
    url = 'https://upload.wikimedia.org/wikipedia/commons/f/fb/Koppen-Geiger_Map_Cfc_present.svg'
    open(p, 'wb').write(get(url))

for fn in (wiki, osm, svg): fn()
with open(os.path.join(out, 'SOURCES.txt'), 'w') as f:
    for n in ('wiki.xml', 'osm.xml', 'big.svg'):
        p = os.path.join(out, n)
        if os.path.exists(p):
            line = '%-9s %12d bytes  sha256 %s' % (n, os.path.getsize(p), sha(p)); print(line); f.write(line + '\n')
