#!/usr/bin/env python3
"""Render docs/hero.svg: a terminal-style picture of REAL `xmlward check` output on the hostile samples (nothing is mocked up).
usage: python3 docs/make_hero.py BIN SAMPLE_DIR OUT.svg      (SAMPLE_DIR from tests/gen_malicious.py)"""
import subprocess, sys, html, textwrap, os
binp, d, out = sys.argv[1:4]
cmds = [['check', 'billion_laughs.xml'], ['check', 'xxe_file.xml'], ['check', 'saml_wrapping.xml']]
lines = []
for c in cmds:
    lines.append(('prompt', '$ xmlward ' + ' '.join(c)))
    r = subprocess.run([binp] + [os.path.join(d, x) if x.endswith('.xml') else x for x in c], capture_output=True, text=True)
    for l in r.stdout.splitlines()[1:]:
        for i, w in enumerate(textwrap.wrap(l, 118, subsequent_indent='        ') or ['']):
            kind = 'plain'
            for tag, k in (('[HIGH]', 'high'), ('[MEDIUM]', 'med'), ('[LOW]', 'low')):
                if tag in l: kind = k
            if l.strip().startswith('result:'): kind = 'res'
            lines.append((kind, w))
    lines.append(('plain', ''))
W, LH = 1000, 17
H = 56 + LH * len(lines)
col = {'prompt': '#9ece6a', 'high': '#f7768e', 'med': '#e0af68', 'low': '#7aa2f7', 'res': '#c0caf5', 'plain': '#a9b1d6'}
o = ['<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="%d" viewBox="0 0 %d %d" font-family="DejaVu Sans Mono, Menlo, Consolas, monospace" font-size="12">' % (W, H, W, H),
     '<rect width="%d" height="%d" rx="10" fill="#1a1b26"/><circle cx="22" cy="20" r="6" fill="#f7768e"/><circle cx="42" cy="20" r="6" fill="#e0af68"/><circle cx="62" cy="20" r="6" fill="#9ece6a"/>' % (W, H),
     '<text x="500" y="24" fill="#565f89" text-anchor="middle">xmlward: memory-safe xmllint replacement</text>']
y = 52
for k, t in lines:
    o.append('<text x="18" y="%d" fill="%s" xml:space="preserve">%s</text>' % (y, col[k], html.escape(t)))
    y += LH
o.append('</svg>')
open(out, 'w').write('\n'.join(o) + '\n')
