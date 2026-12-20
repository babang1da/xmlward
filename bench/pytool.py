#!/usr/bin/env python3
"""pytool.py TOOL TASK FILE [ARG]: the Python side of the benchmark, run as its own process so that wall time and peak RSS are comparable
with the command line tools (interpreter start-up and imports are included, about 20-40 ms).
TOOL: lxml | et    TASK: parse | stream | format | xpath | c14n"""
import sys, io

def main():
    tool, task, path = sys.argv[1:4]
    arg = sys.argv[4] if len(sys.argv) > 4 else ''
    out = sys.stdout.buffer
    if tool == 'lxml':
        from lxml import etree
        if task == 'parse':
            etree.parse(path, etree.XMLParser(huge_tree=True, resolve_entities=False, no_network=True))
        elif task == 'stream':
            n = 0
            for _, el in etree.iterparse(path, events=('start',), huge_tree=True, resolve_entities=False, no_network=True, tag=arg):
                n += 1
            out.write(('%d\n' % n).encode())
        elif task == 'format':
            t = etree.parse(path, etree.XMLParser(huge_tree=True, resolve_entities=False, no_network=True, remove_blank_text=True))
            out.write(etree.tostring(t, pretty_print=True, xml_declaration=True, encoding='UTF-8'))
        elif task == 'xpath':
            t = etree.parse(path, etree.XMLParser(huge_tree=True, resolve_entities=False, no_network=True))
            r = t.xpath(arg)
            out.write(('%s\n' % (r if not isinstance(r, list) else len(r))).encode())
        elif task == 'c14n':
            t = etree.parse(path, etree.XMLParser(huge_tree=True, resolve_entities=False, no_network=True))
            out.write(etree.tostring(t, method='c14n'))
    else:
        import xml.etree.ElementTree as ET
        if task == 'parse':
            ET.parse(path)
        elif task == 'stream':
            n = 0
            for ev, el in ET.iterparse(path, events=('start', 'end')):
                if ev == 'start' and (el.tag == arg or el.tag.endswith('}' + arg)): n += 1
                if ev == 'end': el.clear()
            out.write(('%d\n' % n).encode())
        elif task == 'format':
            t = ET.parse(path)
            ET.indent(t)
            t.write(out, encoding='UTF-8', xml_declaration=True)
        elif task == 'c14n':
            t = ET.parse(path)
            ET.canonicalize(ET.tostring(t.getroot(), encoding='unicode'), out=io.StringIO())
        else:
            raise SystemExit('unsupported task')

if __name__ == '__main__': main()
