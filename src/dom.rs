// Arena DOM built from parser events, plus XML serialisation, Canonical XML and JSON output.
use std::io::Write;
use std::collections::HashMap;
use crate::chars::*;
use crate::xml::*;

pub const N_DOC: u8 = 0;
pub const N_ELEM: u8 = 1;
pub const N_TEXT: u8 = 2;
pub const N_CDATA: u8 = 3;
pub const N_COMMENT: u8 = 4;
pub const N_PI: u8 = 5;
pub const N_ATTR: u8 = 6;
pub const N_DOCTYPE: u8 = 7;
pub const N_NSDECL: u8 = 8;
pub const N_DEAD: u8 = 255;
pub const NONE: u32 = u32::MAX;

pub struct Node {
    pub kind: u8,
    pub parent: u32,
    pub first: u32,
    pub last: u32,
    pub next: u32,
    pub prev: u32,
    pub name_off: u32, pub name_len: u32,
    pub local: u32,   // offset of the local part inside the name (0 = same as name)
    pub val_off: u32, pub val_len: u32,
    pub uri: u32,     // index into Doc.uris + 1, 0 = none
    pub attr: u32,    // first attribute / namespace declaration node of an element
    pub aux: u32,     // DOCTYPE: offset of public id (len in aux2); element: line
    pub aux2: u32,
}

pub struct Doc {
    pub nodes: Vec<Node>,
    pub pool: Vec<u8>,
    pub uris: Vec<(u32, u32)>,
    pub version: Vec<u8>,
    pub encoding: Vec<u8>,
    pub standalone: i8,
}

impl Doc {
    pub fn new() -> Doc {
        let mut d = Doc { nodes: Vec::new(), pool: Vec::new(), uris: Vec::new(), version: Vec::new(), encoding: Vec::new(), standalone: -1 };
        d.nodes.push(Node { kind: N_DOC, parent: NONE, first: NONE, last: NONE, next: NONE, prev: NONE, name_off: 0, name_len: 0, local: 0, val_off: 0, val_len: 0, uri: 0, attr: NONE, aux: 0, aux2: 0 });
        d
    }
    pub fn s(&self, off: u32, len: u32) -> &[u8] { let a = off as usize; let b = a + len as usize; if b <= self.pool.len() { &self.pool[a..b] } else { &[] } }
    pub fn name(&self, n: u32) -> &[u8] { let x = &self.nodes[n as usize]; self.s(x.name_off, x.name_len) }
    pub fn local_name(&self, n: u32) -> &[u8] { let x = &self.nodes[n as usize]; self.s(x.name_off + x.local, x.name_len - x.local) }
    pub fn prefix(&self, n: u32) -> &[u8] { let x = &self.nodes[n as usize]; if x.local == 0 { &[] } else { self.s(x.name_off, x.local - 1) } }
    pub fn val(&self, n: u32) -> &[u8] { let x = &self.nodes[n as usize]; self.s(x.val_off, x.val_len) }
    pub fn uri_of(&self, n: u32) -> &[u8] { let u = self.nodes[n as usize].uri; if u == 0 { &[] } else { let (o, l) = self.uris[u as usize - 1]; self.s(o, l) } }
    pub fn kind(&self, n: u32) -> u8 { self.nodes[n as usize].kind }
    pub fn root_element(&self) -> u32 {
        let mut c = self.nodes[0].first;
        while c != NONE { if self.nodes[c as usize].kind == N_ELEM { return c; } c = self.nodes[c as usize].next; }
        NONE
    }
    pub fn children(&self, n: u32) -> Vec<u32> {
        let mut v = Vec::new();
        let mut c = self.nodes[n as usize].first;
        while c != NONE { v.push(c); c = self.nodes[c as usize].next; }
        v
    }
    pub fn attrs(&self, n: u32) -> Vec<u32> {
        let mut v = Vec::new();
        let mut c = self.nodes[n as usize].attr;
        while c != NONE { v.push(c); c = self.nodes[c as usize].next; }
        v
    }
    pub fn get_attr(&self, n: u32, name: &[u8]) -> Option<&[u8]> {
        let mut c = self.nodes[n as usize].attr;
        while c != NONE { if self.nodes[c as usize].kind == N_ATTR && self.name(c) == name { return Some(self.val(c)); } c = self.nodes[c as usize].next; }
        None
    }
    // string-value of a node (XPath)
    pub fn string_value(&self, n: u32, out: &mut Vec<u8>) {
        let k = self.nodes[n as usize].kind;
        if k == N_TEXT || k == N_CDATA || k == N_ATTR || k == N_COMMENT || k == N_PI || k == N_NSDECL { out.extend_from_slice(self.val(n)); return; }
        // iterative walk over descendants
        let mut stack: Vec<u32> = Vec::new();
        let mut c = self.nodes[n as usize].first;
        while c != NONE || !stack.is_empty() {
            if c == NONE { c = stack.pop().unwrap_or(NONE); if c == NONE { break; } c = self.nodes[c as usize].next; continue; }
            let kk = self.nodes[c as usize].kind;
            if kk == N_TEXT || kk == N_CDATA { out.extend_from_slice(self.val(c)); c = self.nodes[c as usize].next; }
            else if kk == N_ELEM && self.nodes[c as usize].first != NONE { stack.push(c); c = self.nodes[c as usize].first; }
            else { c = self.nodes[c as usize].next; }
        }
    }
    pub fn in_scope_ns(&self, mut e: u32, prefix: &[u8]) -> Option<&[u8]> {
        if prefix == b"xml" { return Some(NS_XML); }
        while e != NONE && e != 0 {
            let mut a = self.nodes[e as usize].attr;
            while a != NONE {
                if self.nodes[a as usize].kind == N_NSDECL {
                    let nm = self.name(a);
                    let p: &[u8] = if nm.len() > 6 { &nm[6..] } else { &[] };
                    if p == prefix { return Some(self.val(a)); }
                }
                a = self.nodes[a as usize].next;
            }
            e = self.nodes[e as usize].parent;
        }
        None
    }
}

// ------------------------------------------------------------------------------------------- builder
pub struct Builder {
    pub doc: Doc,
    cur: u32,
    uri_cache: HashMap<Vec<u8>, u32>,
    pub max_nodes: u64,
    pub noblanks: bool,
    pub nocdata: bool,
    pub keep_comments: bool,
    pending_ws: bool,   // the last child is a whitespace-only text node that may be dropped
    space_stack: Vec<bool>,
}

impl Builder {
    pub fn new(max_nodes: u64) -> Builder {
        Builder { doc: Doc::new(), cur: 0, uri_cache: HashMap::new(), max_nodes, noblanks: false, nocdata: false, keep_comments: true, pending_ws: false, space_stack: Vec::new() }
    }

    fn add(&mut self, kind: u8) -> Result<u32, String> {
        if self.doc.nodes.len() as u64 >= self.max_nodes { return Err("too many nodes (--max-nodes)".to_string()); }
        if self.doc.pool.len() > 4_000_000_000 { return Err("document too large for the in-memory tree; use --stream".to_string()); }
        let id = self.doc.nodes.len() as u32;
        self.doc.nodes.push(Node { kind, parent: self.cur, first: NONE, last: NONE, next: NONE, prev: NONE, name_off: 0, name_len: 0, local: 0, val_off: 0, val_len: 0, uri: 0, attr: NONE, aux: 0, aux2: 0 });
        Ok(id)
    }

    fn link(&mut self, id: u32) {
        let p = self.cur;
        let last = self.doc.nodes[p as usize].last;
        self.doc.nodes[id as usize].prev = last;
        if last == NONE { self.doc.nodes[p as usize].first = id; } else { self.doc.nodes[last as usize].next = id; }
        self.doc.nodes[p as usize].last = id;
    }

    fn put(&mut self, s: &[u8]) -> (u32, u32) {
        let off = self.doc.pool.len() as u32;
        self.doc.pool.extend_from_slice(s);
        (off, s.len() as u32)
    }

    fn uri_id(&mut self, u: &[u8]) -> u32 {
        if u.is_empty() { return 0; }
        if let Some(i) = self.uri_cache.get(u) { return *i; }
        let (o, l) = self.put(u);
        self.doc.uris.push((o, l));
        let id = self.doc.uris.len() as u32;
        self.uri_cache.insert(u.to_vec(), id);
        id
    }

    fn drop_pending_ws(&mut self) {
        // remove the trailing blank text node (it is the last child and the last thing in the pool)
        if !self.pending_ws { return; }
        self.pending_ws = false;
        let p = self.cur;
        let last = self.doc.nodes[p as usize].last;
        if last == NONE { return; }
        let prev = self.doc.nodes[last as usize].prev;
        self.doc.nodes[p as usize].last = prev;
        if prev == NONE { self.doc.nodes[p as usize].first = NONE; } else { self.doc.nodes[prev as usize].next = NONE; }
        // the node stays in the arena (unreachable); give its text back to the pool when it is on top
        let (o, l) = (self.doc.nodes[last as usize].val_off, self.doc.nodes[last as usize].val_len);
        if (o + l) as usize == self.doc.pool.len() { self.doc.pool.truncate(o as usize); }
        if last as usize == self.doc.nodes.len() - 1 { self.doc.nodes.pop(); } else { self.doc.nodes[last as usize].kind = N_DEAD; }
    }

    // decide whether the blank run that just ended before a '<' is ignorable (libxml2's heuristic)
    fn settle_ws(&mut self, next_is_end: bool) {
        if !self.pending_ws { return; }
        let p = self.cur;
        let last = self.doc.nodes[p as usize].last;
        let keep_space = self.space_stack.last().copied().unwrap_or(false);
        let first = self.doc.nodes[p as usize].first;
        let only_child = last != NONE && first == last;
        let prev_is_text = last != NONE && { let pv = self.doc.nodes[last as usize].prev; pv != NONE && self.doc.nodes[pv as usize].kind == N_TEXT };
        let first_is_text = last != NONE && first != last && self.doc.nodes[first as usize].kind == N_TEXT;
        if keep_space || (only_child && next_is_end) || prev_is_text || first_is_text { self.pending_ws = false; return; }
        self.drop_pending_ws();
    }
}

impl Handler for Builder {
    fn xml_decl(&mut self, _p: &Parser, v: &[u8], e: &[u8], s: i8) -> Result<(), String> {
        self.doc.version = v.to_vec(); self.doc.encoding = e.to_vec(); self.doc.standalone = s; Ok(())
    }

    fn doctype(&mut self, _p: &Parser, name: &[u8], public: &[u8], system: &[u8], subset: &[u8]) -> Result<(), String> {
        let id = self.add(N_DOCTYPE)?;
        let (o, l) = self.put(name);
        let (po, pl) = self.put(public);
        let (so, sl) = self.put(system);
        let (vo, vl) = self.put(subset);
        let n = &mut self.doc.nodes[id as usize];
        n.name_off = o; n.name_len = l; n.aux = po; n.aux2 = pl; n.local = so; n.uri = sl; n.val_off = vo; n.val_len = vl;
        self.link(id);
        Ok(())
    }

    fn start_element(&mut self, p: &Parser) -> Result<(), String> {
        if self.noblanks { self.settle_ws(false); }
        let id = self.add(N_ELEM)?;
        let q = p.elem_qname();
        let (o, l) = self.put(q);
        let local = if p.elem_prefix().is_empty() { 0 } else { p.elem_prefix().len() as u32 + 1 };
        let uri = { let u = p.elem_uri().to_vec(); self.uri_id(&u) };
        {
            let n = &mut self.doc.nodes[id as usize];
            n.name_off = o; n.name_len = l; n.local = local; n.uri = uri; n.aux = p.elem_line() as u32;
        }
        self.link(id);
        let mut prev_attr = NONE;
        let na = p.n_attrs();
        let mut i = 0usize;
        while i < na {
            let decl = p.opt.ns && p.attr_is_decl(i);
            let aid = self.add_attr(id, if decl { N_NSDECL } else { N_ATTR }, p, i)?;
            if prev_attr == NONE { self.doc.nodes[id as usize].attr = aid; } else { self.doc.nodes[prev_attr as usize].next = aid; }
            prev_attr = aid;
            i += 1;
        }
        if self.noblanks {
            let xs = p.attr_count_space_preserve();
            let inherited = self.space_stack.last().copied().unwrap_or(false);
            self.space_stack.push(if xs == 1 { true } else if xs == 2 { false } else { inherited });
        }
        self.cur = id;
        Ok(())
    }

    fn end_element(&mut self, _p: &Parser) -> Result<(), String> {
        if self.noblanks { self.settle_ws(true); self.space_stack.pop(); }
        let c = self.cur;
        self.cur = self.doc.nodes[c as usize].parent;
        Ok(())
    }

    fn text(&mut self, _p: &Parser, t: &[u8]) -> Result<(), String> {
        let last = self.doc.nodes[self.cur as usize].last;
        if last != NONE {
            let ln = &self.doc.nodes[last as usize];
            if ln.kind == N_TEXT && (ln.val_off + ln.val_len) as usize == self.doc.pool.len() {
                self.doc.pool.extend_from_slice(t);
                self.doc.nodes[last as usize].val_len += t.len() as u32;
                if self.pending_ws && !t.iter().all(|b| is_ws(*b)) { self.pending_ws = false; }
                return Ok(());
            }
        }
        let id = self.add(N_TEXT)?;
        let (o, l) = self.put(t);
        self.doc.nodes[id as usize].val_off = o; self.doc.nodes[id as usize].val_len = l;
        self.link(id);
        self.pending_ws = self.noblanks && self.cur != 0 && t.iter().all(|b| is_ws(*b));
        Ok(())
    }

    fn cdata(&mut self, _p: &Parser, t: &[u8], continued: bool) -> Result<(), String> {
        if self.noblanks { self.settle_ws(false); }
        if self.nocdata { return self.text(_p, t); }
        let last = self.doc.nodes[self.cur as usize].last;
        if continued && last != NONE {
            let ln = &self.doc.nodes[last as usize];
            if ln.kind == N_CDATA && (ln.val_off + ln.val_len) as usize == self.doc.pool.len() {
                self.doc.pool.extend_from_slice(t);
                self.doc.nodes[last as usize].val_len += t.len() as u32;
                return Ok(());
            }
        }
        let id = self.add(N_CDATA)?;
        let (o, l) = self.put(t);
        self.doc.nodes[id as usize].val_off = o; self.doc.nodes[id as usize].val_len = l;
        self.link(id);
        Ok(())
    }

    fn comment(&mut self, _p: &Parser, t: &[u8]) -> Result<(), String> {
        if self.noblanks { self.settle_ws(false); }
        if !self.keep_comments { return Ok(()); }
        let id = self.add(N_COMMENT)?;
        let (o, l) = self.put(t);
        self.doc.nodes[id as usize].val_off = o; self.doc.nodes[id as usize].val_len = l;
        self.link(id);
        Ok(())
    }

    fn pi(&mut self, _p: &Parser, target: &[u8], data: &[u8]) -> Result<(), String> {
        if self.noblanks { self.settle_ws(false); }
        let id = self.add(N_PI)?;
        let (o, l) = self.put(target);
        let (vo, vl) = self.put(data);
        let n = &mut self.doc.nodes[id as usize];
        n.name_off = o; n.name_len = l; n.val_off = vo; n.val_len = vl;
        self.link(id);
        Ok(())
    }
}

impl Builder {
    fn add_attr(&mut self, owner: u32, kind: u8, p: &Parser, i: usize) -> Result<u32, String> {
        if self.doc.nodes.len() as u64 >= self.max_nodes { return Err("too many nodes (--max-nodes)".to_string()); }
        let id = self.doc.nodes.len() as u32;
        let (o, l) = self.put(p.attr_qname(i));
        let (vo, vl) = self.put(p.attr_value(i));
        let local = if p.attr_prefix(i).is_empty() { 0 } else { p.attr_prefix(i).len() as u32 + 1 };
        let uri = { let u = p.attr_uri(i).to_vec(); self.uri_id(&u) };
        self.doc.nodes.push(Node { kind, parent: owner, first: NONE, last: NONE, next: NONE, prev: NONE, name_off: o, name_len: l, local, val_off: vo, val_len: vl, uri, attr: NONE, aux: 0, aux2: 0 });
        Ok(id)
    }
}

impl Parser {
    // 0 none, 1 xml:space="preserve", 2 xml:space="default"
    pub fn attr_count_space_preserve(&self) -> u8 {
        let mut i = 0usize;
        while i < self.n_attrs() {
            if self.attr_qname(i) == b"xml:space" { let v = self.attr_value(i); return if v == b"preserve" { 1 } else if v == b"default" { 2 } else { 0 }; }
            i += 1;
        }
        0
    }
}

// ------------------------------------------------------------------------------------------- serializer
pub const OE_UTF8: u8 = 0;
pub const OE_ASCII: u8 = 1;
pub const OE_LATIN1: u8 = 2;
pub const OE_UTF16LE: u8 = 3;
pub const OE_UTF16BE: u8 = 4;

pub struct Ser<'a> {
    pub doc: &'a Doc,
    pub o: Vec<u8>,
    pub w: &'a mut dyn Write,
    pub enc: u8,
    pub hex_refs: bool,
    pub format: bool,
    pub err: bool,
    pub total: u64,
}

pub fn enc_from_name(n: &str) -> Option<u8> {
    let l = n.to_ascii_lowercase();
    match l.as_str() {
        "utf-8" | "utf8" => Some(OE_UTF8),
        "ascii" | "us-ascii" => Some(OE_ASCII),
        "iso-8859-1" | "latin1" | "iso_8859-1" | "l1" => Some(OE_LATIN1),
        "utf-16" | "utf-16le" | "utf16" | "ucs-2" => Some(OE_UTF16LE),
        "utf-16be" => Some(OE_UTF16BE),
        _ => None,
    }
}

impl<'a> Ser<'a> {
    pub fn new(doc: &'a Doc, w: &'a mut dyn Write, enc: u8, hex_refs: bool, format: bool) -> Ser<'a> {
        Ser { doc, o: Vec::with_capacity(1 << 20), w, enc, hex_refs, format, err: false, total: 0 }
    }

    pub fn flush(&mut self) {
        if self.o.is_empty() { return; }
        let r = if self.enc == OE_UTF16LE || self.enc == OE_UTF16BE {
            let mut v: Vec<u8> = Vec::with_capacity(self.o.len() * 2 + 2);
            if self.total == 0 { if self.enc == OE_UTF16LE { v.push(0xFF); v.push(0xFE); } else { v.push(0xFE); v.push(0xFF); } }
            let s = String::from_utf8_lossy(&self.o).into_owned();
            for u in s.encode_utf16() { if self.enc == OE_UTF16LE { v.push((u & 0xFF) as u8); v.push((u >> 8) as u8); } else { v.push((u >> 8) as u8); v.push((u & 0xFF) as u8); } }
            self.w.write_all(&v)
        } else { self.w.write_all(&self.o) };
        if r.is_err() { self.err = true; }
        self.total += self.o.len() as u64;
        self.o.clear();
    }

    fn maybe_flush(&mut self) { if self.o.len() > (1 << 20) { self.flush(); } }

    fn put(&mut self, b: &[u8]) { self.o.extend_from_slice(b); }

    fn char_ref(&mut self, c: u32) {
        let s = if self.hex_refs { format!("&#x{:X};", c) } else { format!("&#{};", c) };
        self.o.extend_from_slice(s.as_bytes());
    }

    // write text with the escapes for element content (attr = false) or attribute values (attr = true)
    fn esc(&mut self, s: &[u8], attr: bool) {
        let limit: u32 = if self.enc == OE_ASCII { 0x80 } else if self.enc == OE_LATIN1 { 0x100 } else { 0x11_0000 };
        let n = s.len();
        let mut i = 0usize;
        let mut run = 0usize;
        while i < n {
            let b = s[i];
            let special = b == b'&' || b == b'<' || b == b'>' || b == 0x0D || (attr && (b == b'"' || b == 0x09 || b == 0x0A)) || b >= 0x80;
            if !special { i += 1; continue; }
            if i > run { self.o.extend_from_slice(&s[run..i]); }
            if b >= 0x80 {
                let (c, l) = utf8_at(s, i);
                if c == INVALID || c == INCOMPLETE { self.o.push(b'?'); i += 1; run = i; continue; }
                if c < limit { self.o.extend_from_slice(&s[i..i + l]); } else { self.char_ref(c); }
                i += l; run = i; continue;
            }
            match b {
                b'&' => self.put(b"&amp;"),
                b'<' => self.put(b"&lt;"),
                b'>' => self.put(b"&gt;"),
                b'"' => self.put(b"&quot;"),
                0x0D => self.put(b"&#13;"),
                0x09 => self.put(b"&#9;"),
                _ => self.put(b"&#10;"),
            }
            i += 1; run = i;
        }
        if n > run { self.o.extend_from_slice(&s[run..n]); }
    }

    pub fn xml_decl(&mut self, encoding: &str) {
        let doc = self.doc;
        let ver = if doc.version.is_empty() { b"1.0".to_vec() } else { doc.version.clone() };
        self.put(b"<?xml version=\"");
        self.put(&ver);
        self.put(b"\"");
        if !encoding.is_empty() { self.put(b" encoding=\""); self.put(encoding.as_bytes()); self.put(b"\""); }
        if doc.standalone == 1 { self.put(b" standalone=\"yes\""); } else if doc.standalone == 0 { self.put(b" standalone=\"no\""); }
        self.put(b"?>\n");
    }

    pub fn document(&mut self, with_decl: bool, encoding: &str, drop_dtd: bool) {
        if with_decl { self.xml_decl(encoding); }
        let doc = self.doc;
        let mut c = doc.nodes[0].first;
        while c != NONE {
            if !(drop_dtd && doc.kind(c) == N_DOCTYPE) {
                self.node(c, 0, self.format);
                self.put(b"\n");
            }
            c = doc.nodes[c as usize].next;
        }
        self.flush();
    }

    pub fn indent(&mut self, level: usize) { let mut i = 0; while i < level { self.o.extend_from_slice(b"  "); i += 1; } }

    // serialise node n; format: pretty print this level
    pub fn node(&mut self, n: u32, level: usize, format: bool) {
        let doc = self.doc;
        let kind = doc.kind(n);
        match kind {
            N_TEXT => self.esc(doc.val(n), false),
            N_CDATA => {
                // a CDATA section cannot contain "]]>": split it
                self.put(b"<![CDATA[");
                let v = doc.val(n);
                let mut i = 0usize;
                let mut run = 0usize;
                while i + 3 <= v.len() {
                    if &v[i..i + 3] == b"]]>" { self.o.extend_from_slice(&v[run..i + 2]); self.put(b"]]><![CDATA["); run = i + 2; i += 3; } else { i += 1; }
                }
                self.o.extend_from_slice(&v[run..]);
                self.put(b"]]>");
            }
            N_COMMENT => { self.put(b"<!--"); self.put(doc.val(n)); self.put(b"-->"); }
            N_PI => {
                self.put(b"<?"); self.put(doc.name(n));
                if !doc.val(n).is_empty() { self.put(b" "); self.put(doc.val(n)); }
                self.put(b"?>");
            }
            N_DOCTYPE => {
                let x = &doc.nodes[n as usize];
                self.put(b"<!DOCTYPE "); self.put(doc.name(n));
                let (public, system, subset) = (doc.s(x.aux, x.aux2), doc.s(x.local, x.uri), doc.val(n));
                if !public.is_empty() { self.put(b" PUBLIC \""); self.put(public); self.put(b"\" \""); self.put(system); self.put(b"\""); }
                else if !system.is_empty() { self.put(b" SYSTEM \""); self.put(system); self.put(b"\""); }
                if !subset.is_empty() { self.put(b" ["); if subset[0] != b'\n' { self.put(b"\n"); } self.put(subset); if subset[subset.len() - 1] != b'\n' { self.put(b"\n"); } self.put(b"]"); }
                self.put(b">");
            }
            N_ELEM => self.element(n, level, format),
            _ => {}
        }
        self.maybe_flush();
    }

    fn element(&mut self, n: u32, level: usize, format: bool) {
        let doc = self.doc;
        // iterative would be safer for very deep trees; depth is bounded by --max-depth (default 256, huge 2048)
        self.put(b"<");
        self.put(doc.name(n));
        // like libxml2: namespace declarations first, then the other attributes
        let mut pass = 0;
        while pass < 2 {
            let mut a = doc.nodes[n as usize].attr;
            while a != NONE {
                if (doc.kind(a) == N_NSDECL) == (pass == 0) {
                    self.put(b" "); self.put(doc.name(a)); self.put(b"=\"");
                    self.esc(doc.val(a), true);
                    self.put(b"\"");
                }
                a = doc.nodes[a as usize].next;
            }
            pass += 1;
        }
        let first = doc.nodes[n as usize].first;
        if first == NONE { self.put(b"/>"); return; }
        self.put(b">");
        let mut fmt = format;
        if fmt {
            let mut c = first;
            while c != NONE { let k = doc.kind(c); if k == N_TEXT || k == N_CDATA { fmt = false; break; } c = doc.nodes[c as usize].next; }
        }
        let mut c = first;
        while c != NONE {
            if fmt { self.put(b"\n"); self.indent(level + 1); }
            self.node(c, level + 1, fmt);
            c = doc.nodes[c as usize].next;
        }
        if fmt { self.put(b"\n"); self.indent(level); }
        self.put(b"</"); self.put(doc.name(n)); self.put(b">");
    }
}

// ------------------------------------------------------------------------------------------- canonical XML
pub struct C14n<'a> {
    pub doc: &'a Doc,
    pub o: Vec<u8>,
    pub exclusive: bool,
    pub comments: bool,
}

impl<'a> C14n<'a> {
    pub fn new(doc: &'a Doc, exclusive: bool, comments: bool) -> C14n<'a> { C14n { doc, o: Vec::new(), exclusive, comments } }

    fn text(&mut self, s: &[u8]) {
        for &b in s { match b { b'&' => self.o.extend_from_slice(b"&amp;"), b'<' => self.o.extend_from_slice(b"&lt;"), b'>' => self.o.extend_from_slice(b"&gt;"), 0x0D => self.o.extend_from_slice(b"&#xD;"), _ => self.o.push(b) } }
    }
    fn attr_text(&mut self, s: &[u8]) {
        for &b in s { match b { b'&' => self.o.extend_from_slice(b"&amp;"), b'<' => self.o.extend_from_slice(b"&lt;"), b'"' => self.o.extend_from_slice(b"&quot;"), 0x09 => self.o.extend_from_slice(b"&#x9;"), 0x0A => self.o.extend_from_slice(b"&#xA;"), 0x0D => self.o.extend_from_slice(b"&#xD;"), _ => self.o.push(b) } }
    }

    pub fn run(&mut self) {
        let doc = self.doc;
        let mut seen_root = false;
        let mut c = doc.nodes[0].first;
        while c != NONE {
            let k = doc.kind(c);
            if k == N_ELEM {
                self.element(c, &mut Vec::new());
                seen_root = true;
            } else if k == N_PI {
                if seen_root { self.o.push(b'\n'); }
                self.o.extend_from_slice(b"<?"); self.o.extend_from_slice(doc.name(c));
                if !doc.val(c).is_empty() { self.o.push(b' '); self.o.extend_from_slice(doc.val(c)); }
                self.o.extend_from_slice(b"?>");
                if !seen_root { self.o.push(b'\n'); }
            } else if k == N_COMMENT && self.comments {
                if seen_root { self.o.push(b'\n'); }
                self.o.extend_from_slice(b"<!--"); self.o.extend_from_slice(doc.val(c)); self.o.extend_from_slice(b"-->");
                if !seen_root { self.o.push(b'\n'); }
            }
            c = doc.nodes[c as usize].next;
        }
    }

    // rendered: (prefix, uri) pairs in effect in the output so far
    fn element(&mut self, n: u32, rendered: &mut Vec<(Vec<u8>, Vec<u8>)>) {
        let doc = self.doc;
        let mark = rendered.len();
        self.o.push(b'<');
        self.o.extend_from_slice(doc.name(n));
        // namespace declarations to emit
        let mut decls: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        if self.exclusive {
            let mut used: Vec<Vec<u8>> = vec![doc.prefix(n).to_vec()];
            for a in doc.attrs(n) { if doc.kind(a) == N_ATTR && !doc.prefix(a).is_empty() { let p = doc.prefix(a).to_vec(); if !used.contains(&p) { used.push(p); } } }
            for p in used {
                if p == b"xml" { continue; }
                let uri = doc.in_scope_ns(n, &p).map(|u| u.to_vec()).unwrap_or_default();
                if p.is_empty() && uri.is_empty() && !rendered_has(rendered, &p) { continue; }
                decls.push((p, uri));
            }
        } else {
            for a in doc.attrs(n) {
                if doc.kind(a) == N_NSDECL {
                    let nm = doc.name(a);
                    let p: Vec<u8> = if nm.len() > 6 { nm[6..].to_vec() } else { Vec::new() };
                    decls.push((p, doc.val(a).to_vec()));
                }
            }
        }
        decls.sort_by(|a, b| a.0.cmp(&b.0));
        for (p, u) in decls.iter() {
            let cur = rendered_get(rendered, p);
            let same = match &cur { Some(c) => c == u, None => u.is_empty() };
            if same { continue; }
            if p.is_empty() { self.o.extend_from_slice(b" xmlns=\""); } else { self.o.extend_from_slice(b" xmlns:"); self.o.extend_from_slice(p); self.o.extend_from_slice(b"=\""); }
            self.attr_text(u);
            self.o.push(b'"');
            rendered.push((p.clone(), u.clone()));
        }
        // attributes sorted by (namespace uri, local name)
        let mut attrs: Vec<u32> = doc.attrs(n).into_iter().filter(|a| doc.kind(*a) == N_ATTR).collect();
        attrs.sort_by(|a, b| {
            let (ua, ub) = (doc.uri_of(*a), doc.uri_of(*b));
            if ua != ub { return ua.cmp(ub); }
            doc.local_name(*a).cmp(doc.local_name(*b))
        });
        for a in attrs {
            self.o.push(b' ');
            self.o.extend_from_slice(doc.name(a));
            self.o.extend_from_slice(b"=\"");
            self.attr_text(doc.val(a));
            self.o.push(b'"');
        }
        self.o.push(b'>');
        let mut c = doc.nodes[n as usize].first;
        while c != NONE {
            match doc.kind(c) {
                N_TEXT | N_CDATA => { let v = doc.val(c); self.text(v); }
                N_ELEM => self.element(c, rendered),
                N_COMMENT => if self.comments { self.o.extend_from_slice(b"<!--"); self.o.extend_from_slice(doc.val(c)); self.o.extend_from_slice(b"-->"); },
                N_PI => {
                    self.o.extend_from_slice(b"<?"); self.o.extend_from_slice(doc.name(c));
                    if !doc.val(c).is_empty() { self.o.push(b' '); self.o.extend_from_slice(doc.val(c)); }
                    self.o.extend_from_slice(b"?>");
                }
                _ => {}
            }
            c = doc.nodes[c as usize].next;
        }
        self.o.extend_from_slice(b"</");
        self.o.extend_from_slice(doc.name(n));
        self.o.push(b'>');
        rendered.truncate(mark);
    }
}

fn rendered_get(r: &Vec<(Vec<u8>, Vec<u8>)>, p: &[u8]) -> Option<Vec<u8>> {
    let mut i = r.len();
    while i > 0 { i -= 1; if r[i].0 == p { return Some(r[i].1.clone()); } }
    None
}
fn rendered_has(r: &Vec<(Vec<u8>, Vec<u8>)>, p: &[u8]) -> bool { rendered_get(r, p).map(|u| !u.is_empty()).unwrap_or(false) }

// ------------------------------------------------------------------------------------------- JSON
pub fn json_str(out: &mut Vec<u8>, s: &[u8]) {
    out.push(b'"');
    let t = String::from_utf8_lossy(s);
    for ch in t.chars() {
        match ch {
            '"' => out.extend_from_slice(b"\\\""),
            '\\' => out.extend_from_slice(b"\\\\"),
            '\n' => out.extend_from_slice(b"\\n"),
            '\r' => out.extend_from_slice(b"\\r"),
            '\t' => out.extend_from_slice(b"\\t"),
            c if (c as u32) < 0x20 => out.extend_from_slice(format!("\\u{:04x}", c as u32).as_bytes()),
            c => { let mut b = [0u8; 4]; out.extend_from_slice(c.encode_utf8(&mut b).as_bytes()); }
        }
    }
    out.push(b'"');
}

pub struct JsonOut<'a> { pub doc: &'a Doc, pub o: Vec<u8>, pub pretty: bool, pub ordered: bool }

impl<'a> JsonOut<'a> {
    fn nl(&mut self, level: usize) { if self.pretty { self.o.push(b'\n'); let mut i = 0; while i < level { self.o.extend_from_slice(b"  "); i += 1; } } }

    pub fn run(&mut self) {
        let doc = self.doc;
        let root = doc.root_element();
        if root == NONE { self.o.extend_from_slice(b"null\n"); return; }
        if self.ordered { self.ordered_node(root, 0); self.o.push(b'\n'); return; }
        self.o.push(b'{');
        self.nl(1);
        json_str(&mut self.o, doc.name(root));
        self.o.extend_from_slice(if self.pretty { b": " } else { b":" });
        self.compact(root, 1);
        self.nl(0);
        self.o.push(b'}');
        self.o.push(b'\n');
    }

    // lossless, document-ordered form: {"name":..., "ns":..., "attrs":{...}, "children":[...]} with strings for text
    fn ordered_node(&mut self, n: u32, level: usize) {
        let doc = self.doc;
        self.o.push(b'{');
        self.nl(level + 1);
        self.o.extend_from_slice(b"\"name\":"); if self.pretty { self.o.push(b' '); } json_str(&mut self.o, doc.name(n));
        let uri = doc.uri_of(n);
        if !uri.is_empty() { self.o.push(b','); self.nl(level + 1); self.o.extend_from_slice(b"\"ns\":"); if self.pretty { self.o.push(b' '); } json_str(&mut self.o, uri); }
        let attrs = doc.attrs(n);
        if !attrs.is_empty() {
            self.o.push(b','); self.nl(level + 1);
            self.o.extend_from_slice(b"\"attrs\":"); if self.pretty { self.o.push(b' '); } self.o.push(b'{');
            let mut first = true;
            for a in attrs {
                if !first { self.o.push(b','); }
                first = false;
                json_str(&mut self.o, doc.name(a)); self.o.push(b':'); json_str(&mut self.o, doc.val(a));
            }
            self.o.push(b'}');
        }
        let kids = doc.children(n);
        if !kids.is_empty() {
            self.o.push(b','); self.nl(level + 1);
            self.o.extend_from_slice(b"\"children\":"); if self.pretty { self.o.push(b' '); } self.o.push(b'[');
            let mut first = true;
            for c in kids {
                let k = doc.kind(c);
                if k == N_COMMENT || k == N_PI { continue; }
                if !first { self.o.push(b','); }
                first = false;
                self.nl(level + 2);
                if k == N_ELEM { self.ordered_node(c, level + 2); } else { json_str(&mut self.o, doc.val(c)); }
            }
            self.nl(level + 1);
            self.o.push(b']');
        }
        self.nl(level);
        self.o.push(b'}');
    }

    // compact mapping: text-only element -> string; attributes -> "@name"; text with attributes/children -> "#text";
    // repeated child names -> array; empty element -> null
    fn compact(&mut self, n: u32, level: usize) {
        let doc = self.doc;
        let attrs = doc.attrs(n);
        let kids = doc.children(n);
        let has_elem = kids.iter().any(|c| doc.kind(*c) == N_ELEM);
        let mut text: Vec<u8> = Vec::new();
        for c in kids.iter() { let k = doc.kind(*c); if k == N_TEXT || k == N_CDATA { text.extend_from_slice(doc.val(*c)); } }
        if attrs.is_empty() && !has_elem {
            if text.is_empty() { self.o.extend_from_slice(b"null"); } else { json_str(&mut self.o, &text); }
            return;
        }
        self.o.push(b'{');
        let mut first = true;
        for a in attrs.iter() {
            if !first { self.o.push(b','); }
            first = false;
            self.nl(level + 1);
            let mut k = b"@".to_vec(); k.extend_from_slice(doc.name(*a));
            json_str(&mut self.o, &k); self.o.extend_from_slice(if self.pretty { b": " } else { b":" }); json_str(&mut self.o, doc.val(*a));
        }
        let blank = text.iter().all(|b| is_ws(*b));
        if !text.is_empty() && !(has_elem && blank) {
            if !first { self.o.push(b','); }
            first = false;
            self.nl(level + 1);
            json_str(&mut self.o, b"#text"); self.o.extend_from_slice(if self.pretty { b": " } else { b":" }); json_str(&mut self.o, &text);
        }
        // group element children by name, in order of first appearance
        let mut names: Vec<Vec<u8>> = Vec::new();
        for c in kids.iter() { if doc.kind(*c) == N_ELEM { let nm = doc.name(*c).to_vec(); if !names.contains(&nm) { names.push(nm); } } }
        for nm in names {
            let group: Vec<u32> = kids.iter().cloned().filter(|c| doc.kind(*c) == N_ELEM && doc.name(*c) == &nm[..]).collect();
            if !first { self.o.push(b','); }
            first = false;
            self.nl(level + 1);
            json_str(&mut self.o, &nm); self.o.extend_from_slice(if self.pretty { b": " } else { b":" });
            if group.len() == 1 { self.compact(group[0], level + 1); }
            else {
                self.o.push(b'[');
                let mut f2 = true;
                for g in group { if !f2 { self.o.push(b','); } f2 = false; self.nl(level + 2); self.compact(g, level + 2); }
                self.nl(level + 1);
                self.o.push(b']');
            }
        }
        self.nl(level);
        self.o.push(b'}');
    }
}
