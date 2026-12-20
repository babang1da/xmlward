// Constant-memory handlers: statistics, counting and extracting elements while streaming.
use std::collections::HashMap;
use std::io::Write;
use crate::xml::*;

pub struct Stats {
    pub elems: u64, pub attrs: u64, pub text_bytes: u64, pub comments: u64, pub pis: u64, pub cdata: u64,
    pub max_depth: usize, pub names: HashMap<Vec<u8>, u64>, pub track_names: bool,
}
impl Stats { pub fn new(track: bool) -> Stats { Stats { elems: 0, attrs: 0, text_bytes: 0, comments: 0, pis: 0, cdata: 0, max_depth: 0, names: HashMap::new(), track_names: track } } }
impl Handler for Stats {
    fn start_element(&mut self, p: &Parser) -> Result<(), String> {
        self.elems += 1; self.attrs += p.n_attrs() as u64;
        if p.depth() > self.max_depth { self.max_depth = p.depth(); }
        if self.track_names {
            let n = p.elem_qname();
            if let Some(c) = self.names.get_mut(n) { *c += 1; } else if self.names.len() < 100_000 { self.names.insert(n.to_vec(), 1); }
        }
        Ok(())
    }
    fn text(&mut self, _p: &Parser, t: &[u8]) -> Result<(), String> { self.text_bytes += t.len() as u64; Ok(()) }
    fn cdata(&mut self, _p: &Parser, t: &[u8], c: bool) -> Result<(), String> { self.text_bytes += t.len() as u64; if !c { self.cdata += 1; } Ok(()) }
    fn comment(&mut self, _p: &Parser, _t: &[u8]) -> Result<(), String> { self.comments += 1; Ok(()) }
    fn pi(&mut self, _p: &Parser, _a: &[u8], _b: &[u8]) -> Result<(), String> { self.pis += 1; Ok(()) }
}

pub fn matches_name(p: &Parser, want: &[u8]) -> bool { p.elem_qname() == want || p.elem_local() == want }

pub struct CountH { pub name: Vec<u8>, pub count: u64 }
impl Handler for CountH {
    fn start_element(&mut self, p: &Parser) -> Result<(), String> { if matches_name(p, &self.name) { self.count += 1; } Ok(()) }
}

fn esc(out: &mut Vec<u8>, s: &[u8], attr: bool) {
    for &b in s {
        match b {
            b'&' => out.extend_from_slice(b"&amp;"), b'<' => out.extend_from_slice(b"&lt;"), b'>' => out.extend_from_slice(b"&gt;"),
            b'"' if attr => out.extend_from_slice(b"&quot;"), 0x09 if attr => out.extend_from_slice(b"&#9;"), 0x0A if attr => out.extend_from_slice(b"&#10;"), 0x0D => out.extend_from_slice(b"&#13;"),
            _ => out.push(b),
        }
    }
}

// mode 0: print each matching element as XML; mode 1: print the text content of each match, one per line
pub struct ExtractH<'a> { pub name: Vec<u8>, pub w: &'a mut dyn Write, pub mode: u8, pub inside: usize, pub n: u64, pub limit: u64, pub buf: Vec<u8>, pub err: bool, pub pending_empty: bool }

impl<'a> ExtractH<'a> {
    fn flush(&mut self) { if !self.buf.is_empty() { if self.w.write_all(&self.buf).is_err() { self.err = true; } self.buf.clear(); } }
}

impl<'a> Handler for ExtractH<'a> {
    fn start_element(&mut self, p: &Parser) -> Result<(), String> {
        if self.inside == 0 {
            if !matches_name(p, &self.name) { return Ok(()); }
            self.n += 1;
            if self.limit > 0 && self.n > self.limit { return Err(STOP.to_string()); }
        }
        self.inside += 1;
        if self.mode == 1 { return Ok(()); }
        self.buf.push(b'<');
        self.buf.extend_from_slice(p.elem_qname());
        if self.inside == 1 && p.opt.ns {
            // make the fragment self-contained: declare the namespaces that are in scope
            let mut i = 0usize;
            let own = p.elem_ns_mark();
            while i < own {
                let (pre, uri) = p.ns_decl(i);
                let mut shadowed = false;
                let mut j = i + 1;
                while j < p.ns_decls_len() { if p.ns_decl(j).0 == pre { shadowed = true; break; } j += 1; }
                if !shadowed {
                    self.buf.extend_from_slice(if pre.is_empty() { b" xmlns=\"" as &[u8] } else { b" xmlns:" });
                    if !pre.is_empty() { self.buf.extend_from_slice(pre); self.buf.extend_from_slice(b"=\""); }
                    esc(&mut self.buf, uri, true); self.buf.push(b'"');
                }
                i += 1;
            }
        }
        let mut i = 0usize;
        while i < p.n_attrs() {
            self.buf.push(b' '); self.buf.extend_from_slice(p.attr_qname(i)); self.buf.extend_from_slice(b"=\"");
            esc(&mut self.buf, p.attr_value(i), true); self.buf.push(b'"');
            i += 1;
        }
        self.buf.push(b'>');
        Ok(())
    }
    fn end_element(&mut self, p: &Parser) -> Result<(), String> {
        if self.inside == 0 { return Ok(()); }
        if self.mode == 0 { self.buf.extend_from_slice(b"</"); self.buf.extend_from_slice(p.elem_qname()); self.buf.push(b'>'); }
        self.inside -= 1;
        if self.inside == 0 { self.buf.push(b'\n'); self.flush(); if self.err { return Err(STOP.to_string()); } }
        else if self.buf.len() > 1 << 20 { self.flush(); }
        Ok(())
    }
    fn text(&mut self, _p: &Parser, t: &[u8]) -> Result<(), String> {
        if self.inside == 0 { return Ok(()); }
        if self.mode == 0 { esc(&mut self.buf, t, false); } else { self.buf.extend_from_slice(t); }
        Ok(())
    }
    fn cdata(&mut self, _p: &Parser, t: &[u8], _c: bool) -> Result<(), String> {
        if self.inside == 0 { return Ok(()); }
        if self.mode == 0 { esc(&mut self.buf, t, false); } else { self.buf.extend_from_slice(t); }
        Ok(())
    }
    fn comment(&mut self, _p: &Parser, t: &[u8]) -> Result<(), String> {
        if self.inside == 0 || self.mode == 1 { return Ok(()); }
        self.buf.extend_from_slice(b"<!--"); self.buf.extend_from_slice(t); self.buf.extend_from_slice(b"-->");
        Ok(())
    }
    fn pi(&mut self, _p: &Parser, a: &[u8], b: &[u8]) -> Result<(), String> {
        if self.inside == 0 || self.mode == 1 { return Ok(()); }
        self.buf.extend_from_slice(b"<?"); self.buf.extend_from_slice(a);
        if !b.is_empty() { self.buf.push(b' '); self.buf.extend_from_slice(b); }
        self.buf.extend_from_slice(b"?>");
        Ok(())
    }
}
