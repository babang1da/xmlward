// Built-in mutation fuzzer: `xmlward fuzz SEED_DIR ITERATIONS [RNG_SEED]`. Hidden command used by tests/fuzz.sh.
// It mutates seed documents, runs every code path (stream parse, chunked parse, DOM, serialiser, C14N, JSON, XPath, check) and
// compares a one-shot parse with chunked parses. A panic aborts the process, so the current input is written to
// $TMPDIR/xmlward-fuzz-current before each run.
use std::io::Read;
use crate::dom::*;
use crate::xml::*;
use crate::{check, xpath};

pub struct Rng(pub u64);
impl Rng {
    pub fn next(&mut self) -> u64 { let mut x = self.0; x ^= x << 13; x ^= x >> 7; x ^= x << 17; self.0 = x; x }
    pub fn below(&mut self, n: usize) -> usize { if n == 0 { 0 } else { (self.next() % n as u64) as usize } }
}

struct ChunkReader { data: Vec<u8>, pos: usize, chunk: usize }
impl Read for ChunkReader {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        let left = self.data.len() - self.pos;
        let mut n = if left < self.chunk { left } else { self.chunk };
        if n > out.len() { n = out.len(); }
        let mut i = 0usize;
        while i < n { out[i] = self.data[self.pos + i]; i += 1; }
        self.pos += n;
        Ok(n)
    }
}

struct Digest { h: u64, text: Vec<u8>, cd: bool }
impl Digest {
    fn mix(&mut self, b: &[u8]) { for &x in b { self.h = (self.h ^ x as u64).wrapping_mul(0x100000001b3); } self.h = (self.h ^ 0xff).wrapping_mul(0x100000001b3); }
    fn flush(&mut self) { if !self.text.is_empty() { let t = std::mem::take(&mut self.text); self.mix(if self.cd { b"C" } else { b"T" }); self.mix(&t); } self.cd = false; }
}
impl Handler for Digest {
    fn start_element(&mut self, p: &Parser) -> Result<(), String> {
        self.flush(); self.mix(b"S"); self.mix(p.elem_qname()); self.mix(p.elem_uri());
        let mut i = 0usize; while i < p.n_attrs() { self.mix(p.attr_qname(i)); self.mix(p.attr_value(i)); self.mix(p.attr_uri(i)); i += 1; }
        Ok(())
    }
    fn end_element(&mut self, p: &Parser) -> Result<(), String> { self.flush(); self.mix(b"E"); self.mix(p.elem_qname()); Ok(()) }
    fn text(&mut self, _p: &Parser, t: &[u8]) -> Result<(), String> { if self.cd { self.flush(); } self.text.extend_from_slice(t); Ok(()) }
    fn cdata(&mut self, _p: &Parser, t: &[u8], cont: bool) -> Result<(), String> { if !cont || !self.cd { self.flush(); self.cd = true; } self.text.extend_from_slice(t); Ok(()) }
    fn comment(&mut self, _p: &Parser, t: &[u8]) -> Result<(), String> { self.flush(); self.mix(b"M"); self.mix(t); Ok(()) }
    fn pi(&mut self, _p: &Parser, a: &[u8], b: &[u8]) -> Result<(), String> { self.flush(); self.mix(b"P"); self.mix(a); self.mix(b); Ok(()) }
    fn doctype(&mut self, _p: &Parser, n: &[u8], a: &[u8], b: &[u8], c: &[u8]) -> Result<(), String> { self.flush(); self.mix(b"D"); self.mix(n); self.mix(a); self.mix(b); self.mix(c); Ok(()) }
}

fn fuzz_opts(ns: bool) -> Options {
    let mut o = Options::new();
    o.ns = ns;
    o.limits.max_expansion = 200_000; o.limits.max_nodes = 200_000; o.limits.max_token = 100_000; o.limits.max_depth = 64; o.limits.max_dtd = 100_000;
    o
}

fn run_digest(data: &Vec<u8>, chunk: usize, ns: bool) -> (u64, String) {
    let mut p = Parser::from_reader(Box::new(ChunkReader { data: data.clone(), pos: 0, chunk }), fuzz_opts(ns));
    let mut d = Digest { h: 0xcbf29ce484222325, text: Vec::new(), cd: false };
    let r = p.parse(&mut d);
    d.flush();
    match r { Ok(()) => (d.h, String::new()), Err(e) => (d.h, format!("{}:{}", e.kind, e.msg)) }
}

const DICT: [&str; 28] = ["<!DOCTYPE", "<![CDATA[", "]]>", "<!ENTITY", "<!ENTITY % ", "&#x", "&#", "xmlns:", "xmlns=\"", "<?xml ", "?>", "<!--", "-->", "&amp;", "&lt;", "%", "<!ELEMENT", "<!ATTLIST", "SYSTEM \"", "PUBLIC \"", "<![INCLUDE[", "<![IGNORE[", "NDATA", "#PCDATA", "(a|b)*", "encoding=\"", "standalone=\"yes\"", "xml:space=\"preserve\""];

fn mutate(rng: &mut Rng, seeds: &Vec<Vec<u8>>, base: &Vec<u8>) -> Vec<u8> {
    let mut d = base.clone();
    let n = 1 + rng.below(6);
    let mut k = 0;
    while k < n {
        k += 1;
        let l = d.len();
        match rng.below(9) {
            0 => { if l > 0 { let i = rng.below(l); d[i] ^= 1 << rng.below(8); } }
            1 => { if l > 0 { let i = rng.below(l); const SP: &[u8] = b"<>&;\"'[]-?!%#/=: \n\t\x00\xff\xc0\x80"; d[i] = SP[rng.below(SP.len())]; } }
            2 => { if l > 1 { let i = rng.below(l); let m = 1 + rng.below(20); let j = if i + m > l { l } else { i + m }; d.drain(i..j); } }
            3 => { let w = DICT[rng.below(DICT.len())].as_bytes().to_vec(); let i = rng.below(l + 1); for (q, b) in w.iter().enumerate() { d.insert(i + q, *b); } }
            4 => { if l > 1 { let i = rng.below(l); let m = 1 + rng.below(40); let j = if i + m > l { l } else { i + m }; let seg = d[i..j].to_vec(); let t = rng.below(l + 1); for (q, b) in seg.iter().enumerate() { d.insert(t + q, *b); } } }
            5 => { if l > 0 { let t = rng.below(l); d.truncate(t); } }
            6 => { if !seeds.is_empty() { let s = &seeds[rng.below(seeds.len())]; if s.len() > 1 { let a = rng.below(s.len()); let m = 1 + rng.below(60); let b = if a + m > s.len() { s.len() } else { a + m }; let t = rng.below(d.len() + 1); for (q, x) in s[a..b].iter().enumerate() { d.insert(t + q, *x); } } } }
            7 => { if l > 1 { let i = rng.below(l); let j = rng.below(l); d.swap(i, j); } }
            _ => { let i = rng.below(l + 1); let b = rng.below(256) as u8; d.insert(i, b); }
        }
        if d.len() > 200_000 { d.truncate(200_000); }
    }
    d
}

struct Sink {}
impl std::io::Write for Sink { fn write(&mut self, b: &[u8]) -> std::io::Result<usize> { Ok(b.len()) } fn flush(&mut self) -> std::io::Result<()> { Ok(()) } }

fn exercise(data: &Vec<u8>, ns: bool, loaddtd: bool) {
    let mut o = fuzz_opts(ns);
    o.load_ext = loaddtd;
    let mut p = Parser::from_bytes(data.clone(), o);
    let mut b = Builder::new(200_000);
    b.noblanks = data.len() % 2 == 0;
    let r = p.parse(&mut b);
    if r.is_ok() || true {
        let doc = b.doc;
        let mut s = Sink {};
        let mut ser = Ser::new(&doc, &mut s, OE_UTF8, false, data.len() % 3 == 0);
        ser.document(true, "UTF-8", false);
        let mut ser2 = Ser::new(&doc, &mut s, OE_ASCII, true, true);
        ser2.document(true, "", false);
        let mut c = C14n::new(&doc, false, true); c.run();
        let mut c2 = C14n::new(&doc, true, false); c2.run();
        let mut j = JsonOut { doc: &doc, o: Vec::new(), pretty: true, ordered: false }; j.run();
        let mut j2 = JsonOut { doc: &doc, o: Vec::new(), pretty: false, ordered: true }; j2.run();
        let qs: [&str; 8] = ["//*", "//@*", "//text()[normalize-space()!='']", "count(//*) + count(//@*)", "//*[position()=last()]/preceding::*", "//*[1]/following-sibling::*[2]/ancestor-or-self::*", "string(/)", "//*[contains(name(), 'a')]/@*[1]"];
        for q in qs.iter() {
            if let Ok(e) = xpath::parse(q.as_bytes()) { let mut cx = xpath::Ctx::new(&doc); cx.max_ops = 2_000_000; let _ = cx.eval_top(&e, 0); }
        }
    }
    let mut out = String::new();
    let mut co = fuzz_opts(true);
    co.load_ext = false;
    let _ = check::check_bytes(data, co, &mut out);
}

pub fn run(args: Vec<String>) -> i32 {
    if args.len() < 2 { eprintln!("usage: xmlward fuzz SEED_DIR ITERATIONS [RNG_SEED]"); return 2; }
    let iters: u64 = args[1].parse().unwrap_or(1000);
    let mut rng = Rng(args.get(2).and_then(|s| s.parse::<u64>().ok()).unwrap_or(88172645463325252) | 1);
    let mut seeds: Vec<Vec<u8>> = Vec::new();
    if let Ok(rd) = std::fs::read_dir(&args[0]) {
        for e in rd.flatten() {
            if let Ok(m) = e.metadata() { if m.is_file() && m.len() < 100_000 { if let Ok(b) = std::fs::read(e.path()) { seeds.push(b); } } }
        }
    }
    seeds.sort();
    if seeds.is_empty() { eprintln!("no seeds in {}", args[0]); return 2; }
    let cur = format!("{}/xmlward-fuzz-current", std::env::var("TMPDIR").unwrap_or("/tmp".to_string()));
    let mut mismatches = 0u64;
    let mut accepted = 0u64;
    let mut i = 0u64;
    while i < iters {
        i += 1;
        let base = &seeds[rng.below(seeds.len())];
        let data = if rng.below(10) == 0 { base.clone() } else { mutate(&mut rng, &seeds, base) };
        let _ = std::fs::write(&cur, &data);
        let ns = rng.below(4) != 0;
        let whole = run_digest(&data, 1 << 20, ns);
        if whole.1.is_empty() { accepted += 1; }
        let chunk = [1usize, 2, 3, 5, 7, 16, 61, 250][rng.below(8)];
        let part = run_digest(&data, chunk, ns);
        // errors may report different positions near buffer ends but must agree on accept/reject and on the digest of accepted documents
        if whole.1.is_empty() != part.1.is_empty() || (whole.1.is_empty() && whole.0 != part.0) {
            mismatches += 1;
            let _ = std::fs::write(format!("{}-mismatch-{}", cur, mismatches), &data);
            eprintln!("STREAM MISMATCH (chunk {}, ns {}): whole='{}' chunked='{}' saved to {}-mismatch-{}", chunk, ns, whole.1, part.1, cur, mismatches);
        }
        if i % 4 == 0 { exercise(&data, ns, i % 8 == 0); }
    }
    println!("fuzz: {} iterations, {} accepted, {} stream mismatches, no panic", iters, accepted, mismatches);
    if mismatches > 0 { 1 } else { 0 }
}
