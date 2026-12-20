// `xmlward check`: report what a hostile document is trying to do (XXE, entity bombs, DTD tricks, signature wrapping hints).
use std::collections::HashMap;
use crate::chars::*;
use crate::dom::json_str;
use crate::xml::*;
use crate::cli;

pub struct Finding { pub sev: u8, pub code: &'static str, pub msg: String, pub line: u64 }

const NS_DSIG: &[u8] = b"http://www.w3.org/2000/09/xmldsig#";
const NS_XINCLUDE: &[u8] = b"http://www.w3.org/2001/XInclude";
const NS_XSLT: &[u8] = b"http://www.w3.org/1999/XSL/Transform";
const NS_SVG: &[u8] = b"http://www.w3.org/2000/svg";
const NS_XSI: &[u8] = b"http://www.w3.org/2001/XMLSchema-instance";

fn sev_name(s: u8) -> &'static str { match s { 3 => "HIGH", 2 => "MEDIUM", 1 => "LOW", _ => "INFO" } }

pub fn human(n: u64) -> String {
    if n == u64::MAX { return "more than 16 EB".to_string(); }
    let f = n as f64;
    if n >= 1 << 40 { format!("{:.1} TB", f / (1u64 << 40) as f64) } else if n >= 1 << 30 { format!("{:.1} GB", f / (1u64 << 30) as f64) }
    else if n >= 1 << 20 { format!("{:.1} MB", f / (1u64 << 20) as f64) } else if n >= 1 << 10 { format!("{:.1} KB", f / 1024.0) } else { format!("{} bytes", n) }
}

fn target_kind(sys: &[u8]) -> (&'static str, bool) {
    let s = lossy(sys).to_ascii_lowercase();
    if s.starts_with("file:") || s.starts_with('/') { ("local file read", true) }
    else if s.starts_with("http:") || s.starts_with("https:") || s.starts_with("ftp:") { ("network request (SSRF / out-of-band exfiltration)", true) }
    else if s.starts_with("php:") || s.starts_with("expect:") || s.starts_with("jar:") || s.starts_with("gopher:") || s.starts_with("netdoc:") || s.starts_with("data:") || s.starts_with("ldap:") || s.starts_with("dict:") { ("non-file scheme (PHP wrapper / command execution / SSRF)", true) }
    else if s.contains("://") { ("network request", true) }
    else { ("relative path resolved against the document location", false) }
}

// expanded size of an entity, saturating; also the nesting depth reached
fn est_len(ents: &HashMap<Vec<u8>, Ent>, name: &[u8], memo: &mut HashMap<Vec<u8>, (u64, usize)>, depth: usize) -> (u64, usize) {
    if let Some(v) = memo.get(name) { return *v; }
    if depth > 500 { return (u64::MAX, depth); }
    let e = match ents.get(name) { Some(e) => e, None => return (0, 0) };
    if e.kind != E_INTERNAL { return (0, 0); }
    let v = &e.value;
    let mut total: u64 = 0;
    let mut maxd = 0usize;
    let mut i = 0usize;
    while i < v.len() {
        if v[i] == b'&' && i + 1 < v.len() && v[i + 1] != b'#' {
            let mut j = i + 1;
            while j < v.len() && v[j] != b';' { j += 1; }
            if j < v.len() {
                let nm = &v[i + 1..j];
                if crate::parse::predefined(nm).is_some() { total = total.saturating_add(1); }
                else {
                    let (l, d) = est_len(ents, nm, memo, depth + 1);
                    total = total.saturating_add(l);
                    if d + 1 > maxd { maxd = d + 1; }
                }
                i = j + 1;
                continue;
            }
        }
        total = total.saturating_add(1);
        i += 1;
    }
    memo.insert(name.to_vec(), (total, maxd));
    (total, maxd)
}

pub struct CheckH {
    pub findings: Vec<Finding>,
    ids: HashMap<Vec<u8>, (Vec<u8>, u64)>,
    id_stack: Vec<Vec<u8>>,
    name_stack: Vec<Vec<u8>>,
    cstate: Vec<u8>, // per open element: 0 nothing, 1 text seen, 2 text then comment
    name_counts: HashMap<Vec<u8>, u64>,
    sig_refs: Vec<(Vec<u8>, u64, Vec<Vec<u8>>)>,
    pub ents_decl: u64, pub ext_ents: u64, pub elements: u64,
    est_used: u64, est_used_name: Vec<u8>, est_reported: bool,
    pub max_expansion_est: u64,
    seen_codes: Vec<&'static str>,
    in_sig_reference: bool,
}

impl CheckH {
    pub fn new() -> CheckH {
        CheckH { findings: Vec::new(), ids: HashMap::new(), id_stack: Vec::new(), name_stack: Vec::new(), cstate: Vec::new(), name_counts: HashMap::new(), sig_refs: Vec::new(),
            ents_decl: 0, ext_ents: 0, elements: 0, est_used: 0, est_used_name: Vec::new(), est_reported: false, max_expansion_est: 0, seen_codes: Vec::new(), in_sig_reference: false }
    }
    fn add(&mut self, sev: u8, code: &'static str, msg: String, line: u64) {
        if self.findings.len() < 200 { self.findings.push(Finding { sev, code, msg, line }); }
    }
    fn once(&mut self, sev: u8, code: &'static str, msg: String, line: u64) {
        if self.seen_codes.contains(&code) { return; }
        self.seen_codes.push(code);
        self.add(sev, code, msg, line);
    }

    pub fn finish(&mut self) {
        // signature wrapping analysis
        let refs: Vec<(Vec<u8>, u64, Vec<Vec<u8>>)> = std::mem::take(&mut self.sig_refs);
        for (uri, line, anc) in refs.iter() {
            if uri.is_empty() { continue; }
            if uri[0] != b'#' { self.add(1, "sig-external-ref", format!("Signature Reference URI '{}' is not a same-document reference", lossy(uri)), *line); continue; }
            let id = uri[1..].to_vec();
            match self.ids.get(&id) {
                None => self.add(2, "sig-dangling-ref", format!("Signature Reference '#{}' matches no element ID in the document", lossy(&id)), *line),
                Some((nm, _)) => {
                    let nm = nm.clone();
                    if !anc.contains(&id) {
                        self.add(2, "sig-wrapping", format!("Signature at line {} signs '#{}' (<{}>) which is not one of its ancestors: the signed element may be moved or wrapped without breaking the signature; the application must read exactly the element it verified", line, lossy(&id), lossy(&nm)), *line);
                    }
                    let cnt = self.name_counts.get(&nm).copied().unwrap_or(0);
                    if cnt > 1 {
                        self.add(2, "sig-multiple-signed-name", format!("the signed element <{}> appears {} times in the document: signature wrapping risk if the application reads a different one than the one verified", lossy(&nm), cnt), *line);
                    }
                }
            }
        }
    }
}

impl Handler for CheckH {
    fn xml_decl(&mut self, _p: &Parser, _v: &[u8], enc: &[u8], _s: i8) -> Result<(), String> {
        let e = lossy(enc).to_ascii_lowercase();
        if !e.is_empty() && e != "utf-8" && e != "utf8" { self.add(0, "encoding", format!("document declares encoding '{}': filters that only understand UTF-8 may misread it", lossy(enc)), 1); }
        Ok(())
    }

    fn doctype(&mut self, p: &Parser, name: &[u8], public: &[u8], system: &[u8], _subset: &[u8]) -> Result<(), String> {
        let line = p.line();
        self.add(1, "doctype", format!("DOCTYPE '{}' present: untrusted XML rarely needs one (xmlward --forbid-dtd rejects it)", lossy(name)), line);
        if !system.is_empty() {
            let (k, _) = target_kind(system);
            self.add(2, "external-dtd", format!("external DTD subset '{}' ({}){}: a parser with DTD loading enabled would fetch it", lossy(system), k, if public.is_empty() { String::new() } else { format!(", public id '{}'", lossy(public)) }), line);
        }
        // entity expansion estimate
        let mut memo: HashMap<Vec<u8>, (u64, usize)> = HashMap::new();
        let mut worst: (u64, usize, Vec<u8>) = (0, 0, Vec::new());
        let names: Vec<Vec<u8>> = p.ents.keys().cloned().collect();
        for n in names.iter() {
            let (l, d) = est_len(&p.ents, n, &mut memo, 0);
            if l > worst.0 || (l == worst.0 && d > worst.1) { worst = (l, d, n.clone()); }
        }
        self.max_expansion_est = worst.0;
        let size = p.total_in.max(1);
        if worst.0 > 1_000_000 && worst.0 / size > 100 || worst.0 > 100_000_000 {
            self.add(3, "entity-bomb", format!("entity '{}' expands to {} (x{} the {}-byte input, nesting depth {}): billion-laughs style entity expansion bomb", lossy(&worst.2), human(worst.0), worst.0 / size, size, worst.1), line);
        } else if worst.1 >= 3 && worst.0 > 10_000 {
            self.add(2, "entity-nesting", format!("entity '{}' nests {} levels deep and expands to {}: suspicious entity structure", lossy(&worst.2), worst.1, human(worst.0)), line);
        }
        Ok(())
    }

    fn entity_decl(&mut self, p: &Parser, name: &[u8], is_param: bool, ent: &Ent) -> Result<(), String> {
        self.ents_decl += 1;
        let line = p.line();
        if ent.kind != E_INTERNAL {
            self.ext_ents += 1;
            let (k, _) = target_kind(&ent.sys);
            let what = if is_param { "parameter entity" } else { "general entity" };
            if is_param {
                self.add(3, "xxe-param", format!("external parameter entity '%{}' -> '{}' ({}): used for blind XXE and out-of-band data exfiltration", lossy(name), lossy(&ent.sys), k), line);
            } else {
                self.add(3, "xxe", format!("external {} '{}' -> '{}' ({}): XXE attempt", what, lossy(name), lossy(&ent.sys), k), line);
            }
        } else if is_param && (ent.value.windows(2).any(|w| w == b"%#") || ent.value.windows(3).any(|w| w == b"&#x" ) && ent.value.windows(4).any(|w| w == b"<!EN")) {
            self.add(2, "dtd-trick", format!("parameter entity '%{}' builds a declaration out of character references: classic error-based XXE payload", lossy(name)), line);
        }
        Ok(())
    }

    fn entity_use(&mut self, p: &Parser, name: &[u8]) -> Result<(), String> {
        if let Some(e) = p.ents.get(name) {
            if e.kind == E_EXTERNAL {
                let line = p.line();
                self.once(3, "xxe-use", format!("document content references external entity '&{};' -> '{}': the file or URL would be inlined into the parsed text", lossy(name), lossy(&e.sys)), line);
            } else if e.kind == E_INTERNAL {
                let mut memo: HashMap<Vec<u8>, (u64, usize)> = HashMap::new();
                let (l, _) = est_len(&p.ents, name, &mut memo, 0);
                self.est_used = self.est_used.saturating_add(l);
                if l > 0 && l >= self.est_used_name.len() as u64 { /* keep the name of the largest */ }
                if !self.est_reported && self.est_used > 20_000_000 {
                    self.est_reported = true;
                    let line = p.line();
                    self.add(3, "entity-quadratic", format!("references to entities in the content expand to more than {} so far (e.g. '&{};' is {} each): quadratic blowup", human(20_000_000), lossy(name), human(l)), line);
                }
            }
        }
        Ok(())
    }

    fn start_element(&mut self, p: &Parser) -> Result<(), String> {
        self.elements += 1;
        let line = p.elem_line();
        let local = p.elem_local().to_vec();
        let uri = p.elem_uri().to_vec();
        if let Some(c) = self.cstate.last_mut() { *c = 0; }
        if p.depth() > 100 { self.once(2, "deep-nesting", format!("element nesting deeper than 100 levels (depth {}): stack exhaustion risk in recursive consumers", p.depth()), line); }
        if p.n_attrs() > 256 { self.once(2, "many-attrs", format!("element <{}> has {} attributes: attribute flooding", lossy(&local), p.n_attrs()), line); }
        if self.name_counts.len() < 50_000 || self.name_counts.contains_key(&local) { *self.name_counts.entry(local.clone()).or_insert(0) += 1; }
        if uri == NS_XINCLUDE && (local == b"include" || local == b"fallback") {
            self.once(2, "xinclude", format!("<{}> XInclude element: if the consumer enables XInclude it reads local files or URLs", lossy(p.elem_qname())), line);
        }
        if uri == NS_XSLT && (local == b"stylesheet" || local == b"transform") && p.depth() == 1 {
            self.once(2, "xslt", "the document is an XSLT stylesheet: processors may execute extension functions and document() reads".to_string(), line);
        }
        let is_sig_ref = uri == NS_DSIG && local == b"Reference";
        let in_svg = uri == NS_SVG;
        if in_svg && local == b"script" { self.once(3, "svg-script", "SVG <script> element: executes JavaScript when the file is opened in a browser".to_string(), line); }
        if in_svg && local == b"foreignObject" { self.once(1, "svg-foreignobject", "SVG <foreignObject> embeds arbitrary HTML".to_string(), line); }
        let mut my_id: Vec<u8> = Vec::new();
        let mut i = 0usize;
        while i < p.n_attrs() {
            let al = p.attr_local(i);
            let v = p.attr_value(i);
            if (al == b"ID" || al == b"Id" || al == b"id" || al == b"AssertionID" || al == b"ResponseID" || al == b"RequestID") && !v.is_empty() {
                if my_id.is_empty() { my_id = v.to_vec(); }
                if let Some((nm, l0)) = self.ids.get(v) {
                    let m = format!("duplicate ID '{}' on <{}> (first on <{}> at line {}): classic XML signature wrapping setup", lossy(v), lossy(&local), lossy(nm), l0);
                    self.add(3, "duplicate-id", m, line);
                } else if self.ids.len() < 1_000_000 { self.ids.insert(v.to_vec(), (local.clone(), line)); }
            }
            if is_sig_ref && p.attr_qname(i) == b"URI" { self.sig_refs.push((v.to_vec(), line, self.id_stack.iter().filter(|x| !x.is_empty()).cloned().collect())); }
            if in_svg && al.len() > 2 && &al[..2] == b"on" { self.once(3, "svg-event-handler", format!("SVG event handler attribute '{}' on <{}>: executes JavaScript", lossy(al), lossy(&local)), line); }
            if al == b"href" && (v.starts_with(b"javascript:") || v.starts_with(b"data:text/html") || v.starts_with(b"data:image/svg")) { self.once(3, "script-url", format!("'{}' attribute holds an active URL ({})", lossy(p.attr_qname(i)), lossy(&v[..v.len().min(40)])), line); }
            if p.attr_uri(i) == NS_XSI && (al == b"schemaLocation" || al == b"noNamespaceSchemaLocation") {
                let sv = lossy(v);
                if sv.contains("http://") || sv.contains("https://") || sv.contains("ftp://") { self.once(1, "schema-location", format!("xsi:{} points at a remote schema ({}): schema-validating consumers may fetch it", lossy(al), sv.chars().take(60).collect::<String>()), line); }
            }
            i += 1;
        }
        self.id_stack.push(my_id);
        self.name_stack.push(local);
        self.cstate.push(0);
        Ok(())
    }

    fn end_element(&mut self, _p: &Parser) -> Result<(), String> {
        self.id_stack.pop(); self.name_stack.pop(); self.cstate.pop();
        if let Some(c) = self.cstate.last_mut() { *c = 0; }
        Ok(())
    }

    fn text(&mut self, p: &Parser, t: &[u8]) -> Result<(), String> {
        let blank = t.iter().all(|b| is_ws(*b));
        let st = match self.cstate.last() { Some(c) => *c, None => return Ok(()) };
        if st == 2 && !blank {
            let nm = self.name_stack.last().cloned().unwrap_or_default();
            let saml = nm == b"NameID" || nm == b"AttributeValue" || nm == b"Issuer" || nm == b"Audience" || nm == b"Subject";
            let line = p.line();
            self.once(if saml { 2 } else { 1 }, "comment-split-text", format!("a comment splits the text of <{}>: parsers disagree on the value (SAML NameID truncation, CVE-2017-11427 class)", lossy(&nm)), line);
        }
        if !blank { if let Some(c) = self.cstate.last_mut() { *c = 1; } }
        Ok(())
    }
    fn cdata(&mut self, _p: &Parser, _t: &[u8], _c: bool) -> Result<(), String> { if let Some(c) = self.cstate.last_mut() { *c = 1; } Ok(()) }
    fn comment(&mut self, _p: &Parser, _t: &[u8]) -> Result<(), String> { if let Some(c) = self.cstate.last_mut() { if *c == 1 { *c = 2; } } Ok(()) }
    fn pi(&mut self, p: &Parser, target: &[u8], data: &[u8]) -> Result<(), String> {
        if target == b"xml-stylesheet" { self.add(1, "stylesheet-pi", format!("xml-stylesheet processing instruction ({}): a consumer that applies it loads an external stylesheet", lossy(&data[..data.len().min(60)])), p.line()); }
        Ok(())
    }
}

pub fn check_file(file: &str, opt: Options, json: bool, out: &mut String) -> i32 {
    let input = match cli::open_input(file) { Ok(i) => i, Err(m) => { eprintln!("{}", m); return 4; } };
    check_reader(file, input, opt, json, out)
}

pub fn check_bytes(data: &Vec<u8>, opt: Options, out: &mut String) -> i32 {
    check_reader("input", Box::new(MemReader { data: data.clone(), pos: 0 }), opt, true, out)
}

pub fn check_reader(file: &str, input: Box<dyn std::io::Read>, opt: Options, json: bool, out: &mut String) -> i32 {
    let mut o = opt;
    o.load_ext = false;
    let mut p = Parser::from_reader(input, o);
    let mut h = CheckH::new();
    let r = p.parse(&mut h);
    h.finish();
    let mut rc = 0;
    let mut perr: Option<String> = None;
    if let Err(e) = r {
        if e.kind == K_LIMIT {
            let hint = if e.msg.contains("expansion") { "entity expansion exceeded the limit: billion-laughs or quadratic-blowup payload" } else if e.msg.contains("depth") { "nesting depth exceeded the limit" } else { "a size or count limit was exceeded" };
            h.add(3, "limit-exceeded", format!("{} ({})", e.msg, hint), e.line);
        } else if e.kind != K_STOP {
            perr = Some(format!("{} (line {}, column {})", e.msg, e.line, e.col));
            rc = 4;
        }
    }
    for d in p.diags.iter() { if d.kind == 1 { h.add(0, "namespace-error", d.msg.clone(), d.line); } }
    h.findings.sort_by(|a, b| b.sev.cmp(&a.sev).then(a.line.cmp(&b.line)));
    let (hi, me, lo) = (h.findings.iter().filter(|f| f.sev == 3).count(), h.findings.iter().filter(|f| f.sev == 2).count(), h.findings.iter().filter(|f| f.sev == 1).count());
    if rc == 0 && (hi > 0 || me > 0) { rc = 3; }
    if json {
        let mut o: Vec<u8> = Vec::new();
        o.extend_from_slice(b"{\"file\":"); json_str(&mut o, file.as_bytes());
        o.extend_from_slice(format!(",\"well_formed\":{},\"bytes\":{},\"elements\":{},\"max_depth\":{},\"entities_declared\":{},\"external_entities\":{},\"max_entity_expansion_bytes\":{},", perr.is_none(), p.total_in, h.elements, p.max_depth_seen, h.ents_decl, h.ext_ents, if h.max_expansion_est == u64::MAX { "null".to_string() } else { h.max_expansion_est.to_string() }).as_bytes());
        o.extend_from_slice(b"\"error\":"); match &perr { Some(m) => json_str(&mut o, m.as_bytes()), None => o.extend_from_slice(b"null") }
        o.extend_from_slice(format!(",\"high\":{},\"medium\":{},\"low\":{},\"findings\":[", hi, me, lo).as_bytes());
        let mut first = true;
        for f in h.findings.iter() {
            if !first { o.push(b','); }
            first = false;
            o.extend_from_slice(b"{\"severity\":"); json_str(&mut o, sev_name(f.sev).to_ascii_lowercase().as_bytes());
            o.extend_from_slice(b",\"code\":"); json_str(&mut o, f.code.as_bytes());
            o.extend_from_slice(format!(",\"line\":{},\"message\":", f.line).as_bytes()); json_str(&mut o, f.msg.as_bytes());
            o.push(b'}');
        }
        o.extend_from_slice(format!("],\"exit_code\":{}}}\n", rc).as_bytes());
        out.push_str(&String::from_utf8_lossy(&o));
    } else {
        out.push_str(&format!("xmlward check: {}\n", file));
        if let Some(m) = &perr { out.push_str(&format!("  [ERROR] not well-formed: {}\n", m)); }
        for f in h.findings.iter() {
            out.push_str(&format!("  [{}] {}: {}{}\n", sev_name(f.sev), f.code, f.msg, if f.line > 0 { format!(" (line {})", f.line) } else { String::new() }));
        }
        out.push_str(&format!("  result: {} high, {} medium, {} low; {} elements, {} bytes, max depth {}{}\n", hi, me, lo, h.elements, p.total_in, p.max_depth_seen,
            if rc == 3 { " -> unsafe to process with a default-configured parser" } else if rc == 4 { "" } else { " -> no threats found" }));
    }
    rc
}

pub fn run(args: Vec<String>) -> i32 {
    let mut json = false;
    let mut rest: Vec<String> = Vec::new();
    for a in args.iter() { if a == "--json" { json = true; } else { rest.push(a.clone()); } }
    let c = match cli::parse_args(&rest) { Ok(c) => c, Err(m) => { eprintln!("error: {}", m); return 1; } };
    if c.files.is_empty() { eprintln!("error: usage: xmlward check [--json] FILE... (use - for stdin)"); return 1; }
    let mut rc = 0;
    for f in c.files.iter() {
        let mut out = String::new();
        let r = check_file(f, cli::make_options(&c, f), json, &mut out);
        print!("{}", out);
        if r > rc { rc = r; }
    }
    rc
}
