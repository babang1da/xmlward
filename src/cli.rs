// Command line: xmllint-compatible flags plus `check`, `stream` and `mcp`.
use std::io::{Read, Write};
use crate::dom::*;
use crate::xml::*;
use crate::{check, mcp, stream, xpath};

pub const VERSION: &str = "0.1.0";

pub const HELP: &str = "xmlward 0.1.0: a memory-safe xmllint replacement (XML 1.0, namespaces, XPath 1.0, C14N, streaming, threat check)
usage:
  xmlward [options] FILE...        parse, check well-formedness, optionally transform (FILE `-` is stdin)
  xmlward check [--json] FILE...   report XXE, entity bombs, DTD tricks, signature-wrapping hints
  xmlward stream FILE [--count NAME | --extract NAME | --text NAME | --stats]   constant-memory processing of huge files
  xmlward mcp                      MCP server on stdio (tools: xml_check, xml_xpath, xml_to_json, xml_format, xml_c14n)
  xmlward version
xmllint-compatible options:
  --noout            do not print the document (well-formedness check only, streams in constant memory)
  --format           reformat and re-indent the output          --noblanks  drop ignorable whitespace
  --xpath EXPR       evaluate an XPath 1.0 expression (implies --noout)       --ns PREFIX=URI   bind a prefix for --xpath
  --c14n | --c14n11 | --exc-c14n   canonical XML (with comments)
  --encode ENC       output encoding: UTF-8, UTF-16, UTF-16BE, ISO-8859-1, ASCII
  --nonet            accepted; network access does not exist in this program
  --huge             raise the limits (depth 2048, 1 GB tokens and entity expansion)
  --nocdata          turn CDATA sections into text           --dropdtd  omit the DOCTYPE from the output
  --loaddtd          UNSAFE: read the external DTD and external entities from local files (never the network)
  --noent, --nowarning, --quiet   accepted; entities are always substituted
  --strict-namespace exit with an error when the document has namespace errors
  -o, --output FILE  write the output to FILE      --timing  print parse time and peak memory to stderr
  --stream           parse without building a tree (default with --noout)
extra options:
  --json | --json-ordered    print the document as JSON      --no-ns   do not process namespaces (XML 1.0 only)
  --max-depth N  --max-attrs N  --max-expansion BYTES  --max-token BYTES  --max-input BYTES  --max-nodes N  --max-name N
  --forbid-dtd       reject any DOCTYPE                       --forbid-entities  reject entity declarations
exit codes: 0 ok, 1 usage, 3 check found threats, 4 not well-formed or limit exceeded, 10 XPath error, 11 XPath result empty
";

pub struct Cfg {
    pub files: Vec<String>, pub noout: bool, pub format: bool, pub xpath: Option<String>, pub c14n: u8, pub encode: Option<String>,
    pub json: u8, pub huge: bool, pub loaddtd: bool, pub ns: bool, pub strict_ns: bool, pub noblanks: bool, pub nocdata: bool,
    pub dropdtd: bool, pub stream: bool, pub out: Option<String>, pub quiet: bool, pub timing: bool, pub forbid_dtd: bool, pub forbid_entities: bool,
    pub nsmap: Vec<(String, String)>, pub lim: Vec<(String, u64)>,
}

fn num_arg(args: &Vec<String>, i: usize, name: &str) -> Result<u64, String> {
    match args.get(i).and_then(|v| v.parse::<u64>().ok()) { Some(v) => Ok(v), None => Err(format!("{} needs a non-negative integer", name)) }
}

pub fn parse_args(args: &Vec<String>) -> Result<Cfg, String> {
    let mut c = Cfg { files: Vec::new(), noout: false, format: false, xpath: None, c14n: 0, encode: None, json: 0, huge: false, loaddtd: false, ns: true,
        strict_ns: false, noblanks: false, nocdata: false, dropdtd: false, stream: false, out: None, quiet: false, timing: false, forbid_dtd: false,
        forbid_entities: false, nsmap: Vec::new(), lim: Vec::new() };
    let mut i = 0usize;
    while i < args.len() {
        let a = args[i].as_str();
        match a {
            "--noout" => c.noout = true,
            "--format" => c.format = true,
            "--noblanks" => c.noblanks = true,
            "--xpath" => { i += 1; match args.get(i) { Some(x) => c.xpath = Some(x.clone()), None => return Err("--xpath needs an expression".to_string()) } }
            "--c14n" | "--c14n11" => c.c14n = 1,
            "--exc-c14n" => c.c14n = 2,
            "--encode" => { i += 1; match args.get(i) { Some(x) => c.encode = Some(x.clone()), None => return Err("--encode needs an encoding name".to_string()) } }
            "--ns" => { i += 1; match args.get(i).and_then(|v| v.find('=').map(|p| (v[..p].to_string(), v[p + 1..].to_string()))) { Some(x) => c.nsmap.push(x), None => return Err("--ns needs PREFIX=URI".to_string()) } }
            "--nonet" | "--noent" | "--nowarning" | "--pedantic" | "--nocompact" | "--nodict" | "--nofixup-base-uris" | "--nocatalogs" | "--noenc" => {}
            "--quiet" => c.quiet = true,
            "--huge" => c.huge = true,
            "--nocdata" => c.nocdata = true,
            "--dropdtd" => c.dropdtd = true,
            "--loaddtd" | "--dtdattr" => c.loaddtd = true,
            "--no-ns" => c.ns = false,
            "--strict-namespace" => c.strict_ns = true,
            "--stream" => c.stream = true,
            "--timing" => c.timing = true,
            "--json" => c.json = 1,
            "--json-ordered" => c.json = 2,
            "--forbid-dtd" => c.forbid_dtd = true,
            "--forbid-entities" => c.forbid_entities = true,
            "-o" | "--output" => { i += 1; match args.get(i) { Some(x) => c.out = Some(x.clone()), None => return Err("--output needs a file name".to_string()) } }
            "--max-depth" | "--max-attrs" | "--max-expansion" | "--max-token" | "--max-input" | "--max-nodes" | "--max-name" | "--max-entities" | "--max-dtd" | "--max-entity-depth" | "--xpath-limit" => {
                i += 1; let v = num_arg(args, i, a)?; c.lim.push((a.to_string(), v));
            }
            "--valid" | "--postvalid" | "--dtdvalid" | "--relaxng" | "--schema" | "--schematron" | "--xinclude" | "--html" | "--recover" | "--sax" | "--push" | "--memory" | "--shell" | "--catalogs" | "--path" | "--auto" | "--insert" | "--copy" | "--debug" | "--walker" | "--pattern" | "--repeat" | "--compress" | "--nsclean" | "--pretty" | "--nodefdtd" | "--xmlout" | "--oldxml10" | "--sax1" | "--load-trace" | "--maxmem" | "--max-ampl" | "--xpath0" | "--noxincludenode" | "--dtdvalidfpi" => {
                return Err(format!("{} is not supported by xmlward (see the README: limits)", a));
            }
            _ => {
                if a.starts_with("--") { return Err(format!("Unknown option {}", a)); }
                c.files.push(args[i].clone());
            }
        }
        i += 1;
    }
    Ok(c)
}

pub fn make_options(c: &Cfg, file: &str) -> Options {
    let mut o = Options::new();
    o.ns = c.ns;
    o.load_ext = c.loaddtd;
    o.forbid_dtd = c.forbid_dtd;
    o.forbid_entities = c.forbid_entities;
    if c.huge { o.limits = Limits::huge(); }
    if let Some(p) = file.rfind('/') { o.base_dir = file[..p].to_string(); } else if file != "-" { o.base_dir = ".".to_string(); }
    for (k, v) in c.lim.iter() {
        let v = *v;
        match k.as_str() {
            "--max-depth" => o.limits.max_depth = v as usize, "--max-attrs" => o.limits.max_attrs = v as usize, "--max-expansion" => o.limits.max_expansion = v,
            "--max-token" => o.limits.max_token = v as usize, "--max-input" => o.limits.max_input = v, "--max-nodes" => o.limits.max_nodes = v,
            "--max-name" => o.limits.max_name = v as usize, "--max-entities" => o.limits.max_entities = v as usize, "--max-dtd" => o.limits.max_dtd = v as usize,
            "--max-entity-depth" => o.limits.max_ent_depth = v as usize,
            _ => {}
        }
    }
    o
}

pub fn open_input(file: &str) -> Result<Box<dyn Read>, String> {
    if file == "-" { return Ok(Box::new(std::io::stdin())); }
    match std::fs::File::open(file) { Ok(f) => Ok(Box::new(f)), Err(_) => Err(format!("Can't open {}", file)) }
}

pub fn print_error(file: &str, e: &XErr) {
    let kind = match e.kind { K_LIMIT => "parser error", K_ENC => "I/O error", _ => "parser error" };
    eprintln!("{}:{}: {} : {}", file, e.line, kind, e.msg);
    if !e.ctx.is_empty() || e.line > 0 {
        eprintln!("{}", e.ctx);
        let pad = if e.col > 0 { e.col as usize - 1 } else { 0 };
        eprintln!("{}^", " ".repeat(pad));
    }
}

pub fn print_diags(file: &str, p: &Parser, quiet: bool) {
    for d in p.diags.iter() {
        if d.kind == 0 && quiet { continue; }
        eprintln!("{}:{}: {} : {}", file, d.line, if d.kind == 1 { "namespace error" } else { "warning" }, d.msg);
        eprintln!("{}", d.ctx);
        eprintln!("{}^", " ".repeat(if d.col > 0 { d.col as usize - 1 } else { 0 }));
    }
}

pub fn peak_rss_kb() -> u64 {
    let st = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    for l in st.lines() { if l.starts_with("VmHWM:") { let v: String = l[6..].chars().filter(|c| c.is_ascii_digit()).collect(); return v.parse::<u64>().unwrap_or(0); } }
    0
}

pub fn run(args: Vec<String>) -> i32 {
    if args.is_empty() { eprint!("{}", HELP); return 1; }
    match args[0].as_str() {
        "-h" | "--help" | "help" => { print!("{}", HELP); return 0; }
        "version" | "--version" | "-V" => { println!("xmlward {}", VERSION); return 0; }
        "mcp" => return mcp::serve(),
        "check" => return check::run(args[1..].to_vec()),
        "fuzz" => return crate::fuzz::run(args[1..].to_vec()),
        "stream" => return run_stream(&args[1..].to_vec()),
        _ => {}
    }
    let c = match parse_args(&args) { Ok(c) => c, Err(m) => { eprintln!("error: {}", m); eprintln!("run `xmlward help` for the options"); return 1; } };
    if c.files.is_empty() { eprintln!("error: no input file; usage: xmlward [options] FILE (use `-` for stdin)"); return 1; }
    let mut rc = 0;
    for f in c.files.iter() {
        let r = process(&c, f);
        if r != 0 && rc == 0 { rc = r; }
    }
    rc
}

fn open_out(c: &Cfg) -> Result<Box<dyn Write>, String> {
    match &c.out {
        Some(p) => match std::fs::File::create(p) { Ok(f) => Ok(Box::new(std::io::BufWriter::with_capacity(1 << 20, f))), Err(_) => Err(format!("failed to open {} for writing", p)) },
        None => Ok(Box::new(std::io::BufWriter::with_capacity(1 << 20, std::io::stdout()))),
    }
}

struct NullH {}
impl Handler for NullH {}

fn process(c: &Cfg, file: &str) -> i32 {
    let t0 = std::time::Instant::now();
    let input = match open_input(file) { Ok(i) => i, Err(m) => { eprintln!("{}", m); return 4; } };
    let opts = make_options(c, file);
    let max_nodes = opts.limits.max_nodes;
    let mut p = Parser::from_reader(input, opts);
    let want_tree = c.xpath.is_some() || c.c14n != 0 || c.json != 0 || !c.noout;
    if !want_tree || (c.stream && c.xpath.is_none() && c.c14n == 0 && c.json == 0 && c.noout) {
        let mut h = NullH {};
        let r = p.parse(&mut h);
        return finish_plain(c, file, &p, r, t0);
    }
    let mut b = Builder::new(max_nodes);
    b.noblanks = c.noblanks || c.format;
    b.nocdata = c.nocdata;
    let r = p.parse(&mut b);
    if let Err(e) = r {
        if e.kind != K_STOP { print_diags(file, &p, c.quiet); print_error(file, &e); return 4; }
    }
    print_diags(file, &p, c.quiet);
    let parse_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let doc = b.doc;
    let mut ns_failed = false;
    for d in p.diags.iter() { if d.kind == 1 { ns_failed = true; } }
    let mut w = match open_out(c) { Ok(w) => w, Err(m) => { eprintln!("{}", m); return 4; } };
    let rc = if let Some(x) = &c.xpath { run_xpath(c, &doc, x, &mut *w) }
        else if c.c14n != 0 {
            let mut cn = C14n::new(&doc, c.c14n == 2, true);
            cn.run();
            let _ = w.write_all(&cn.o);
            0
        } else if c.json != 0 {
            let mut j = JsonOut { doc: &doc, o: Vec::new(), pretty: true, ordered: c.json == 2 };
            j.run();
            let _ = w.write_all(&j.o);
            0
        } else { write_doc(c, &doc, &mut *w) };
    let _ = w.flush();
    if c.timing { eprintln!("Parsing took {:.1} ms, total {:.1} ms, peak memory {} KB", parse_ms, t0.elapsed().as_secs_f64() * 1000.0, peak_rss_kb()); }
    if rc == 0 && ns_failed && c.strict_ns { return 4; }
    rc
}

fn finish_plain(c: &Cfg, file: &str, p: &Parser, r: Result<(), XErr>, t0: std::time::Instant) -> i32 {
    print_diags(file, p, c.quiet);
    if c.timing { eprintln!("Parsing took {:.1} ms, peak memory {} KB", t0.elapsed().as_secs_f64() * 1000.0, peak_rss_kb()); }
    match r {
        Ok(()) => { if c.strict_ns && p.diags.iter().any(|d| d.kind == 1) { return 4; } 0 }
        Err(e) => { if e.kind == K_STOP { return 0; } print_error(file, &e); 4 }
    }
}

fn write_doc(c: &Cfg, doc: &Doc, w: &mut dyn Write) -> i32 {
    let (enc, enc_name, hex): (u8, String, bool) = match &c.encode {
        Some(n) => match enc_from_name(n) { Some(e) => (e, n.clone(), false), None => { eprintln!("unsupported encoding {}", n); return 4; } },
        None => {
            if doc.encoding.is_empty() { (OE_ASCII, String::new(), true) }
            else { let n = String::from_utf8_lossy(&doc.encoding).into_owned(); match enc_from_name(&n) { Some(e) => (e, n, false), None => (OE_UTF8, n, false) } }
        }
    };
    let mut s = Ser::new(doc, w, enc, hex, c.format);
    // the XML declaration is written in ASCII, then the body in the output encoding
    s.document(true, &enc_name, c.dropdtd);
    if s.err { eprintln!("error writing output"); return 6; }
    0
}

fn run_xpath(c: &Cfg, doc: &Doc, expr: &str, w: &mut dyn Write) -> i32 {
    let lim = c.lim.iter().find(|(k, _)| k == "--xpath-limit").map(|(_, v)| *v);
    match xpath_bytes(doc, expr, &c.nsmap, lim) {
        Ok((out, _)) => { let _ = w.write_all(&out); 0 }
        Err((code, m)) => { eprintln!("{}", m); if code == 10 { eprintln!("XPath evaluation failure"); } code }
    }
}

// Evaluate an XPath expression and render the result the way xmllint --xpath does. Returns (output, node count).
pub fn xpath_bytes(doc: &Doc, expr: &str, nsmap: &Vec<(String, String)>, max_ops: Option<u64>) -> Result<(Vec<u8>, usize), (i32, String)> {
    let e = match xpath::parse(expr.as_bytes()) { Ok(e) => e, Err(m) => return Err((10, format!("XPath error : {}", m))) };
    let mut cx = xpath::Ctx::new(doc);
    for (k, v) in nsmap.iter() { cx.ns.push((k.as_bytes().to_vec(), v.as_bytes().to_vec())); }
    // bind the prefixes declared on the root element so that //p:name works out of the box
    let root = doc.root_element();
    if root != NONE {
        for a in doc.attrs(root) {
            if doc.kind(a) == N_NSDECL {
                let nm = doc.name(a);
                let pfx: Vec<u8> = if nm.len() > 6 { nm[6..].to_vec() } else { Vec::new() };
                if !pfx.is_empty() && !cx.ns.iter().any(|(k, _)| *k == pfx) { cx.ns.push((pfx, doc.val(a).to_vec())); }
            }
        }
    }
    if let Some(v) = max_ops { cx.max_ops = v; }
    let v = match cx.eval_top(&e, 0) { Ok(v) => v, Err(m) => return Err((10, format!("XPath error : {}", m))) };
    let mut out: Vec<u8> = Vec::new();
    match v {
        xpath::Val::Nodes(ns) => {
            if ns.is_empty() { return Err((11, "XPath set is empty".to_string())); }
            let cnt = ns.len();
            {
                let mut s = Ser::new(doc, &mut out, OE_UTF8, false, false);
                for n in ns {
                    match doc.kind(n) {
                        N_DOC => { s.document(true, "UTF-8", false); }
                        N_ATTR => {
                            s.o.push(b' '); s.o.extend_from_slice(doc.name(n)); s.o.extend_from_slice(b"=\"");
                            let val = doc.val(n).to_vec(); s.o.extend_from_slice(&val); s.o.extend_from_slice(b"\"\n");
                        }
                        _ => { s.node(n, 0, false); s.o.push(b'\n'); }
                    }
                }
                s.flush();
            }
            Ok((out, cnt))
        }
        other => { let t = cx.to_string(&other); out.extend_from_slice(&t); out.push(b'\n'); Ok((out, 1)) }
    }
}

fn run_stream(args: &Vec<String>) -> i32 {
    let mut file = String::new();
    let mut mode = "stats".to_string();
    let mut name = String::new();
    let mut json = false;
    let mut limit = 0u64;
    let mut rest: Vec<String> = Vec::new();
    let mut i = 0usize;
    while i < args.len() {
        let a = args[i].as_str();
        match a {
            "--count" | "--extract" | "--text" => { mode = a[2..].to_string(); i += 1; match args.get(i) { Some(n) => name = n.clone(), None => { eprintln!("error: {} needs an element name", a); return 1; } } }
            "--stats" => mode = "stats".to_string(),
            "--names" => mode = "names".to_string(),
            "--json" => json = true,
            "--limit" => { i += 1; limit = args.get(i).and_then(|v| v.parse::<u64>().ok()).unwrap_or(0); }
            _ => { if a.starts_with("--") { rest.push(args[i].clone()); if i + 1 < args.len() && !args[i + 1].starts_with("--") && a != "--huge" && a != "--no-ns" && a != "--loaddtd" && a != "--forbid-dtd" && a != "--forbid-entities" && a != "--quiet" && a != "--nonet" { i += 1; rest.push(args[i].clone()); } } else { file = args[i].clone(); } }
        }
        i += 1;
    }
    if file.is_empty() { eprintln!("error: usage: xmlward stream FILE [--count NAME | --extract NAME | --text NAME | --stats | --names] [--limit N]"); return 1; }
    let c = match parse_args(&rest) { Ok(c) => c, Err(m) => { eprintln!("error: {}", m); return 1; } };
    let input = match open_input(&file) { Ok(i) => i, Err(m) => { eprintln!("{}", m); return 4; } };
    let mut p = Parser::from_reader(input, make_options(&c, &file));
    let t0 = std::time::Instant::now();
    let mut stdout = std::io::BufWriter::with_capacity(1 << 20, std::io::stdout());
    let r;
    let mut out_text = String::new();
    match mode.as_str() {
        "count" => {
            let mut h = stream::CountH { name: name.as_bytes().to_vec(), count: 0 };
            r = p.parse(&mut h);
            out_text = if json { format!("{{\"element\":{},\"count\":{}}}\n", String::from_utf8_lossy(&{ let mut o = Vec::new(); json_str(&mut o, name.as_bytes()); o }), h.count) } else { format!("{}\n", h.count) };
        }
        "extract" | "text" => {
            let mut h = stream::ExtractH { name: name.as_bytes().to_vec(), w: &mut stdout, mode: if mode == "text" { 1 } else { 0 }, inside: 0, n: 0, limit, buf: Vec::new(), err: false, pending_empty: false };
            r = p.parse(&mut h);
        }
        _ => {
            let mut h = stream::Stats::new(true);
            r = p.parse(&mut h);
            let secs = t0.elapsed().as_secs_f64();
            let mut top: Vec<(&Vec<u8>, &u64)> = h.names.iter().collect();
            top.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
            if mode == "names" || !json {
                if mode == "names" { for (n, k) in top.iter() { out_text.push_str(&format!("{}\t{}\n", k, String::from_utf8_lossy(n))); } }
                else {
                    out_text.push_str(&format!("elements: {}\nattributes: {}\ntext bytes: {}\ncomments: {}\nprocessing instructions: {}\nmax depth: {}\ndistinct names: {}\ninput bytes: {}\ntime: {:.3} s\npeak memory: {} KB\n", h.elems, h.attrs, h.text_bytes, h.comments, h.pis, h.max_depth, h.names.len(), p.total_in, secs, peak_rss_kb()));
                    out_text.push_str("top elements:\n");
                    for (n, k) in top.iter().take(10) { out_text.push_str(&format!("  {:>12}  {}\n", k, String::from_utf8_lossy(n))); }
                }
            } else {
                out_text = format!("{{\"elements\":{},\"attributes\":{},\"text_bytes\":{},\"comments\":{},\"pis\":{},\"max_depth\":{},\"input_bytes\":{},\"seconds\":{:.3},\"peak_memory_kb\":{}}}\n", h.elems, h.attrs, h.text_bytes, h.comments, h.pis, h.max_depth, p.total_in, secs, peak_rss_kb());
            }
        }
    }
    let _ = stdout.write_all(out_text.as_bytes());
    let _ = stdout.flush();
    match r {
        Ok(()) => 0,
        Err(e) => { if e.kind == K_STOP { 0 } else { print_error(&file, &e); 4 } }
    }
}
