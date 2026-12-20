// MCP server over stdio (newline-delimited JSON-RPC 2.0). Tools: xml_check, xml_xpath, xml_to_json, xml_format, xml_c14n.
use std::io::{BufRead, Write};
use crate::dom::*;
use crate::json::{self, esc, J};
use crate::xml::*;
use crate::{check, cli, xpath};

const TOOLS: &str = r#"[
{"name":"xml_check","description":"Check an XML document for well-formedness and for attacks: XXE, entity expansion bombs (billion laughs), external DTDs, XInclude, SVG scripts, duplicate IDs and signature-wrapping hints in SAML/XML-DSig. Returns JSON: well_formed, findings[{severity,code,line,message}], exit_code (0 clean, 3 threats, 4 not well-formed). Never loads external entities or the network.","inputSchema":{"type":"object","properties":{"xml":{"type":"string","description":"The XML text."},"path":{"type":"string","description":"Path of an XML file (alternative to xml)."}}}},
{"name":"xml_xpath","description":"Evaluate an XPath 1.0 expression on an XML document (all axes except namespace::, predicates, core functions). Prefixes declared on the root element are bound automatically; add more with ns. Returns the serialized nodes (one per line) or the string/number/boolean result.","inputSchema":{"type":"object","properties":{"xml":{"type":"string"},"path":{"type":"string"},"xpath":{"type":"string","description":"XPath 1.0 expression, e.g. //item[@id='3']/title/text()"},"ns":{"type":"object","description":"Extra prefix to namespace URI bindings.","additionalProperties":{"type":"string"}}},"required":["xpath"]}},
{"name":"xml_to_json","description":"Convert XML to JSON. mode compact (default): text-only elements become strings, attributes become @name, repeated children become arrays. mode ordered: lossless document order with name/attrs/children.","inputSchema":{"type":"object","properties":{"xml":{"type":"string"},"path":{"type":"string"},"mode":{"type":"string","enum":["compact","ordered"]}}}},
{"name":"xml_format","description":"Pretty-print an XML document (like xmllint --format).","inputSchema":{"type":"object","properties":{"xml":{"type":"string"},"path":{"type":"string"}}}},
{"name":"xml_c14n","description":"Canonical XML 1.0 (with comments) or exclusive canonicalization of a document, for comparing documents or computing signatures.","inputSchema":{"type":"object","properties":{"xml":{"type":"string"},"path":{"type":"string"},"exclusive":{"type":"boolean"}}}}
]"#;

fn reply(id: &str, result: &str) { let mut o = std::io::stdout(); let _ = writeln!(o, "{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{}}}", id, result); let _ = o.flush(); }
fn reply_err(id: &str, code: i32, msg: &str) { let mut o = std::io::stdout(); let _ = writeln!(o, "{{\"jsonrpc\":\"2.0\",\"id\":{},\"error\":{{\"code\":{},\"message\":{}}}}}", id, code, esc(msg)); let _ = o.flush(); }
fn id_of(m: &J) -> String { match m.get("id") { Some(J::Num(n)) => json::num(*n), Some(J::Str(s)) => esc(s), _ => "null".to_string() } }
fn tool_text(text: &str, is_err: bool) -> String { format!("{{\"content\":[{{\"type\":\"text\",\"text\":{}}}],\"isError\":{}}}", esc(text), is_err) }

fn load(a: &J) -> Result<Vec<u8>, String> {
    if let Some(x) = a.get("xml").and_then(|s| s.as_str()) { return Ok(x.as_bytes().to_vec()); }
    if let Some(p) = a.get("path").and_then(|s| s.as_str()) {
        return std::fs::read(p).map_err(|_| format!("cannot read {}; fix: check the path or pass the text in `xml`", p));
    }
    Err("error: pass either `xml` (the document text) or `path` (a file)".to_string())
}

fn build(data: Vec<u8>, noblanks: bool) -> Result<Doc, String> {
    let mut o = Options::new();
    o.limits.max_nodes = 5_000_000;
    let mut p = Parser::from_bytes(data, o);
    let mut b = Builder::new(5_000_000);
    b.noblanks = noblanks;
    match p.parse(&mut b) {
        Ok(()) => Ok(b.doc),
        Err(e) => Err(format!("not well-formed: {} (line {}, column {})\n{}", e.msg, e.line, e.col, e.ctx)),
    }
}

fn call(name: &str, a: &J) -> String {
    let data = match load(a) { Ok(d) => d, Err(m) => return tool_text(&m, true) };
    match name {
        "xml_check" => {
            let mut out = String::new();
            let rc = check::check_bytes(&data, Options::new(), &mut out);
            let _ = rc;
            tool_text(&out, false)
        }
        "xml_xpath" => {
            let x = match a.get("xpath").and_then(|s| s.as_str()) { Some(x) => x.to_string(), None => return tool_text("error: `xpath` is required", true) };
            let doc = match build(data, false) { Ok(d) => d, Err(m) => return tool_text(&m, true) };
            let mut nsmap: Vec<(String, String)> = Vec::new();
            if let Some(J::Obj(items)) = a.get("ns") { for (k, v) in items { if let Some(s) = v.as_str() { nsmap.push((k.clone(), s.to_string())); } } }
            match cli::xpath_bytes(&doc, &x, &nsmap, Some(50_000_000)) {
                Ok((out, n)) => tool_text(&format!("{} result(s)\n{}", n, String::from_utf8_lossy(&out)), false),
                Err((11, m)) => tool_text(&format!("{}: the expression matched nothing", m), false),
                Err((_, m)) => tool_text(&m, true),
            }
        }
        "xml_to_json" => {
            let doc = match build(data, false) { Ok(d) => d, Err(m) => return tool_text(&m, true) };
            let ordered = a.get("mode").and_then(|s| s.as_str()) == Some("ordered");
            let mut j = JsonOut { doc: &doc, o: Vec::new(), pretty: false, ordered };
            j.run();
            tool_text(&String::from_utf8_lossy(&j.o), false)
        }
        "xml_format" => {
            let doc = match build(data, true) { Ok(d) => d, Err(m) => return tool_text(&m, true) };
            let mut out: Vec<u8> = Vec::new();
            { let mut s = Ser::new(&doc, &mut out, OE_UTF8, false, true); s.document(true, "UTF-8", false); }
            tool_text(&String::from_utf8_lossy(&out), false)
        }
        "xml_c14n" => {
            let doc = match build(data, false) { Ok(d) => d, Err(m) => return tool_text(&m, true) };
            let excl = match a.get("exclusive") { Some(J::Bool(b)) => *b, _ => false };
            let mut c = C14n::new(&doc, excl, true);
            c.run();
            tool_text(&String::from_utf8_lossy(&c.o), false)
        }
        _ => tool_text(&format!("unknown tool {}", name), true),
    }
}

pub fn serve() -> i32 {
    let stdin = std::io::stdin();
    for line in stdin.lock().lines() {
        let line = match line { Ok(l) => l, Err(_) => break };
        if line.trim().is_empty() { continue; }
        let m = match json::parse(&line) { Ok(m) => m, Err(_) => { reply_err("null", -32700, "parse error"); continue; } };
        let id = id_of(&m);
        let method = m.get("method").and_then(|s| s.as_str()).unwrap_or("");
        let has_id = m.get("id").is_some();
        match method {
            "initialize" => {
                let pv = m.get("params").and_then(|p| p.get("protocolVersion")).and_then(|v| v.as_str()).unwrap_or("2024-11-05");
                reply(&id, &format!("{{\"protocolVersion\":{},\"capabilities\":{{\"tools\":{{}}}},\"serverInfo\":{{\"name\":\"xmlward\",\"version\":\"{}\"}}}}", esc(pv), cli::VERSION));
            }
            "ping" => reply(&id, "{}"),
            "tools/list" => reply(&id, &format!("{{\"tools\":{}}}", TOOLS)),
            "tools/call" => {
                let p = m.get("params");
                let name = p.and_then(|p| p.get("name")).and_then(|s| s.as_str()).unwrap_or("");
                let empty = J::Obj(vec![]);
                let args = p.and_then(|p| p.get("arguments")).unwrap_or(&empty);
                reply(&id, &call(name, args));
            }
            _ => { if has_id { reply_err(&id, -32601, &format!("method not found: {}", method)); } }
        }
    }
    let _ = xpath::A_CHILD;
    0
}
