// XML 1.0 (5th ed.) + Namespaces 1.0 pull-less SAX parser. Streaming: it reads from a Read source in chunks and keeps
// only the current token in memory. Secure by default: no external entities, no network, hard limits.
use std::collections::HashMap;
use std::io::Read;
use crate::chars::*;

pub const K_MORE: u8 = 0; // internal: need more input, retry the token
pub const K_WF: u8 = 1; // not well-formed
pub const K_LIMIT: u8 = 2; // a configured limit was exceeded
pub const K_ENC: u8 = 3; // encoding problem
pub const K_IO: u8 = 4; // read error
pub const K_STOP: u8 = 5; // handler asked to stop cleanly
pub const K_HANDLER: u8 = 6; // handler error

pub const NS_XML: &[u8] = b"http://www.w3.org/XML/1998/namespace";
pub const NS_XMLNS: &[u8] = b"http://www.w3.org/2000/xmlns/";
pub const STOP: &str = "\u{1}stop";

pub struct XErr { pub kind: u8, pub msg: String, pub line: u64, pub col: u64, pub ctx: String, pub off: u64 }

impl XErr {
    pub fn more() -> XErr { XErr { kind: K_MORE, msg: String::new(), line: 0, col: 0, ctx: String::new(), off: 0 } }
    pub fn plain(kind: u8, msg: &str) -> XErr { XErr { kind, msg: msg.to_string(), line: 0, col: 0, ctx: String::new(), off: 0 } }
}

#[derive(Clone)]
pub struct Limits {
    pub max_depth: usize,       // element nesting
    pub max_attrs: usize,       // attributes per element
    pub max_name: usize,        // bytes in a name
    pub max_token: usize,       // bytes in one attribute value / comment / PI / start tag / CDATA run
    pub max_expansion: u64,     // total bytes produced by entity expansion
    pub max_ent_depth: usize,   // nested entity references
    pub max_input: u64,         // total input bytes
    pub max_dtd: usize,         // bytes in the DOCTYPE
    pub max_entities: usize,    // declared entities
    pub max_nodes: u64,         // DOM nodes (checked by the DOM builder)
}

impl Limits {
    pub fn default_limits() -> Limits {
        Limits { max_depth: 256, max_attrs: 1024, max_name: 50_000, max_token: 10_000_000, max_expansion: 10_000_000, max_ent_depth: 40,
                 max_input: 1u64 << 40, max_dtd: 4_000_000, max_entities: 10_000, max_nodes: 20_000_000 }
    }
    pub fn huge() -> Limits {
        Limits { max_depth: 2048, max_attrs: 100_000, max_name: 1_000_000, max_token: 1_000_000_000, max_expansion: 1_000_000_000, max_ent_depth: 100,
                 max_input: 1u64 << 50, max_dtd: 100_000_000, max_entities: 1_000_000, max_nodes: 4_000_000_000 }
    }
}

#[derive(Clone)]
pub struct Options {
    pub ns: bool,              // namespace-aware
    pub load_ext: bool,        // read external DTD subset and external entities from LOCAL files (unsafe; off by default)
    pub base_dir: String,      // directory for relative external references
    pub forbid_dtd: bool,      // reject any DOCTYPE
    pub forbid_entities: bool, // reject entity declarations
    pub limits: Limits,
}

impl Options {
    pub fn new() -> Options { Options { ns: true, load_ext: false, base_dir: String::new(), forbid_dtd: false, forbid_entities: false, limits: Limits::default_limits() } }
}

pub struct Diag { pub kind: u8, pub msg: String, pub line: u64, pub col: u64, pub ctx: String } // kind 0 warning, 1 namespace error

pub struct Attr {
    pub ns: usize, pub ne: usize,       // qname in abuf
    pub colon: usize,                    // index of ':' in abuf or usize::MAX
    pub vs: usize, pub ve: usize,       // value in abuf
    pub us: usize, pub ue: usize,       // namespace URI in nsbuf (us==ue: none)
    pub defaulted: bool,
}

pub struct ElemFrame { pub ns: usize, pub ne: usize, pub colon: usize, pub us: usize, pub ue: usize, pub ns_mark: usize, pub nsbuf_mark: usize, pub floor: usize, pub line: u64 }

pub struct NsDecl { pub ps: usize, pub pe: usize, pub us: usize, pub ue: usize }

pub struct Ent { pub kind: u8, pub value: Vec<u8>, pub sys: Vec<u8>, pub public: Vec<u8>, pub ndata: Vec<u8>, pub ext_decl: bool, pub line: u64, pub id: usize }
pub const E_INTERNAL: u8 = 0;
pub const E_EXTERNAL: u8 = 1;
pub const E_UNPARSED: u8 = 2;

pub struct AttDef { pub name: Vec<u8>, pub ty: u8, pub def: u8, pub value: Vec<u8> }
// AttDef.ty: 0 CDATA 1 ID 2 IDREF 3 IDREFS 4 ENTITY 5 ENTITIES 6 NMTOKEN 7 NMTOKENS 8 NOTATION 9 enumeration
// AttDef.def: 0 implied 1 required 2 default 3 fixed

pub struct Frame { pub buf: Vec<u8>, pub pos: usize, pub name: Vec<u8>, pub is_pe: bool, pub floor: usize, pub line: u64, pub depth_marker: usize }

pub trait Handler {
    fn start_document(&mut self, _p: &Parser) -> Result<(), String> { Ok(()) }
    fn end_document(&mut self, _p: &Parser) -> Result<(), String> { Ok(()) }
    fn xml_decl(&mut self, _p: &Parser, _version: &[u8], _encoding: &[u8], _standalone: i8) -> Result<(), String> { Ok(()) }
    fn doctype(&mut self, _p: &Parser, _name: &[u8], _public: &[u8], _system: &[u8], _subset: &[u8]) -> Result<(), String> { Ok(()) }
    fn start_element(&mut self, _p: &Parser) -> Result<(), String> { Ok(()) }
    fn end_element(&mut self, _p: &Parser) -> Result<(), String> { Ok(()) }
    fn text(&mut self, _p: &Parser, _t: &[u8]) -> Result<(), String> { Ok(()) }
    fn cdata(&mut self, _p: &Parser, _t: &[u8], _continued: bool) -> Result<(), String> { Ok(()) }
    fn comment(&mut self, _p: &Parser, _t: &[u8]) -> Result<(), String> { Ok(()) }
    fn pi(&mut self, _p: &Parser, _target: &[u8], _data: &[u8]) -> Result<(), String> { Ok(()) }
    fn skipped_entity(&mut self, _p: &Parser, _name: &[u8]) -> Result<(), String> { Ok(()) }
    // DTD events (for the threat checker)
    fn entity_decl(&mut self, _p: &Parser, _name: &[u8], _is_param: bool, _ent: &Ent) -> Result<(), String> { Ok(()) }
    fn entity_use(&mut self, _p: &Parser, _name: &[u8]) -> Result<(), String> { Ok(()) }
}

pub const ENC_UTF8: u8 = 0;
pub const ENC_UTF16LE: u8 = 1;
pub const ENC_UTF16BE: u8 = 2;
pub const ENC_LATIN1: u8 = 3;
pub const ENC_W1252: u8 = 4;

pub struct Parser {
    pub opt: Options,
    pub rd: Option<Box<dyn Read>>,
    pub buf: Vec<u8>,
    pub pos: usize,
    pub eof: bool,
    pub frames: Vec<Frame>,
    pub base_off: u64,
    pub line_pos: usize,
    pub line_no: u64,
    pub total_in: u64,
    pub enc: u8,
    pub pending_cr: bool,
    pub carry: Vec<u8>,
    pub hi_surr: u32,
    pub cls: Vec<u8>,
    pub txt: Vec<u8>,
    pub att: Vec<u8>,
    pub state: u8, // 0 prolog, 1 after doctype, 2 content, 3 epilog
    pub seen_root: bool,
    pub version: Vec<u8>,
    pub encoding: Vec<u8>,
    pub standalone: i8,
    // element stack
    pub estack: Vec<ElemFrame>,
    pub nbuf: Vec<u8>,
    pub abuf: Vec<u8>,
    pub attrs: Vec<Attr>,
    pub nsp: Vec<NsDecl>,
    pub nsbuf: Vec<u8>,
    pub cur_depth_ok: bool,
    pub cur_es: usize, pub cur_ee: usize, pub cur_colon: usize, pub cur_us: usize, pub cur_ue: usize,
    pub diags: Vec<Diag>,
    pub scratch: Vec<u8>,
    // DTD
    pub has_doctype: bool,
    pub dtd_incomplete: bool, // external subset or PE reference seen: undeclared entities are not errors
    pub doctype_name: Vec<u8>,
    pub doctype_public: Vec<u8>,
    pub doctype_system: Vec<u8>,
    pub ents: HashMap<Vec<u8>, Ent>,
    pub pents: HashMap<Vec<u8>, Ent>,
    pub attdefs: HashMap<Vec<u8>, Vec<AttDef>>,
    pub n_ents: usize,
    pub cond_depth: usize,
    pub dtd_depth: usize,
    pub in_ext_subset: bool,
    pub in_dtd: bool,
    pub bom8: bool,
    pub dtd_base: usize,
    // accounting
    pub expanded: u64,
    pub n_elems: u64,
    pub max_depth_seen: usize,
    pub n_entity_refs: u64,
    pub max_ent_nest: usize,
    pub root_seen_name: Vec<u8>,
    pub dtd_text: Vec<u8>,
    pub ent_active: Vec<Vec<u8>>,
}

impl Parser {
    pub fn new(opt: Options) -> Parser {
        Parser {
            opt, rd: None, buf: Vec::new(), pos: 0, eof: false, frames: Vec::new(), base_off: 0, line_pos: 0, line_no: 1, total_in: 0,
            enc: ENC_UTF8, pending_cr: false, carry: Vec::new(), hi_surr: 0,
            cls: make_class(), txt: make_text_class(), att: make_att_class(),
            state: 0, seen_root: false, version: Vec::new(), encoding: Vec::new(), standalone: -1,
            estack: Vec::new(), nbuf: Vec::new(), abuf: Vec::new(), attrs: Vec::new(), nsp: Vec::new(), nsbuf: Vec::new(), cur_depth_ok: true,
            cur_es: 0, cur_ee: 0, cur_colon: usize::MAX, cur_us: 0, cur_ue: 0, diags: Vec::new(), scratch: Vec::new(),
            has_doctype: false, dtd_incomplete: false, doctype_name: Vec::new(), doctype_public: Vec::new(), doctype_system: Vec::new(),
            ents: HashMap::new(), pents: HashMap::new(), attdefs: HashMap::new(), n_ents: 0, cond_depth: 0, dtd_depth: 0, in_ext_subset: false, in_dtd: false, bom8: false, dtd_base: 0,
            expanded: 0, n_elems: 0, max_depth_seen: 0, n_entity_refs: 0, max_ent_nest: 0, root_seen_name: Vec::new(), dtd_text: Vec::new(), ent_active: Vec::new(),
        }
    }

    pub fn from_reader(r: Box<dyn Read>, opt: Options) -> Parser { let mut p = Parser::new(opt); p.rd = Some(r); p }
    pub fn from_bytes(data: Vec<u8>, opt: Options) -> Parser { Parser::from_reader(Box::new(MemReader { data, pos: 0 }), opt) }
}

pub struct MemReader { pub data: Vec<u8>, pub pos: usize }
impl Read for MemReader {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        let left = self.data.len() - self.pos;
        let n = if left < out.len() { left } else { out.len() };
        let mut i = 0usize;
        while i < n { out[i] = self.data[self.pos + i]; i += 1; }
        self.pos += n;
        Ok(n)
    }
}

pub fn make_att_class() -> Vec<u8> {
    // 0 ok, 1 '<', 2 '&', 3 whitespace to normalise (\t \n), 4 bad control, 5 hi, 6 '"', 7 '\''
    let mut t = vec![0u8; 256];
    let mut i = 0usize;
    while i < 256 {
        let b = i as u8;
        t[i] = if b >= 0x80 { 5 } else if b == b'<' { 1 } else if b == b'&' { 2 } else if b == 0x09 || b == 0x0A { 3 }
            else if b == b'"' { 6 } else if b == b'\'' { 7 } else if b < 0x20 { 4 } else { 0 };
        i += 1;
    }
    t
}
