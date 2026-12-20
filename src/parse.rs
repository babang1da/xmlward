// Parser core: input handling (chunked, encoding conversion), prolog, content, tags, references.
use crate::chars::*;
use crate::xml::*;

pub type R = Result<(), XErr>;

pub fn he(e: String) -> XErr {
    if e == STOP { XErr::plain(K_STOP, "") } else { XErr::plain(K_HANDLER, &e) }
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    let n = needle.len();
    if n == 0 || hay.len() < n { return None; }
    let last = hay.len() - n;
    let mut i = 0usize;
    while i <= last {
        if hay[i] == needle[0] && &hay[i..i + n] == needle { return Some(i); }
        i += 1;
    }
    None
}

fn w1252(b: u8) -> u32 {
    match b {
        0x80 => 0x20AC, 0x82 => 0x201A, 0x83 => 0x0192, 0x84 => 0x201E, 0x85 => 0x2026, 0x86 => 0x2020, 0x87 => 0x2021, 0x88 => 0x02C6,
        0x89 => 0x2030, 0x8A => 0x0160, 0x8B => 0x2039, 0x8C => 0x0152, 0x8E => 0x017D, 0x91 => 0x2018, 0x92 => 0x2019, 0x93 => 0x201C,
        0x94 => 0x201D, 0x95 => 0x2022, 0x96 => 0x2013, 0x97 => 0x2014, 0x98 => 0x02DC, 0x99 => 0x2122, 0x9A => 0x0161, 0x9B => 0x203A,
        0x9C => 0x0153, 0x9E => 0x017E, 0x9F => 0x0178, _ => b as u32,
    }
}

pub fn lower(b: &[u8]) -> Vec<u8> { let mut v = b.to_vec(); let mut i = 0; while i < v.len() { v[i] = v[i].to_ascii_lowercase(); i += 1; } v }

impl Parser {
    // ---------------------------------------------------------------- errors
    pub fn in_entity(&self) -> bool { !self.frames.is_empty() }

    pub fn line(&self) -> u64 {
        let (b, p) = if self.frames.is_empty() { (&self.buf, self.pos) } else { (&self.frames[0].buf, self.frames[0].pos) };
        let p = if p > b.len() { b.len() } else { p };
        let lp = if self.line_pos > p { p } else { self.line_pos };
        let mut n = self.line_no;
        let mut i = lp;
        while i < p { if b[i] == b'\n' { n += 1; } i += 1; }
        n
    }

    fn advance_line(&mut self, to: usize) {
        if !self.frames.is_empty() { return; }
        let to = if to > self.buf.len() { self.buf.len() } else { to };
        if to <= self.line_pos { return; }
        let mut n = 0u64;
        let mut i = self.line_pos;
        while i < to { if self.buf[i] == b'\n' { n += 1; } i += 1; }
        self.line_no += n;
        self.line_pos = to;
    }

    pub fn locate(&self) -> (u64, u64, String, u64) {
        let (b, p) = if self.frames.is_empty() { (&self.buf, self.pos) } else { (&self.frames[0].buf, self.frames[0].pos) };
        let p = if p > b.len() { b.len() } else { p };
        let line = self.line();
        let mut ls = p;
        while ls > 0 && b[ls - 1] != b'\n' { ls -= 1; }
        let mut le = p;
        while le < b.len() && b[le] != b'\n' { le += 1; }
        let col = (p - ls) as u64 + 1;
        // keep the context short: at most 80 bytes around the error
        let mut a = ls; let mut z = le;
        if p - a > 60 { a = p - 60; }
        if z - p > 20 { z = p + 20; }
        while a < b.len() && a > ls && (b[a] & 0xC0) == 0x80 { a += 1; }
        while z < b.len() && z > p && (b[z] & 0xC0) == 0x80 { z -= 1; }
        let ctx = lossy(&b[a..z]);
        let col2 = lossy(&b[a..p]).chars().count() as u64 + 1;
        let _ = col;
        (line, col2, ctx, self.base_off + p as u64)
    }

    pub fn fail(&self, msg: &str) -> XErr {
        if self.frames.is_empty() && !self.eof && self.pos >= self.buf.len() { return XErr::more(); }
        self.fail_now(K_WF, msg)
    }

    pub fn fail_now(&self, kind: u8, msg: &str) -> XErr {
        let (line, col, ctx, off) = self.locate();
        XErr { kind, msg: msg.to_string(), line, col, ctx, off }
    }

    pub fn failf(&self, msg: String) -> XErr { self.fail(&msg) }

    pub fn limit_err(&self, msg: &str) -> XErr { self.fail_now(K_LIMIT, msg) }

    pub fn ns_diag(&mut self, msg: String) {
        if self.diags.len() >= 1000 { return; }
        let (line, col, ctx, _) = self.locate();
        if self.diags.len() < 1000 { self.diags.push(Diag { kind: 1, msg, line, col, ctx }); }
    }

    pub fn warn_diag(&mut self, msg: String) {
        if self.diags.len() >= 1000 { return; }
        let (line, col, ctx, _) = self.locate();
        if self.diags.len() < 1000 { self.diags.push(Diag { kind: 0, msg, line, col, ctx }); }
    }

    // ---------------------------------------------------------------- byte access
    #[inline]
    pub fn peek(&self) -> u8 { if self.pos < self.buf.len() { self.buf[self.pos] } else { 0 } }
    #[inline]
    pub fn peek_at(&self, k: usize) -> u8 { let i = self.pos + k; if i < self.buf.len() { self.buf[i] } else { 0 } }
    pub fn starts(&self, pat: &[u8]) -> bool { self.pos <= self.buf.len() && self.buf[self.pos..].starts_with(pat) }

    pub fn skip_ws(&mut self) -> bool {
        let n = self.buf.len();
        let s = self.pos;
        let mut i = s;
        while i < n && (self.cls[self.buf[i] as usize] & C_WS) != 0 { i += 1; }
        self.pos = i;
        i > s
    }

    // ---------------------------------------------------------------- input
    fn read_chunk(&mut self, want: usize) -> Result<Vec<u8>, XErr> {
        let mut v = vec![0u8; want];
        let mut got = 0usize;
        match &mut self.rd {
            None => { return Ok(Vec::new()); }
            Some(r) => {
                loop {
                    match r.read(&mut v[got..]) {
                        Ok(0) => break,
                        Ok(k) => { got += k; if got >= want / 2 { break; } }
                        Err(_) => { return Err(XErr::plain(K_IO, "read error")); }
                    }
                }
            }
        }
        v.truncate(got);
        Ok(v)
    }

    // append converted bytes to buf and normalise line endings in the new region
    fn absorb(&mut self, chunk: &[u8], last: bool) -> R {
        let mut from = self.buf.len();
        if self.pending_cr { self.pending_cr = false; self.buf.push(b'\r'); from = self.buf.len() - 1; }
        match self.enc {
            ENC_UTF8 => { self.buf.extend_from_slice(chunk); }
            ENC_LATIN1 => { for &b in chunk { if b < 0x80 { self.buf.push(b); } else { push_utf8(&mut self.buf, b as u32); } } }
            ENC_W1252 => { for &b in chunk { if b < 0x80 { self.buf.push(b); } else { push_utf8(&mut self.buf, w1252(b)); } } }
            _ => {
                let le = self.enc == ENC_UTF16LE;
                let mut data = std::mem::take(&mut self.carry);
                data.extend_from_slice(chunk);
                let mut i = 0usize;
                while i + 1 < data.len() {
                    let u = if le { (data[i] as u32) | ((data[i + 1] as u32) << 8) } else { ((data[i] as u32) << 8) | (data[i + 1] as u32) };
                    i += 2;
                    if self.hi_surr != 0 {
                        if u >= 0xDC00 && u <= 0xDFFF {
                            let c = 0x10000 + ((self.hi_surr - 0xD800) << 10) + (u - 0xDC00);
                            self.hi_surr = 0;
                            push_utf8(&mut self.buf, c);
                            continue;
                        }
                        return Err(XErr::plain(K_ENC, "invalid UTF-16 surrogate pair"));
                    }
                    if u >= 0xD800 && u <= 0xDBFF { self.hi_surr = u; continue; }
                    if u >= 0xDC00 && u <= 0xDFFF { return Err(XErr::plain(K_ENC, "invalid UTF-16 surrogate")); }
                    push_utf8(&mut self.buf, u);
                }
                if i < data.len() { self.carry = data[i..].to_vec(); }
                if last && (!self.carry.is_empty() || self.hi_surr != 0) { return Err(XErr::plain(K_ENC, "truncated UTF-16 input")); }
            }
        }
        // line-end normalisation: CRLF and lone CR become LF
        let n = self.buf.len();
        let mut has_cr = false;
        let mut i = from;
        while i < n { if self.buf[i] == 0x0D { has_cr = true; break; } i += 1; }
        if has_cr {
            let mut w = i;
            let mut r = i;
            while r < n {
                let b = self.buf[r];
                if b == 0x0D {
                    if r + 1 < n { self.buf[w] = 0x0A; w += 1; r += if self.buf[r + 1] == 0x0A { 2 } else { 1 }; }
                    else if last { self.buf[w] = 0x0A; w += 1; r += 1; }
                    else { self.pending_cr = true; r += 1; }
                } else { self.buf[w] = b; w += 1; r += 1; }
            }
            self.buf.truncate(w);
        }
        Ok(())
    }

    // Drop buf[..keep] (already consumed) and read more. Returns Ok(false) when no more data exists.
    pub fn refill(&mut self, keep: usize) -> Result<bool, XErr> {
        if self.eof || !self.frames.is_empty() { return Ok(false); }
        let keep = if keep > self.pos { self.pos } else { keep };
        if keep > 0 {
            self.advance_line(keep);
            self.buf.drain(..keep);
            self.pos -= keep;
            self.base_off += keep as u64;
            self.line_pos = if self.line_pos > keep { self.line_pos - keep } else { 0 };
        }
        let want = if self.buf.len() > 131072 { self.buf.len() } else { 131072 };
        let chunk = self.read_chunk(want)?;
        if chunk.is_empty() {
            self.eof = true;
            self.absorb(&[], true)?;
            return Ok(false);
        }
        self.total_in += chunk.len() as u64;
        if self.total_in > self.opt.limits.max_input { return Err(self.limit_err("input size limit exceeded")); }
        self.absorb(&chunk, false)?;
        Ok(true)
    }

    fn check_token_limit(&self, start: usize) -> R {
        if self.buf.len() - start > self.opt.limits.max_token + 65536 { return Err(self.limit_err("single token exceeds the size limit (--max-token)")); }
        Ok(())
    }

    // ---------------------------------------------------------------- start: encoding + XML declaration
    fn start(&mut self) -> R {
        let mut head = Vec::new();
        loop {
            let c = self.read_chunk(65536)?;
            if c.is_empty() { self.eof = true; break; }
            self.total_in += c.len() as u64;
            head.extend_from_slice(&c);
            if head.len() >= 4 { break; }
        }
        let mut skip = 0usize;
        let h = &head;
        if h.len() >= 3 && h[0] == 0xEF && h[1] == 0xBB && h[2] == 0xBF { skip = 3; }
        else if h.len() >= 4 && h[0] == 0xFF && h[1] == 0xFE && h[2] == 0 && h[3] == 0 { return Err(XErr::plain(K_ENC, "UTF-32 is not supported")); }
        else if h.len() >= 4 && h[0] == 0 && h[1] == 0 && ((h[2] == 0xFE && h[3] == 0xFF) || (h[2] == 0 && h[3] == 0x3C)) { return Err(XErr::plain(K_ENC, "UTF-32 is not supported")); }
        else if h.len() >= 2 && h[0] == 0xFF && h[1] == 0xFE { self.enc = ENC_UTF16LE; skip = 2; }
        else if h.len() >= 2 && h[0] == 0xFE && h[1] == 0xFF { self.enc = ENC_UTF16BE; skip = 2; }
        else if h.len() >= 4 && h[0] == 0x3C && h[1] == 0 && h[2] == 0x3F && h[3] == 0 { self.enc = ENC_UTF16LE; }
        else if h.len() >= 4 && h[0] == 0 && h[1] == 0x3C && h[2] == 0 && h[3] == 0x3F { self.enc = ENC_UTF16BE; }
        else if h.len() >= 4 && h[0] == 0x4C && h[1] == 0x6F && h[2] == 0xA7 && h[3] == 0x94 { return Err(XErr::plain(K_ENC, "EBCDIC is not supported")); }
        let detected = self.enc;
        let had_bom = skip == 3;
        let eof = self.eof;
        let body = head[skip..].to_vec();
        self.absorb(&body, eof)?;
        // make sure the XML declaration (if any) is fully buffered
        while !self.eof && self.buf.len() < 4096 && find(&self.buf, b"?>").is_none() {
            if !self.refill(0)? { break; }
        }
        self.bom8 = had_bom;
        if self.starts(b"<?xml") && self.buf.len() > 5 && is_ws(self.buf[5]) {
            self.parse_xml_decl(detected)?;
        } else if detected != ENC_UTF8 && !self.encoding.is_empty() {
            // unreachable: kept for clarity
        }
        Ok(())
    }

    fn pseudo_attr(&mut self, name: &[u8]) -> Result<Vec<u8>, XErr> {
        // expects: ws name S? = S? quote value quote
        if !self.starts(name) { return Err(self.fail_now(K_WF, "XML declaration: expected pseudo-attribute")); }
        self.pos += name.len();
        self.skip_ws();
        if self.peek() != b'=' { return Err(self.fail_now(K_WF, "XML declaration: expected '='")); }
        self.pos += 1;
        self.skip_ws();
        let q = self.peek();
        if q != b'"' && q != b'\'' { return Err(self.fail_now(K_WF, "XML declaration: value must be quoted")); }
        self.pos += 1;
        let s = self.pos;
        while self.pos < self.buf.len() && self.buf[self.pos] != q && self.buf[self.pos] != b'?' && self.buf[self.pos] != b'<' { self.pos += 1; }
        if self.peek() != q { return Err(self.fail_now(K_WF, "XML declaration: unterminated value")); }
        let v = self.buf[s..self.pos].to_vec();
        self.pos += 1;
        Ok(v)
    }

    fn parse_xml_decl(&mut self, detected: u8) -> R {
        self.pos += 5;
        if !self.skip_ws() { return Err(self.fail_now(K_WF, "XML declaration: blank needed")); }
        let ver = self.pseudo_attr(b"version")?;
        let ok = ver.len() >= 3 && ver[0] == b'1' && ver[1] == b'.' && ver[2..].iter().all(|b| *b >= b'0' && *b <= b'9');
        if !ok { return Err(self.fail_now(K_WF, "Unsupported version, expected 1.x")); }
        self.version = ver;
        let mut had_ws = self.skip_ws();
        if had_ws && self.starts(b"encoding") {
            let e = self.pseudo_attr(b"encoding")?;
            let valid = !e.is_empty() && e[0].is_ascii_alphabetic() && e.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'.' || *b == b'_' || *b == b'-');
            if !valid { return Err(self.fail_now(K_WF, "Invalid encoding name")); }
            self.encoding = e;
            had_ws = self.skip_ws();
        }
        if had_ws && self.starts(b"standalone") {
            let v = self.pseudo_attr(b"standalone")?;
            if v == b"yes" { self.standalone = 1; } else if v == b"no" { self.standalone = 0; } else { return Err(self.fail_now(K_WF, "standalone accepts only 'yes' or 'no'")); }
            self.skip_ws();
        }
        if !self.starts(b"?>") { return Err(self.fail_now(K_WF, "parsing XML declaration: '?>' expected")); }
        self.pos += 2;
        // reconcile the declared encoding with what the bytes look like
        let enc = lower(&self.encoding);
        let e: &[u8] = &enc;
        let is16 = e == b"utf-16" || e == b"utf-16le" || e == b"utf-16be" || e == b"ucs-2" || e == b"iso-10646-ucs-2" || e == b"utf16";
        let is8 = e == b"utf-8" || e == b"utf8";
        if detected == ENC_UTF16LE || detected == ENC_UTF16BE {
            if !e.is_empty() && !is16 { return Err(self.fail_now(K_ENC, "document is UTF-16 but declares a different encoding")); }
        } else if is16 {
            return Err(self.fail_now(K_ENC, "document declares UTF-16 but the content is not UTF-16"));
        } else if self.bom8 && !e.is_empty() && !is8 {
            return Err(self.fail_now(K_ENC, "UTF-8 byte order mark with a different declared encoding"));
        } else if e.is_empty() || is8 || e == b"us-ascii" || e == b"ascii" {
            // nothing to do (ASCII bytes >= 0x80 are rejected later as invalid UTF-8)
        } else if e == b"iso-8859-1" || e == b"latin1" || e == b"iso_8859-1" || e == b"l1" || e == b"iso-latin-1" {
            self.switch_enc(ENC_LATIN1)?;
        } else if e == b"windows-1252" || e == b"cp1252" {
            self.switch_enc(ENC_W1252)?;
        } else {
            return Err(self.fail_now(K_ENC, &format!("unsupported encoding {}", lossy(&self.encoding))));
        }
        Ok(())
    }

    fn switch_enc(&mut self, enc: u8) -> R {
        // the bytes after the declaration were copied as if UTF-8; redo them
        let rest = self.buf.split_off(self.pos);
        self.enc = enc;
        let was_pending = self.pending_cr;
        self.pending_cr = false;
        let _ = was_pending;
        let last = self.eof;
        self.absorb(&rest, last)
    }

    // ---------------------------------------------------------------- driver
    pub fn parse(&mut self, h: &mut dyn Handler) -> R {
        self.nsbuf.clear();
        self.nsbuf.extend_from_slice(NS_XML);
        self.start()?;
        h.start_document(&*self).map_err(he)?;
        if !self.version.is_empty() {
            let (v, e, s) = (self.version.clone(), self.encoding.clone(), self.standalone);
            h.xml_decl(&*self, &v, &e, s).map_err(he)?;
        }
        loop {
            if self.frames.is_empty() && !self.eof && self.buf.len() - self.pos < 16 { self.refill(self.pos)?; }
            if self.pos >= self.buf.len() {
                if !self.frames.is_empty() { self.pop_frame()?; continue; }
                break;
            }
            let start = self.pos;
            match self.step(h) {
                Ok(()) => {}
                Err(e) => {
                    if e.kind == K_MORE {
                        self.pos = start;
                        self.check_token_limit(start)?;
                        self.refill(start)?;
                    } else { return Err(e); }
                }
            }
        }
        // end of input
        if self.state == 2 {
            let (nm, ln) = match self.estack.last() { Some(f) => (lossy(&self.nbuf[f.ns..f.ne]), f.line), None => (String::new(), 0) };
            return Err(self.fail_now(K_WF, &format!("Premature end of data in tag {} line {}", nm, ln)));
        }
        if !self.seen_root {
            if self.total_in == 0 || (self.base_off == 0 && self.buf.iter().all(|b| is_ws(*b))) { return Err(self.fail_now(K_WF, "Document is empty")); }
            return Err(self.fail_now(K_WF, "Start tag expected, '<' not found"));
        }
        h.end_document(&*self).map_err(he)?;
        Ok(())
    }

    fn step(&mut self, h: &mut dyn Handler) -> R {
        let c = self.buf[self.pos];
        if self.state == 2 {
            if c == b'<' {
                let d = self.peek_at(1);
                if d == b'/' { return self.parse_end_tag(h); }
                if d == b'?' { return self.parse_pi(h); }
                if d == b'!' {
                    if self.starts(b"<!--") { return self.parse_comment(h); }
                    if self.starts(b"<![CDATA[") { return self.parse_cdata(h); }
                    return Err(self.fail("Comment or CDATA section expected"));
                }
                return self.parse_start_tag(h);
            }
            if c == b'&' { return self.parse_reference(h); }
            return self.parse_text(h);
        }
        // prolog / epilog
        if (self.cls[c as usize] & C_WS) != 0 { self.skip_ws(); return Ok(()); }
        if c != b'<' {
            if self.state == 3 { return Err(self.fail("Extra content at the end of the document")); }
            return Err(self.fail("Start tag expected, '<' not found"));
        }
        let d = self.peek_at(1);
        if d == b'?' { return self.parse_pi(h); }
        if d == b'!' {
            if self.starts(b"<!--") { return self.parse_comment(h); }
            if self.state == 0 && self.starts(b"<!DOCTYPE") { return self.parse_doctype(h); }
            if self.starts(b"<!DOCTYPE") { return Err(self.fail("DOCTYPE improperly placed")); }
            return Err(self.fail("Start tag expected, '<' not found"));
        }
        if self.state == 3 { return Err(self.fail("Extra content at the end of the document")); }
        self.parse_start_tag(h)
    }

    // ---------------------------------------------------------------- names
    pub fn scan_name(&mut self, what: &str) -> Result<(usize, usize), XErr> {
        let s = self.pos;
        let n = self.buf.len();
        let mut i = s;
        if i >= n { return Err(self.fail(what)); }
        let c0 = self.buf[i];
        if c0 < 0x80 {
            if (self.cls[c0 as usize] & C_START) == 0 { return Err(self.fail(what)); }
            i += 1;
        } else {
            let (c, l) = utf8_at(&self.buf, i);
            if c == INCOMPLETE { if self.frames.is_empty() && !self.eof { return Err(XErr::more()); } return Err(self.fail(what)); }
            if c == INVALID || !is_name_start_cp(c) { return Err(self.fail(what)); }
            i += l;
        }
        loop {
            while i < n && self.buf[i] < 0x80 && (self.cls[self.buf[i] as usize] & C_NAME) != 0 { i += 1; }
            if i >= n || self.buf[i] < 0x80 { break; }
            let (c, l) = utf8_at(&self.buf, i);
            if c == INCOMPLETE { if self.frames.is_empty() && !self.eof { return Err(XErr::more()); } break; }
            if c != INVALID && is_name_cp(c) { i += l; } else { break; }
        }
        if i >= n && self.frames.is_empty() && !self.eof { return Err(XErr::more()); }
        if i - s > self.opt.limits.max_name { return Err(self.limit_err("name too long (--max-name)")); }
        self.pos = i;
        Ok((s, i))
    }

    // validate the UTF-8 sequence at buf[i] for use in character data. Ok(len) or an error
    #[inline]
    fn hi_char(&self, i: usize) -> Result<usize, XErr> {
        let (c, l) = utf8_at(&self.buf, i);
        if c == INCOMPLETE {
            if self.frames.is_empty() && !self.eof { return Err(XErr::more()); }
            return Err(self.fail_now_at(i, "Input is not proper UTF-8, indicate encoding !"));
        }
        if c == INVALID { return Err(self.fail_now_at(i, "Input is not proper UTF-8, indicate encoding !")); }
        if !is_xml_char(c) { return Err(self.fail_now_at(i, &format!("PCDATA invalid Char value {}", c))); }
        Ok(l)
    }

    pub fn fail_now_at(&self, _i: usize, msg: &str) -> XErr { self.fail_now(K_WF, msg) }

    // ---------------------------------------------------------------- text
    fn parse_text(&mut self, h: &mut dyn Handler) -> R {
        loop {
            let start = self.pos;
            let n = self.buf.len();
            let mut i = start;
            let mut stop = 0u8; // 0 end of buffer, 1 stop before '<' or '&', 2 incomplete lookahead
            while i < n {
                let c = self.txt[self.buf[i] as usize];
                if c == T_OK { i += 1; continue; }
                if c == T_LT || c == T_AMP { stop = 1; break; }
                if c == T_BRACKET {
                    if i + 2 < n {
                        if self.buf[i + 1] == b']' && self.buf[i + 2] == b'>' { self.pos = i; return Err(self.fail_now(K_WF, "Sequence ']]>' not allowed in content")); }
                        i += 1; continue;
                    }
                    if self.frames.is_empty() && !self.eof { stop = 2; break; }
                    i += 1; continue;
                }
                if c == T_BAD { self.pos = i; return Err(self.fail_now(K_WF, &format!("PCDATA invalid Char value {}", self.buf[i]))); }
                // T_HI
                match self.hi_char(i) {
                    Ok(l) => { i += l; }
                    Err(e) => {
                        if e.kind == K_MORE { stop = 2; break; }
                        self.pos = i; return Err(e);
                    }
                }
            }
            if i > start { h.text(&*self, &self.buf[start..i]).map_err(he)?; }
            self.pos = i;
            if stop == 1 { return Ok(()); }
            if i >= n && (!self.frames.is_empty() || self.eof) { return Ok(()); }
            // need more input: keep nothing before pos
            if !self.refill(self.pos)? { return Ok(()); }
            if self.pos >= self.buf.len() { return Ok(()); }
            // continue only while still in text
            let c = self.buf[self.pos];
            if c == b'<' || c == b'&' { return Ok(()); }
        }
    }

    fn parse_cdata(&mut self, h: &mut dyn Handler) -> R {
        self.pos += 9;
        let mut continued = false;
        loop {
            let start = self.pos;
            let n = self.buf.len();
            let mut i = start;
            let mut done = false;
            let mut need_more = false;
            while i < n {
                let c = self.txt[self.buf[i] as usize];
                if c == T_OK || c == T_LT || c == T_AMP { i += 1; continue; }
                if c == T_BRACKET {
                    if i + 2 < n {
                        if self.buf[i + 1] == b']' && self.buf[i + 2] == b'>' { done = true; break; }
                        i += 1; continue;
                    }
                    if self.frames.is_empty() && !self.eof { need_more = true; break; }
                    i += 1; continue;
                }
                if c == T_BAD { self.pos = i; return Err(self.fail_now(K_WF, &format!("PCDATA invalid Char value {}", self.buf[i]))); }
                match self.hi_char(i) {
                    Ok(l) => { i += l; }
                    Err(e) => { if e.kind == K_MORE { need_more = true; break; } self.pos = i; return Err(e); }
                }
            }
            if done {
                h.cdata(&*self, &self.buf[start..i], continued).map_err(he)?;
                self.pos = i + 3;
                return Ok(());
            }
            let _ = need_more;
            if self.frames.is_empty() && !self.eof {
                if i > start { h.cdata(&*self, &self.buf[start..i], continued).map_err(he)?; continued = true; }
                self.pos = i;
                self.refill(self.pos)?;
                continue;
            }
            self.pos = n;
            return Err(self.fail_now(K_WF, "CData section not finished"));
        }
    }

    pub fn parse_comment(&mut self, h: &mut dyn Handler) -> R {
        let s = self.pos + 4;
        let n = self.buf.len();
        let mut i = s;
        while i < n {
            let b = self.buf[i];
            let c = self.txt[b as usize];
            if b == b'-' {
                if i + 1 >= n { break; }
                if self.buf[i + 1] == b'-' {
                    if i + 2 >= n { break; }
                    if self.buf[i + 2] == b'>' {
                        if i - s > self.opt.limits.max_token { return Err(self.limit_err("comment too long")); }
                        h.comment(&*self, &self.buf[s..i]).map_err(he)?;
                        self.pos = i + 3;
                        return Ok(());
                    }
                    self.pos = i + 2;
                    return Err(self.fail_now(K_WF, "Double hyphen within comment"));
                }
                i += 1; continue;
            }
            if c == T_BAD { self.pos = i; return Err(self.fail_now(K_WF, &format!("xmlParseComment: invalid xmlChar value {}", b))); }
            if c == T_HI {
                match self.hi_char(i) { Ok(l) => { i += l; continue; } Err(e) => { if e.kind == K_MORE { break; } self.pos = i; return Err(e); } }
            }
            i += 1;
        }
        self.pos = n;
        Err(self.fail("Comment not terminated"))
    }

    pub fn parse_pi(&mut self, h: &mut dyn Handler) -> R {
        self.pos += 2;
        let (ts, te) = self.scan_name("xmlParsePI : no target name")?;
        if te - ts == 3 && self.buf[ts..te].eq_ignore_ascii_case(b"xml") {
            self.pos = ts;
            return Err(self.fail_now(K_WF, "XML declaration allowed only at the start of the document"));
        }
        if self.opt.ns && self.buf[ts..te].contains(&b':') { self.ns_diag("colons are forbidden from PI names".to_string()); }
        if self.starts(b"?>") {
            h.pi(&*self, &self.buf[ts..te], &[]).map_err(he)?;
            self.pos += 2;
            return Ok(());
        }
        if !self.skip_ws() { return Err(self.fail("ParsePI: PI target space expected")); }
        let ds = self.pos;
        let n = self.buf.len();
        let mut i = ds;
        while i < n {
            let b = self.buf[i];
            if b == b'?' {
                if i + 1 >= n { break; }
                if self.buf[i + 1] == b'>' {
                    if i - ds > self.opt.limits.max_token { return Err(self.limit_err("PI too long")); }
                    h.pi(&*self, &self.buf[ts..te], &self.buf[ds..i]).map_err(he)?;
                    self.pos = i + 2;
                    return Ok(());
                }
                i += 1; continue;
            }
            let c = self.txt[b as usize];
            if c == T_BAD { self.pos = i; return Err(self.fail_now(K_WF, &format!("PI: invalid xmlChar value {}", b))); }
            if c == T_HI {
                match self.hi_char(i) { Ok(l) => { i += l; continue; } Err(e) => { if e.kind == K_MORE { break; } self.pos = i; return Err(e); } }
            }
            i += 1;
        }
        self.pos = n;
        Err(self.fail("PI not terminated"))
    }

    // ---------------------------------------------------------------- tags
    fn parse_start_tag(&mut self, h: &mut dyn Handler) -> R {
        let tag_start = self.pos;
        self.pos += 1;
        let (s, e) = self.scan_name("StartTag: invalid element name")?;
        self.abuf.clear();
        self.attrs.clear();
        let mut empty = false;
        loop {
            let had_ws = self.skip_ws();
            let c = self.peek();
            if c == b'>' { self.pos += 1; break; }
            if c == b'/' {
                if self.peek_at(1) == b'>' { self.pos += 2; empty = true; break; }
                if self.pos + 1 >= self.buf.len() && self.frames.is_empty() && !self.eof { return Err(XErr::more()); }
                return Err(self.fail("Couldn't find end of Start Tag"));
            }
            if c == 0 && self.pos >= self.buf.len() { return Err(self.fail("Couldn't find end of Start Tag")); }
            if !had_ws { return Err(self.fail("attributes construct error")); }
            let (as_, ae) = self.scan_name("error parsing attribute name")?;
            let nm_s = self.abuf.len();
            self.abuf.extend_from_slice(&self.buf[as_..ae]);
            let nm_e = self.abuf.len();
            self.skip_ws();
            if self.peek() != b'=' {
                let nm = lossy(&self.abuf[nm_s..nm_e]);
                return Err(self.failf(format!("Specification mandates value for attribute {}", nm)));
            }
            self.pos += 1;
            self.skip_ws();
            let vs = self.abuf.len();
            self.parse_attr_value()?;
            let ve = self.abuf.len();
            if self.attrs.len() < 16 {
                let mut k = 0usize;
                while k < self.attrs.len() {
                    let a = &self.attrs[k];
                    if self.abuf[a.ns..a.ne] == self.abuf[nm_s..nm_e] {
                        let nm = lossy(&self.abuf[nm_s..nm_e]);
                        return Err(self.failf(format!("Attribute {} redefined", nm)));
                    }
                    k += 1;
                }
            }
            if self.attrs.len() >= self.opt.limits.max_attrs { return Err(self.limit_err("too many attributes on one element (--max-attrs)")); }
            let mut colon = usize::MAX;
            let mut q = nm_s;
            while q < nm_e { if self.abuf[q] == b':' { colon = q; break; } q += 1; }
            self.attrs.push(Attr { ns: nm_s, ne: nm_e, colon, vs, ve, us: 0, ue: 0, defaulted: false });
            if self.abuf.len() > self.opt.limits.max_token { return Err(self.limit_err("start tag too large")); }
        }
        if self.attrs.len() >= 16 {
            let mut idx: Vec<usize> = (0..self.attrs.len()).collect();
            idx.sort_by(|a, b| self.abuf[self.attrs[*a].ns..self.attrs[*a].ne].cmp(&self.abuf[self.attrs[*b].ns..self.attrs[*b].ne]));
            let mut k = 1usize;
            while k < idx.len() {
                let (x, y) = (&self.attrs[idx[k - 1]], &self.attrs[idx[k]]);
                if self.abuf[x.ns..x.ne] == self.abuf[y.ns..y.ne] { let nm = lossy(&self.abuf[x.ns..x.ne]); return Err(self.failf(format!("Attribute {} redefined", nm))); }
                k += 1;
            }
        }
        if self.estack.len() >= self.opt.limits.max_depth { return Err(self.limit_err("Excessive depth in document: use --huge or --max-depth to raise the limit")); }
        // default attributes from the DTD
        if !self.attdefs.is_empty() {
            self.apply_attdefs(s, e);
            if self.attrs.len() > self.opt.limits.max_attrs { return Err(self.limit_err("too many attributes after applying DTD defaults (--max-attrs)")); }
        }
        // push element
        self.advance_line(tag_start);
        let line = self.line_no_at(tag_start);
        let nb = self.nbuf.len();
        self.nbuf.extend_from_slice(&self.buf[s..e]);
        let ne2 = self.nbuf.len();
        let mut colon = usize::MAX;
        let mut q = nb;
        while q < ne2 { if self.nbuf[q] == b':' { colon = q; break; } q += 1; }
        let floor = match self.frames.last() { Some(_) => self.cur_floor(), None => 0 };
        let mut fr = ElemFrame { ns: nb, ne: ne2, colon, us: 0, ue: 0, ns_mark: self.nsp.len(), nsbuf_mark: self.nsbuf.len(), floor, line };
        if self.opt.ns { self.resolve_ns(&mut fr); }
        self.estack.push(fr);
        self.n_elems += 1;
        if self.estack.len() > self.max_depth_seen { self.max_depth_seen = self.estack.len(); }
        if !self.seen_root {
            self.seen_root = true;
            self.root_seen_name = self.nbuf[nb..ne2].to_vec();
            self.state = 2;
        }
        if let Err(m) = h.start_element(&*self) { self.pop_elem(); return Err(he(m)); }
        if empty {
            let r = h.end_element(&*self);
            self.pop_elem();
            if let Err(m) = r { return Err(he(m)); }
        }
        Ok(())
    }

    fn line_no_at(&self, p: usize) -> u64 {
        if !self.frames.is_empty() { return self.line(); }
        let lp = if self.line_pos > p { p } else { self.line_pos };
        let mut n = self.line_no;
        let mut i = lp;
        while i < p { if self.buf[i] == b'\n' { n += 1; } i += 1; }
        n
    }

    pub fn cur_floor(&self) -> usize { match self.frames.last() { Some(f) => f.floor, None => 0 } }

    fn pop_elem(&mut self) {
        if let Some(f) = self.estack.pop() {
            self.nbuf.truncate(f.ns);
            self.nsp.truncate(f.ns_mark);
            self.nsbuf.truncate(f.nsbuf_mark);
        }
        if self.estack.is_empty() && self.frames.is_empty() { self.state = 3; }
    }

    fn parse_end_tag(&mut self, h: &mut dyn Handler) -> R {
        self.pos += 2;
        let (s, e) = self.scan_name("expected '>'")?;
        self.skip_ws();
        if self.peek() != b'>' { return Err(self.fail("expected '>'")); }
        let floor = self.cur_floor();
        if self.estack.len() <= floor {
            return Err(self.failf(format!("Opening and ending tag mismatch: unexpected end tag {}", lossy(&self.buf[s..e]))));
        }
        let top = match self.estack.last() { Some(t) => t, None => return Err(self.fail("unexpected end tag")) };
        if self.nbuf[top.ns..top.ne] != self.buf[s..e] {
            let m = format!("Opening and ending tag mismatch: {} line {} and {}", lossy(&self.nbuf[top.ns..top.ne]), top.line, lossy(&self.buf[s..e]));
            return Err(self.fail(&m));
        }
        self.pos += 1;
        let r = h.end_element(&*self);
        self.pop_elem();
        if let Err(m) = r { return Err(he(m)); }
        Ok(())
    }

    // ---------------------------------------------------------------- attribute values
    pub fn parse_attr_value(&mut self) -> R {
        let q = self.peek();
        if q != b'"' && q != b'\'' { return Err(self.fail("AttValue: \" or ' expected")); }
        self.pos += 1;
        let qc = if q == b'"' { 6u8 } else { 7u8 };
        let vstart = self.abuf.len();
        loop {
            let start = self.pos;
            let n = self.buf.len();
            let mut i = start;
            let mut c = 255u8;
            while i < n {
                c = self.att[self.buf[i] as usize];
                if c == 0 { i += 1; continue; }
                if c == 6 || c == 7 { if c == qc { break; } i += 1; c = 0; continue; }
                if c == 5 {
                    match self.hi_char(i) { Ok(l) => { i += l; c = 0; continue; } Err(e) => { self.pos = i; return Err(e); } }
                }
                break;
            }
            if i > start { self.abuf.extend_from_slice(&self.buf[start..i]); }
            self.pos = i;
            if i >= n || c == 255 { return Err(self.fail("AttValue: ' expected")); }
            if self.abuf.len() - vstart > self.opt.limits.max_token { return Err(self.limit_err("attribute value too large (--max-token)")); }
            if c == qc { self.pos += 1; return Ok(()); }
            if c == 1 { return Err(self.fail("Unescaped '<' not allowed in attributes values")); }
            if c == 4 { return Err(self.fail(&format!("attribute value invalid Char value {}", self.buf[i]))); }
            if c == 3 { self.abuf.push(b' '); self.pos += 1; continue; }
            if c == 2 { self.attr_ref()?; continue; }
            return Err(self.fail("AttValue: invalid character"));
        }
    }

    // reference inside an attribute value; self.pos at '&'
    fn attr_ref(&mut self) -> R {
        let (kind, cp, ns, ne) = self.scan_ref()?;
        if kind == 1 { let mut v = Vec::new(); push_utf8(&mut v, cp); self.abuf.extend_from_slice(&v); return Ok(()); }
        let name = self.buf[ns..ne].to_vec();
        if let Some(c) = predefined(&name) { self.abuf.push(c); return Ok(()); }
        self.n_entity_refs += 1;
        self.check_standalone(&name)?;
        let ent = match self.ents.get(&name) {
            Some(e) => (e.kind, e.value.clone()),
            None => {
                if self.opt.forbid_dtd || !self.dtd_incomplete || self.standalone == 1 { return Err(self.failf(format!("Entity '{}' not defined", lossy(&name)))); }
                return Ok(());
            }
        };
        if ent.0 != E_INTERNAL { return Err(self.failf(format!("Attribute references external entity '{}'", lossy(&name)))); }
        self.expand_into_attr(&name, &ent.1, 1)
    }

    fn expand_into_attr(&mut self, name: &[u8], text: &[u8], depth: usize) -> R {
        if depth > self.opt.limits.max_ent_depth { return Err(self.limit_err("entity nesting too deep")); }
        if self.ent_active.iter().any(|a| a.as_slice() == name) { return Err(self.failf(format!("Detected an entity reference loop: {}", lossy(name)))); }
        self.expanded += text.len() as u64;
        if self.expanded > self.opt.limits.max_expansion { return Err(self.limit_err("entity expansion limit exceeded (--max-expansion)")); }
        if depth > self.max_ent_nest { self.max_ent_nest = depth; }
        self.ent_active.push(name.to_vec());
        let r = self.expand_attr_text(text, depth);
        self.ent_active.pop();
        r
    }

    fn expand_attr_text(&mut self, text: &[u8], depth: usize) -> R {
        let mut i = 0usize;
        let n = text.len();
        while i < n {
            let b = text[i];
            if b == b'<' { return Err(self.fail("'<' in entity is not allowed in attributes values")); }
            if b == b'&' {
                // numeric or named reference inside the replacement text
                let mut j = i + 1;
                if j < n && text[j] == b'#' {
                    j += 1;
                    let hex = j < n && text[j] == b'x';
                    if hex { j += 1; }
                    let mut v: u32 = 0; let mut nd = 0;
                    while j < n && text[j] != b';' {
                        let d = if hex { hexval(text[j]) } else if text[j] >= b'0' && text[j] <= b'9' { (text[j] - b'0') as u32 } else { 99 };
                        if d > 15 || (!hex && d > 9) { return Err(self.fail("xmlParseCharRef: invalid decimal/hex value")); }
                        v = if v > 0x11_0000 { v } else { v * (if hex { 16 } else { 10 }) + d };
                        nd += 1; j += 1;
                    }
                    if j >= n || nd == 0 || !is_xml_char(v) { return Err(self.fail("xmlParseCharRef: invalid xmlChar value")); }
                    push_utf8(&mut self.abuf, v);
                    i = j + 1;
                    continue;
                }
                let ns = j;
                while j < n && text[j] != b';' && text[j] != b'&' && text[j] != b'<' { j += 1; }
                if j >= n || text[j] != b';' || j == ns { return Err(self.fail("EntityRef: expecting ';'")); }
                let name = text[ns..j].to_vec();
                i = j + 1;
                if let Some(c) = predefined(&name) { self.abuf.push(c); continue; }
                self.n_entity_refs += 1;
                self.check_standalone(&name)?;
                let ent = match self.ents.get(&name) {
                    Some(e) => (e.kind, e.value.clone()),
                    None => { if !self.dtd_incomplete || self.standalone == 1 { return Err(self.failf(format!("Entity '{}' not defined", lossy(&name)))); } continue; }
                };
                if ent.0 != E_INTERNAL { return Err(self.failf(format!("Attribute references external entity '{}'", lossy(&name)))); }
                self.expand_into_attr(&name, &ent.1, depth + 1)?;
                continue;
            }
            if b == 0x09 || b == 0x0A || b == 0x0D { self.abuf.push(b' '); } else { self.abuf.push(b); }
            i += 1;
        }
        Ok(())
    }

    // parse "&#N;", "&#xH;" or "&name;" at self.pos. Returns (1, codepoint, 0, 0) or (2, 0, name_start, name_end). Advances pos.
    pub fn scan_ref(&mut self) -> Result<(u8, u32, usize, usize), XErr> {
        self.pos += 1;
        if self.peek() == b'#' {
            self.pos += 1;
            let hex = self.peek() == b'x';
            if hex { self.pos += 1; }
            let mut v: u32 = 0;
            let mut nd = 0usize;
            loop {
                let b = self.peek();
                if b == b';' { break; }
                let d = if hex { hexval(b) } else if b >= b'0' && b <= b'9' { (b - b'0') as u32 } else { 99 };
                if d > 15 || (!hex && d > 9) {
                    if self.pos >= self.buf.len() { return Err(self.fail("xmlParseCharRef: invalid value")); }
                    return Err(self.fail(if hex { "xmlParseCharRef: invalid hexadecimal value" } else { "xmlParseCharRef: invalid decimal value" }));
                }
                v = if v > 0x11_0000 { v } else { v * (if hex { 16 } else { 10 }) + d };
                nd += 1;
                self.pos += 1;
            }
            if nd == 0 { return Err(self.fail("xmlParseCharRef: invalid value")); }
            if !is_xml_char(v) { return Err(self.fail(&format!("xmlParseCharRef: invalid xmlChar value {}", v))); }
            self.pos += 1;
            return Ok((1, v, 0, 0));
        }
        let (s, e) = self.scan_name("xmlParseEntityRef: no name")?;
        if self.peek() != b';' { return Err(self.fail("EntityRef: expecting ';'")); }
        self.pos += 1;
        Ok((2, 0, s, e))
    }

    // ---------------------------------------------------------------- references in content
    fn parse_reference(&mut self, h: &mut dyn Handler) -> R {
        let (kind, cp, ns, ne) = self.scan_ref()?;
        if kind == 1 {
            let mut v = Vec::new(); push_utf8(&mut v, cp);
            return h.text(&*self, &v).map_err(he);
        }
        let name = self.buf[ns..ne].to_vec();
        if let Some(c) = predefined(&name) { return h.text(&*self, &[c]).map_err(he); }
        self.n_entity_refs += 1;
        self.check_standalone(&name)?;
        h.entity_use(&*self, &name).map_err(he)?;
        let (kind, value, sys, line) = match self.ents.get(&name) {
            Some(e) => (e.kind, e.value.clone(), e.sys.clone(), e.line),
            None => {
                if self.opt.forbid_dtd || !self.dtd_incomplete || self.standalone == 1 { return Err(self.failf(format!("Entity '{}' not defined", lossy(&name)))); }
                return h.skipped_entity(&*self, &name).map_err(he);
            }
        };
        let _ = line;
        if kind == E_UNPARSED { return Err(self.failf(format!("Entity reference to unparsed entity '{}'", lossy(&name)))); }
        if kind == E_EXTERNAL {
            if !self.opt.load_ext {
                self.warn_diag(format!("external entity '{}' is not loaded (external entities are never read unless --loaddtd is given)", lossy(&name)));
                return h.skipped_entity(&*self, &name).map_err(he);
            }
            match self.load_external_text(&sys, false)? {
                Some(t) => { return self.push_frame(&name, t, false); }
                None => { return h.skipped_entity(&*self, &name).map_err(he); }
            }
        }
        self.push_frame(&name, value, false)
    }

    fn check_standalone(&self, name: &[u8]) -> R {
        if self.standalone == 1 {
            if let Some(e) = self.ents.get(name) { if e.ext_decl { return Err(self.failf(format!("Entity '{}' declared in an external subset but standalone='yes'", lossy(name)))); } }
        }
        Ok(())
    }

    pub fn push_frame(&mut self, name: &[u8], text: Vec<u8>, is_pe: bool) -> R {
        if self.frames.len() >= self.opt.limits.max_ent_depth { return Err(self.limit_err("entity nesting too deep (--max-entity-depth)")); }
        if self.ent_active.iter().any(|a| a.as_slice() == name) { return Err(self.failf(format!("Detected an entity reference loop: {}", lossy(name)))); }
        self.expanded += text.len() as u64;
        if self.expanded > self.opt.limits.max_expansion { return Err(self.limit_err("entity expansion limit exceeded (--max-expansion)")); }
        if self.frames.len() + 1 > self.max_ent_nest { self.max_ent_nest = self.frames.len() + 1; }
        let line = self.line();
        let outer = std::mem::replace(&mut self.buf, text);
        let f = Frame { buf: outer, pos: self.pos, name: name.to_vec(), is_pe, floor: self.estack.len(), line, depth_marker: 0 };
        self.frames.push(f);
        self.ent_active.push(name.to_vec());
        self.pos = 0;
        Ok(())
    }

    pub fn pop_frame(&mut self) -> R {
        let f = match self.frames.pop() { Some(f) => f, None => return Ok(()) };
        // the balance check must see the frame as still current for error reporting
        let balanced = self.estack.len() == f.floor;
        let name = f.name.clone();
        self.buf = f.buf;
        self.pos = f.pos;
        self.ent_active.pop();
        if !balanced && !f.is_pe { return Err(self.failf(format!("Entity '{}' is not well-formed: unbalanced element tags", lossy(&name)))); }
        Ok(())
    }

    // ---------------------------------------------------------------- namespaces
    fn lookup_prefix(&self, prefix: &[u8]) -> Option<(usize, usize)> {
        if prefix == b"xml" { return Some((0, NS_XML.len())); }
        let mut k = self.nsp.len();
        while k > 0 {
            k -= 1;
            let d = &self.nsp[k];
            if self.nsbuf[d.ps..d.pe] == *prefix { return Some((d.us, d.ue)); }
        }
        None
    }

    fn resolve_ns(&mut self, fr: &mut ElemFrame) {
        // 1. declarations
        let mut k = 0usize;
        while k < self.attrs.len() {
            let (an, ae, vs, ve) = (self.attrs[k].ns, self.attrs[k].ne, self.attrs[k].vs, self.attrs[k].ve);
            let is_default = ae - an == 5 && &self.abuf[an..ae] == b"xmlns";
            let is_prefixed = ae - an > 6 && &self.abuf[an..an + 6] == b"xmlns:";
            if is_default || is_prefixed {
                let ps = self.nsbuf.len();
                if is_prefixed { let p = self.abuf[an + 6..ae].to_vec(); self.nsbuf.extend_from_slice(&p); }
                let pe = self.nsbuf.len();
                let us = self.nsbuf.len();
                let v = self.abuf[vs..ve].to_vec();
                self.nsbuf.extend_from_slice(&v);
                let ue = self.nsbuf.len();
                let mut bad: Option<String> = None;
                if is_prefixed {
                    let pfx = &self.nsbuf[ps..pe];
                    if pfx == b"xmlns" { bad = Some("xmlns: prefix 'xmlns' must not be declared".to_string()); }
                    else if pfx == b"xml" && v != NS_XML { bad = Some("xml namespace prefix mapped to wrong URI".to_string()); }
                    else if v == NS_XML && pfx != b"xml" { bad = Some("xml namespace URI mapped to wrong prefix".to_string()); }
                    else if v.is_empty() { bad = Some(format!("xmlns:{}: Empty XML namespace is not allowed", lossy(pfx))); }
                    else if v == NS_XMLNS { bad = Some("reuse of the xmlns namespace name is forbidden".to_string()); }
                } else if v == NS_XML { bad = Some("xml namespace name must not be the default namespace".to_string()); }
                else if v == NS_XMLNS { bad = Some("reuse of the xmlns namespace name is forbidden".to_string()); }
                match bad {
                    Some(m) => { self.nsbuf.truncate(ps); self.ns_diag(m); }
                    None => {
                        // a duplicate declaration of the same prefix on one element is an error
                        let mut dup = false;
                        let mut j = fr.ns_mark;
                        while j < self.nsp.len() { let d = &self.nsp[j]; if self.nsbuf[d.ps..d.pe] == self.nsbuf[ps..pe] { dup = true; break; } j += 1; }
                        if dup { self.nsbuf.truncate(ps); self.ns_diag("Attribute redefined (duplicate namespace declaration)".to_string()); }
                        else if self.nsp.len() >= self.opt.limits.max_attrs { self.nsbuf.truncate(ps); self.ns_diag("too many namespace declarations in scope (--max-attrs)".to_string()); }
                        else { self.nsp.push(NsDecl { ps, pe, us, ue }); }
                    }
                }
            }
            k += 1;
        }
        // 2. element name
        let name = self.nbuf[fr.ns..fr.ne].to_vec();
        if fr.colon != usize::MAX {
            let c = fr.colon - fr.ns;
            if c == 0 || c + 1 >= name.len() || name[c + 1..].contains(&b':') {
                self.ns_diag(format!("Failed to parse QName '{}'", lossy(&name)));
                fr.colon = usize::MAX;
            } else {
                match self.lookup_prefix(&name[..c]) {
                    Some((a, b)) => { fr.us = a; fr.ue = b; }
                    None => { self.ns_diag(format!("Namespace prefix {} on {} is not defined", lossy(&name[..c]), lossy(&name[c + 1..]))); fr.colon = usize::MAX; }
                }
            }
        } else {
            // default namespace
            let mut k2 = self.nsp.len();
            while k2 > 0 {
                k2 -= 1;
                let d = &self.nsp[k2];
                if d.ps == d.pe { if d.ue > d.us { fr.us = d.us; fr.ue = d.ue; } break; }
            }
        }
        // 3. attributes
        let mut k = 0usize;
        while k < self.attrs.len() {
            let (an, ae, colon) = (self.attrs[k].ns, self.attrs[k].ne, self.attrs[k].colon);
            let is_decl = (ae - an == 5 && &self.abuf[an..ae] == b"xmlns") || (ae - an > 6 && &self.abuf[an..an + 6] == b"xmlns:");
            if colon != usize::MAX && !is_decl {
                let c = colon - an;
                let nm = self.abuf[an..ae].to_vec();
                if c == 0 || c + 1 >= nm.len() || nm[c + 1..].contains(&b':') {
                    self.ns_diag(format!("Failed to parse QName '{}'", lossy(&nm)));
                    self.attrs[k].colon = usize::MAX;
                } else {
                    match self.lookup_prefix(&nm[..c]) {
                        Some((a, b)) => { self.attrs[k].us = a; self.attrs[k].ue = b; }
                        None => { self.ns_diag(format!("Namespace prefix {} for {} on {} is not defined", lossy(&nm[..c]), lossy(&nm[c + 1..]), lossy(&name))); self.attrs[k].colon = usize::MAX; }
                    }
                }
            }
            k += 1;
        }
        // 4. duplicate expanded attribute names (sort, then compare neighbours)
        let mut idx: Vec<usize> = Vec::new();
        let mut q = 0usize;
        while q < self.attrs.len() { if self.attrs[q].ue > self.attrs[q].us { idx.push(q); } q += 1; }
        if idx.len() > 1 {
            let key = |p: &Parser, i: usize| -> (Vec<u8>, Vec<u8>) {
                let a = &p.attrs[i];
                let l = if a.colon != usize::MAX { &p.abuf[a.colon + 1..a.ne] } else { &p.abuf[a.ns..a.ne] };
                (p.nsbuf[a.us..a.ue].to_vec(), l.to_vec())
            };
            let mut keys: Vec<(Vec<u8>, Vec<u8>)> = idx.iter().map(|i| key(self, *i)).collect();
            keys.sort();
            let mut k = 1usize;
            while k < keys.len() {
                if keys[k] == keys[k - 1] {
                    let m = format!("Namespaced Attribute {} in '{}' redefined", lossy(&keys[k].1), lossy(&keys[k].0));
                    self.ns_diag(m);
                }
                k += 1;
            }
        }
    }

    // ---------------------------------------------------------------- accessors for handlers
    pub fn elem_qname(&self) -> &[u8] { match self.estack.last() { Some(f) => &self.nbuf[f.ns..f.ne], None => &[] } }
    pub fn elem_local(&self) -> &[u8] { match self.estack.last() { Some(f) => if f.colon != usize::MAX { &self.nbuf[f.colon + 1..f.ne] } else { &self.nbuf[f.ns..f.ne] }, None => &[] } }
    pub fn elem_prefix(&self) -> &[u8] { match self.estack.last() { Some(f) => if f.colon != usize::MAX { &self.nbuf[f.ns..f.colon] } else { &[] }, None => &[] } }
    pub fn elem_uri(&self) -> &[u8] { match self.estack.last() { Some(f) => &self.nsbuf[f.us..f.ue], None => &[] } }
    pub fn elem_line(&self) -> u64 { match self.estack.last() { Some(f) => f.line, None => 0 } }
    pub fn depth(&self) -> usize { self.estack.len() }
    pub fn attr_qname(&self, i: usize) -> &[u8] { let a = &self.attrs[i]; &self.abuf[a.ns..a.ne] }
    pub fn attr_local(&self, i: usize) -> &[u8] { let a = &self.attrs[i]; if a.colon != usize::MAX { &self.abuf[a.colon + 1..a.ne] } else { &self.abuf[a.ns..a.ne] } }
    pub fn attr_prefix(&self, i: usize) -> &[u8] { let a = &self.attrs[i]; if a.colon != usize::MAX { &self.abuf[a.ns..a.colon] } else { &[] } }
    pub fn attr_value(&self, i: usize) -> &[u8] { let a = &self.attrs[i]; &self.abuf[a.vs..a.ve] }
    pub fn attr_uri(&self, i: usize) -> &[u8] { let a = &self.attrs[i]; &self.nsbuf[a.us..a.ue] }
    pub fn n_attrs(&self) -> usize { self.attrs.len() }
    pub fn attr_is_decl(&self, i: usize) -> bool {
        let a = &self.attrs[i];
        (a.ne - a.ns == 5 && &self.abuf[a.ns..a.ne] == b"xmlns") || (a.ne - a.ns > 6 && &self.abuf[a.ns..a.ns + 6] == b"xmlns:")
    }
    // namespace declarations in scope for the current element (own declarations first-class): (prefix, uri)
    pub fn ns_decls_len(&self) -> usize { self.nsp.len() }
    pub fn ns_decl(&self, i: usize) -> (&[u8], &[u8]) { let d = &self.nsp[i]; (&self.nsbuf[d.ps..d.pe], &self.nsbuf[d.us..d.ue]) }
    pub fn elem_ns_mark(&self) -> usize { match self.estack.last() { Some(f) => f.ns_mark, None => 0 } }
}

pub fn predefined(name: &[u8]) -> Option<u8> {
    if name == b"lt" { Some(b'<') } else if name == b"gt" { Some(b'>') } else if name == b"amp" { Some(b'&') }
    else if name == b"quot" { Some(b'"') } else if name == b"apos" { Some(b'\'') } else { None }
}

pub fn hexval(b: u8) -> u32 {
    if b >= b'0' && b <= b'9' { (b - b'0') as u32 } else if b >= b'a' && b <= b'f' { (b - b'a' + 10) as u32 } else if b >= b'A' && b <= b'F' { (b - b'A' + 10) as u32 } else { 99 }
}
