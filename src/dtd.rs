// DOCTYPE and DTD parsing: internal subset, optional local external subset, entities, attribute defaults.
use crate::chars::*;
use crate::parse::*;
use crate::xml::*;

fn is_name_byte(c: u8) -> bool { c >= 0x80 || (c as char).is_ascii_alphanumeric() || c == b'_' || c == b':' || c == b'-' || c == b'.' }

impl Parser {
    // find the end of the DOCTYPE token starting at self.pos; None if the buffer ends first
    fn doctype_end(&self) -> Option<usize> {
        let b = &self.buf;
        let n = b.len();
        let mut i = self.pos + 9;
        let mut in_sub = false;
        while i < n {
            let c = b[i];
            if c == b'"' || c == b'\'' {
                i += 1;
                while i < n && b[i] != c { i += 1; }
                if i >= n { return None; }
                i += 1;
                continue;
            }
            if c == b'<' && i + 3 < n && &b[i..i + 4] == b"<!--" {
                i += 4;
                loop {
                    if i + 2 >= n { return None; }
                    if b[i] == b'-' && b[i + 1] == b'-' && b[i + 2] == b'>' { i += 3; break; }
                    i += 1;
                }
                continue;
            }
            if c == b'<' && i + 1 < n && b[i + 1] == b'?' {
                i += 2;
                loop {
                    if i + 1 >= n { return None; }
                    if b[i] == b'?' && b[i + 1] == b'>' { i += 2; break; }
                    i += 1;
                }
                continue;
            }
            if c == b'[' { in_sub = true; }
            else if c == b']' { in_sub = false; }
            else if c == b'>' && !in_sub { return Some(i); }
            i += 1;
        }
        None
    }

    pub fn parse_doctype(&mut self, h: &mut dyn Handler) -> R {
        if self.opt.forbid_dtd { return Err(self.fail_now(K_WF, "DOCTYPE is not allowed (--forbid-dtd)")); }
        if self.frames.is_empty() && !self.eof {
            if self.doctype_end().is_none() {
                if self.buf.len() - self.pos > self.opt.limits.max_dtd { return Err(self.limit_err("DOCTYPE too large (--max-dtd)")); }
                return Err(XErr::more());
            }
        }
        let saved = self.eof;
        self.eof = true;
        let start = self.pos;
        let r = self.parse_doctype_inner(h, start);
        self.eof = saved;
        self.in_dtd = false;
        r
    }

    fn parse_doctype_inner(&mut self, h: &mut dyn Handler, start: usize) -> R {
        if self.buf.len() - start > self.opt.limits.max_dtd && self.doctype_end().map(|e| e - start).unwrap_or(0) > self.opt.limits.max_dtd {
            return Err(self.limit_err("DOCTYPE too large (--max-dtd)"));
        }
        self.pos += 9;
        if !self.skip_ws() { return Err(self.fail("Space required after 'DOCTYPE'")); }
        let (s, e) = self.scan_name("xmlParseDocTypeDecl : no DOCTYPE name !")?;
        let name = self.buf[s..e].to_vec();
        self.skip_ws();
        let (public, system, has_ext) = self.parse_external_id(false)?;
        self.skip_ws();
        self.has_doctype = true;
        self.state = 1;
        self.doctype_name = name.clone();
        self.doctype_public = public.clone();
        self.doctype_system = system.clone();
        if has_ext { self.dtd_incomplete = true; }
        let mut subset: Vec<u8> = Vec::new();
        if self.peek() == b'[' {
            self.pos += 1;
            let sub_start = self.pos;
            self.in_dtd = true;
            let base = self.frames.len();
            self.dtd_loop(false, base, h)?;
            self.in_dtd = false;
            let sub_end = self.pos;
            subset = self.buf[sub_start..sub_end].to_vec();
            if self.peek() != b']' { return Err(self.fail("DOCTYPE: internal subset not closed")); }
            self.pos += 1;
            self.skip_ws();
        }
        if self.peek() != b'>' { return Err(self.fail("DOCTYPE improperly terminated")); }
        self.pos += 1;
        self.dtd_text = subset.clone();
        h.doctype(&*self, &name, &public, &system, &subset).map_err(he)?;
        if self.opt.load_ext && !system.is_empty() {
            if let Some(text) = self.load_external_text(&system, true)? {
                let base = self.frames.len();
                self.in_dtd = true;
                self.in_ext_subset = true;
                self.push_frame(b"[dtd]", text, true)?;
                let r = self.dtd_loop(true, base + 1, h);
                self.in_ext_subset = false;
                self.in_dtd = false;
                r?;
                self.pop_frame()?;
            }
        }
        Ok(())
    }

    // literals -------------------------------------------------------------------------------
    fn parse_syslit(&mut self) -> Result<Vec<u8>, XErr> {
        let q = self.peek();
        if q != b'"' && q != b'\'' { return Err(self.fail("SystemLiteral \" or ' expected")); }
        self.pos += 1;
        let s = self.pos;
        while self.pos < self.buf.len() && self.buf[self.pos] != q { self.pos += 1; }
        if self.pos >= self.buf.len() { return Err(self.fail("Unfinished SystemLiteral")); }
        let v = self.buf[s..self.pos].to_vec();
        self.pos += 1;
        if std::str::from_utf8(&v).is_err() { return Err(self.fail("SystemLiteral is not valid UTF-8")); }
        Ok(v)
    }

    fn parse_publit(&mut self) -> Result<Vec<u8>, XErr> {
        let q = self.peek();
        if q != b'"' && q != b'\'' { return Err(self.fail("PubidLiteral \" or ' expected")); }
        self.pos += 1;
        let s = self.pos;
        while self.pos < self.buf.len() && self.buf[self.pos] != q {
            if !is_pubid_char(self.buf[self.pos]) { return Err(self.fail("Unfinished PubidLiteral (illegal character)")); }
            self.pos += 1;
        }
        if self.pos >= self.buf.len() { return Err(self.fail("Unfinished PubidLiteral")); }
        let v = self.buf[s..self.pos].to_vec();
        self.pos += 1;
        Ok(v)
    }

    // ExternalID or (for NOTATION, public_only = true) PublicID. Returns (public, system, found)
    fn parse_external_id(&mut self, public_only: bool) -> Result<(Vec<u8>, Vec<u8>, bool), XErr> {
        if self.starts(b"SYSTEM") {
            self.pos += 6;
            if !self.dskip()? { return Err(self.fail("Space required after 'SYSTEM'")); }
            let s = self.parse_syslit()?;
            return Ok((Vec::new(), s, true));
        }
        if self.starts(b"PUBLIC") {
            self.pos += 6;
            if !self.dskip()? { return Err(self.fail("Space required after 'PUBLIC'")); }
            let p = self.parse_publit()?;
            let had = self.dskip()?;
            let q = self.peek();
            if q == b'"' || q == b'\'' {
                if !had { return Err(self.fail("Space required after the Public Identifier")); }
                let s = self.parse_syslit()?;
                return Ok((p, s, true));
            }
            if public_only { return Ok((p, Vec::new(), true)); }
            return Err(self.fail("SystemLiteral \" or ' expected"));
        }
        Ok((Vec::new(), Vec::new(), false))
    }

    // skip whitespace and expand parameter entity references where the grammar allows them
    pub fn dskip(&mut self) -> Result<bool, XErr> {
        let mut any = false;
        loop {
            if self.skip_ws() { any = true; }
            if self.pos >= self.buf.len() {
                if self.frames.len() > self.dtd_base { self.pop_frame()?; any = true; continue; }
                return Ok(any);
            }
            if self.buf[self.pos] == b'%' && self.pe_ok() && is_name_byte(self.peek_at(1)) {
                self.pe_ref()?;
                any = true;
                continue;
            }
            return Ok(any);
        }
    }

    // %name; at self.pos. Pushes the replacement text (padded with spaces) as a frame.
    fn pe_ref(&mut self) -> R {
        self.pos += 1;
        let (s, e) = self.scan_name("PEReference: no name")?;
        if self.peek() != b';' { return Err(self.fail("PEReference: expecting ';'")); }
        self.pos += 1;
        let name = self.buf[s..e].to_vec();
        let known = self.dtd_incomplete;
        self.dtd_incomplete = true; // a PE reference was seen: undeclared general entities are no longer errors
        let (kind, value, sys) = match self.pents.get(&name) {
            Some(en) => (en.kind, en.value.clone(), en.sys.clone()),
            None => {
                if self.standalone == 1 || (!known && !self.has_ext_subset()) { return Err(self.failf(format!("PEReference: %{}; not found", lossy(&name)))); }
                return Ok(());
            }
        };
        let text = if kind == E_EXTERNAL {
            if !self.opt.load_ext { return Ok(()); }
            match self.load_external_text(&sys, true)? { Some(t) => t, None => return Ok(()) }
        } else { value };
        let mut padded = Vec::with_capacity(text.len() + 2);
        padded.push(b' ');
        padded.extend_from_slice(&text);
        padded.push(b' ');
        self.push_frame(&name, padded, true)
    }

    fn pe_ok(&self) -> bool { self.in_ext_subset || self.frames.len() > self.dtd_base }

    fn has_ext_subset(&self) -> bool { !self.doctype_system.is_empty() || !self.doctype_public.is_empty() }

    // declarations ---------------------------------------------------------------------------
    pub fn dtd_loop(&mut self, ext: bool, base: usize, h: &mut dyn Handler) -> R {
        let old_base = self.dtd_base;
        self.dtd_base = base;
        let r = self.dtd_loop_inner(ext, base, h);
        self.dtd_base = old_base;
        r
    }

    fn dtd_loop_inner(&mut self, ext: bool, base: usize, h: &mut dyn Handler) -> R {
        loop {
            self.skip_ws();
            if self.pos >= self.buf.len() {
                if self.frames.len() > base { self.pop_frame()?; continue; }
                if ext {
                    if self.cond_depth > 0 { return Err(self.fail("conditional section not closed")); }
                    return Ok(());
                }
                return Err(self.fail("internal subset: unexpected end of input"));
            }
            let c = self.buf[self.pos];
            if c == b']' {
                if self.cond_depth > 0 && self.starts(b"]]>") { self.pos += 3; self.cond_depth -= 1; continue; }
                if !ext && self.frames.len() == base { return Ok(()); }
                return Err(self.fail("unexpected ']' in DTD"));
            }
            if c == b'%' {
                if !is_name_byte(self.peek_at(1)) { return Err(self.fail("PEReference: no name")); }
                if !ext && self.frames.len() == base { /* between declarations in the internal subset: allowed */ }
                self.pe_ref()?;
                continue;
            }
            if c != b'<' { return Err(self.fail("internal subset: markup declaration expected")); }
            if self.starts(b"<!--") { self.parse_comment_dtd()?; continue; }
            if self.starts(b"<?") { self.parse_pi_dtd()?; continue; }
            let fd = self.frames.len();
            if self.starts(b"<!ELEMENT") { self.pos += 9; self.decl_element()?; self.same_entity(fd)?; continue; }
            if self.starts(b"<!ATTLIST") { self.pos += 9; self.decl_attlist()?; self.same_entity(fd)?; continue; }
            if self.starts(b"<!ENTITY") { self.pos += 8; self.decl_entity(ext, h)?; self.same_entity(fd)?; continue; }
            if self.starts(b"<!NOTATION") { self.pos += 10; self.decl_notation()?; self.same_entity(fd)?; continue; }
            if self.starts(b"<![") {
                if !self.pe_ok() { return Err(self.fail("conditional sections are only allowed in the external subset")); }
                self.pos += 3;
                self.dskip()?;
                let inc = self.starts(b"INCLUDE");
                let ign = self.starts(b"IGNORE");
                if !inc && !ign { return Err(self.fail("XML conditional section must be INCLUDE or IGNORE")); }
                self.pos += if inc { 7 } else { 6 };
                self.dskip()?;
                if self.peek() != b'[' { return Err(self.fail("XML conditional section: '[' expected")); }
                self.pos += 1;
                if inc { self.cond_depth += 1; if self.cond_depth > 64 { return Err(self.limit_err("conditional sections nested too deep")); } continue; }
                // IGNORE: skip to the matching ]]>
                let mut depth = 1usize;
                loop {
                    if self.pos >= self.buf.len() { return Err(self.fail("IGNORE conditional section not closed")); }
                    if self.starts(b"<![") { depth += 1; self.pos += 3; continue; }
                    if self.starts(b"]]>") { depth -= 1; self.pos += 3; if depth == 0 { break; } continue; }
                    self.pos += 1;
                }
                continue;
            }
            return Err(self.fail("internal subset: markup declaration expected"));
        }
    }

    fn parse_comment_dtd(&mut self) -> R {
        // reuse the content comment parser with a null handler
        let mut nh = NullHandler {};
        self.parse_comment(&mut nh)
    }
    fn parse_pi_dtd(&mut self) -> R {
        let mut nh = NullHandler {};
        self.parse_pi(&mut nh)
    }

    fn same_entity(&self, fd: usize) -> R {
        if self.frames.len() < fd { return Err(self.fail("markup declaration must start and end in the same entity")); }
        Ok(())
    }

    fn end_decl(&mut self, what: &str) -> R {
        self.dskip()?;
        if self.peek() != b'>' { return Err(self.failf(format!("{} declaration doesn't finish with '>'", what))); }
        self.pos += 1;
        Ok(())
    }

    fn decl_element(&mut self) -> R {
        if !self.dskip()? { return Err(self.fail("Space required after 'ELEMENT'")); }
        self.scan_name("ELEMENT: no element name")?;
        if !self.dskip()? { return Err(self.fail("Space required after the element name")); }
        if self.starts(b"EMPTY") { self.pos += 5; }
        else if self.starts(b"ANY") { self.pos += 3; }
        else if self.peek() == b'(' {
            self.pos += 1;
            self.dskip()?;
            if self.starts(b"#PCDATA") { self.mixed()?; } else { self.dtd_depth = 0; self.cp_group()?; }
        } else { return Err(self.fail("ELEMENT: content model expected")); }
        self.end_decl("ELEMENT")
    }

    // after "(" and optional space, at "#PCDATA"
    fn mixed(&mut self) -> R {
        self.pos += 7;
        self.dskip()?;
        if self.peek() == b')' {
            self.pos += 1;
            if self.peek() == b'*' { self.pos += 1; }
            return Ok(());
        }
        let mut seen: Vec<Vec<u8>> = Vec::new();
        while self.peek() == b'|' {
            self.pos += 1;
            self.dskip()?;
            let (s, e) = self.scan_name("Name expected in the mixed content model")?;
            let n = self.buf[s..e].to_vec();
            seen.push(n);
            self.dskip()?;
        }
        if self.peek() == b')' && self.peek_at(1) == b'*' { self.pos += 2; return Ok(()); }
        Err(self.fail("Mixed content declaration: expecting ')*'"))
    }

    // after "(" and spaces: cp ( ('|' cp)* | (',' cp)* ) ')' occurrence
    fn cp_group(&mut self) -> R {
        self.dtd_depth += 1;
        if self.dtd_depth > 200 { return Err(self.limit_err("content model nested too deeply")); }
        let mut sep = 0u8;
        loop {
            self.dskip()?;
            if self.peek() == b'(' { self.pos += 1; self.dskip()?; self.cp_group()?; }
            else {
                self.scan_name("ELEMENT content model: Name or '(' expected")?;
                let o = self.peek();
                if o == b'?' || o == b'*' || o == b'+' { self.pos += 1; }
            }
            self.dskip()?;
            let c = self.peek();
            if c == b')' { self.pos += 1; break; }
            if c == b'|' || c == b',' {
                if sep == 0 { sep = c; } else if sep != c { return Err(self.fail("ELEMENT content model: '|' and ',' cannot be mixed")); }
                self.pos += 1;
                continue;
            }
            return Err(self.fail("ELEMENT content model: expecting ')'"));
        }
        let o = self.peek();
        if o == b'?' || o == b'*' || o == b'+' { self.pos += 1; }
        self.dtd_depth -= 1;
        Ok(())
    }

    fn kw(&mut self, w: &[u8]) -> bool {
        if self.starts(w) && !is_name_byte(self.peek_at(w.len())) { self.pos += w.len(); true } else { false }
    }

    fn nmtoken(&mut self) -> Result<(), XErr> {
        let s = self.pos;
        while self.pos < self.buf.len() {
            let c = self.buf[self.pos];
            if c < 0x80 { if (self.cls[c as usize] & C_NAME) != 0 { self.pos += 1; } else { break; } }
            else { let (cp, l) = utf8_at(&self.buf, self.pos); if cp != INVALID && cp != INCOMPLETE && is_name_cp(cp) { self.pos += l; } else { break; } }
        }
        if self.pos == s { return Err(self.fail("Nmtoken expected")); }
        Ok(())
    }

    fn decl_attlist(&mut self) -> R {
        if !self.dskip()? { return Err(self.fail("Space required after '<!ATTLIST'")); }
        let (s, e) = self.scan_name("ATTLIST: no name for Element")?;
        let elem = self.buf[s..e].to_vec();
        let mut defs: Vec<AttDef> = Vec::new();
        loop {
            let had = self.dskip()?;
            if self.peek() == b'>' { self.pos += 1; break; }
            if !had { return Err(self.fail("Space required in ATTLIST")); }
            let (as_, ae) = self.scan_name("ATTLIST: no name for Attribute")?;
            let aname = self.buf[as_..ae].to_vec();
            if !self.dskip()? { return Err(self.fail("Space required after the attribute name")); }
            let ty: u8;
            if self.kw(b"CDATA") { ty = 0; }
            else if self.kw(b"IDREFS") { ty = 3; }
            else if self.kw(b"IDREF") { ty = 2; }
            else if self.kw(b"ID") { ty = 1; }
            else if self.kw(b"ENTITIES") { ty = 5; }
            else if self.kw(b"ENTITY") { ty = 4; }
            else if self.kw(b"NMTOKENS") { ty = 7; }
            else if self.kw(b"NMTOKEN") { ty = 6; }
            else if self.kw(b"NOTATION") {
                if !self.dskip()? { return Err(self.fail("Space required after 'NOTATION'")); }
                if self.peek() != b'(' { return Err(self.fail("'(' required to start the notation list")); }
                self.pos += 1;
                loop {
                    self.dskip()?;
                    self.scan_name("Name expected in NOTATION declaration")?;
                    self.dskip()?;
                    if self.peek() == b'|' { self.pos += 1; continue; }
                    if self.peek() == b')' { self.pos += 1; break; }
                    return Err(self.fail("')' required to finish NOTATION declaration"));
                }
                ty = 8;
            }
            else if self.peek() == b'(' {
                self.pos += 1;
                loop {
                    self.dskip()?;
                    self.nmtoken()?;
                    self.dskip()?;
                    if self.peek() == b'|' { self.pos += 1; continue; }
                    if self.peek() == b')' { self.pos += 1; break; }
                    return Err(self.fail("')' required to finish the enumeration"));
                }
                ty = 9;
            }
            else { return Err(self.fail("ATTLIST: attribute type expected")); }
            if !self.dskip()? { return Err(self.fail("Space required after the attribute type")); }
            let def: u8;
            let mut value: Vec<u8> = Vec::new();
            if self.starts(b"#REQUIRED") { self.pos += 9; def = 1; }
            else if self.starts(b"#IMPLIED") { self.pos += 8; def = 0; }
            else {
                let fixed = self.starts(b"#FIXED");
                if fixed {
                    self.pos += 6;
                    if !self.dskip()? { return Err(self.fail("Space required after '#FIXED'")); }
                }
                let vs = self.abuf.len();
                self.parse_attr_value()?;
                value = self.abuf[vs..].to_vec();
                self.abuf.truncate(vs);
                def = if fixed { 3 } else { 2 };
            }
            if ty != 0 || def >= 2 {
                let first = !defs.iter().any(|d| d.name == aname) && !self.attdefs.get(&elem).map(|v| v.iter().any(|d| d.name == aname)).unwrap_or(false);
                if first { defs.push(AttDef { name: aname, ty, def, value }); }
            }
        }
        if !defs.is_empty() {
            let slot = self.attdefs.entry(elem).or_insert_with(Vec::new);
            for d in defs { slot.push(d); }
        }
        Ok(())
    }

    fn decl_notation(&mut self) -> R {
        if !self.dskip()? { return Err(self.fail("Space required after '<!NOTATION'")); }
        let (ns_, ne_) = self.scan_name("NOTATION: no name")?;
        if self.opt.ns && self.buf[ns_..ne_].contains(&b':') { self.ns_diag("colons are forbidden from notation names".to_string()); }
        if !self.dskip()? { return Err(self.fail("Space required after the NOTATION name")); }
        let (_, _, found) = self.parse_external_id(true)?;
        if !found { return Err(self.fail("Notation declaration expects 'PUBLIC' or 'SYSTEM'")); }
        self.end_decl("NOTATION")
    }

    fn entity_value(&mut self) -> Result<Vec<u8>, XErr> {
        let q = self.peek();
        if q != b'"' && q != b'\'' { return Err(self.fail("EntityValue: \" or ' expected")); }
        self.pos += 1;
        let mut out: Vec<u8> = Vec::new();
        let in_pe_ok = self.pe_ok();
        loop {
            if self.pos >= self.buf.len() { return Err(self.fail("EntityValue: \" expected")); }
            let b = self.buf[self.pos];
            if b == q { self.pos += 1; break; }
            if b == b'%' {
                if !in_pe_ok { return Err(self.fail("PEReferences forbidden in internal subset")); }
                self.pos += 1;
                let (s, e) = self.scan_name("EntityValue: PEReference: no name")?;
                if self.peek() != b';' { return Err(self.fail("EntityValue: PEReference: expecting ';'")); }
                self.pos += 1;
                let name = self.buf[s..e].to_vec();
                self.dtd_incomplete = true;
                let val = match self.pents.get(&name) {
                    Some(en) => if en.kind == E_INTERNAL { Some(en.value.clone()) } else { None },
                    None => None,
                };
                if let Some(v) = val {
                    self.expanded += v.len() as u64;
                    if self.expanded > self.opt.limits.max_expansion { return Err(self.limit_err("entity expansion limit exceeded (--max-expansion)")); }
                    out.extend_from_slice(&v);
                }
                continue;
            }
            if b == b'&' {
                if self.peek_at(1) == b'#' {
                    let (_, cp, _, _) = self.scan_ref()?;
                    push_utf8(&mut out, cp);
                    continue;
                }
                let st = self.pos;
                self.pos += 1;
                self.scan_name("EntityValue: '&' must start a reference")?;
                if self.peek() != b';' { return Err(self.fail("EntityValue: '&' reference expecting ';'")); }
                self.pos += 1;
                out.extend_from_slice(&self.buf[st..self.pos]);
                continue;
            }
            if b < 0x20 && b != 0x09 && b != 0x0A { return Err(self.fail("EntityValue: invalid character")); }
            if b >= 0x80 {
                let (cp, l) = utf8_at(&self.buf, self.pos);
                if cp == INVALID || cp == INCOMPLETE || !is_xml_char(cp) { return Err(self.fail("EntityValue: invalid character")); }
                out.extend_from_slice(&self.buf[self.pos..self.pos + l]);
                self.pos += l;
                continue;
            }
            out.push(b);
            self.pos += 1;
            if out.len() > self.opt.limits.max_token { return Err(self.limit_err("entity value too large")); }
        }
        Ok(out)
    }

    fn decl_entity(&mut self, ext: bool, h: &mut dyn Handler) -> R {
        if !self.dskip()? { return Err(self.fail("Space required after '<!ENTITY'")); }
        let mut is_pe = false;
        if self.peek() == b'%' {
            is_pe = true;
            self.pos += 1;
            if !self.dskip()? { return Err(self.fail("Space required after '%' in entity declaration")); }
        }
        let (s, e) = self.scan_name("xmlParseEntityDecl: no name")?;
        let name = self.buf[s..e].to_vec();
        if self.opt.ns && name.contains(&b':') { self.ns_diag("colons are forbidden from entity names".to_string()); }
        if !self.dskip()? { return Err(self.fail("Space required after the entity name")); }
        let line = self.line();
        let mut en = Ent { kind: E_INTERNAL, value: Vec::new(), sys: Vec::new(), public: Vec::new(), ndata: Vec::new(), ext_decl: ext || self.pe_ok(), line, id: self.n_ents };
        let q = self.peek();
        if q == b'"' || q == b'\'' {
            en.value = self.entity_value()?;
        } else {
            let (p, sy, found) = self.parse_external_id(false)?;
            if !found { return Err(self.fail("Entity value or external identifier expected")); }
            en.kind = E_EXTERNAL; en.public = p; en.sys = sy;
            let had = self.dskip()?;
            if self.starts(b"NDATA") {
                if is_pe { return Err(self.fail("Parameter entity cannot have NDATA")); }
                if !had { return Err(self.fail("Space required before 'NDATA'")); }
                self.pos += 5;
                if !self.dskip()? { return Err(self.fail("Space required after 'NDATA'")); }
                let (ns, ne) = self.scan_name("Notation name expected")?;
                en.ndata = self.buf[ns..ne].to_vec();
                en.kind = E_UNPARSED;
            }
        }
        self.end_decl("ENTITY")?;
        if self.opt.forbid_entities { return Err(self.fail_now(K_WF, "entity declarations are not allowed (--forbid-entities)")); }
        self.n_ents += 1;
        if self.n_ents > self.opt.limits.max_entities { return Err(self.limit_err("too many entity declarations (--max-entities)")); }
        if !is_pe {
            if let Some(c) = predefined(&name) {
                // a predefined entity may be redeclared only as the matching character reference
                let v = &en.value;
                let ok = en.kind == E_INTERNAL && (c == b'<' || c == b'&' || true) && {
                    let t: Vec<u8> = v.iter().cloned().collect();
                    let want_dec = format!("&#{};", c as u32).into_bytes();
                    let want_hex = format!("&#x{:X};", c as u32).into_bytes();
                    let want_hex2 = format!("&#x{:x};", c as u32).into_bytes();
                    let plain = t == vec![c];
                    if c == b'<' || c == b'&' { t == want_dec || t == want_hex || t == want_hex2 || t == format!("&#{:02};", c as u32).into_bytes() || t == format!("&#x{:04X};", c as u32).into_bytes() || t == format!("&#x{:04x};", c as u32).into_bytes() || t == format!("&#{:04};", c as u32).into_bytes() }
                    else { t == want_dec || t == want_hex || t == want_hex2 || plain || t == format!("&#x{:04X};", c as u32).into_bytes() || t == format!("&#x{:04x};", c as u32).into_bytes() || t == format!("&#{:04};", c as u32).into_bytes() }
                };
                if !ok { return Err(self.failf(format!("xmlParseEntityDecl: entity {} redeclared with a different value", lossy(&name)))); }
                return Ok(());
            }
        }
        h.entity_decl(&*self, &name, is_pe, &en).map_err(he)?;
        let map = if is_pe { &mut self.pents } else { &mut self.ents };
        if !map.contains_key(&name) { map.insert(name, en); }
        Ok(())
    }

    // attribute defaults and type-based normalisation ----------------------------------------
    pub fn apply_attdefs(&mut self, s: usize, e: usize) {
        let key = self.buf[s..e].to_vec();
        let defs = match self.attdefs.remove(&key) { Some(d) => d, None => return };
        for d in defs.iter() {
            let mut found: Option<usize> = None;
            let mut k = 0usize;
            while k < self.attrs.len() {
                let a = &self.attrs[k];
                if self.abuf[a.ns..a.ne] == d.name[..] { found = Some(k); break; }
                k += 1;
            }
            match found {
                Some(k) => {
                    if d.ty != 0 {
                        // collapse whitespace for tokenised types
                        let (vs, ve) = (self.attrs[k].vs, self.attrs[k].ve);
                        let mut w = vs;
                        let mut r = vs;
                        let mut pending = false;
                        while r < ve {
                            let b = self.abuf[r];
                            if b == b' ' { pending = w > vs; } else { if pending { self.abuf[w] = b' '; w += 1; pending = false; } self.abuf[w] = b; w += 1; }
                            r += 1;
                        }
                        self.attrs[k].ve = w;
                    }
                }
                None => {
                    if d.def >= 2 {
                        let ns_ = self.abuf.len();
                        self.abuf.extend_from_slice(&d.name);
                        let ne_ = self.abuf.len();
                        let vs = self.abuf.len();
                        self.abuf.extend_from_slice(&d.value);
                        let ve = self.abuf.len();
                        let mut colon = usize::MAX;
                        let mut q = ns_;
                        while q < ne_ { if self.abuf[q] == b':' { colon = q; break; } q += 1; }
                        self.attrs.push(Attr { ns: ns_, ne: ne_, colon, vs, ve, us: 0, ue: 0, defaulted: true });
                    }
                }
            }
        }
        self.attdefs.insert(key, defs);
    }

    // external resources (local files only, opt-in) -----------------------------------------
    pub fn load_external_text(&mut self, sys: &[u8], _is_dtd: bool) -> Result<Option<Vec<u8>>, XErr> {
        if !self.opt.load_ext { return Ok(None); }
        let s = lossy(sys);
        if s.is_empty() || s.contains("://") || s.starts_with('/') || s.starts_with("file:") || s.contains('\0') {
            self.warn_diag(format!("external reference '{}' not loaded: only relative local paths are supported", s));
            return Ok(None);
        }
        let full = if self.opt.base_dir.is_empty() { s.clone() } else { format!("{}/{}", self.opt.base_dir, s) };
        let md = match std::fs::metadata(&full) { Ok(m) => m, Err(_) => { self.warn_diag(format!("failed to load external entity \"{}\"", s)); return Ok(None); } };
        if md.len() > self.opt.limits.max_token as u64 * 10 { return Err(self.limit_err("external entity too large")); }
        let raw = match std::fs::read(&full) { Ok(r) => r, Err(_) => { self.warn_diag(format!("failed to load external entity \"{}\"", s)); return Ok(None); } };
        let t = decode_text(&raw)?;
        Ok(Some(t))
    }
}

pub struct NullHandler {}
impl Handler for NullHandler {}

// Convert an external entity to normalised UTF-8 and strip a leading text declaration.
pub fn decode_text(raw: &[u8]) -> Result<Vec<u8>, XErr> {
    let mut data: Vec<u8> = Vec::new();
    let mut enc = ENC_UTF8;
    let mut skip = 0usize;
    if raw.len() >= 3 && raw[0] == 0xEF && raw[1] == 0xBB && raw[2] == 0xBF { skip = 3; }
    else if raw.len() >= 2 && raw[0] == 0xFF && raw[1] == 0xFE { enc = ENC_UTF16LE; skip = 2; }
    else if raw.len() >= 2 && raw[0] == 0xFE && raw[1] == 0xFF { enc = ENC_UTF16BE; skip = 2; }
    else if raw.len() >= 4 && raw[0] == 0x3C && raw[1] == 0 && raw[2] == 0x3F && raw[3] == 0 { enc = ENC_UTF16LE; }
    else if raw.len() >= 4 && raw[0] == 0 && raw[1] == 0x3C && raw[2] == 0 && raw[3] == 0x3F { enc = ENC_UTF16BE; }
    let body = &raw[skip..];
    if enc == ENC_UTF16LE || enc == ENC_UTF16BE {
        let mut i = 0usize;
        let mut hi = 0u32;
        while i + 1 < body.len() {
            let u = if enc == ENC_UTF16LE { (body[i] as u32) | ((body[i + 1] as u32) << 8) } else { ((body[i] as u32) << 8) | (body[i + 1] as u32) };
            i += 2;
            if hi != 0 {
                if u >= 0xDC00 && u <= 0xDFFF { push_utf8(&mut data, 0x10000 + ((hi - 0xD800) << 10) + (u - 0xDC00)); hi = 0; continue; }
                return Err(XErr::plain(K_ENC, "invalid UTF-16 in external entity"));
            }
            if u >= 0xD800 && u <= 0xDBFF { hi = u; continue; }
            if u >= 0xDC00 && u <= 0xDFFF { return Err(XErr::plain(K_ENC, "invalid UTF-16 in external entity")); }
            push_utf8(&mut data, u);
        }
    } else {
        // look for a declared 8-bit encoding in the text declaration
        let mut latin = false;
        if body.starts_with(b"<?xml") {
            let end = body.iter().position(|b| *b == b'>').unwrap_or(body.len());
            let decl = lower(&body[..end]);
            if let Some(p) = decl.windows(8).position(|w| w == b"encoding") {
                let rest = &decl[p + 8..];
                if rest.windows(10).any(|w| w == b"iso-8859-1") || rest.windows(6).any(|w| w == b"latin1") { latin = true; }
            }
        }
        if latin { for &b in body { if b < 0x80 { data.push(b); } else { push_utf8(&mut data, b as u32); } } } else { data.extend_from_slice(body); }
    }
    // strip (and check) the text declaration
    if data.starts_with(b"<?xml") && data.len() > 5 && is_ws(data[5]) {
        let n = check_text_decl(&data)?;
        data.drain(..n);
    }
    // normalise line ends
    if data.contains(&0x0D) {
        let mut out = Vec::with_capacity(data.len());
        let mut i = 0usize;
        while i < data.len() {
            if data[i] == 0x0D { out.push(0x0A); if i + 1 < data.len() && data[i + 1] == 0x0A { i += 1; } } else { out.push(data[i]); }
            i += 1;
        }
        data = out;
    }
    if std::str::from_utf8(&data).is_err() { return Err(XErr::plain(K_ENC, "external entity is not valid UTF-8")); }
    Ok(data)
}

// TextDecl ::= '<?xml' VersionInfo? EncodingDecl S? '?>'   (returns its length)
fn check_text_decl(d: &[u8]) -> Result<usize, XErr> {
    let bad = |m: &str| XErr::plain(K_WF, m);
    let mut i = 5usize;
    let n = d.len();
    let skip = |i: &mut usize| -> bool { let s = *i; while *i < n && is_ws(d[*i]) { *i += 1; } *i > s };
    let value = |i: &mut usize, key: &[u8]| -> Result<Vec<u8>, XErr> {
        if !d[*i..].starts_with(key) { return Err(XErr::plain(K_WF, "malformed text declaration")); }
        *i += key.len();
        while *i < n && is_ws(d[*i]) { *i += 1; }
        if *i >= n || d[*i] != b'=' { return Err(XErr::plain(K_WF, "malformed text declaration")); }
        *i += 1;
        while *i < n && is_ws(d[*i]) { *i += 1; }
        if *i >= n || (d[*i] != b'"' && d[*i] != b'\'') { return Err(XErr::plain(K_WF, "malformed text declaration")); }
        let q = d[*i]; *i += 1;
        let s = *i;
        while *i < n && d[*i] != q && d[*i] != b'>' { *i += 1; }
        if *i >= n || d[*i] != q { return Err(XErr::plain(K_WF, "malformed text declaration")); }
        let v = d[s..*i].to_vec();
        *i += 1;
        Ok(v)
    };
    if !skip(&mut i) { return Err(bad("malformed text declaration")); }
    if d[i..].starts_with(b"version") {
        let v = value(&mut i, b"version")?;
        if v != b"1.0" { return Err(bad("external entity has an unsupported XML version")); }
        if !skip(&mut i) { return Err(bad("malformed text declaration")); }
    }
    let e = value(&mut i, b"encoding")?;
    if e.is_empty() || !e[0].is_ascii_alphabetic() || !e.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'.' || *b == b'_' || *b == b'-') { return Err(bad("invalid encoding name in text declaration")); }
    skip(&mut i);
    if !d[i..].starts_with(b"?>") { return Err(bad("text declaration: '?>' expected (standalone is not allowed here)")); }
    Ok(i + 2)
}
