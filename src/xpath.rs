// XPath 1.0 over the arena DOM: all axes except namespace::, full predicates, the core function library.
use crate::dom::*;
use crate::chars::*;

#[derive(Clone)]
pub enum Tok { Num(f64), Lit(Vec<u8>), Name(Vec<u8>), Var(Vec<u8>), Op(&'static str), LParen, RParen, LBr, RBr, At, Comma, Dot, DotDot, Slash, SlashSlash, Star, ColonColon, Pipe, Eof }

pub enum NodeTest { Name(Vec<u8>, Vec<u8>), Any, PrefixAny(Vec<u8>), Node, Text, Comment, Pi(Vec<u8>) }

pub struct Step { pub axis: u8, pub test: NodeTest, pub preds: Vec<Expr> }

pub enum Expr {
    Num(f64),
    Str(Vec<u8>),
    Var(Vec<u8>),
    Func(Vec<u8>, Vec<Expr>),
    Bin(&'static str, Box<Expr>, Box<Expr>),
    Neg(Box<Expr>),
    Filter(Box<Expr>, Vec<Expr>),
    Path(Option<Box<Expr>>, bool, Vec<Step>), // start expr, absolute, steps
}

pub const A_CHILD: u8 = 0;
pub const A_DESC: u8 = 1;
pub const A_PARENT: u8 = 2;
pub const A_ANC: u8 = 3;
pub const A_FSIB: u8 = 4;
pub const A_PSIB: u8 = 5;
pub const A_FOLLOWING: u8 = 6;
pub const A_PRECEDING: u8 = 7;
pub const A_ATTR: u8 = 8;
pub const A_NS: u8 = 9;
pub const A_SELF: u8 = 10;
pub const A_DESC_SELF: u8 = 11;
pub const A_ANC_SELF: u8 = 12;

// ------------------------------------------------------------------------------------------- lexer
fn is_name_start_b(c: u8) -> bool { c.is_ascii_alphabetic() || c == b'_' || c >= 0x80 }
fn is_name_b(c: u8) -> bool { c.is_ascii_alphanumeric() || c == b'_' || c == b'-' || c == b'.' || c >= 0x80 }

pub fn lex(s: &[u8]) -> Result<Vec<Tok>, String> {
    let mut t: Vec<Tok> = Vec::new();
    let n = s.len();
    let mut i = 0usize;
    while i < n {
        let c = s[i];
        if is_ws(c) { i += 1; continue; }
        // operand-before? decides whether '*' and and/or/div/mod are operators
        let prev_operand = match t.last() { None => false, Some(p) => !matches!(p, Tok::Op(_) | Tok::LParen | Tok::LBr | Tok::At | Tok::Comma | Tok::ColonColon | Tok::Slash | Tok::SlashSlash | Tok::Pipe) };
        match c {
            b'(' => { t.push(Tok::LParen); i += 1; }
            b')' => { t.push(Tok::RParen); i += 1; }
            b'[' => { t.push(Tok::LBr); i += 1; }
            b']' => { t.push(Tok::RBr); i += 1; }
            b'@' => { t.push(Tok::At); i += 1; }
            b',' => { t.push(Tok::Comma); i += 1; }
            b'|' => { t.push(Tok::Pipe); i += 1; }
            b'+' => { t.push(Tok::Op("+")); i += 1; }
            b'-' => { t.push(Tok::Op("-")); i += 1; }
            b'=' => { t.push(Tok::Op("=")); i += 1; }
            b'!' => { if i + 1 < n && s[i + 1] == b'=' { t.push(Tok::Op("!=")); i += 2; } else { return Err("unexpected '!'".to_string()); } }
            b'<' => { if i + 1 < n && s[i + 1] == b'=' { t.push(Tok::Op("<=")); i += 2; } else { t.push(Tok::Op("<")); i += 1; } }
            b'>' => { if i + 1 < n && s[i + 1] == b'=' { t.push(Tok::Op(">=")); i += 2; } else { t.push(Tok::Op(">")); i += 1; } }
            b'/' => { if i + 1 < n && s[i + 1] == b'/' { t.push(Tok::SlashSlash); i += 2; } else { t.push(Tok::Slash); i += 1; } }
            b'*' => { if prev_operand { t.push(Tok::Op("*")); } else { t.push(Tok::Star); } i += 1; }
            b'.' => {
                if i + 1 < n && s[i + 1] == b'.' { t.push(Tok::DotDot); i += 2; }
                else if i + 1 < n && s[i + 1].is_ascii_digit() { let (v, j) = lex_num(s, i); t.push(Tok::Num(v)); i = j; }
                else { t.push(Tok::Dot); i += 1; }
            }
            b':' => { if i + 1 < n && s[i + 1] == b':' { t.push(Tok::ColonColon); i += 2; } else { return Err("unexpected ':'".to_string()); } }
            b'"' | b'\'' => {
                let mut j = i + 1;
                while j < n && s[j] != c { j += 1; }
                if j >= n { return Err("unterminated string literal".to_string()); }
                t.push(Tok::Lit(s[i + 1..j].to_vec()));
                i = j + 1;
            }
            b'$' => {
                let mut j = i + 1;
                while j < n && (is_name_b(s[j]) || s[j] == b':') { j += 1; }
                if j == i + 1 { return Err("variable name expected".to_string()); }
                t.push(Tok::Var(s[i + 1..j].to_vec()));
                i = j;
            }
            _ if c.is_ascii_digit() => { let (v, j) = lex_num(s, i); t.push(Tok::Num(v)); i = j; }
            _ if is_name_start_b(c) => {
                let mut j = i + 1;
                while j < n && is_name_b(s[j]) { j += 1; }
                // QName / prefix:* (a ':' directly followed by a name char or '*', not '::')
                if j + 1 < n && s[j] == b':' && s[j + 1] != b':' {
                    if s[j + 1] == b'*' { j += 2; }
                    else if is_name_start_b(s[j + 1]) { j += 1; while j < n && is_name_b(s[j]) { j += 1; } }
                }
                let w = s[i..j].to_vec();
                if prev_operand {
                    if w == b"and" { t.push(Tok::Op("and")); i = j; continue; }
                    if w == b"or" { t.push(Tok::Op("or")); i = j; continue; }
                    if w == b"div" { t.push(Tok::Op("div")); i = j; continue; }
                    if w == b"mod" { t.push(Tok::Op("mod")); i = j; continue; }
                }
                t.push(Tok::Name(w));
                i = j;
            }
            _ => return Err(format!("unexpected character '{}'", c as char)),
        }
    }
    t.push(Tok::Eof);
    Ok(t)
}

fn lex_num(s: &[u8], mut i: usize) -> (f64, usize) {
    let st = i;
    while i < s.len() && s[i].is_ascii_digit() { i += 1; }
    if i < s.len() && s[i] == b'.' { i += 1; while i < s.len() && s[i].is_ascii_digit() { i += 1; } }
    let txt = String::from_utf8_lossy(&s[st..i]).into_owned();
    (txt.parse::<f64>().unwrap_or(f64::NAN), i)
}

// ------------------------------------------------------------------------------------------- parser
pub struct P { t: Vec<Tok>, i: usize, depth: usize }

pub fn parse(expr: &[u8]) -> Result<Expr, String> {
    let t = lex(expr)?;
    let mut p = P { t, i: 0, depth: 0 };
    let e = p.or_expr()?;
    match p.peek() { Tok::Eof => Ok(e), _ => Err("unexpected token after the end of the expression".to_string()) }
}

fn axis_of(n: &[u8]) -> Option<u8> {
    Some(match n {
        b"child" => A_CHILD, b"descendant" => A_DESC, b"parent" => A_PARENT, b"ancestor" => A_ANC,
        b"following-sibling" => A_FSIB, b"preceding-sibling" => A_PSIB, b"following" => A_FOLLOWING, b"preceding" => A_PRECEDING,
        b"attribute" => A_ATTR, b"namespace" => A_NS, b"self" => A_SELF, b"descendant-or-self" => A_DESC_SELF, b"ancestor-or-self" => A_ANC_SELF,
        _ => return None,
    })
}

impl P {
    fn peek(&self) -> &Tok { &self.t[self.i] }
    fn peek2(&self) -> &Tok { if self.i + 1 < self.t.len() { &self.t[self.i + 1] } else { &self.t[self.t.len() - 1] } }
    fn next(&mut self) -> Tok { let t = self.t[self.i].clone(); if self.i + 1 < self.t.len() { self.i += 1; } t }
    fn is_op(&self, o: &str) -> bool { matches!(self.peek(), Tok::Op(x) if *x == o) }

    fn enter(&mut self) -> Result<(), String> { self.depth += 1; if self.depth > 200 { return Err("expression nested too deeply".to_string()); } Ok(()) }

    fn or_expr(&mut self) -> Result<Expr, String> {
        self.enter()?;
        let mut l = self.and_expr()?;
        while self.is_op("or") { self.next(); let r = self.and_expr()?; l = Expr::Bin("or", Box::new(l), Box::new(r)); }
        self.depth -= 1;
        Ok(l)
    }
    fn and_expr(&mut self) -> Result<Expr, String> {
        let mut l = self.eq_expr()?;
        while self.is_op("and") { self.next(); let r = self.eq_expr()?; l = Expr::Bin("and", Box::new(l), Box::new(r)); }
        Ok(l)
    }
    fn eq_expr(&mut self) -> Result<Expr, String> {
        let mut l = self.rel_expr()?;
        loop {
            let o = if self.is_op("=") { "=" } else if self.is_op("!=") { "!=" } else { break };
            self.next(); let r = self.rel_expr()?; l = Expr::Bin(o, Box::new(l), Box::new(r));
        }
        Ok(l)
    }
    fn rel_expr(&mut self) -> Result<Expr, String> {
        let mut l = self.add_expr()?;
        loop {
            let o = if self.is_op("<") { "<" } else if self.is_op("<=") { "<=" } else if self.is_op(">") { ">" } else if self.is_op(">=") { ">=" } else { break };
            self.next(); let r = self.add_expr()?; l = Expr::Bin(o, Box::new(l), Box::new(r));
        }
        Ok(l)
    }
    fn add_expr(&mut self) -> Result<Expr, String> {
        let mut l = self.mul_expr()?;
        loop {
            let o = if self.is_op("+") { "+" } else if self.is_op("-") { "-" } else { break };
            self.next(); let r = self.mul_expr()?; l = Expr::Bin(o, Box::new(l), Box::new(r));
        }
        Ok(l)
    }
    fn mul_expr(&mut self) -> Result<Expr, String> {
        let mut l = self.unary_expr()?;
        loop {
            let o = if self.is_op("*") { "*" } else if self.is_op("div") { "div" } else if self.is_op("mod") { "mod" } else { break };
            self.next(); let r = self.unary_expr()?; l = Expr::Bin(o, Box::new(l), Box::new(r));
        }
        Ok(l)
    }
    fn unary_expr(&mut self) -> Result<Expr, String> {
        if self.is_op("-") { self.next(); self.enter()?; let e = self.unary_expr()?; self.depth -= 1; return Ok(Expr::Neg(Box::new(e))); }
        self.union_expr()
    }
    fn union_expr(&mut self) -> Result<Expr, String> {
        let mut l = self.path_expr()?;
        while matches!(self.peek(), Tok::Pipe) { self.next(); let r = self.path_expr()?; l = Expr::Bin("|", Box::new(l), Box::new(r)); }
        Ok(l)
    }

    fn starts_primary(&self) -> bool {
        match self.peek() {
            Tok::Num(_) | Tok::Lit(_) | Tok::Var(_) | Tok::LParen => true,
            Tok::Name(n) => {
                if !matches!(self.peek2(), Tok::LParen) { return false; }
                !(n == b"node" || n == b"text" || n == b"comment" || n == b"processing-instruction")
            }
            _ => false,
        }
    }

    fn path_expr(&mut self) -> Result<Expr, String> {
        if self.starts_primary() {
            let mut prim = self.primary()?;
            let mut preds = Vec::new();
            while matches!(self.peek(), Tok::LBr) { preds.push(self.predicate()?); }
            if !preds.is_empty() { prim = Expr::Filter(Box::new(prim), preds); }
            if matches!(self.peek(), Tok::Slash | Tok::SlashSlash) {
                let mut steps = Vec::new();
                self.rel_steps(&mut steps, true)?;
                return Ok(Expr::Path(Some(Box::new(prim)), false, steps));
            }
            return Ok(prim);
        }
        let mut steps = Vec::new();
        match self.peek() {
            Tok::Slash => {
                self.next();
                // "/" alone is the root
                let more = matches!(self.peek(), Tok::Name(_) | Tok::Star | Tok::At | Tok::Dot | Tok::DotDot);
                if more { self.rel_steps(&mut steps, false)?; }
                Ok(Expr::Path(None, true, steps))
            }
            Tok::SlashSlash => {
                self.next();
                steps.push(Step { axis: A_DESC_SELF, test: NodeTest::Node, preds: Vec::new() });
                self.rel_steps(&mut steps, false)?;
                Ok(Expr::Path(None, true, steps))
            }
            _ => { self.rel_steps(&mut steps, false)?; Ok(Expr::Path(None, false, steps)) }
        }
    }

    // parse Step ( ('/' | '//') Step )*; when lead is true the first token is a '/' or '//' separator
    fn rel_steps(&mut self, steps: &mut Vec<Step>, lead: bool) -> Result<(), String> {
        let mut first = !lead;
        loop {
            if !first {
                match self.peek() {
                    Tok::Slash => { self.next(); }
                    Tok::SlashSlash => { self.next(); steps.push(Step { axis: A_DESC_SELF, test: NodeTest::Node, preds: Vec::new() }); }
                    _ => break,
                }
            }
            first = false;
            let s = self.step()?;
            steps.push(s);
            if steps.len() > 1000 { return Err("path too long".to_string()); }
        }
        Ok(())
    }

    fn step(&mut self) -> Result<Step, String> {
        match self.peek() {
            Tok::Dot => { self.next(); return Ok(Step { axis: A_SELF, test: NodeTest::Node, preds: Vec::new() }); }
            Tok::DotDot => { self.next(); return Ok(Step { axis: A_PARENT, test: NodeTest::Node, preds: Vec::new() }); }
            _ => {}
        }
        let mut axis = A_CHILD;
        if matches!(self.peek(), Tok::At) { self.next(); axis = A_ATTR; }
        else if let Tok::Name(n) = self.peek().clone() {
            if matches!(self.peek2(), Tok::ColonColon) {
                axis = match axis_of(&n) { Some(a) => a, None => return Err(format!("unknown axis {}", lossy(&n))) };
                self.next(); self.next();
            }
        }
        let test = self.node_test()?;
        let mut preds = Vec::new();
        while matches!(self.peek(), Tok::LBr) { preds.push(self.predicate()?); }
        Ok(Step { axis, test, preds })
    }

    fn node_test(&mut self) -> Result<NodeTest, String> {
        match self.next() {
            Tok::Star => Ok(NodeTest::Any),
            Tok::Name(n) => {
                if matches!(self.peek(), Tok::LParen) && (n == b"node" || n == b"text" || n == b"comment" || n == b"processing-instruction") {
                    self.next();
                    let mut lit = Vec::new();
                    if n == b"processing-instruction" { if let Tok::Lit(l) = self.peek().clone() { lit = l; self.next(); } }
                    if !matches!(self.next(), Tok::RParen) { return Err("')' expected".to_string()); }
                    return Ok(if n == b"node" { NodeTest::Node } else if n == b"text" { NodeTest::Text } else if n == b"comment" { NodeTest::Comment } else { NodeTest::Pi(lit) });
                }
                if n.ends_with(b":*") { return Ok(NodeTest::PrefixAny(n[..n.len() - 2].to_vec())); }
                match n.iter().position(|b| *b == b':') {
                    Some(p) => Ok(NodeTest::Name(n[..p].to_vec(), n[p + 1..].to_vec())),
                    None => Ok(NodeTest::Name(Vec::new(), n)),
                }
            }
            _ => Err("node test expected".to_string()),
        }
    }

    fn predicate(&mut self) -> Result<Expr, String> {
        self.next(); // [
        let e = self.or_expr()?;
        if !matches!(self.next(), Tok::RBr) { return Err("']' expected".to_string()); }
        Ok(e)
    }

    fn primary(&mut self) -> Result<Expr, String> {
        match self.next() {
            Tok::Num(v) => Ok(Expr::Num(v)),
            Tok::Lit(s) => Ok(Expr::Str(s)),
            Tok::Var(v) => Ok(Expr::Var(v)),
            Tok::LParen => {
                let e = self.or_expr()?;
                if !matches!(self.next(), Tok::RParen) { return Err("')' expected".to_string()); }
                Ok(e)
            }
            Tok::Name(n) => {
                self.next(); // (
                let mut args = Vec::new();
                if !matches!(self.peek(), Tok::RParen) {
                    loop {
                        args.push(self.or_expr()?);
                        if matches!(self.peek(), Tok::Comma) { self.next(); continue; }
                        break;
                    }
                }
                if !matches!(self.next(), Tok::RParen) { return Err("')' expected".to_string()); }
                Ok(Expr::Func(n, args))
            }
            _ => Err("primary expression expected".to_string()),
        }
    }
}

// ------------------------------------------------------------------------------------------- evaluation
#[derive(Clone)]
pub enum Val { Nodes(Vec<u32>), Num(f64), Str(Vec<u8>), Bool(bool) }

pub struct Ctx<'a> {
    pub doc: &'a Doc,
    pub ns: Vec<(Vec<u8>, Vec<u8>)>,
    pub vars: Vec<(Vec<u8>, Val)>,
    pub ops: u64,
    pub max_ops: u64,
}

pub fn num_to_string(f: f64) -> Vec<u8> {
    if f.is_nan() { return b"NaN".to_vec(); }
    if f.is_infinite() { return if f > 0.0 { b"Infinity".to_vec() } else { b"-Infinity".to_vec() }; }
    if f == 0.0 { return b"0".to_vec(); }
    if f == f.trunc() && f.abs() < 1e18 { return format!("{}", f as i64).into_bytes(); }
    format!("{}", f).into_bytes()
}

pub fn str_to_num(s: &[u8]) -> f64 {
    let t = String::from_utf8_lossy(s);
    let t = t.trim_matches(|c| c == ' ' || c == '\t' || c == '\n' || c == '\r');
    if t.is_empty() { return f64::NAN; }
    let b = t.as_bytes();
    let mut i = 0usize;
    if b[0] == b'-' { i = 1; }
    let mut digits = 0; let mut dots = 0;
    while i < b.len() { if b[i].is_ascii_digit() { digits += 1; } else if b[i] == b'.' { dots += 1; } else { return f64::NAN; } i += 1; }
    if digits == 0 || dots > 1 { return f64::NAN; }
    t.parse::<f64>().unwrap_or(f64::NAN)
}

impl<'a> Ctx<'a> {
    pub fn new(doc: &'a Doc) -> Ctx<'a> { Ctx { doc, ns: Vec::new(), vars: Vec::new(), ops: 0, max_ops: 200_000_000 } }

    fn tick(&mut self, n: u64) -> Result<(), String> {
        self.ops += n;
        if self.ops > self.max_ops { return Err("XPath evaluation exceeded the complexity limit (--xpath-limit)".to_string()); }
        Ok(())
    }

    pub fn to_string(&self, v: &Val) -> Vec<u8> {
        match v {
            Val::Str(s) => s.clone(),
            Val::Num(n) => num_to_string(*n),
            Val::Bool(b) => if *b { b"true".to_vec() } else { b"false".to_vec() },
            Val::Nodes(ns) => { let mut o = Vec::new(); if let Some(f) = ns.first() { self.doc.string_value(*f, &mut o); } o }
        }
    }
    pub fn to_num(&self, v: &Val) -> f64 {
        match v { Val::Num(n) => *n, Val::Bool(b) => if *b { 1.0 } else { 0.0 }, _ => str_to_num(&self.to_string(v)) }
    }
    pub fn to_bool(&self, v: &Val) -> bool {
        match v { Val::Bool(b) => *b, Val::Num(n) => !(*n == 0.0 || n.is_nan()), Val::Str(s) => !s.is_empty(), Val::Nodes(n) => !n.is_empty() }
    }

    pub fn eval_top(&mut self, e: &Expr, node: u32) -> Result<Val, String> { self.eval(e, node, 1, 1) }

    fn eval(&mut self, e: &Expr, node: u32, pos: usize, size: usize) -> Result<Val, String> {
        self.tick(1)?;
        match e {
            Expr::Num(n) => Ok(Val::Num(*n)),
            Expr::Str(s) => Ok(Val::Str(s.clone())),
            Expr::Var(v) => { for (k, x) in self.vars.iter() { if k == v { return Ok(x.clone()); } } Err(format!("Undefined variable ${}", lossy(v))) }
            Expr::Neg(a) => { let v = self.eval(a, node, pos, size)?; Ok(Val::Num(-self.to_num(&v))) }
            Expr::Bin(op, a, b) => self.binary(op, a, b, node, pos, size),
            Expr::Func(name, args) => self.call(name, args, node, pos, size),
            Expr::Filter(prim, preds) => {
                let v = self.eval(prim, node, pos, size)?;
                let mut ns = match v { Val::Nodes(n) => n, _ => return Err("predicate applied to a non-node-set".to_string()) };
                for p in preds { ns = self.apply_pred(ns, p)?; }
                Ok(Val::Nodes(ns))
            }
            Expr::Path(start, abs, steps) => {
                let mut cur: Vec<u32> = match start {
                    Some(s) => match self.eval(s, node, pos, size)? { Val::Nodes(n) => n, _ => return Err("path applied to a non-node-set".to_string()) },
                    None => if *abs { vec![0] } else { vec![node] },
                };
                let mut idx = 0usize;
                while idx < steps.len() {
                    // //name  ==>  descendant::name (when no positional predicate depends on the intermediate step)
                    let st = &steps[idx];
                    if st.axis == A_DESC_SELF && matches!(st.test, NodeTest::Node) && st.preds.is_empty() && idx + 1 < steps.len() && steps[idx + 1].axis == A_CHILD && steps[idx + 1].preds.iter().all(|p| !positional(p)) {
                        let st2 = &steps[idx + 1];
                        cur = self.step_apply(&cur, A_DESC, st2)?;
                        idx += 2;
                        continue;
                    }
                    cur = self.step_apply(&cur, st.axis, st)?;
                    idx += 1;
                }
                if steps.len() > 1 || start.is_some() { cur.sort_unstable(); cur.dedup(); }
                Ok(Val::Nodes(cur))
            }
        }
    }

    fn step_apply(&mut self, input: &Vec<u32>, axis: u8, st: &Step) -> Result<Vec<u32>, String> {
        let mut out: Vec<u32> = Vec::new();
        let multi = input.len() > 1;
        for &n in input.iter() {
            let mut cand = self.axis_nodes(n, axis, &st.test)?;
            self.tick(cand.len() as u64 + 1)?;
            for p in st.preds.iter() { cand = self.apply_pred(cand, p)?; }
            if axis == A_ANC || axis == A_ANC_SELF || axis == A_PSIB || axis == A_PRECEDING { cand.reverse(); }
            if multi { out.extend_from_slice(&cand); } else { out = cand; }
        }
        if multi { out.sort_unstable(); out.dedup(); }
        Ok(out)
    }

    fn apply_pred(&mut self, ns: Vec<u32>, p: &Expr) -> Result<Vec<u32>, String> {
        let size = ns.len();
        let mut out = Vec::new();
        for (i, &n) in ns.iter().enumerate() {
            let v = self.eval(p, n, i + 1, size)?;
            let keep = match v { Val::Num(x) => x == (i + 1) as f64, other => self.to_bool(&other) };
            if keep { out.push(n); }
        }
        Ok(out)
    }

    fn test_match(&self, n: u32, test: &NodeTest, principal_attr: bool) -> bool {
        let doc = self.doc;
        let k = doc.kind(n);
        match test {
            NodeTest::Node => k != N_DOCTYPE && k != N_NSDECL,
            NodeTest::Text => k == N_TEXT || k == N_CDATA,
            NodeTest::Comment => k == N_COMMENT,
            NodeTest::Pi(t) => k == N_PI && (t.is_empty() || doc.name(n) == &t[..]),
            NodeTest::Any => if principal_attr { k == N_ATTR } else { k == N_ELEM },
            NodeTest::PrefixAny(p) => {
                if (principal_attr && k != N_ATTR) || (!principal_attr && k != N_ELEM) { return false; }
                match self.ns.iter().find(|(pp, _)| pp == p) { Some((_, u)) => doc.uri_of(n) == &u[..], None => false }
            }
            NodeTest::Name(p, l) => {
                if (principal_attr && k != N_ATTR) || (!principal_attr && k != N_ELEM) { return false; }
                if doc.local_name(n) != &l[..] { return false; }
                if p.is_empty() { return doc.uri_of(n).is_empty(); }
                match self.ns.iter().find(|(pp, _)| pp == p) { Some((_, u)) => doc.uri_of(n) == &u[..], None => false }
            }
        }
    }

    fn subtree_end(&self, n: u32) -> u32 {
        // largest node id inside the subtree of n (attributes included)
        let doc = self.doc;
        let mut c = n;
        loop {
            let nx = doc.nodes[c as usize].next;
            if nx != NONE && doc.nodes[nx as usize].kind != N_DEAD { return nx - 1; }
            if nx != NONE { let mut y = nx; while y != NONE && doc.nodes[y as usize].kind == N_DEAD { y = doc.nodes[y as usize].next; } if y != NONE { return y - 1; } }
            let p = doc.nodes[c as usize].parent;
            if p == NONE || c == 0 { return doc.nodes.len() as u32 - 1; }
            if doc.nodes[c as usize].kind == N_ATTR || doc.nodes[c as usize].kind == N_NSDECL { return doc.nodes.len() as u32 - 1; }
            c = p;
        }
    }

    fn axis_nodes(&mut self, n: u32, axis: u8, test: &NodeTest) -> Result<Vec<u32>, String> {
        let doc = self.doc;
        let mut out: Vec<u32> = Vec::new();
        let pa = axis == A_ATTR;
        let nk = doc.kind(n);
        match axis {
            A_SELF => { if self.test_match(n, test, false) || (nk == N_ATTR && self.test_match(n, test, true)) { out.push(n); } }
            A_CHILD => {
                if nk == N_ELEM || nk == N_DOC {
                    let mut c = doc.nodes[n as usize].first;
                    while c != NONE { if self.test_match(c, test, false) { out.push(c); } c = doc.nodes[c as usize].next; }
                }
            }
            A_ATTR => {
                if nk == N_ELEM {
                    let mut c = doc.nodes[n as usize].attr;
                    while c != NONE { if doc.nodes[c as usize].kind == N_ATTR && self.test_match(c, test, true) { out.push(c); } c = doc.nodes[c as usize].next; }
                }
            }
            A_NS => {}
            A_PARENT => {
                if n != 0 { let p = doc.nodes[n as usize].parent; if p != NONE && self.test_match(p, test, false) { out.push(p); } }
            }
            A_DESC | A_DESC_SELF => {
                if axis == A_DESC_SELF && self.test_match(n, test, false) { out.push(n); }
                if nk == N_ELEM || nk == N_DOC {
                    let end = self.subtree_end(n);
                    let mut i = n + 1;
                    while i <= end {
                        let k = doc.nodes[i as usize].kind;
                        if k != N_ATTR && k != N_NSDECL && k != N_DEAD && k != N_DOCTYPE && self.test_match(i, test, false) { out.push(i); }
                        i += 1;
                    }
                }
            }
            A_ANC | A_ANC_SELF => {
                let mut c = if axis == A_ANC_SELF { n } else { doc.nodes[n as usize].parent };
                if n == 0 && axis == A_ANC { c = NONE; }
                while c != NONE { if self.test_match(c, test, false) { out.push(c); } if c == 0 { break; } c = doc.nodes[c as usize].parent; }
            }
            A_FSIB => {
                if nk != N_ATTR && nk != N_NSDECL { let mut c = doc.nodes[n as usize].next; while c != NONE { if self.test_match(c, test, false) { out.push(c); } c = doc.nodes[c as usize].next; } }
            }
            A_PSIB => {
                if nk != N_ATTR && nk != N_NSDECL { let mut c = doc.nodes[n as usize].prev; while c != NONE { if self.test_match(c, test, false) { out.push(c); } c = doc.nodes[c as usize].prev; } }
            }
            A_FOLLOWING => {
                let start = if nk == N_ATTR || nk == N_NSDECL { n + 1 } else { self.subtree_end(n) + 1 };
                let mut i = start;
                while (i as usize) < doc.nodes.len() {
                    let k = doc.nodes[i as usize].kind;
                    if k != N_ATTR && k != N_NSDECL && k != N_DEAD && k != N_DOCTYPE && self.test_match(i, test, false) { out.push(i); }
                    i += 1;
                    if out.len() > 50_000_000 { return Err("node-set too large".to_string()); }
                }
            }
            A_PRECEDING => {
                let mut anc: Vec<u32> = Vec::new();
                let mut c = doc.nodes[n as usize].parent;
                while c != NONE { anc.push(c); if c == 0 { break; } c = doc.nodes[c as usize].parent; }
                let mut i = n;
                while i > 1 {
                    i -= 1;
                    let k = doc.nodes[i as usize].kind;
                    if k == N_ATTR || k == N_NSDECL || k == N_DEAD || k == N_DOCTYPE { continue; }
                    if anc.contains(&i) { continue; }
                    if self.test_match(i, test, false) { out.push(i); }
                }
            }
            _ => {}
        }
        let _ = pa;
        // child/attr/self results are already in document order; reverse axes are in reverse order (proximity order)
        Ok(out)
    }

    fn binary(&mut self, op: &str, a: &Expr, b: &Expr, node: u32, pos: usize, size: usize) -> Result<Val, String> {
        match op {
            "or" => { let l = self.eval(a, node, pos, size)?; if self.to_bool(&l) { return Ok(Val::Bool(true)); } let r = self.eval(b, node, pos, size)?; Ok(Val::Bool(self.to_bool(&r))) }
            "and" => { let l = self.eval(a, node, pos, size)?; if !self.to_bool(&l) { return Ok(Val::Bool(false)); } let r = self.eval(b, node, pos, size)?; Ok(Val::Bool(self.to_bool(&r))) }
            "|" => {
                let l = self.eval(a, node, pos, size)?; let r = self.eval(b, node, pos, size)?;
                match (l, r) { (Val::Nodes(mut x), Val::Nodes(y)) => { x.extend(y); x.sort_unstable(); x.dedup(); Ok(Val::Nodes(x)) } _ => Err("union of non-node-sets".to_string()) }
            }
            "+" | "-" | "*" | "div" | "mod" => {
                let l = self.eval(a, node, pos, size)?; let r = self.eval(b, node, pos, size)?;
                let (x, y) = (self.to_num(&l), self.to_num(&r));
                Ok(Val::Num(match op { "+" => x + y, "-" => x - y, "*" => x * y, "div" => x / y, _ => if y == 0.0 || x.is_infinite() { f64::NAN } else if y.is_infinite() { x } else { x % y } }))
            }
            _ => {
                let l = self.eval(a, node, pos, size)?; let r = self.eval(b, node, pos, size)?;
                Ok(Val::Bool(self.compare(op, &l, &r)))
            }
        }
    }

    fn cmp_atoms(&self, op: &str, x: &Val, y: &Val) -> bool {
        // neither is a node-set
        if op == "=" || op == "!=" {
            let eq = if matches!(x, Val::Bool(_)) || matches!(y, Val::Bool(_)) { self.to_bool(x) == self.to_bool(y) }
                else if matches!(x, Val::Num(_)) || matches!(y, Val::Num(_)) { self.to_num(x) == self.to_num(y) }
                else { self.to_string(x) == self.to_string(y) };
            return if op == "=" { eq } else { !eq };
        }
        let (p, q) = (self.to_num(x), self.to_num(y));
        match op { "<" => p < q, "<=" => p <= q, ">" => p > q, _ => p >= q }
    }

    fn compare(&self, op: &str, l: &Val, r: &Val) -> bool {
        match (l, r) {
            (Val::Nodes(a), Val::Nodes(b)) => {
                let sa: Vec<Vec<u8>> = a.iter().map(|n| { let mut o = Vec::new(); self.doc.string_value(*n, &mut o); o }).collect();
                let sb: Vec<Vec<u8>> = b.iter().map(|n| { let mut o = Vec::new(); self.doc.string_value(*n, &mut o); o }).collect();
                for x in sa.iter() { for y in sb.iter() { if self.cmp_atoms(op, &Val::Str(x.clone()), &Val::Str(y.clone())) { return true; } } }
                false
            }
            (Val::Nodes(a), other) => {
                if let Val::Bool(bv) = other { let lb = !a.is_empty(); return self.cmp_atoms(op, &Val::Bool(lb), &Val::Bool(*bv)); }
                for n in a.iter() { let mut o = Vec::new(); self.doc.string_value(*n, &mut o); if self.cmp_atoms(op, &Val::Str(o), other) { return true; } }
                false
            }
            (other, Val::Nodes(b)) => {
                if let Val::Bool(bv) = other { let rb = !b.is_empty(); return self.cmp_atoms(op, &Val::Bool(*bv), &Val::Bool(rb)); }
                for n in b.iter() { let mut o = Vec::new(); self.doc.string_value(*n, &mut o); if self.cmp_atoms(op, other, &Val::Str(o)) { return true; } }
                false
            }
            (x, y) => self.cmp_atoms(op, x, y),
        }
    }

    fn arg_str(&mut self, args: &Vec<Expr>, i: usize, node: u32, pos: usize, size: usize) -> Result<Vec<u8>, String> {
        if i >= args.len() { let mut o = Vec::new(); self.doc.string_value(node, &mut o); return Ok(o); }
        let v = self.eval(&args[i], node, pos, size)?;
        Ok(self.to_string(&v))
    }

    fn call(&mut self, name: &[u8], args: &Vec<Expr>, node: u32, pos: usize, size: usize) -> Result<Val, String> {
        let nm = String::from_utf8_lossy(name).into_owned();
        let argc = args.len();
        let need = |lo: usize, hi: usize| -> Result<(), String> { if argc < lo || argc > hi { Err(format!("wrong number of arguments for {}()", nm)) } else { Ok(()) } };
        match nm.as_str() {
            "last" => { need(0, 0)?; Ok(Val::Num(size as f64)) }
            "position" => { need(0, 0)?; Ok(Val::Num(pos as f64)) }
            "count" => { need(1, 1)?; match self.eval(&args[0], node, pos, size)? { Val::Nodes(n) => Ok(Val::Num(n.len() as f64)), _ => Err("count() needs a node-set".to_string()) } }
            "true" => Ok(Val::Bool(true)),
            "false" => Ok(Val::Bool(false)),
            "not" => { need(1, 1)?; let v = self.eval(&args[0], node, pos, size)?; Ok(Val::Bool(!self.to_bool(&v))) }
            "boolean" => { need(1, 1)?; let v = self.eval(&args[0], node, pos, size)?; Ok(Val::Bool(self.to_bool(&v))) }
            "number" => { need(0, 1)?; if argc == 0 { let mut o = Vec::new(); self.doc.string_value(node, &mut o); return Ok(Val::Num(str_to_num(&o))); } let v = self.eval(&args[0], node, pos, size)?; Ok(Val::Num(self.to_num(&v))) }
            "string" => { need(0, 1)?; Ok(Val::Str(self.arg_str(args, 0, node, pos, size)?)) }
            "string-length" => { need(0, 1)?; let s = self.arg_str(args, 0, node, pos, size)?; Ok(Val::Num(String::from_utf8_lossy(&s).chars().count() as f64)) }
            "normalize-space" => {
                need(0, 1)?;
                let s = self.arg_str(args, 0, node, pos, size)?;
                let mut o = Vec::new(); let mut pend = false;
                for &b in s.iter() { if is_ws(b) { pend = !o.is_empty(); } else { if pend { o.push(b' '); pend = false; } o.push(b); } }
                Ok(Val::Str(o))
            }
            "concat" => { if argc < 2 { return Err("concat() needs at least 2 arguments".to_string()); } let mut o = Vec::new(); for i in 0..argc { o.extend(self.arg_str(args, i, node, pos, size)?); } Ok(Val::Str(o)) }
            "starts-with" => { need(2, 2)?; let a = self.arg_str(args, 0, node, pos, size)?; let b = self.arg_str(args, 1, node, pos, size)?; Ok(Val::Bool(a.starts_with(&b))) }
            "contains" => { need(2, 2)?; let a = self.arg_str(args, 0, node, pos, size)?; let b = self.arg_str(args, 1, node, pos, size)?; Ok(Val::Bool(b.is_empty() || a.windows(b.len()).any(|w| w == &b[..]))) }
            "substring-before" | "substring-after" => {
                need(2, 2)?;
                let a = self.arg_str(args, 0, node, pos, size)?; let b = self.arg_str(args, 1, node, pos, size)?;
                let p = if b.is_empty() { Some(0) } else { a.windows(b.len()).position(|w| w == &b[..]) };
                match p { None => Ok(Val::Str(Vec::new())), Some(i) => Ok(Val::Str(if nm == "substring-before" { a[..i].to_vec() } else { a[i + b.len()..].to_vec() })) }
            }
            "substring" => {
                need(2, 3)?;
                let s = self.arg_str(args, 0, node, pos, size)?;
                let chars: Vec<char> = String::from_utf8_lossy(&s).chars().collect();
                let v1 = self.eval(&args[1], node, pos, size)?; let st = xround(self.to_num(&v1));
                let en = if argc == 3 { let v2 = self.eval(&args[2], node, pos, size)?; st + xround(self.to_num(&v2)) } else { f64::INFINITY };
                let mut o = String::new();
                for (i, c) in chars.iter().enumerate() { let p = (i + 1) as f64; if p >= st && p < en { o.push(*c); } }
                Ok(Val::Str(o.into_bytes()))
            }
            "translate" => {
                need(3, 3)?;
                let s = String::from_utf8_lossy(&self.arg_str(args, 0, node, pos, size)?).into_owned();
                let f: Vec<char> = String::from_utf8_lossy(&self.arg_str(args, 1, node, pos, size)?).chars().collect();
                let t: Vec<char> = String::from_utf8_lossy(&self.arg_str(args, 2, node, pos, size)?).chars().collect();
                let mut o = String::new();
                for c in s.chars() { match f.iter().position(|x| *x == c) { None => o.push(c), Some(i) => if i < t.len() { o.push(t[i]); } } }
                Ok(Val::Str(o.into_bytes()))
            }
            "sum" => {
                need(1, 1)?;
                match self.eval(&args[0], node, pos, size)? {
                    Val::Nodes(ns) => { let mut t = 0.0; for n in ns { let mut o = Vec::new(); self.doc.string_value(n, &mut o); t += str_to_num(&o); } Ok(Val::Num(t)) }
                    _ => Err("sum() needs a node-set".to_string()),
                }
            }
            "floor" => { need(1, 1)?; let v = self.eval(&args[0], node, pos, size)?; Ok(Val::Num(self.to_num(&v).floor())) }
            "ceiling" => { need(1, 1)?; let v = self.eval(&args[0], node, pos, size)?; Ok(Val::Num(self.to_num(&v).ceil())) }
            "round" => { need(1, 1)?; let v = self.eval(&args[0], node, pos, size)?; Ok(Val::Num(xround(self.to_num(&v)))) }
            "name" | "local-name" | "namespace-uri" => {
                need(0, 1)?;
                let n = if argc == 0 { Some(node) } else { match self.eval(&args[0], node, pos, size)? { Val::Nodes(ns) => ns.first().copied(), _ => return Err(format!("{}() needs a node-set", nm)) } };
                let n = match n { Some(n) => n, None => return Ok(Val::Str(Vec::new())) };
                let k = self.doc.kind(n);
                if k != N_ELEM && k != N_ATTR && k != N_PI { return Ok(Val::Str(Vec::new())); }
                Ok(Val::Str(match nm.as_str() { "name" => self.doc.name(n).to_vec(), "local-name" => if k == N_PI { self.doc.name(n).to_vec() } else { self.doc.local_name(n).to_vec() }, _ => self.doc.uri_of(n).to_vec() }))
            }
            "id" => {
                need(1, 1)?;
                let v = self.eval(&args[0], node, pos, size)?;
                let ids: Vec<Vec<u8>> = match &v { Val::Nodes(ns) => { let mut all = Vec::new(); for n in ns { let mut o = Vec::new(); self.doc.string_value(*n, &mut o); for t in o.split(|b| is_ws(*b)) { if !t.is_empty() { all.push(t.to_vec()); } } } all }
                    other => self.to_string(other).split(|b| is_ws(*b)).filter(|t| !t.is_empty()).map(|t| t.to_vec()).collect() };
                let mut out = Vec::new();
                for i in 1..self.doc.nodes.len() as u32 {
                    if self.doc.kind(i) == N_ELEM { if let Some(x) = self.doc.get_attr(i, b"id").or_else(|| self.doc.get_attr(i, b"xml:id")) { if ids.iter().any(|t| t == x) { out.push(i); } } }
                }
                Ok(Val::Nodes(out))
            }
            "lang" => {
                need(1, 1)?;
                let want = lossy(&self.arg_str(args, 0, node, pos, size)?).to_ascii_lowercase();
                let mut c = node;
                while c != NONE && c != 0 {
                    if self.doc.kind(c) == N_ELEM { if let Some(l) = self.doc.get_attr(c, b"xml:lang") { let l = lossy(l).to_ascii_lowercase(); return Ok(Val::Bool(l == want || l.starts_with(&format!("{}-", want)))); } }
                    c = self.doc.nodes[c as usize].parent;
                }
                Ok(Val::Bool(false))
            }
            _ => Err(format!("Unregistered function: {}", nm)),
        }
    }
}

fn xround(x: f64) -> f64 { if x.is_nan() || x.is_infinite() { x } else { (x + 0.5).floor() } }

// does the predicate (conservatively) depend on the context position?
fn positional(e: &Expr) -> bool {
    match e {
        Expr::Num(_) => true,
        Expr::Str(_) | Expr::Var(_) => false,
        Expr::Func(n, a) => n == b"position" || n == b"last" || a.iter().any(|x| positional_deep(x)),
        Expr::Neg(a) => positional_deep(a),
        Expr::Bin(op, a, b) => if *op == "and" || *op == "or" || matches!(*op, "=" | "!=" | "<" | "<=" | ">" | ">=") { positional_deep(a) || positional_deep(b) } else { true },
        Expr::Filter(..) => true,
        Expr::Path(..) => false,
    }
}
fn positional_deep(e: &Expr) -> bool {
    match e {
        Expr::Func(n, a) => n == b"position" || n == b"last" || a.iter().any(|x| positional_deep(x)),
        Expr::Neg(a) => positional_deep(a),
        Expr::Bin(_, a, b) => positional_deep(a) || positional_deep(b),
        Expr::Filter(a, ps) => positional_deep(a) || ps.iter().any(|x| positional_deep(x)),
        _ => false,
    }
}
