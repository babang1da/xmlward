// Character classes and UTF-8 helpers. Every function is total: no indexing past the end of a slice.

pub const C_START: u8 = 1; // may start a Name (ASCII part)
pub const C_NAME: u8 = 2; // may continue a Name (ASCII part)
pub const C_WS: u8 = 4; // XML whitespace

// text scanning classes
pub const T_OK: u8 = 0; // plain valid ASCII char
pub const T_LT: u8 = 1; // <
pub const T_AMP: u8 = 2; // &
pub const T_BRACKET: u8 = 3; // ]
pub const T_CR: u8 = 4; // \r
pub const T_BAD: u8 = 5; // control char not allowed in XML
pub const T_HI: u8 = 6; // >= 0x80: needs UTF-8 validation

pub fn make_class() -> Vec<u8> {
    let mut t = vec![0u8; 256];
    let mut i = 0usize;
    while i < 256 {
        let b = i as u8;
        let mut c = 0u8;
        if (b >= b'a' && b <= b'z') || (b >= b'A' && b <= b'Z') || b == b'_' || b == b':' { c |= C_START | C_NAME; }
        if (b >= b'0' && b <= b'9') || b == b'-' || b == b'.' { c |= C_NAME; }
        if b == 0x20 || b == 0x09 || b == 0x0A || b == 0x0D { c |= C_WS; }
        // non-ASCII bytes are handled by the UTF-8 path, flagged here as both so the fast path stops
        t[i] = c;
        i += 1;
    }
    t
}

pub fn make_text_class() -> Vec<u8> {
    let mut t = vec![T_OK; 256];
    let mut i = 0usize;
    while i < 256 {
        let b = i as u8;
        t[i] = if b >= 0x80 { T_HI }
            else if b == b'<' { T_LT }
            else if b == b'&' { T_AMP }
            else if b == b']' { T_BRACKET }
            else if b == 0x0D { T_CR }
            else if b < 0x20 && b != 0x09 && b != 0x0A { T_BAD }
            else { T_OK };
        i += 1;
    }
    t
}

pub fn is_name_start_cp(c: u32) -> bool {
    (c >= 0x61 && c <= 0x7A) || (c >= 0x41 && c <= 0x5A) || c == 0x5F || c == 0x3A
        || (c >= 0xC0 && c <= 0xD6) || (c >= 0xD8 && c <= 0xF6) || (c >= 0xF8 && c <= 0x2FF)
        || (c >= 0x370 && c <= 0x37D) || (c >= 0x37F && c <= 0x1FFF) || (c >= 0x200C && c <= 0x200D)
        || (c >= 0x2070 && c <= 0x218F) || (c >= 0x2C00 && c <= 0x2FEF) || (c >= 0x3001 && c <= 0xD7FF)
        || (c >= 0xF900 && c <= 0xFDCF) || (c >= 0xFDF0 && c <= 0xFFFD) || (c >= 0x10000 && c <= 0xEFFFF)
}

pub fn is_name_cp(c: u32) -> bool {
    is_name_start_cp(c) || (c >= 0x30 && c <= 0x39) || c == 0x2D || c == 0x2E || c == 0xB7
        || (c >= 0x300 && c <= 0x36F) || (c >= 0x203F && c <= 0x2040)
}

pub fn is_xml_char(c: u32) -> bool {
    c == 0x9 || c == 0xA || c == 0xD || (c >= 0x20 && c <= 0xD7FF) || (c >= 0xE000 && c <= 0xFFFD) || (c >= 0x10000 && c <= 0x10FFFF)
}

pub const INVALID: u32 = 0xFFFF_FFFF;
pub const INCOMPLETE: u32 = 0xFFFF_FFFE;

// Decode the UTF-8 sequence at b[i]. Returns (code point or INVALID/INCOMPLETE, length consumed).
// Rejects overlong forms, surrogates and values above U+10FFFF.
pub fn utf8_at(b: &[u8], i: usize) -> (u32, usize) {
    let n = b.len();
    if i >= n { return (INCOMPLETE, 0); }
    let b0 = b[i] as u32;
    if b0 < 0x80 { return (b0, 1); }
    if b0 < 0xC2 { return (INVALID, 1); }
    if b0 < 0xE0 {
        if i + 1 >= n { return (INCOMPLETE, 1); }
        let b1 = b[i + 1] as u32;
        if b1 & 0xC0 != 0x80 { return (INVALID, 1); }
        return (((b0 & 0x1F) << 6) | (b1 & 0x3F), 2);
    }
    if b0 < 0xF0 {
        if i + 2 >= n {
            if i + 1 < n && (b[i + 1] as u32) & 0xC0 != 0x80 { return (INVALID, 1); }
            return (INCOMPLETE, 1);
        }
        let b1 = b[i + 1] as u32; let b2 = b[i + 2] as u32;
        if b1 & 0xC0 != 0x80 || b2 & 0xC0 != 0x80 { return (INVALID, 1); }
        let c = ((b0 & 0x0F) << 12) | ((b1 & 0x3F) << 6) | (b2 & 0x3F);
        if c < 0x800 || (c >= 0xD800 && c <= 0xDFFF) { return (INVALID, 3); }
        return (c, 3);
    }
    if b0 < 0xF5 {
        if i + 3 >= n {
            if i + 1 < n && (b[i + 1] as u32) & 0xC0 != 0x80 { return (INVALID, 1); }
            if i + 2 < n && (b[i + 2] as u32) & 0xC0 != 0x80 { return (INVALID, 1); }
            return (INCOMPLETE, 1);
        }
        let b1 = b[i + 1] as u32; let b2 = b[i + 2] as u32; let b3 = b[i + 3] as u32;
        if b1 & 0xC0 != 0x80 || b2 & 0xC0 != 0x80 || b3 & 0xC0 != 0x80 { return (INVALID, 1); }
        let c = ((b0 & 0x07) << 18) | ((b1 & 0x3F) << 12) | ((b2 & 0x3F) << 6) | (b3 & 0x3F);
        if c < 0x10000 || c > 0x10FFFF { return (INVALID, 4); }
        return (c, 4);
    }
    (INVALID, 1)
}

pub fn push_utf8(out: &mut Vec<u8>, c: u32) {
    if c < 0x80 { out.push(c as u8); }
    else if c < 0x800 { out.push((0xC0 | (c >> 6)) as u8); out.push((0x80 | (c & 0x3F)) as u8); }
    else if c < 0x10000 { out.push((0xE0 | (c >> 12)) as u8); out.push((0x80 | ((c >> 6) & 0x3F)) as u8); out.push((0x80 | (c & 0x3F)) as u8); }
    else { out.push((0xF0 | ((c >> 18) & 0x07)) as u8); out.push((0x80 | ((c >> 12) & 0x3F)) as u8); out.push((0x80 | ((c >> 6) & 0x3F)) as u8); out.push((0x80 | (c & 0x3F)) as u8); }
}

pub fn is_ws(b: u8) -> bool { b == 0x20 || b == 0x09 || b == 0x0A || b == 0x0D }

pub fn is_pubid_char(b: u8) -> bool {
    b == 0x20 || b == 0x0D || b == 0x0A || (b >= b'a' && b <= b'z') || (b >= b'A' && b <= b'Z') || (b >= b'0' && b <= b'9')
        || b"-'()+,./:=?;!*#@$_%".contains(&b)
}

pub fn lossy(b: &[u8]) -> String { String::from_utf8_lossy(b).into_owned() }
