//! Minimal stdlib-only JSON value parser + compact serializer for tests.
//!
//! `vault-core` has no serde dependency, so the manifest golden test (and any
//! other vault-core test needing to inspect JSON fixtures) uses this tiny
//! parser/serializer. It parses the full JSON grammar (objects, arrays,
//! strings with escapes, numbers, booleans, null) into a [`J`] tree and can
//! re-serialize it deterministically for feeding back into `vault-core`
//! decoders.

#[derive(Clone, Debug, PartialEq)]
pub enum J {
    Null,
    Bool(bool),
    Num(String),
    Str(String),
    Arr(Vec<J>),
    Obj(Vec<(String, J)>),
}

impl J {
    pub fn get(&self, key: &str) -> Option<&J> {
        match self {
            J::Obj(f) => f.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }
    pub fn field_mut(&mut self, key: &str) -> &mut J {
        match self {
            J::Obj(f) => {
                for (k, v) in f.iter_mut() {
                    if k == key {
                        return v;
                    }
                }
                panic!("field_mut missing {key}")
            }
            _ => panic!("field_mut on non-object"),
        }
    }
    pub fn idx_mut(&mut self, i: usize) -> &mut J {
        match self {
            J::Arr(a) => &mut a[i],
            _ => panic!("idx_mut on non-array"),
        }
    }
    pub fn as_obj_mut(&mut self) -> &mut Vec<(String, J)> {
        match self {
            J::Obj(f) => f,
            _ => panic!("as_obj_mut on non-object"),
        }
    }
    pub fn num(&mut self) -> &mut String {
        match self {
            J::Num(n) => n,
            _ => panic!("num on non-number"),
        }
    }
    pub fn as_str(&self) -> Option<&str> {
        match self {
            J::Str(s) => Some(s),
            _ => None,
        }
    }
    pub fn as_u64(&self) -> Option<u64> {
        match self {
            J::Num(n) => n.parse().ok(),
            _ => None,
        }
    }
    pub fn as_arr(&self) -> Option<&[J]> {
        match self {
            J::Arr(a) => Some(a),
            _ => None,
        }
    }
    pub fn as_obj(&self) -> Option<&[(String, J)]> {
        match self {
            J::Obj(f) => Some(f),
            _ => None,
        }
    }
}

struct Jp<'a> {
    b: &'a [u8],
    p: usize,
}

pub fn parse_json(bytes: &[u8]) -> Result<J, String> {
    let mut p = Jp { b: bytes, p: 0 };
    let v = p.value()?;
    p.skip_ws();
    if p.p != p.b.len() {
        return Err("trailing bytes".into());
    }
    Ok(v)
}

impl<'a> Jp<'a> {
    fn skip_ws(&mut self) {
        while self.p < self.b.len() && (self.b[self.p] as char).is_whitespace() {
            self.p += 1;
        }
    }
    fn peek(&self) -> Option<u8> {
        self.b.get(self.p).copied()
    }
    fn value(&mut self) -> Result<J, String> {
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.obj(),
            Some(b'[') => self.arr(),
            Some(b'"') => Ok(J::Str(self.string()?)),
            Some(b't') => self.lit("true", J::Bool(true)),
            Some(b'f') => self.lit("false", J::Bool(false)),
            Some(b'n') => self.lit("null", J::Null),
            Some(b'-' | b'0'..=b'9') => self.num(),
            Some(_) => Err("bad byte".into()),
            None => Err("unexpected end".into()),
        }
    }
    fn lit(&mut self, w: &str, v: J) -> Result<J, String> {
        if self.b.len() - self.p < w.len() || &self.b[self.p..self.p + w.len()] != w.as_bytes() {
            return Err("bad literal".into());
        }
        self.p += w.len();
        Ok(v)
    }
    fn num(&mut self) -> Result<J, String> {
        let start = self.p;
        if self.peek() == Some(b'-') {
            self.p += 1;
        }
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.p += 1;
        }
        if self.peek() == Some(b'.') {
            self.p += 1;
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.p += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.p += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.p += 1;
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.p += 1;
            }
        }
        Ok(J::Num(
            String::from_utf8_lossy(&self.b[start..self.p]).into_owned(),
        ))
    }
    fn string(&mut self) -> Result<String, String> {
        if self.peek() != Some(b'"') {
            return Err(format!("expected string at {}", self.p));
        }
        self.p += 1;
        let mut out = Vec::new();
        loop {
            let b = *self.b.get(self.p).ok_or("unterminated string")?;
            self.p += 1;
            match b {
                b'"' => break,
                b'\\' => {
                    let e = *self.b.get(self.p).ok_or("bad escape")?;
                    self.p += 1;
                    match e {
                        b'n' => out.push(b'\n'),
                        b't' => out.push(b'\t'),
                        b'r' => out.push(b'\r'),
                        b'b' => out.push(0x08),
                        b'f' => out.push(0x0c),
                        b'\\' => out.push(b'\\'),
                        b'"' => out.push(b'"'),
                        b'/' => out.push(b'/'),
                        b'u' => {
                            let hex = std::str::from_utf8(&self.b[self.p..self.p + 4])
                                .map_err(|_| "bad unicode")?;
                            let cp = u32::from_str_radix(hex, 16).map_err(|_| "bad unicode")?;
                            self.p += 4;
                            out.extend_from_slice(
                                char::from_u32(cp)
                                    .ok_or("bad codepoint")?
                                    .encode_utf8(&mut [0; 4])
                                    .as_bytes(),
                            );
                        }
                        _ => return Err("bad escape".into()),
                    }
                }
                _ => out.push(b),
            }
        }
        Ok(String::from_utf8_lossy(&out).into_owned())
    }
    fn obj(&mut self) -> Result<J, String> {
        debug_assert_eq!(self.peek(), Some(b'{'));
        self.p += 1;
        let mut fields = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.p += 1;
            return Ok(J::Obj(fields));
        }
        loop {
            self.skip_ws();
            let key = self.string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err("expected :".into());
            }
            self.p += 1;
            let v = self.value()?;
            fields.push((key, v));
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.p += 1,
                Some(b'}') => {
                    self.p += 1;
                    break;
                }
                _ => return Err("expected , or }".into()),
            }
        }
        Ok(J::Obj(fields))
    }
    fn arr(&mut self) -> Result<J, String> {
        debug_assert_eq!(self.peek(), Some(b'['));
        self.p += 1;
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.p += 1;
            return Ok(J::Arr(items));
        }
        loop {
            items.push(self.value()?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.p += 1,
                Some(b']') => {
                    self.p += 1;
                    break;
                }
                _ => return Err("expected , or ]".into()),
            }
        }
        Ok(J::Arr(items))
    }
}

fn esc(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            '\r' => out.push_str("\\r"),
            _ => out.push(c),
        }
    }
    out
}

/// Deterministic compact JSON serializer (used to feed a sub-object back into
/// `vault-core` decoders).
pub fn to_compact_string(v: &J) -> String {
    match v {
        J::Null => "null".to_string(),
        J::Bool(b) => b.to_string(),
        J::Num(n) => n.clone(),
        J::Str(s) => format!("\"{}\"", esc(s)),
        J::Arr(a) => {
            let inner: Vec<String> = a.iter().map(to_compact_string).collect();
            format!("[{}]", inner.join(","))
        }
        J::Obj(f) => {
            let inner: Vec<String> = f
                .iter()
                .map(|(k, v)| format!("\"{}\":{}", esc(k), to_compact_string(v)))
                .collect();
            format!("{{{}}}", inner.join(","))
        }
    }
}
