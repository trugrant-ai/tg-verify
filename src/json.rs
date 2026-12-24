//! Strict JSON (FORMAT.md 3.1, 3.2) and JCS output (RFC 8785, integers only).
//!
//! The parser refuses floats, exponents, integers outside ±(2^53 - 1), duplicate keys and lone
//! UTF-16 surrogates. Objects keep their members in input order.

#[derive(Debug, Clone, PartialEq)]
#[rustfmt::skip]
pub enum J { Null, Bool(bool), Int(i64), Str(String), Arr(Vec<J>), Obj(Vec<(String, J)>) }
const MAX_INT: i64 = (1 << 53) - 1;
const MAX_DEPTH: usize = 64;
/// The two-character escapes other than `\/`: `\` then ESC_IN[i] stands for ESC_OUT[i].
const ESC_IN: &[u8; 7] = b"\"\\bfnrt";
const ESC_OUT: [char; 7] = ['"', '\\', '\u{8}', '\u{c}', '\n', '\r', '\t'];
/// `Some(expr)` when the value matches the pattern, else None.
#[rustfmt::skip]
macro_rules! pick { ($v:expr, $p:pat => $e:expr) => { if let $p = $v { Some($e) } else { None } }; }
/// Member `k` of an object, typed; `as_str` and `is_obj` of the value itself.
#[rustfmt::skip]
impl J {
    pub fn get(&self, k: &str) -> Option<&J> {
        pick!(self, J::Obj(m) => m.iter().find(|(n, _)| n == k).map(|(_, v)| v)).flatten()
    }
    pub fn str(&self, k: &str) -> Option<&str> { pick!(self.get(k), Some(J::Str(s)) => s.as_str()) }
    pub fn int(&self, k: &str) -> Option<i64> { pick!(self.get(k), Some(J::Int(n)) => *n) }
    pub fn uint(&self, k: &str) -> Option<u64> { self.int(k).and_then(|n| u64::try_from(n).ok()) }
    pub fn arr(&self, k: &str) -> Option<&[J]> { pick!(self.get(k), Some(J::Arr(a)) => a.as_slice()) }
    pub fn as_str(&self) -> Option<&str> { pick!(self, J::Str(s) => s.as_str()) }
    pub fn is_obj(&self) -> bool { matches!(self, J::Obj(_)) }
}
pub fn parse(s: &str) -> Result<J, String> {
    let mut p = P { b: s.as_bytes(), i: 0 };
    p.ws();
    let v = p.value(0)?;
    p.ws();
    ensure!(p.i == p.b.len(), format!("trailing data at byte {}", p.i));
    Ok(v)
}
#[rustfmt::skip]
struct P<'a> { b: &'a [u8], i: usize }
impl P<'_> {
    fn ws(&mut self) {
        while let Some(b' ' | b'\t' | b'\n' | b'\r') = self.b.get(self.i) {
            self.i += 1;
        }
    }
    fn peek(&self) -> Option<u8> {
        self.b.get(self.i).copied()
    }
    fn eat(&mut self, c: u8) -> Result<(), String> {
        ensure!(self.peek() == Some(c), format!("expected '{}' at byte {}", c as char, self.i));
        self.i += 1;
        Ok(())
    }
    fn lit(&mut self, w: &str, v: J) -> Result<J, String> {
        ensure!(self.b[self.i..].starts_with(w.as_bytes()), format!("bad literal at byte {}", self.i));
        self.i += w.len();
        Ok(v)
    }
    fn value(&mut self, depth: usize) -> Result<J, String> {
        ensure!(depth <= MAX_DEPTH, "nested too deeply".into());
        match self.peek() {
            Some(open @ (b'{' | b'[')) => {
                let (obj, close) = (open == b'{', if open == b'{' { b'}' } else { b']' });
                let what = if obj { "object" } else { "array" };
                let (mut m, mut a) = (vec![], vec![]);
                self.i += 1;
                self.ws();
                if self.peek() != Some(close) {
                    loop {
                        self.ws();
                        if obj {
                            let k = self.string()?;
                            ensure!(!m.iter().any(|(n, _)| *n == k), format!("duplicate key {k:?}"));
                            self.ws();
                            self.eat(b':')?;
                            self.ws();
                            m.push((k, self.value(depth + 1)?));
                        } else {
                            a.push(self.value(depth + 1)?);
                        }
                        self.ws();
                        match self.peek() {
                            Some(b',') => self.i += 1,
                            Some(c) if c == close => break,
                            _ => return Err(format!("bad {what} at byte {}", self.i)),
                        }
                    }
                }
                self.i += 1;
                Ok(if obj { J::Obj(m) } else { J::Arr(a) })
            }
            Some(b'"') => Ok(J::Str(self.string()?)),
            Some(b't') => self.lit("true", J::Bool(true)),
            Some(b'f') => self.lit("false", J::Bool(false)),
            Some(b'n') => self.lit("null", J::Null),
            Some(b'-' | b'0'..=b'9') => self.number(),
            _ => Err(format!("unexpected byte at {}", self.i)),
        }
    }
    fn number(&mut self) -> Result<J, String> {
        let start = self.i;
        self.i += usize::from(self.peek() == Some(b'-'));
        let digits = self.i;
        while let Some(b'0'..=b'9') = self.peek() {
            self.i += 1;
        }
        let d = &self.b[digits..self.i];
        ensure!(!d.is_empty() && (d.len() == 1 || d[0] != b'0'), format!("bad number at byte {start}"));
        ensure!(!matches!(self.peek(), Some(b'.' | b'e' | b'E')), format!("not an integer at byte {start}"));
        let t = std::str::from_utf8(&self.b[start..self.i]).map_err(|e| e.to_string())?;
        match t.parse::<i64>() {
            Ok(n) if (-MAX_INT..=MAX_INT).contains(&n) => Ok(J::Int(n)),
            _ => Err(format!("integer out of range at byte {start}")),
        }
    }
    fn hex4(&mut self) -> Result<u32, String> {
        let h = self.b.get(self.i..self.i + 4).ok_or("short \\u escape")?;
        let h = std::str::from_utf8(h).map_err(|e| e.to_string())?;
        self.i += 4;
        u32::from_str_radix(h, 16).map_err(|_| "bad \\u escape".to_string())
    }
    fn string(&mut self) -> Result<String, String> {
        self.eat(b'"')?;
        let mut out = String::new();
        loop {
            let start = self.i;
            while self.peek().is_some_and(|c| c != b'"' && c != b'\\' && c >= 0x20) {
                self.i += 1;
            }
            out.push_str(std::str::from_utf8(&self.b[start..self.i]).map_err(|e| e.to_string())?);
            match self.peek() {
                Some(b'"') => {
                    self.i += 1;
                    return Ok(out);
                }
                Some(b'\\') => {
                    self.i += 1;
                    let e = self.peek().ok_or("unterminated string")?;
                    self.i += 1;
                    match e {
                        b'/' => out.push('/'),
                        b'u' => {
                            let hi = self.hex4()?;
                            ensure!(!(0xDC00..0xE000).contains(&hi), "lone surrogate".into());
                            let cp = if (0xD800..0xDC00).contains(&hi) {
                                ensure!(self.b[self.i..].starts_with(b"\\u"), "lone surrogate".into());
                                self.i += 2;
                                let lo = self.hex4()?;
                                ensure!((0xDC00..0xE000).contains(&lo), "lone surrogate".into());
                                0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00)
                            } else {
                                hi
                            };
                            out.push(char::from_u32(cp).ok_or("bad code point")?);
                        }
                        _ => out.push(ESC_OUT[ESC_IN.iter().position(|x| *x == e).ok_or("bad escape")?]),
                    }
                }
                _ => return Err("bad string".into()),
            }
        }
    }
}
/// JCS text of a value: members sorted by UTF-16 code units, RFC 8785 string escapes.
pub fn jcs(v: &J) -> String {
    let mut s = String::new();
    write_jcs(v, &mut s);
    s
}
fn write_jcs(v: &J, o: &mut String) {
    match v {
        J::Null => o.push_str("null"),
        J::Bool(b) => o.push_str(if *b { "true" } else { "false" }),
        J::Int(n) => o.push_str(&n.to_string()),
        J::Str(s) => write_str(s, o),
        J::Arr(a) => {
            o.push('[');
            for (i, x) in a.iter().enumerate() {
                o.push_str(if i > 0 { "," } else { "" });
                write_jcs(x, o);
            }
            o.push(']');
        }
        J::Obj(m) => {
            let mut keys: Vec<&(String, J)> = m.iter().collect();
            keys.sort_by(|a, b| a.0.encode_utf16().cmp(b.0.encode_utf16()));
            o.push('{');
            for (i, (k, x)) in keys.into_iter().enumerate() {
                o.push_str(if i > 0 { "," } else { "" });
                write_str(k, o);
                o.push(':');
                write_jcs(x, o);
            }
            o.push('}');
        }
    }
}
fn write_str(s: &str, o: &mut String) {
    o.push('"');
    for c in s.chars() {
        match ESC_OUT.iter().position(|x| *x == c) {
            Some(i) => o.extend(['\\', char::from(ESC_IN[i])]),
            None if (c as u32) < 0x20 => o.push_str(&format!("\\u{:04x}", c as u32)),
            None => o.push(c),
        }
    }
    o.push('"');
}
/// True when `s` parses strictly and is already its own JCS text.
pub fn is_jcs(s: &str) -> bool {
    parse(s).map(|v| jcs(&v) == s).unwrap_or(false)
}
