//! Strict JSON / YAML 1.2.2 Core schema parsers, RFC 8785 canonical JSON, and canonical CRAFT.md (CSP §7.3).

use std::collections::HashSet;
use std::sync::OnceLock;

use fancy_regex::Regex as FancyRegex;
use regex::Regex;
use saphyr_parser::{Event, Parser, ScalarStyle};
use serde_json::{Map, Number, Value};

use super::uri::casefold;
use super::{MAX_FILE_BYTES, MAX_METADATA_BYTES};

#[derive(Debug, Clone, PartialEq)]
pub enum RawJsonValue {
    Null,
    Bool(bool),
    Int(i128),
    Float(f64),
    String(Result<String, String>), // Err = contains lone surrogate or invalid UTF-16 escape
    Array(Vec<RawJsonValue>),
    Object(Vec<(Result<String, String>, RawJsonValue)>),
}

/// Parse bounded strict RFC 8259 JSON, rejecting BOM, invalid UTF-8, duplicate keys anywhere,
/// non-finite constants, trailing data, and lone surrogates.
pub fn parse_strict_json_value(bytes: &[u8], limit: usize) -> Result<Value, String> {
    if bytes.len() > limit {
        return Err(format!("document exceeds limit of {limit} bytes"));
    }
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return Err("UTF-8 BOM is rejected".to_string());
    }
    let text = std::str::from_utf8(bytes).map_err(|err| format!("invalid UTF-8: {err}"))?;
    let raw = parse_raw_json_str(text)?;
    raw_to_serde_value(&raw)
}

pub fn parse_strict_json_object(bytes: &[u8], limit: usize) -> Result<Map<String, Value>, String> {
    match parse_strict_json_value(bytes, limit)? {
        Value::Object(map) => Ok(map),
        _ => Err("expected a JSON object root".to_string()),
    }
}

/// Parse a JSON string into `RawJsonValue` (preserving lone surrogates as `Err` inside strings
/// so `canonical_json` conformance cases can test rejecting them).
pub fn parse_raw_json_str(text: &str) -> Result<RawJsonValue, String> {
    let mut parser = JsonParser::new(text);
    let val = parser.parse_value(0)?;
    parser.skip_ws();
    if !parser.is_eof() {
        return Err("trailing characters after JSON document".to_string());
    }
    Ok(val)
}

fn raw_to_serde_value(raw: &RawJsonValue) -> Result<Value, String> {
    match raw {
        RawJsonValue::Null => Ok(Value::Null),
        RawJsonValue::Bool(b) => Ok(Value::Bool(*b)),
        RawJsonValue::Int(i) => {
            if let Ok(n) = i64::try_from(*i) {
                Ok(Value::Number(Number::from(n)))
            } else if let Ok(n) = u64::try_from(*i) {
                Ok(Value::Number(Number::from(n)))
            } else {
                let f = *i as f64;
                Number::from_f64(f)
                    .map(Value::Number)
                    .ok_or_else(|| "integer out of JSON number range".to_string())
            }
        }
        RawJsonValue::Float(f) => Number::from_f64(*f)
            .map(Value::Number)
            .ok_or_else(|| "non-finite JSON float".to_string()),
        RawJsonValue::String(res) => res.clone().map(Value::String),
        RawJsonValue::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(raw_to_serde_value(item)?);
            }
            Ok(Value::Array(out))
        }
        RawJsonValue::Object(entries) => {
            let mut map = Map::with_capacity(entries.len());
            for (k_res, v_raw) in entries {
                let k = k_res.clone()?;
                if map.contains_key(&k) {
                    return Err(format!("duplicate JSON key: {k:?}"));
                }
                map.insert(k, raw_to_serde_value(v_raw)?);
            }
            Ok(Value::Object(map))
        }
    }
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn new(s: &'a str) -> Self {
        Self {
            bytes: s.as_bytes(),
            pos: 0,
        }
    }

    fn is_eof(&self) -> bool {
        self.pos >= self.bytes.len()
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn parse_value(&mut self, depth: usize) -> Result<RawJsonValue, String> {
        if depth > 512 {
            return Err("JSON nesting depth exceeds limit".to_string());
        }
        self.skip_ws();
        let b = self
            .peek()
            .ok_or_else(|| "unexpected end of JSON input".to_string())?;
        match b {
            b'{' => self.parse_object(depth + 1),
            b'[' => self.parse_array(depth + 1),
            b'"' => Ok(RawJsonValue::String(self.parse_string()?)),
            b't' => {
                self.expect_bytes(b"true")?;
                Ok(RawJsonValue::Bool(true))
            }
            b'f' => {
                self.expect_bytes(b"false")?;
                Ok(RawJsonValue::Bool(false))
            }
            b'n' => {
                self.expect_bytes(b"null")?;
                Ok(RawJsonValue::Null)
            }
            b'-' | b'0'..=b'9' => self.parse_number(),
            other => Err(format!("unexpected byte 0x{other:02x} in JSON")),
        }
    }

    fn expect_bytes(&mut self, expected: &[u8]) -> Result<(), String> {
        if self.bytes.get(self.pos..self.pos + expected.len()) == Some(expected) {
            self.pos += expected.len();
            Ok(())
        } else {
            Err("unexpected JSON token".to_string())
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<RawJsonValue, String> {
        self.pos += 1; // '{'
        self.skip_ws();
        let mut entries = Vec::new();
        let mut seen = HashSet::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(RawJsonValue::Object(entries));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err("expected string key in JSON object".to_string());
            }
            let key = self.parse_string()?;
            if let Ok(ref k_str) = key
                && !seen.insert(k_str.clone())
            {
                return Err(format!("duplicate JSON key: {k_str:?}"));
            }
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err("expected ':' after JSON object key".to_string());
            }
            self.pos += 1;
            let val = self.parse_value(depth)?;
            entries.push((key, val));
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    break;
                }
                _ => return Err("expected ',' or '}' in JSON object".to_string()),
            }
        }
        Ok(RawJsonValue::Object(entries))
    }

    fn parse_array(&mut self, depth: usize) -> Result<RawJsonValue, String> {
        self.pos += 1; // '['
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(RawJsonValue::Array(items));
        }
        loop {
            items.push(self.parse_value(depth)?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    break;
                }
                _ => return Err("expected ',' or ']' in JSON array".to_string()),
            }
        }
        Ok(RawJsonValue::Array(items))
    }

    fn parse_string(&mut self) -> Result<Result<String, String>, String> {
        self.pos += 1; // '"'
        let mut out = String::new();
        let mut surrogate_err: Option<String> = None;
        loop {
            let b = self
                .peek()
                .ok_or_else(|| "unterminated JSON string".to_string())?;
            if b == b'"' {
                self.pos += 1;
                return Ok(match surrogate_err {
                    Some(msg) => Err(msg),
                    None => Ok(out),
                });
            }
            if b < 0x20 {
                return Err("unescaped control character in JSON string".to_string());
            }
            if b == b'\\' {
                self.pos += 1;
                let esc = self
                    .peek()
                    .ok_or_else(|| "unterminated JSON escape".to_string())?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\x08'),
                    b'f' => out.push('\x0c'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let code1 = self.read_hex4()?;
                        if (0xD800..=0xDBFF).contains(&code1) {
                            if self.bytes.get(self.pos..self.pos + 2) == Some(b"\\u") {
                                self.pos += 2;
                                let code2 = self.read_hex4()?;
                                if (0xDC00..=0xDFFF).contains(&code2) {
                                    let combined = 0x10000
                                        + (((code1 as u32 - 0xD800) << 10)
                                            | (code2 as u32 - 0xDC00));
                                    if let Some(ch) = char::from_u32(combined) {
                                        out.push(ch);
                                    } else {
                                        surrogate_err.get_or_insert_with(|| {
                                            "invalid surrogate pair in JSON string".to_string()
                                        });
                                    }
                                } else {
                                    surrogate_err.get_or_insert_with(|| {
                                        "unpaired high surrogate in JSON string".to_string()
                                    });
                                }
                            } else {
                                surrogate_err.get_or_insert_with(|| {
                                    "unpaired high surrogate in JSON string".to_string()
                                });
                            }
                        } else if (0xDC00..=0xDFFF).contains(&code1) {
                            surrogate_err.get_or_insert_with(|| {
                                "unpaired low surrogate in JSON string".to_string()
                            });
                        } else if let Some(ch) = char::from_u32(code1 as u32) {
                            out.push(ch);
                        }
                    }
                    _ => return Err("invalid escape sequence in JSON string".to_string()),
                }
            } else {
                // Multi-byte UTF-8 slice up to next '"' or '\\' or control char
                let start = self.pos;
                while let Some(c) = self.peek() {
                    if c == b'"' || c == b'\\' || c < 0x20 {
                        break;
                    }
                    self.pos += 1;
                }
                let slice = std::str::from_utf8(&self.bytes[start..self.pos])
                    .map_err(|err| format!("invalid UTF-8 inside JSON string: {err}"))?;
                out.push_str(slice);
            }
        }
    }

    fn read_hex4(&mut self) -> Result<u16, String> {
        let hex_bytes = self
            .bytes
            .get(self.pos..self.pos + 4)
            .ok_or_else(|| "truncated \\uXXXX escape".to_string())?;
        let s = std::str::from_utf8(hex_bytes).map_err(|_| "invalid \\uXXXX escape".to_string())?;
        let val = u16::from_str_radix(s, 16)
            .map_err(|_| format!("invalid hex digits in \\u{s}"))?;
        self.pos += 4;
        Ok(val)
    }

    fn parse_number(&mut self) -> Result<RawJsonValue, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err("leading zeros are not allowed in JSON numbers".to_string());
                }
            }
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err("invalid JSON number".to_string()),
        }
        let mut is_float = false;
        if self.peek() == Some(b'.') {
            is_float = true;
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err("decimal point must be followed by digits".to_string());
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            is_float = true;
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err("exponent must have digits".to_string());
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        let raw = std::str::from_utf8(&self.bytes[start..self.pos]).expect("ascii");
        if !is_float && let Ok(i) = raw.parse::<i128>() {
            // Preserve `-0` vs `0`: if `-0` treat as float(-0.0) so canonicalizer emits "0" cleanly.
            if raw != "-0" {
                return Ok(RawJsonValue::Int(i));
            }
        }
        let f: f64 = raw
            .parse()
            .map_err(|_| format!("invalid JSON float: {raw}"))?;
        if !f.is_finite() {
            return Err(format!("non-finite JSON number: {raw}"));
        }
        Ok(RawJsonValue::Float(f))
    }
}

/// Format an `f64` using ECMAScript 6 `Number::toString` / RFC 8785 Section 3.2.2.3.
pub fn format_es6_number(v: f64) -> Result<String, String> {
    if !v.is_finite() {
        return Err("non-finite number cannot be represented in canonical JSON".to_string());
    }
    if v == 0.0 {
        return Ok("0".to_string());
    }
    let negative = v < 0.0;
    let abs = v.abs();
    let mut buf = ryu::Buffer::new();
    let ryu_str = buf.format_finite(abs);

    // Parse ryu's output into mantissa digits `s` (without leading/trailing 0s) and exponent `n`
    // such that abs == 0.<s> * 10^n.
    let (mant_part, exp_part) = match ryu_str.split_once('e') {
        Some((m, e)) => (m, e.parse::<i32>().expect("valid ryu exponent")),
        None => (ryu_str, 0),
    };
    let mut digits = String::with_capacity(mant_part.len());
    let mut int_digits: i32 = 0;
    let mut seen_dot = false;
    for b in mant_part.bytes() {
        if b == b'.' {
            seen_dot = true;
        } else {
            digits.push(b as char);
            if !seen_dot {
                int_digits += 1;
            }
        }
    }
    // Strip leading zeros (e.g. "0.002" -> digits "0002", int_digits=1 => leading zeros=3 -> n = 1 - 3 + exp_part)
    let leading_zeros = digits.bytes().take_while(|b| *b == b'0').count() as i32;
    let trimmed = digits.trim_start_matches('0').trim_end_matches('0');
    let s = if trimmed.is_empty() { "0" } else { trimmed };
    let n = int_digits - leading_zeros + exp_part;
    let k = s.len() as i32;

    let mut out = String::with_capacity(32);
    if negative {
        out.push('-');
    }
    if k <= n && n <= 21 {
        out.push_str(s);
        for _ in 0..(n - k) {
            out.push('0');
        }
    } else if 0 < n && n <= 21 {
        let split = n as usize;
        out.push_str(&s[..split]);
        out.push('.');
        out.push_str(&s[split..]);
    } else if -6 < n && n <= 0 {
        out.push_str("0.");
        for _ in 0..(-n) {
            out.push('0');
        }
        out.push_str(s);
    } else if k == 1 {
        out.push_str(s);
        out.push('e');
        let exp = n - 1;
        if exp > 0 {
            out.push('+');
        } else {
            out.push('-');
        }
        out.push_str(&exp.abs().to_string());
    } else {
        out.push_str(&s[..1]);
        out.push('.');
        out.push_str(&s[1..]);
        out.push('e');
        let exp = n - 1;
        if exp > 0 {
            out.push('+');
        } else {
            out.push('-');
        }
        out.push_str(&exp.abs().to_string());
    }
    Ok(out)
}

fn format_rfc8785_string(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        let code = ch as u32;
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            _ if code < 0x20 => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{code:04x}");
            }
            _ => out.push(ch),
        }
    }
    out.push('"');
}

/// Compare two UTF-8 strings by UTF-16 code units lexicographically (RFC 8785 §3.2.3).
pub fn cmp_utf16(a: &str, b: &str) -> std::cmp::Ordering {
    a.encode_utf16().cmp(b.encode_utf16())
}

pub fn to_canonical_json_bytes(value: &Value) -> Result<Vec<u8>, String> {
    let mut out = String::new();
    write_canonical_serde(value, &mut out)?;
    Ok(out.into_bytes())
}

pub fn raw_to_canonical_json_bytes(raw: &RawJsonValue) -> Result<Vec<u8>, String> {
    let mut out = String::new();
    write_canonical_raw(raw, &mut out)?;
    Ok(out.into_bytes())
}

fn write_canonical_serde(value: &Value, out: &mut String) -> Result<(), String> {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(num) => {
            if let Some(i) = num.as_i64() {
                if (i as i128).abs() <= ((1_i128 << 53) - 1) {
                    out.push_str(&i.to_string());
                } else {
                    let f = i as f64;
                    out.push_str(&format_es6_number(f)?);
                }
            } else if let Some(u) = num.as_u64() {
                if (u as i128) <= ((1_i128 << 53) - 1) {
                    out.push_str(&u.to_string());
                } else {
                    let f = u as f64;
                    out.push_str(&format_es6_number(f)?);
                }
            } else {
                let f = num
                    .as_f64()
                    .ok_or_else(|| "non-finite JSON number".to_string())?;
                out.push_str(&format_es6_number(f)?);
            }
        }
        Value::String(s) => format_rfc8785_string(s, out),
        Value::Array(items) => {
            out.push('[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_canonical_serde(item, out)?;
            }
            out.push(']');
        }
        Value::Object(map) => {
            let mut entries: Vec<(&str, &Value)> =
                map.iter().map(|(k, v)| (k.as_str(), v)).collect();
            entries.sort_by(|(a, _), (b, _)| cmp_utf16(a, b));
            out.push('{');
            for (idx, (k, v)) in entries.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                format_rfc8785_string(k, out);
                out.push(':');
                write_canonical_serde(v, out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

fn write_canonical_raw(value: &RawJsonValue, out: &mut String) -> Result<(), String> {
    match value {
        RawJsonValue::Null => out.push_str("null"),
        RawJsonValue::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        RawJsonValue::Int(i) => {
            if i.abs() <= ((1_i128 << 53) - 1) {
                out.push_str(&i.to_string());
            } else {
                out.push_str(&format_es6_number(*i as f64)?);
            }
        }
        RawJsonValue::Float(f) => out.push_str(&format_es6_number(*f)?),
        RawJsonValue::String(res) => {
            let s = res.as_ref().map_err(|e| e.clone())?;
            format_rfc8785_string(s, out);
        }
        RawJsonValue::Array(items) => {
            out.push('[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_canonical_raw(item, out)?;
            }
            out.push(']');
        }
        RawJsonValue::Object(entries) => {
            let mut decoded: Vec<(String, &RawJsonValue)> = Vec::with_capacity(entries.len());
            let mut seen = HashSet::new();
            for (k_res, v) in entries {
                let k = k_res.as_ref().map_err(|e| e.clone())?.clone();
                if !seen.insert(k.clone()) {
                    return Err(format!("duplicate JSON key: {k:?}"));
                }
                decoded.push((k, v));
            }
            decoded.sort_by(|(a, _), (b, _)| cmp_utf16(a, b));
            out.push('{');
            for (idx, (k, v)) in decoded.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                format_rfc8785_string(k, out);
                out.push(':');
                write_canonical_raw(v, out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

/// Reject YAML 1.2.2 directives (`%YAML`, `%TAG`, etc.) before `---` / root content.
fn has_leading_yaml_directive(text: &str) -> bool {
    for line in text.lines() {
        let trimmed = line.trim_start_matches([' ', '\t']);
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed.starts_with('%') {
            return true;
        }
        return false;
    }
    false
}

/// Resolve a YAML 1.2.2 Core Schema scalar (plain vs quoted).
fn resolve_yaml_core_scalar(text: &str, style: ScalarStyle) -> Result<Value, String> {
    if style != ScalarStyle::Plain {
        return Ok(Value::String(text.to_string()));
    }
    if text.is_empty() || matches!(text, "null" | "Null" | "NULL" | "~") {
        return Ok(Value::Null);
    }
    match text {
        "true" | "True" | "TRUE" => return Ok(Value::Bool(true)),
        "false" | "False" | "FALSE" => return Ok(Value::Bool(false)),
        ".inf" | ".Inf" | ".INF" | "+.inf" | "+.Inf" | "+.INF" | "-.inf" | "-.Inf" | "-.INF"
        | ".nan" | ".NaN" | ".NAN" => {
            return Err(format!("non-finite YAML Core number rejected: {text}"));
        }
        _ => {}
    }

    static INT_DEC: OnceLock<Regex> = OnceLock::new();
    static INT_OCT: OnceLock<Regex> = OnceLock::new();
    static INT_HEX: OnceLock<Regex> = OnceLock::new();
    static FLOAT_RE: OnceLock<Regex> = OnceLock::new();

    let int_dec = INT_DEC.get_or_init(|| Regex::new(r"^[-+]?[0-9]+$").unwrap());
    let int_oct = INT_OCT.get_or_init(|| Regex::new(r"^0o[0-7]+$").unwrap());
    let int_hex = INT_HEX.get_or_init(|| Regex::new(r"^0x[0-9a-fA-F]+$").unwrap());
    let float_re = FLOAT_RE.get_or_init(|| {
        Regex::new(r"^[-+]?(\.[0-9]+|[0-9]+(\.[0-9]*)?)([eE][-+]?[0-9]+)?$").unwrap()
    });

    if int_dec.is_match(text) {
        if let Ok(n) = text.parse::<i64>() {
            return Ok(Value::Number(Number::from(n)));
        }
        if let Ok(u) = text.parse::<u64>() {
            return Ok(Value::Number(Number::from(u)));
        }
        if let Ok(f) = text.parse::<f64>()
            && f.is_finite()
            && let Some(num) = Number::from_f64(f)
        {
            return Ok(Value::Number(num));
        }
        return Err(format!("YAML integer out of JSON range: {text}"));
    }
    if int_oct.is_match(text) {
        let digits = &text[2..];
        let val = i64::from_str_radix(digits, 8)
            .map_err(|_| format!("YAML octal integer out of range: {text}"))?;
        return Ok(Value::Number(Number::from(val)));
    }
    if int_hex.is_match(text) {
        let digits = &text[2..];
        let val = i64::from_str_radix(digits, 16)
            .map_err(|_| format!("YAML hex integer out of range: {text}"))?;
        return Ok(Value::Number(Number::from(val)));
    }
    if float_re.is_match(text) {
        let f: f64 = text
            .parse()
            .map_err(|_| format!("invalid YAML Core float: {text}"))?;
        let num = Number::from_f64(f)
            .ok_or_else(|| format!("non-finite YAML float rejected: {text}"))?;
        return Ok(Value::Number(num));
    }

    // Everything else (including yes, no, on, off, y, n, 2026-09-21, 0.19.0) is a string under YAML 1.2.2 Core!
    Ok(Value::String(text.to_string()))
}

/// Parse bounded YAML 1.2.2 Core Schema frontmatter object.
pub fn parse_strict_yaml_object(bytes: &[u8], limit: usize) -> Result<Map<String, Value>, String> {
    if bytes.len() > limit {
        return Err(format!("YAML document exceeds limit of {limit} bytes"));
    }
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return Err("UTF-8 BOM is rejected".to_string());
    }
    let text = std::str::from_utf8(bytes).map_err(|err| format!("invalid UTF-8: {err}"))?;
    if has_leading_yaml_directive(text) {
        return Err("YAML directives (%YAML / %TAG) are rejected".to_string());
    }

    let mut parser = Parser::new_from_str(text);
    let mut events = Vec::new();
    while let Some(res) = parser.next_event() {
        let (ev, _) = res.map_err(|err| format!("YAML syntax error: {err}"))?;
        match &ev {
            Event::Alias(_) => return Err("YAML aliases are rejected".to_string()),
            Event::Scalar(_, _, anchor_id, tag)
            | Event::SequenceStart(anchor_id, tag)
            | Event::MappingStart(anchor_id, tag) => {
                if *anchor_id != 0 {
                    return Err("YAML anchors are rejected".to_string());
                }
                if tag.is_some() {
                    return Err("YAML explicit/custom tags are rejected".to_string());
                }
            }
            _ => {}
        }
        let is_end = matches!(ev, Event::StreamEnd);
        events.push(ev);
        if is_end {
            break;
        }
    }

    let mut idx = 0;
    expect_event(&events, &mut idx, |e| matches!(e, Event::StreamStart))?;
    if matches!(events.get(idx), Some(Event::StreamEnd)) {
        return Err("empty YAML frontmatter is not a mapping object".to_string());
    }
    expect_event(&events, &mut idx, |e| matches!(e, Event::DocumentStart(_)))?;
    let val = parse_yaml_node(&events, &mut idx, 0)?;
    expect_event(&events, &mut idx, |e| matches!(e, Event::DocumentEnd))?;
    if !matches!(events.get(idx), Some(Event::StreamEnd)) {
        return Err("multiple YAML documents are rejected".to_string());
    }
    match val {
        Value::Object(map) => Ok(map),
        _ => Err("YAML frontmatter root must be a mapping object".to_string()),
    }
}

fn expect_event<'a>(
    events: &[Event<'a>],
    idx: &mut usize,
    pred: impl FnOnce(&Event<'a>) -> bool,
) -> Result<(), String> {
    match events.get(*idx) {
        Some(ev) if pred(ev) => {
            *idx += 1;
            Ok(())
        }
        _ => Err("unexpected YAML event structure".to_string()),
    }
}

fn parse_yaml_node(events: &[Event<'_>], idx: &mut usize, depth: usize) -> Result<Value, String> {
    if depth > 256 {
        return Err("YAML nesting depth exceeds limit".to_string());
    }
    let ev = events
        .get(*idx)
        .ok_or_else(|| "unexpected end of YAML event stream".to_string())?;
    match ev {
        Event::Scalar(cow, style, _, _) => {
            let s = cow.as_ref();
            let st = *style;
            *idx += 1;
            resolve_yaml_core_scalar(s, st)
        }
        Event::SequenceStart(_, _) => {
            *idx += 1;
            let mut items = Vec::new();
            loop {
                if matches!(events.get(*idx), Some(Event::SequenceEnd)) {
                    *idx += 1;
                    break;
                }
                items.push(parse_yaml_node(events, idx, depth + 1)?);
            }
            Ok(Value::Array(items))
        }
        Event::MappingStart(_, _) => {
            *idx += 1;
            let mut map = Map::new();
            loop {
                if matches!(events.get(*idx), Some(Event::MappingEnd)) {
                    *idx += 1;
                    break;
                }
                let key_ev = events.get(*idx).cloned();
                let key_val = parse_yaml_node(events, idx, depth + 1)?;
                let key_str = match key_val {
                    Value::String(s) => s,
                    _ => return Err("YAML mapping keys must resolve to strings".to_string()),
                };
                if key_str == "<<"
                    && matches!(key_ev, Some(Event::Scalar(_, ScalarStyle::Plain, _, _)))
                {
                    return Err("YAML merge keys (<<) are rejected".to_string());
                }
                if map.contains_key(&key_str) {
                    return Err(format!("duplicate YAML mapping key: {key_str:?}"));
                }
                let val = parse_yaml_node(events, idx, depth + 1)?;
                map.insert(key_str, val);
            }
            Ok(Value::Object(map))
        }
        _ => Err("unexpected YAML token while parsing node".to_string()),
    }
}

/// Split a `CRAFT.md` document into `(frontmatter_bytes, markdown_body, metadata_end_offset)`
/// matching `craft_document.py::split_craft_document`.
pub fn split_craft_document(raw: &[u8]) -> Result<(&[u8], &str, usize), String> {
    if raw.len() > MAX_FILE_BYTES {
        return Err(format!("CRAFT.md exceeds {MAX_FILE_BYTES} bytes"));
    }
    if raw.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return Err("CRAFT.md must not contain a UTF-8 BOM".to_string());
    }
    let text = std::str::from_utf8(raw).map_err(|err| format!("invalid UTF-8 in CRAFT.md: {err}"))?;
    let opening_len = if text.starts_with("---\r\n") {
        5
    } else if text.starts_with("---\n") {
        4
    } else {
        return Err("CRAFT.md must open with YAML frontmatter '---'".to_string());
    };

    static CLOSING_RE: OnceLock<Regex> = OnceLock::new();
    let closing_re = CLOSING_RE.get_or_init(|| Regex::new(r"(?m)^---\r?\n").unwrap());
    let rest = &text[opening_len..];
    let m = closing_re
        .find(rest)
        .ok_or_else(|| "CRAFT.md missing closing '---' line with newline".to_string())?;
    let header_bytes = &raw[opening_len..opening_len + m.start()];
    if header_bytes.len() > MAX_METADATA_BYTES {
        return Err(format!(
            "CRAFT.md frontmatter exceeds {MAX_METADATA_BYTES} bytes"
        ));
    }
    let body = &rest[m.end()..];
    let meta_end = opening_len + m.end();
    Ok((header_bytes, body, meta_end))
}

/// Encode a canonical `CRAFT.md` document (CSP §7.3, matching `craft_document.py::encode_craft_document`).
pub fn encode_canonical_craft_document(
    metadata: &Map<String, Value>,
    body: &str,
) -> Result<Vec<u8>, String> {
    if body.len() > MAX_FILE_BYTES {
        return Err("CRAFT.md body exceeds size limit".to_string());
    }
    let mut lines = Vec::new();
    lines.push("---".to_string());
    write_yaml_mapping(metadata, 0, &mut lines)?;
    lines.push("---".to_string());
    let frontmatter = lines.join("\n") + "\n";
    let header_len = frontmatter
        .len()
        .saturating_sub("---\n".len() + "---\n".len());
    if header_len > MAX_METADATA_BYTES {
        return Err("canonical CRAFT.md frontmatter exceeds 65536 bytes".to_string());
    }
    let mut result = Vec::with_capacity(frontmatter.len() + body.len());
    result.extend_from_slice(frontmatter.as_bytes());
    result.extend_from_slice(body.as_bytes());
    if result.len() > MAX_FILE_BYTES {
        return Err("canonical CRAFT.md exceeds 16 MiB".to_string());
    }
    Ok(result)
}

fn format_yaml_string_literal(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        let code = ch as u32;
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            _ if code < 0x20
                || (0x7F..=0x9F).contains(&code)
                || matches!(code, 0x2028 | 0x2029 | 0xFEFF | 0xFFFE | 0xFFFF) =>
            {
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{code:04x}");
            }
            _ => out.push(ch),
        }
    }
    out.push('"');
    out
}

fn is_plain_yaml_key(key: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r"^[a-z][a-z0-9_.-]*$").unwrap());
    if !re.is_match(key) {
        return false;
    }
    !matches!(
        key,
        "false" | "true" | "null" | "y" | "n" | "yes" | "no" | "on" | "off"
    )
}

fn format_yaml_scalar(value: &Value) -> Result<String, String> {
    match value {
        Value::Null => Ok("null".to_string()),
        Value::Bool(b) => Ok(if *b { "true" } else { "false" }.to_string()),
        Value::String(s) => Ok(format_yaml_string_literal(s)),
        Value::Array(arr) if arr.is_empty() => Ok("[]".to_string()),
        Value::Object(map) if map.is_empty() => Ok("{}".to_string()),
        Value::Number(num) => {
            if let Some(i) = num.as_i64() {
                let i128_val = i as i128;
                if i128_val.abs() <= ((1_i128 << 53) - 1) {
                    return Ok(i.to_string());
                }
                let f = i as f64;
                if (f as i128) != i128_val {
                    return Err(
                        "integer outside ±(2^53 - 1) is not exactly representable as binary64"
                            .to_string(),
                    );
                }
                let mut token = format_es6_number(f)?;
                if !token.contains('.') {
                    if let Some(idx) = token.find('e') {
                        token.insert_str(idx, ".0");
                    } else {
                        token.push_str(".0");
                    }
                }
                Ok(token)
            } else if let Some(u) = num.as_u64() {
                let i128_val = u as i128;
                if i128_val <= ((1_i128 << 53) - 1) {
                    return Ok(u.to_string());
                }
                let f = u as f64;
                if (f as u64) != u {
                    return Err(
                        "integer outside ±(2^53 - 1) is not exactly representable as binary64"
                            .to_string(),
                    );
                }
                let mut token = format_es6_number(f)?;
                if !token.contains('.') {
                    if let Some(idx) = token.find('e') {
                        token.insert_str(idx, ".0");
                    } else {
                        token.push_str(".0");
                    }
                }
                Ok(token)
            } else {
                let f = num
                    .as_f64()
                    .ok_or_else(|| "non-finite number".to_string())?;
                let mut token = format_es6_number(f)?;
                if !token.contains('.') {
                    if let Some(idx) = token.find('e') {
                        token.insert_str(idx, ".0");
                    } else if f.abs() > ((1_i64 << 53) - 1) as f64 {
                        token.push_str(".0");
                    }
                }
                Ok(token)
            }
        }
        _ => Err("expected scalar or empty container".to_string()),
    }
}

fn write_yaml_mapping(
    map: &Map<String, Value>,
    level: usize,
    lines: &mut Vec<String>,
) -> Result<(), String> {
    let indent = "  ".repeat(level);
    let mut keys: Vec<&str> = map.keys().map(|k| k.as_str()).collect();
    keys.sort_by(|a, b| cmp_utf16(a, b));
    for key in keys {
        let encoded_key = if is_plain_yaml_key(key) {
            key.to_string()
        } else {
            format_yaml_string_literal(key)
        };
        let value = &map[key];
        let is_nonempty_container = match value {
            Value::Array(a) => !a.is_empty(),
            Value::Object(m) => !m.is_empty(),
            _ => false,
        };
        if encoded_key.len() > 1024 {
            lines.push(format!("{indent}? {encoded_key}"));
            if is_nonempty_container {
                lines.push(format!("{indent}:"));
                write_yaml_children(value, level + 1, lines)?;
            } else {
                lines.push(format!("{indent}: {}", format_yaml_scalar(value)?));
            }
        } else if is_nonempty_container {
            lines.push(format!("{indent}{encoded_key}:"));
            write_yaml_children(value, level + 1, lines)?;
        } else {
            lines.push(format!(
                "{indent}{encoded_key}: {}",
                format_yaml_scalar(value)?
            ));
        }
    }
    Ok(())
}

fn write_yaml_children(
    value: &Value,
    level: usize,
    lines: &mut Vec<String>,
) -> Result<(), String> {
    match value {
        Value::Object(map) => write_yaml_mapping(map, level, lines),
        Value::Array(arr) => write_yaml_sequence(arr, level, lines),
        _ => Err("expected nonempty mapping or sequence".to_string()),
    }
}

fn write_yaml_sequence(arr: &[Value], level: usize, lines: &mut Vec<String>) -> Result<(), String> {
    let indent = "  ".repeat(level);
    for item in arr {
        let is_nonempty_container = match item {
            Value::Array(a) => !a.is_empty(),
            Value::Object(m) => !m.is_empty(),
            _ => false,
        };
        if is_nonempty_container {
            lines.push(format!("{indent}-"));
            write_yaml_children(item, level + 1, lines)?;
        } else {
            lines.push(format!("{indent}- {}", format_yaml_scalar(item)?));
        }
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub struct RevisionInput {
    pub path: String,
    pub content: Vec<u8>,
    pub executable: bool,
}

#[derive(Debug, Clone)]
pub struct VerifiedMetadataSummary {
    pub id: String,
    pub name: String,
    pub description: String,
    pub kinds: Vec<String>,
    pub authors: Vec<String>,
    pub tags: Option<Vec<String>>,
    pub applicability_contexts: Option<Vec<String>>,
    pub exclusion_contexts: Option<Vec<String>>,
    pub document: Map<String, Value>,
}

/// Ensure all strings across metadata are free of lone surrogates and invalid NFC paths where applicable.
pub fn casefold_set<'a>(items: impl IntoIterator<Item = &'a str>) -> HashSet<String> {
    items.into_iter().map(casefold).collect()
}

pub fn check_preference_tokens(body: &str, declared_keys: &[String]) -> Result<(), String> {
    static TOKEN_RE: OnceLock<FancyRegex> = OnceLock::new();
    let re = TOKEN_RE
        .get_or_init(|| FancyRegex::new(r"\{\{\s*csp_pref\.([^{}]*?)\s*\}\}").unwrap());
    let declared: HashSet<&str> = declared_keys.iter().map(|s| s.as_str()).collect();
    for cap in re.captures_iter(body) {
        let cap = cap.map_err(|err| format!("regex error scanning preference tokens: {err}"))?;
        if let Some(m) = cap.get(1)
            && !declared.contains(m.as_str())
        {
            return Err(format!("undeclared preference token: {}", m.as_str()));
        }
    }
    Ok(())
}

pub fn check_preference_acquire_plain_text(acquire: &str) -> Result<(), String> {
    static BAD_RE: OnceLock<FancyRegex> = OnceLock::new();
    let re = BAD_RE.get_or_init(|| {
        FancyRegex::new(r"[`*_\[\]<>]|://|(?m:^\s*(?:#|>|[-+]\s|\d+\.\s))").unwrap()
    });
    if matches!(re.is_match(acquire), Ok(true)) {
        return Err("preference acquire must be plain text without Markdown, links, or code".to_string());
    }
    Ok(())
}
