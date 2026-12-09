//! Canonical JSON matching Python's `json.dumps(x, sort_keys=True, separators=(",", ":"), ensure_ascii=False)`.

use serde_json::value::RawValue;
use std::collections::BTreeMap;
use std::fmt::Write;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JsonVal {
    Null,
    Bool(bool),
    Number(String),
    String(String),
    Array(Vec<JsonVal>),
    Object(BTreeMap<String, JsonVal>),
}

impl JsonVal {
    pub fn as_object(&self) -> Option<&BTreeMap<String, JsonVal>> {
        match self {
            JsonVal::Object(map) => Some(map),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            JsonVal::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match self {
            JsonVal::Number(n) => n.parse::<i64>().ok(),
            _ => None,
        }
    }
}

pub fn parse_json(input: &str) -> Result<JsonVal, String> {
    let raw: Box<RawValue> = serde_json::from_str(input).map_err(|e| e.to_string())?;
    parse_raw(raw.get())
}

fn parse_raw(raw: &str) -> Result<JsonVal, String> {
    let tok = raw.trim();
    match tok {
        "null" => Ok(JsonVal::Null),
        "true" => Ok(JsonVal::Bool(true)),
        "false" => Ok(JsonVal::Bool(false)),
        s if s.starts_with('"') => {
            let decoded: String = serde_json::from_str(s).map_err(|e| e.to_string())?;
            Ok(JsonVal::String(decoded))
        }
        s if s.starts_with('[') => {
            let items: Vec<Box<RawValue>> = serde_json::from_str(s).map_err(|e| e.to_string())?;
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(parse_raw(item.get())?);
            }
            Ok(JsonVal::Array(out))
        }
        s if s.starts_with('{') => {
            let map: BTreeMap<String, Box<RawValue>> =
                serde_json::from_str(s).map_err(|e| e.to_string())?;
            let mut out = BTreeMap::new();
            for (k, v) in map {
                out.insert(k, parse_raw(v.get())?);
            }
            Ok(JsonVal::Object(out))
        }
        s => Ok(JsonVal::Number(s.to_string())),
    }
}

pub fn canon_bytes(value: &JsonVal) -> Vec<u8> {
    let mut out = String::new();
    write_canon(&mut out, value);
    out.into_bytes()
}

pub fn canon_object_bytes(map: &BTreeMap<String, JsonVal>) -> Vec<u8> {
    let mut out = String::new();
    write_object(&mut out, map);
    out.into_bytes()
}

fn write_canon(out: &mut String, value: &JsonVal) {
    match value {
        JsonVal::Null => out.push_str("null"),
        JsonVal::Bool(true) => out.push_str("true"),
        JsonVal::Bool(false) => out.push_str("false"),
        JsonVal::Number(n) => out.push_str(n),
        JsonVal::String(s) => write_json_string(out, s),
        JsonVal::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canon(out, item);
            }
            out.push(']');
        }
        JsonVal::Object(map) => write_object(out, map),
    }
}

fn write_object(out: &mut String, map: &BTreeMap<String, JsonVal>) {
    out.push('{');
    for (i, (k, v)) in map.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        write_json_string(out, k);
        out.push(':');
        write_canon(out, v);
    }
    out.push('}');
}

fn write_json_string(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000C}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}
