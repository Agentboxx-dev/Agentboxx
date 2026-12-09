//! Pure-Rust verifier core implementing `docs/log-format.md` (v0.1).

pub mod canon;
pub mod ed25519_check;

use canon::{canon_object_bytes, parse_json, JsonVal};
use ed25519_check::{verify_ed25519_strict, Ed25519Failure};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

pub const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LogState {
    pub count: i64,
    pub last_hash: String,
    pub last_type: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerificationReport {
    pub exit_code: i32,
    pub status: &'static str,
    pub state: LogState,
    pub problems: Vec<String>,
    pub summary: String,
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

pub fn hmac_sha256_verify(key: &[u8], msg: &[u8], sig_hex: &str) -> bool {
    if sig_hex.len() != 64
        || !sig_hex
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return false;
    }
    let Ok(sig_bytes) = hex::decode(sig_hex) else {
        return false;
    };
    let Ok(mut mac) = HmacSha256::new_from_slice(key) else {
        return false;
    };
    mac.update(msg);
    mac.verify_slice(&sig_bytes).is_ok()
}

pub fn decode_hex_32(s: &str) -> Result<[u8; 32], String> {
    let bytes = hex::decode(s.trim()).map_err(|e| format!("invalid hex: {e}"))?;
    bytes
        .try_into()
        .map_err(|_| "expected 32 bytes (64 hex chars)".to_string())
}

pub fn verify_log(data: &str, hmac_key: Option<&[u8]>) -> (Vec<String>, LogState) {
    let text = data.strip_suffix('\n').unwrap_or(data);
    if text.is_empty() {
        return (Vec::new(), LogState::default());
    }
    let mut problems = Vec::new();
    let mut prev = GENESIS.to_string();
    let mut expected: i64 = 1;
    let mut st = LogState::default();

    for (idx, raw_line) in text.split('\n').enumerate() {
        let n = idx + 1;
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let Ok(JsonVal::Object(rec)) = parse_json(line) else {
            problems.push(format!("line {n}: unreadable record"));
            continue;
        };
        let Some(ev) = rec.get("event").and_then(JsonVal::as_object) else {
            problems.push(format!("line {n}: unreadable record"));
            continue;
        };
        let Some(seq) = ev.get("seq").and_then(JsonVal::as_i64) else {
            problems.push(format!("line {n}: unreadable record"));
            continue;
        };
        let (Some(prev_hash), Some(hash)) = (
            rec.get("prev_hash").and_then(JsonVal::as_str),
            rec.get("hash").and_then(JsonVal::as_str),
        ) else {
            problems.push(format!("line {n}: unreadable record"));
            continue;
        };
        let etype = ev.get("event_type").and_then(JsonVal::as_str).unwrap_or("");
        if seq != expected {
            problems.push(format!(
                "line {n}: sequence gap (expected {expected}, got {seq})"
            ));
        }
        expected = seq + 1;
        if prev_hash != prev {
            problems.push(format!("line {n}: chain broken"));
        }
        let body = canon_object_bytes(ev);
        let combined = format!("{prev_hash}{}", sha256_hex(&body));
        if sha256_hex(combined.as_bytes()) != hash {
            problems.push(format!("line {n}: content was modified"));
        }
        if let Some(key) = hmac_key {
            let sig = rec.get("sig").and_then(JsonVal::as_str).unwrap_or("");
            if !hmac_sha256_verify(key, hash.as_bytes(), sig) {
                problems.push(format!("line {n}: bad signature"));
            }
        }
        prev = hash.to_string();
        st = LogState {
            count: seq,
            last_hash: hash.to_string(),
            last_type: etype.to_string(),
        };
    }
    (problems, st)
}

fn json_int(map: &BTreeMap<String, JsonVal>, keys: &[&str]) -> Option<i64> {
    keys.iter()
        .find_map(|k| map.get(*k).and_then(JsonVal::as_i64))
}

pub fn verify_receipt(
    receipt_json: &str,
    pub_bytes: &[u8; 32],
    st: &LogState,
) -> Result<Vec<String>, String> {
    let JsonVal::Object(r) = parse_json(receipt_json).map_err(|e| format!("receipt: {e}"))? else {
        return Err("receipt is not a JSON object".into());
    };
    let Some(payload) = r.get("payload").and_then(JsonVal::as_object) else {
        return Err("receipt has no payload object".into());
    };
    let sig_hex = r
        .get("sig")
        .or_else(|| r.get("signature"))
        .and_then(JsonVal::as_str)
        .unwrap_or("");
    let Ok(sig_vec) = hex::decode(sig_hex) else {
        return Ok(vec!["receipt signature is malformed".into()]);
    };
    let Ok(sig_arr): Result<[u8; 64], _> = sig_vec.try_into() else {
        return Ok(vec!["receipt signature is malformed".into()]);
    };

    let msg = canon_object_bytes(payload);
    match verify_ed25519_strict(pub_bytes, &sig_arr, &msg) {
        Ok(()) => {}
        Err(Ed25519Failure::LowOrderPublicKey) => {
            return Ok(vec![
                "public key is a low-order point and is rejected".into()
            ]);
        }
        Err(Ed25519Failure::MalformedPublicKey) => {
            return Err("invalid Ed25519 public key bytes".into());
        }
        Err(Ed25519Failure::InvalidSignature) => {
            return Ok(vec![
                "receipt signature is invalid (forged or wrong key)".into()
            ]);
        }
    }

    let mut problems = Vec::new();
    if let Some(pk) = payload.get("public_key").and_then(JsonVal::as_str) {
        if !pk.is_empty() && !pk.eq_ignore_ascii_case(&hex::encode(pub_bytes)) {
            problems.push("public key does not match receipt's designated public key".into());
        }
    }
    match json_int(payload, &["record_count", "records"]) {
        Some(c) if c == st.count => {}
        other => problems.push(format!(
            "receipt record_count {:?} does not match log ({} records)",
            other, st.count
        )),
    }
    let fh = payload
        .get("final_hash")
        .and_then(JsonVal::as_str)
        .unwrap_or("");
    if fh != st.last_hash {
        problems.push(
            "receipt final_hash does not match the log's last hash: truncated or modified".into(),
        );
    }
    Ok(problems)
}

pub fn verify_manifest(manifest_json: &str, key: &[u8], st: &LogState) -> Vec<String> {
    let Ok(JsonVal::Object(m)) = parse_json(manifest_json) else {
        return vec!["manifest is unreadable".into()];
    };
    let Some(payload) = m.get("payload").and_then(JsonVal::as_object) else {
        return vec!["manifest is unreadable".into()];
    };
    let sig = m.get("sig").and_then(JsonVal::as_str).unwrap_or("");
    let body = canon_object_bytes(payload);
    if !hmac_sha256_verify(key, &body, sig) {
        return vec!["manifest signature is invalid".into()];
    }
    let cnt = payload.get("records").and_then(JsonVal::as_i64);
    let fh = payload
        .get("final_hash")
        .and_then(JsonVal::as_str)
        .unwrap_or("");
    if cnt != Some(st.count) || fh != st.last_hash {
        return vec!["log does not match its signed manifest: truncated or modified".into()];
    }
    Vec::new()
}

pub fn verify_bundle(
    log_data: &str,
    receipt: Option<(&str, &[u8; 32])>,
    manifest: Option<&str>,
    hmac_key: Option<&[u8]>,
) -> Result<VerificationReport, String> {
    let (mut problems, state) = verify_log(log_data, hmac_key);
    let mut closed = state.last_type == "session.end";

    if let Some((r_json, pub_key)) = receipt {
        let rp = verify_receipt(r_json, pub_key, &state)?;
        if rp.is_empty() {
            closed = true;
        }
        problems.extend(rp);
    }
    if let (Some(m_json), Some(key)) = (manifest, hmac_key) {
        let mp = verify_manifest(m_json, key, &state);
        if mp.is_empty() {
            closed = true;
        }
        problems.extend(mp);
    }

    if !problems.is_empty() {
        return Ok(VerificationReport {
            exit_code: 1,
            status: "tampered",
            state,
            problems,
            summary: "TAMPERED OR CORRUPT".into(),
        });
    }
    if !closed {
        return Ok(VerificationReport {
            exit_code: 2,
            status: "incomplete",
            state,
            problems: vec![
                "no session.end record and no verified receipt or manifest: the session crashed, is still running, or the end of the log was removed".into(),
            ],
            summary: "INCOMPLETE".into(),
        });
    }

    let mut summary = format!("OK: hash chain valid ({} records)", state.count);
    if receipt.is_some() {
        summary.push_str(", receipt signature valid");
    }
    if hmac_key.is_some() {
        summary.push_str(", HMAC signatures valid");
    }
    Ok(VerificationReport {
        exit_code: 0,
        status: "ok",
        state,
        problems,
        summary,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canon_preserves_python_number_and_unicode_rules() {
        let v = parse_json(
            r#"{"z":1,"a":"héllo \u2028 <&> \"q\"","u":{"cost":1e-05,"big":1.5e20,"exp":1.5e+20}}"#,
        )
        .unwrap();
        let got = String::from_utf8(canon::canon_bytes(&v)).unwrap();
        assert_eq!(
            got,
            "{\"a\":\"héllo \u{2028} <&> \\\"q\\\"\",\"u\":{\"big\":1.5e20,\"cost\":1e-05,\"exp\":1.5e+20},\"z\":1}"
        );
    }

    #[test]
    fn low_order_keys_rejected() {
        let mut zero = [0u8; 32];
        assert!(ed25519_check::is_small_order(&zero));
        zero[31] = 0x80;
        assert!(ed25519_check::is_small_order(&zero));
        let mut p_plus_1 = [0xffu8; 32];
        p_plus_1[0] = 0xee;
        p_plus_1[31] = 0x7f;
        assert!(ed25519_check::is_small_order(&p_plus_1));
    }
}
