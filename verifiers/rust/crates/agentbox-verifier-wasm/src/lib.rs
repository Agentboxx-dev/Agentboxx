use agentbox_verifier_core::{decode_hex_32, verify_bundle};
use serde::Serialize;
use wasm_bindgen::prelude::*;

#[derive(Serialize)]
struct WasmReport {
    exit_code: i32,
    status: String,
    record_count: i64,
    last_hash: String,
    problems: Vec<String>,
    summary: String,
}

#[wasm_bindgen]
pub fn verify_log_json(
    log_text: &str,
    receipt_json: Option<String>,
    pubkey_hex: Option<String>,
    manifest_json: Option<String>,
    hmac_key_hex: Option<String>,
) -> String {
    let err_report = |msg: String| -> String {
        serde_json::to_string(&WasmReport {
            exit_code: 3,
            status: "bad_input".into(),
            record_count: 0,
            last_hash: String::new(),
            problems: vec![msg.clone()],
            summary: format!("error: {msg}"),
        })
        .unwrap_or_else(|_| "{\"exit_code\":3,\"status\":\"bad_input\"}".into())
    };

    if receipt_json.is_some() != pubkey_hex.is_some() {
        return err_report("receipt_json and pubkey_hex must be provided together".into());
    }
    let pub_key = match pubkey_hex.as_deref() {
        Some(h) => match decode_hex_32(h) {
            Ok(k) => Some(k),
            Err(e) => return err_report(format!("public key: {e}")),
        },
        None => None,
    };
    let hmac_key = match hmac_key_hex.as_deref() {
        Some(h) => match hex::decode(h.trim()) {
            Ok(k) => Some(k),
            Err(e) => return err_report(format!("hmac key: {e}")),
        },
        None => None,
    };

    match verify_bundle(
        log_text,
        receipt_json.as_deref().zip(pub_key.as_ref()),
        manifest_json.as_deref(),
        hmac_key.as_deref(),
    ) {
        Ok(r) => serde_json::to_string(&WasmReport {
            exit_code: r.exit_code,
            status: r.status.into(),
            record_count: r.state.count,
            last_hash: r.state.last_hash,
            problems: r.problems,
            summary: r.summary,
        })
        .unwrap_or_else(|e| err_report(e.to_string())),
        Err(e) => err_report(e),
    }
}
