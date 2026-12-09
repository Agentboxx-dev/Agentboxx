use agentbox_verifier_core::{decode_hex_32, verify_bundle};
use std::env;
use std::fs;
use std::path::Path;
use std::process::ExitCode;

fn usage() {
    eprintln!("usage: agentbox-verify <log.ndjson> [--receipt receipt.json --pubkey KEY|FILE] [--key-file PATH]");
}

fn fail3(msg: &str) -> i32 {
    eprintln!("error: {msg}");
    3
}

fn load_pubkey(arg: &str) -> Result<[u8; 32], String> {
    if arg.len() == 64 {
        if let Ok(b) = decode_hex_32(arg) {
            return Ok(b);
        }
    }
    let raw = fs::read(arg).map_err(|e| format!("public key: {e}"))?;
    if let Ok(text) = std::str::from_utf8(&raw) {
        let trimmed = text.trim();
        if trimmed.len() == 64 {
            if let Ok(b) = decode_hex_32(trimmed) {
                return Ok(b);
            }
        }
    }
    if raw.len() == 32 {
        return raw.try_into().map_err(|_| "invalid key length".into());
    }
    Err("public key must be 32 bytes (64 hex characters, or a file containing either)".into())
}

fn load_hmac_key(path: &str) -> Result<Vec<u8>, String> {
    let raw = fs::read_to_string(path).map_err(|e| format!("key file: {e}"))?;
    hex::decode(raw.trim()).map_err(|e| format!("key file: {e}"))
}

fn run(args: &[String]) -> i32 {
    let (mut log_path, mut receipt_path, mut pub_arg, mut key_file) = (None, None, None, None);
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        let (name, eq_val) = match a.split_once('=') {
            Some((k, v)) => (k, Some(v.to_string())),
            None => (a.as_str(), None),
        };
        match name {
            "--receipt" | "--pubkey" | "--key-file" => {
                let val = match eq_val {
                    Some(v) => v,
                    None => {
                        i += 1;
                        if i >= args.len() {
                            usage();
                            return fail3(&format!("{name} needs a value"));
                        }
                        args[i].clone()
                    }
                };
                match name {
                    "--receipt" => receipt_path = Some(val),
                    "--pubkey" => pub_arg = Some(val),
                    _ => key_file = Some(val),
                }
            }
            "-h" | "--help" => {
                usage();
                return 0;
            }
            _ => {
                if a.starts_with("--") || log_path.is_some() {
                    usage();
                    return fail3(&format!("unexpected argument {a:?}"));
                }
                log_path = Some(a.clone());
            }
        }
        i += 1;
    }

    let Some(log_path) = log_path else {
        usage();
        return 3;
    };
    if receipt_path.is_some() != pub_arg.is_some() {
        return fail3("--receipt and --pubkey must be given together");
    }
    let Ok(log_data) = fs::read_to_string(&log_path) else {
        return fail3(&format!("failed to read {log_path}"));
    };
    let pub_key = match pub_arg.as_deref() {
        Some(p) => match load_pubkey(p) {
            Ok(k) => Some(k),
            Err(e) => return fail3(&e),
        },
        None => None,
    };
    let hmac_key = match key_file.as_deref() {
        Some(p) => match load_hmac_key(p) {
            Ok(k) => Some(k),
            Err(e) => return fail3(&e),
        },
        None => None,
    };
    let receipt_json = match receipt_path.as_deref() {
        Some(rp) => match fs::read_to_string(rp) {
            Ok(s) => Some(s),
            Err(e) => return fail3(&format!("receipt: {e}")),
        },
        None => None,
    };
    let mp = Path::new(&log_path).with_extension("manifest.json");
    let manifest_json = fs::read_to_string(mp).ok();

    let report = match verify_bundle(
        &log_data,
        receipt_json.as_deref().zip(pub_key.as_ref()),
        manifest_json.as_deref(),
        hmac_key.as_deref(),
    ) {
        Ok(r) => r,
        Err(e) => return fail3(&e),
    };

    match report.exit_code {
        0 => println!("{}", report.summary),
        1 => {
            println!("TAMPERED OR CORRUPT:");
            for p in &report.problems {
                println!("  - {p}");
            }
        }
        _ => {
            println!("INCOMPLETE:");
            for p in &report.problems {
                println!("  - {p}");
            }
        }
    }
    report.exit_code
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    ExitCode::from(run(&args) as u8)
}
