//! Linear-time (ReDoS-safe) secret redactor matching `agentbox.redact.PATTERNS`.

use once_cell::sync::Lazy;
use regex::{Captures, Regex};
use std::collections::HashMap;

struct SimpleRule {
    name: &'static str,
    rx: Regex,
    repl: &'static str,
}

static SIMPLE_RULES: Lazy<Vec<SimpleRule>> = Lazy::new(|| {
    vec![
        SimpleRule {
            name: "private_key",
            rx: Regex::new(
                r"(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|\z)",
            )
            .unwrap(),
            repl: "[REDACTED:private_key]",
        },
        SimpleRule {
            name: "aws_key",
            rx: Regex::new(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b").unwrap(),
            repl: "[REDACTED:aws_key]",
        },
        SimpleRule {
            name: "github_token",
            rx: Regex::new(r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{20,})\b")
                .unwrap(),
            repl: "[REDACTED:github_token]",
        },
        SimpleRule {
            name: "api_key",
            rx: Regex::new(r"\bsk-[A-Za-z0-9_-]{20,}").unwrap(),
            repl: "[REDACTED:api_key]",
        },
        SimpleRule {
            name: "slack_token",
            rx: Regex::new(r"\bxox[abprs]-[A-Za-z0-9-]{10,}").unwrap(),
            repl: "[REDACTED:slack_token]",
        },
        SimpleRule {
            name: "google_key",
            rx: Regex::new(r"\bAIza[0-9A-Za-z_-]{35}\b").unwrap(),
            repl: "[REDACTED:google_key]",
        },
        SimpleRule {
            name: "jwt",
            rx: Regex::new(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")
                .unwrap(),
            repl: "[REDACTED:jwt]",
        },
    ]
});

static AUTH_HEADER_RX: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r#"(?i)(\bauthorization\s*[:=]\s*(?:bearer|basic|token)\s+)([^\s'"]+)"#).unwrap()
});

static URL_PASSWORD_RX: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?i)\b([a-z][a-z0-9+.-]*://[^\s:/@]+:)([^\s@/]+)(@)").unwrap());

static SECRET_ASSIGN_PREFIX_RX: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r"(?i)\b[A-Za-z0-9_.-]*(?:password|passwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key)[A-Za-z0-9_.-]*\s*[:=]\s*",
    )
    .unwrap()
});

fn apply_auth_header(input: &str, counts: &mut HashMap<String, usize>) -> String {
    let mut hits = 0usize;
    let out = AUTH_HEADER_RX
        .replace_all(input, |caps: &Captures| {
            let val = &caps[2];
            if val.starts_with("[REDACTED:") {
                caps[0].to_string()
            } else {
                hits += 1;
                format!("{}[REDACTED:auth_header]", &caps[1])
            }
        })
        .into_owned();
    if hits > 0 {
        *counts.entry("auth_header".into()).or_insert(0) += hits;
    }
    out
}

fn apply_url_password(input: &str, counts: &mut HashMap<String, usize>) -> String {
    let mut hits = 0usize;
    let out = URL_PASSWORD_RX
        .replace_all(input, |caps: &Captures| {
            let pass = &caps[2];
            if pass.starts_with("[REDACTED:") {
                caps[0].to_string()
            } else {
                hits += 1;
                format!("{}[REDACTED:url_password]{}", &caps[1], &caps[3])
            }
        })
        .into_owned();
    if hits > 0 {
        *counts.entry("url_password".into()).or_insert(0) += hits;
    }
    out
}

fn is_secret_delim(b: u8) -> bool {
    b.is_ascii_whitespace() || matches!(b, b'\'' | b'"' | b';' | b'&')
}

fn apply_secret_assignment(input: &str, counts: &mut HashMap<String, usize>) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut last = 0usize;
    let mut cursor = 0usize;
    let mut hits = 0usize;

    while let Some(m) = SECRET_ASSIGN_PREFIX_RX.find_at(input, cursor) {
        let mut pos = m.end();
        let quote = match bytes.get(pos) {
            Some(&b'\'') => {
                pos += 1;
                Some(b'\'')
            }
            Some(&b'"') => {
                pos += 1;
                Some(b'"')
            }
            _ => None,
        };
        let val_start = pos;
        while pos < bytes.len() && !is_secret_delim(bytes[pos]) {
            pos += 1;
        }
        let val = &input[val_start..pos];
        let quote_ok = match quote {
            Some(q) => bytes.get(pos) == Some(&q),
            None => true,
        };
        if val.len() >= 6 && !val.starts_with("[REDACTED:") && quote_ok {
            let replace_end = if quote.is_some() { pos + 1 } else { pos };
            out.push_str(&input[last..m.end()]);
            if let Some(q) = quote {
                out.push(q as char);
            }
            out.push_str("[REDACTED:secret_assignment]");
            if let Some(q) = quote {
                out.push(q as char);
            }
            hits += 1;
            last = replace_end;
            cursor = replace_end;
        } else {
            cursor = m.end().max(cursor + 1);
        }
    }

    if hits == 0 {
        return input.to_string();
    }
    out.push_str(&input[last..]);
    *counts.entry("secret_assignment".into()).or_insert(0) += hits;
    out
}

pub fn redact_builtins_impl(text: &str) -> (String, HashMap<String, usize>) {
    let mut counts: HashMap<String, usize> = HashMap::new();
    if text.is_empty() {
        return (String::new(), counts);
    }
    let mut current = text.to_string();
    for rule in SIMPLE_RULES.iter() {
        let mut hits = 0usize;
        let next = rule
            .rx
            .replace_all(&current, |_caps: &Captures| {
                hits += 1;
                rule.repl
            })
            .into_owned();
        if hits > 0 {
            *counts.entry(rule.name.into()).or_insert(0) += hits;
            current = next;
        }
    }
    current = apply_auth_header(&current, &mut counts);
    current = apply_url_password(&current, &mut counts);
    current = apply_secret_assignment(&current, &mut counts);
    (current, counts)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_double_counting_and_quotes_match_python() {
        let gh = format!("{}_{}", "ghp", "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8");
        let (out, c) = redact_builtins_impl(&format!("Authorization: Bearer {gh}"));
        assert_eq!(out, "Authorization: Bearer [REDACTED:github_token]");
        assert_eq!(c.get("github_token"), Some(&1));
        assert_eq!(c.len(), 1);

        let (q_out, qc) = redact_builtins_impl("token='supersecret99' api_key='bad\"");
        assert_eq!(q_out, "token='[REDACTED:secret_assignment]' api_key='bad\"");
        assert_eq!(qc.get("secret_assignment"), Some(&1));
    }

    #[test]
    fn linear_time_on_large_adversarial_input() {
        let noisy = "password=abcde ".repeat(20_000);
        let (_out, c) = redact_builtins_impl(&noisy);
        assert!(c.is_empty());
    }
}
