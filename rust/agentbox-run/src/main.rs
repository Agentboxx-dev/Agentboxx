mod log;
mod proxy;
use agentbox_verifier_core::sha256_hex;
use anyhow::Result;
use clap::Parser;
use fast::{hasher::workspace_hash_impl, redactor::redact_builtins_impl};
use serde_json::{json, Value};
use std::{
    collections::HashMap,
    os::unix::process::ExitStatusExt,
    path::PathBuf,
    process::{ExitCode, Stdio},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt},
    process::Command,
};

#[derive(Parser)]
struct Args {
    #[arg(long)]
    log: Option<PathBuf>,
    #[arg(long)]
    key_file: Option<PathBuf>,
    #[arg(long)]
    receipt_key: Option<PathBuf>,
    #[arg(long, default_value = ".")]
    workspace: PathBuf,
    #[arg(long,default_value_t=60,value_parser=clap::value_parser!(u64).range(1..=86400))]
    timeout: u64,
    #[arg(long,default_value_t=10485760,value_parser=clap::value_parser!(u64).range(1..=67108864))]
    max_output_bytes: u64,
    #[arg(long)]
    allow_host: Vec<String>,
    #[arg(last=true,required=true,num_args=1..)]
    cmd: Vec<String>,
}
type Counts = HashMap<String, usize>;
fn redact(s: &str, c: &mut Counts) -> String {
    let (text, hits) = redact_builtins_impl(s);
    for (k, n) in hits {
        *c.entry(k).or_default() += n;
    }
    text
}
fn command_text(argv: &[String], counts: &mut Counts) -> String {
    let mut args = argv.to_vec();
    let mut hide = false;
    for arg in &mut args {
        if hide {
            *arg = "[REDACTED:option]".into();
            *counts.entry("option".into()).or_default() += 1;
            hide = false;
        } else if arg.starts_with('-') {
            let lower = arg.to_ascii_lowercase();
            if [
                "password",
                "passwd",
                "secret",
                "token",
                "api-key",
                "api_key",
                "apikey",
                "access-key",
                "private-key",
                "authorization",
                "cookie",
                "--user",
            ]
            .iter()
            .any(|k| lower.split('=').next().unwrap().contains(k))
            {
                if let Some((key, _)) = arg.split_once('=') {
                    *arg = format!("{key}=[REDACTED:option]");
                    *counts.entry("option".into()).or_default() += 1;
                } else {
                    hide = true;
                }
            }
        }
    }
    redact(&args.join(" "), counts)
}

fn fingerprint(text: &str) -> String {
    let mut normalized = text.to_owned();
    for (pattern, replacement) in [
        (r"0x[0-9a-fA-F]+", "<HEX>"),
        (
            r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b",
            "<UUID>",
        ),
        (r"/tmp/\S+", "/tmp/<TMP>"),
        (r"\d+", "<N>"),
        (r"\s+", " "),
    ] {
        normalized = regex::Regex::new(pattern)
            .unwrap()
            .replace_all(&normalized, replacement)
            .into_owned();
    }
    sha256_hex(normalized.trim().to_lowercase().as_bytes())[..16].into()
}

async fn pump(
    mut reader: impl AsyncRead + Unpin,
    data: &mut Vec<u8>,
    limit: usize,
) -> std::io::Result<bool> {
    let mut buf = [0; 16384];
    loop {
        let size = buf.len().min(limit + 1 - data.len());
        let n = reader.read(&mut buf[..size]).await?;
        if n == 0 {
            return Ok(false);
        }
        data.extend_from_slice(&buf[..n]);
        if data.len() > limit {
            return Ok(true);
        }
    }
}
fn stream(bytes: &[u8], cut: bool, counts: &mut Counts) -> Value {
    // Withhold an unfinished line if a deadline or limit split a credential.
    let safe = if cut {
        &bytes[..bytes.iter().rposition(|b| *b == b'\n').map_or(0, |i| i + 1)]
    } else {
        bytes
    };
    let mut text = redact(&String::from_utf8_lossy(safe), counts);
    let clipped = text.len() > 3800;
    if clipped {
        let mut a = 1900;
        let mut b = text.len() - 1900;
        while !text.is_char_boundary(a) {
            a -= 1;
        }
        while !text.is_char_boundary(b) {
            b += 1;
        }
        text.replace_range(a..b, "\n...[truncated]...\n");
    }
    json!({"text":text,"total_bytes":bytes.len(),"total_chars":bytes.len(),"truncated":clipped||safe.len()!=bytes.len()||bytes.len()>3800,"sha256":sha256_hex(text.as_bytes())})
}
#[derive(Default)]
struct Capture {
    out: Vec<u8>,
    err: Vec<u8>,
}
type Outcome = (i32, &'static str);
async fn execute(args: &Args, log: &mut log::Log, cap: &mut Capture) -> Result<Outcome> {
    let mut cmd = Command::new(&args.cmd[0]);
    cmd.args(&args.cmd[1..])
        .current_dir(&args.workspace)
        .process_group(0)
        .kill_on_drop(true)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env_clear();
    for k in ["PATH", "LANG", "LC_ALL", "TERM"] {
        if let Some(v) = std::env::var_os(k) {
            cmd.env(k, v);
        }
    }
    let listener = if args.allow_host.is_empty() {
        None
    } else {
        let Ok(l) = tokio::net::TcpListener::bind("127.0.0.1:0").await else {
            return Ok((125, "proxy_bind_error"));
        };
        for k in [
            "http_proxy",
            "https_proxy",
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "ALL_PROXY",
            "all_proxy",
        ] {
            cmd.env(k, format!("http://{}", l.local_addr()?));
        }
        Some(l)
    };
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let Ok(mut child) = cmd.spawn() else {
        return Ok((127, "spawn_error"));
    };
    let pg = child.id().unwrap() as i32;
    let limit = args.max_output_bytes as usize;
    let stdout = child.stdout.take().unwrap();
    let stderr = child.stderr.take().unwrap();
    let mut out_done = false;
    let mut err_done = false;
    let result = {
        let out = pump(stdout, &mut cap.out, limit);
        let err = pump(stderr, &mut cap.err, limit);
        let deadline = tokio::time::sleep(Duration::from_secs(args.timeout));
        let proxy = proxy::serve(listener, &args.allow_host, log);
        let interrupt = tokio::signal::ctrl_c();
        tokio::pin!(out, err, deadline, proxy, interrupt);
        loop {
            tokio::select! {
                biased;
                _ = &mut deadline => break (124, "timeout"),
                _ = &mut interrupt => break (130, "interrupted"),
                _ = terminate.recv() => break (143, "terminated"),
                result = &mut out, if !out_done => match result {
                    Ok(false) => out_done = true,
                    Ok(true) => break (137, "output_limit"),
                    Err(_) => break (125, "read_error"),
                },
                result = &mut err, if !err_done => match result {
                    Ok(false) => err_done = true,
                    Ok(true) => break (137, "output_limit"),
                    Err(_) => break (125, "read_error"),
                },
                status = child.wait(), if out_done && err_done => match status {
                    Ok(s) => return Ok(match s.code() {
                        Some(0) => (0, "completed"),
                        Some(n) => (n, "nonzero_exit"),
                        None => (128 + s.signal().unwrap_or(0), "signal"),
                    }),
                    Err(_) => break (125, "wait_error"),
                },
                _ = &mut proxy => break (125, "proxy_error"),
            }
        }
    };
    // The leader is unreaped until both pipes close, so its group id cannot be reused.
    unsafe {
        libc::kill(-pg, libc::SIGKILL);
    }
    child.wait().await?;
    Ok(result)
}
async fn run(args: Args) -> Result<ExitCode> {
    let mut log = log::Log::open(&args)?;
    let start = Instant::now();
    let mut cap = Capture::default();
    let (code, reason) = execute(&args, &mut log, &mut cap)
        .await
        .unwrap_or((125, "runner_error"));
    let cut = matches!(
        reason,
        "timeout"
            | "output_limit"
            | "interrupted"
            | "terminated"
            | "read_error"
            | "proxy_error"
            | "runner_error"
    );
    let mut counts = Counts::new();
    let command = command_text(&args.cmd, &mut counts);
    let stdout = stream(&cap.out, cut, &mut counts);
    let stderr = stream(&cap.err, cut, &mut counts);
    let ignore = [
        ".git",
        "__pycache__",
        "node_modules",
        ".venv",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
    ]
    .into_iter()
    .map(String::from)
    .collect();
    let hash = workspace_hash_impl(&args.workspace, &ignore, 5 * 1024 * 1024, 0, None).0;
    log.event("step",json!({"session_id":log.id,"step_index":1,"thought":"","command":command,
 "command_fingerprint":fingerprint(&command),"exit_code":code,"timed_out":reason=="timeout",
 "output_limit_exceeded":reason=="output_limit","stdout":stdout,"stderr":stderr,"error_signature":null,
 "error_class":null,"workspace_hash":hash,"duration_ms":start.elapsed().as_millis(),"redactions":counts}))?;
    log.close(reason)?;
    Ok(ExitCode::from(code as u8))
}
#[tokio::main]
async fn main() -> ExitCode {
    match run(Args::parse()).await {
        Ok(code) => code,
        Err(_) => {
            eprintln!("agentbox-run: check keys, output paths and log integrity");
            ExitCode::from(125)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn option_values_are_withheld() {
        let value = "z".repeat(17);
        let args = [
            "client".into(),
            "--token".into(),
            value.clone(),
            format!("--api-key={value}"),
        ];
        let mut counts = Counts::new();
        assert!(!command_text(&args, &mut counts).contains(&value));
        assert_eq!(counts["option"], 2);
    }

    #[test]
    fn redacts_before_hashing() {
        let raw = format!("sk-{}", "A".repeat(32));
        let s = stream(raw.as_bytes(), false, &mut Counts::new());
        assert!(s["text"].as_str().unwrap().contains("REDACTED"));
        assert_eq!(
            s["sha256"],
            sha256_hex(s["text"].as_str().unwrap().as_bytes())
        );
    }
    #[test]
    fn handles_utf8_and_incomplete_lines() {
        let s = stream("é".repeat(3000).as_bytes(), false, &mut Counts::new());
        assert_eq!(s["total_chars"], 6000);
        assert_eq!(s["truncated"], true);
        let cut = stream(b"ok\npartial", true, &mut Counts::new());
        assert_eq!(cut["text"], "ok\n");
    }
    #[tokio::test]
    async fn cap_is_per_stream() {
        let mut data = Vec::new();
        assert!(!pump(&b"123"[..], &mut data, 3).await.unwrap());
        data.clear();
        assert!(pump(&b"12345"[..], &mut data, 3).await.unwrap());
        assert_eq!(data.len(), 4);
    }
}
