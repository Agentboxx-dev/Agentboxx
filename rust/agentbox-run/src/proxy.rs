use crate::log::{now, Log};
use anyhow::{anyhow, ensure, Result};
use http::{
    header::{HeaderName, HeaderValue},
    Uri,
};
use serde_json::json;
use std::{
    net::{IpAddr, SocketAddr},
    time::Duration,
};
use tokio::{
    io::{self, AsyncReadExt, AsyncWriteExt},
    net::{lookup_host, TcpListener, TcpStream},
    task::JoinSet,
    time::timeout,
};

fn public(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v) => {
            let [a, b, c, _] = v.octets();
            !v.is_private()
                && !v.is_loopback()
                && !v.is_link_local()
                && !v.is_documentation()
                && a != 0
                && a < 224
                && !(a == 100 && (64..128).contains(&b))
                && !(a == 198 && matches!(b, 18 | 19))
                && !(a == 192 && b == 0 && c == 0)
        }
        IpAddr::V6(v) => {
            v.segments()[0] & 0xe000 == 0x2000
                && v.segments()[0] != 0x2002
                && !(v.segments()[0] == 0x2001
                    && (v.segments()[1] < 0x200 || v.segments()[1] == 0xdb8))
        }
    }
}
fn matches_host(host: &str, rules: &[String]) -> bool {
    rules.iter().any(|r| {
        let lower = r.to_ascii_lowercase();
        if let Some(s) = lower.strip_prefix("*.") {
            !s.is_empty() && (host == s || host.ends_with(&format!(".{s}")))
        } else {
            host == lower
        }
    })
}
struct Request {
    method: String,
    host: String,
    port: u16,
    head: Vec<u8>,
    length: u64,
}
fn parse(raw: &[u8]) -> Result<Request> {
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut req = httparse::Request::new(&mut headers);
    ensure!(req.parse(raw)?.is_complete());
    let method = req.method.unwrap();
    ensure!(matches!(
        method,
        "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE" | "OPTIONS" | "CONNECT"
    ));
    let tunnel = method == "CONNECT";
    let uri: Uri = req.path.unwrap().parse()?;
    let auth = uri.authority().ok_or(anyhow!("missing host"))?;
    ensure!(!auth.as_str().contains('@'));
    ensure!(if tunnel {
        uri.scheme().is_none() && uri.path_and_query().is_none()
    } else {
        uri.scheme_str() == Some("http")
    });
    let host = auth.host().trim_matches(['[', ']']).to_ascii_lowercase();
    ensure!(
        !host.is_empty()
            && host.len() <= 253
            && host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b".-:".contains(&b))
    );
    let explicit = auth.as_str().rsplit(']').next().unwrap().contains(':');
    let port = match auth.port_u16() {
        Some(port) => port,
        None if explicit => return Err(anyhow!("invalid port")),
        None if tunnel => 443,
        None => 80,
    };
    ensure!(port != 0);
    let path = uri.path_and_query().map_or("/", |p| p.as_str());
    let mut head =
        format!("{method} {path} HTTP/1.1\r\nHost: {auth}\r\nConnection: close\r\n").into_bytes();
    let mut length = None;
    for h in req.headers.iter() {
        let name = HeaderName::from_bytes(h.name.as_bytes())?;
        let value = HeaderValue::from_bytes(h.value)?;
        match name.as_str() {
            "host"
            | "connection"
            | "proxy-connection"
            | "proxy-authorization"
            | "keep-alive"
            | "te"
            | "trailer" => continue,
            "transfer-encoding" | "upgrade" | "expect" => {
                return Err(anyhow!("unsupported framing"))
            }
            "content-length" => {
                ensure!(length.is_none());
                let n = value.to_str()?.parse::<u64>()?;
                length = Some(n);
                head.extend(format!("Content-Length: {n}\r\n").bytes());
                continue;
            }
            _ => {}
        }
        head.extend(name.as_str().bytes());
        head.extend(b": ");
        head.extend(value.as_bytes());
        head.extend(b"\r\n");
    }
    head.extend(b"\r\n");
    Ok(Request {
        method: method.into(),
        host,
        port,
        head,
        length: length.unwrap_or(0),
    })
}
async fn read_request(client: &mut TcpStream) -> Result<Request> {
    let mut raw = Vec::new();
    // Do not consume bytes belonging to an early CONNECT payload.
    while raw.len() < 16384 {
        raw.push(client.read_u8().await?);
        if raw.ends_with(b"\r\n\r\n") {
            return parse(&raw);
        }
    }
    Err(anyhow!("header limit"))
}
async fn resolve(r: &Request, rules: &[String]) -> Result<SocketAddr, &'static str> {
    if !matches_host(&r.host, rules) {
        return Err("domain_not_allowed");
    }
    let mut addresses = lookup_host((r.host.as_str(), r.port))
        .await
        .map_err(|_| "dns_error")?;
    let addr = addresses.next().ok_or("dns_error")?;
    if !public(addr.ip()) || addresses.any(|a| !public(a.ip())) {
        return Err("private_ip");
    }
    Ok(addr)
}
async fn relay(mut client: TcpStream, r: Request, addr: SocketAddr) -> io::Result<()> {
    // Connect to the checked address, never resolve a second time.
    let mut upstream = match TcpStream::connect(addr).await {
        Ok(s) => s,
        Err(_) => {
            return client
                .write_all(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
                .await
        }
    };
    if r.method == "CONNECT" {
        client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;
        io::copy_bidirectional(&mut client, &mut upstream).await?;
    } else {
        upstream.write_all(&r.head).await?;
        let mut body = (&mut client).take(r.length);
        if io::copy(&mut body, &mut upstream).await? != r.length {
            return Ok(());
        }
        io::copy(&mut upstream, &mut client).await?;
    }
    Ok(())
}
type Decision = Result<SocketAddr, &'static str>;
type Attempt = (TcpStream, Option<Request>, Decision);

async fn inspect(mut client: TcpStream, rules: Vec<String>) -> Attempt {
    let request = timeout(Duration::from_secs(5), read_request(&mut client))
        .await
        .ok()
        .and_then(Result::ok);
    let decision = match &request {
        Some(r) => timeout(Duration::from_secs(5), resolve(r, &rules))
            .await
            .unwrap_or(Err("dns_timeout")),
        None => Err("invalid_request"),
    };
    (client, request, decision)
}

fn audit(log: &mut Log, request: Option<&Request>, decision: Decision) -> Result<()> {
    let (method, host, port) = request.map_or(("INVALID", String::new(), 0), |r| {
        (
            r.method.as_str(),
            fast::redactor::redact_builtins_impl(&r.host).0,
            r.port,
        )
    });
    log.event(
        "network.egress",
        json!({
            "step_index":1, "method":method,"host":host,"port":port,
            "allowed":decision.is_ok(),"blocked_reason":decision.err(),"ts":now()
        }),
    )
}

async fn respond((mut client, request, decision): Attempt) {
    if let (Some(r), Ok(addr)) = (request, decision) {
        let _ = timeout(Duration::from_secs(120), relay(client, r, addr)).await;
    } else {
        let denied = b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
        let _ = timeout(Duration::from_secs(2), client.write_all(denied)).await;
    }
}

pub async fn serve(listener: Option<TcpListener>, rules: &[String], log: &mut Log) -> Result<()> {
    let Some(listener) = listener else {
        return std::future::pending().await;
    };
    let mut checks = JoinSet::<Attempt>::new();
    let mut relays = JoinSet::new();
    loop {
        tokio::select! {
            done = relays.join_next(), if !relays.is_empty() => { done.unwrap()?; },
            done = checks.join_next(), if !checks.is_empty() => {
                let attempt = done.unwrap()?;
                // Persist the decision before forwarding any data.
                audit(log, attempt.1.as_ref(), attempt.2)?;
                relays.spawn(respond(attempt));
            },
            incoming = listener.accept(), if checks.len() + relays.len() < 64 => {
                let (client, _) = incoming?;
                checks.spawn(inspect(client, rules.to_vec()));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn wildcard_respects_label_boundaries() {
        let rules = ["*.example.org".to_string()];
        assert!(matches_host("api.example.org", &rules));
        assert!(matches_host("example.org", &rules));
        assert!(!matches_host("badexample.org", &rules));
        assert!(!matches_host("example.org.invalid", &rules));
    }
    #[test]
    fn private_destinations_are_denied() {
        for addr in [
            "127.0.0.1",
            "169.254.169.254",
            "::1",
            "::ffff:10.0.0.1",
            "fd00::1",
            "fe80::1",
        ] {
            assert!(!public(addr.parse().unwrap()));
        }
        assert!(public("8.8.8.8".parse().unwrap()));
    }
    #[test]
    fn reject_ambiguous_framing() {
        assert!(parse(
            b"POST http://example.org/ HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n"
        )
        .is_err());
        assert!(
            parse(b"GET http://example.org/ HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n")
                .is_err()
        );
    }
    #[tokio::test]
    async fn relay_http_and_connect_offline() {
        // Inject a local peer at the transport layer only. Production policy rejects loopback.
        for tunnel in [false, true] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let mut client = TcpStream::connect(addr).await.unwrap();
            let (proxy, _) = listener.accept().await.unwrap();
            let req = if tunnel {
                parse(b"CONNECT example.org:443 HTTP/1.1\r\n\r\n")
            } else {
                parse(b"GET http://example.org/path HTTP/1.1\r\nHost: spoof.invalid\r\n\r\n")
            }
            .unwrap();
            let task = tokio::spawn(relay(proxy, req, addr));
            let (mut peer, _) = listener.accept().await.unwrap();
            if tunnel {
                let mut reply = [0; 39];
                client.read_exact(&mut reply).await.unwrap();
                assert!(reply.starts_with(b"HTTP/1.1 200"));
                client.write_all(b"ping").await.unwrap();
                let mut data = [0; 4];
                peer.read_exact(&mut data).await.unwrap();
                assert_eq!(&data, b"ping");
            } else {
                let mut data = [0; 256];
                let n = peer.read(&mut data).await.unwrap();
                assert!(data[..n].starts_with(b"GET /path HTTP/1.1\r\nHost: example.org\r\n"));
            }
            peer.write_all(b"pong").await.unwrap();
            let mut reply = [0; 4];
            client.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply, b"pong");
            drop(peer);
            drop(client);
            task.await.unwrap().unwrap();
        }
    }
}
