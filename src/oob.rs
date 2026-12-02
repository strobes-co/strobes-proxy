//! Self-hosted out-of-band (OOB) interaction server: an HTTP listener and a
//! DNS listener that record any request carrying one of our payload tokens.
//! Payloads are `<token>.<domain>` when a domain is delegated to this
//! machine, otherwise `http://<host>:<port>/<token>`.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, UdpSocket},
    task::JoinHandle,
};

use crate::{
    scanner::Found,
    state::{now_ms, AppState},
};

#[derive(Clone, Serialize, Deserialize)]
pub struct Interaction {
    pub id: u64,
    pub ts: u64,
    /// HTTP | DNS
    pub kind: String,
    pub token: String,
    pub client: String,
    /// Raw HTTP request, or "<type> <name>" for DNS.
    pub detail: String,
    /// client | scanner | fuzzer | unknown
    pub owner: String,
    #[serde(default)]
    pub note: String,
}

#[derive(Clone)]
pub struct TokenCtx {
    pub owner: String,
    pub flow_id: Option<u64>,
    pub url: String,
    pub param: String,
}

#[derive(Default)]
pub struct Oob {
    pub interactions: Mutex<Vec<Interaction>>,
    pub tokens: Mutex<HashMap<String, TokenCtx>>,
    tasks: Mutex<Vec<JoinHandle<()>>>,
    /// (http_port, dns_port) actually listening.
    pub listening: Mutex<(u16, u16, String)>,
}

pub fn random_token(len: usize) -> String {
    const ALPHA: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let mut buf = vec![0u8; len];
    let _ = SystemRandom::new().fill(&mut buf);
    // First character a letter so DNS labels look ordinary.
    buf.iter().enumerate().map(|(i, b)| ALPHA[*b as usize % if i == 0 { 26 } else { 36 }] as char).collect()
}

impl Oob {
    pub fn summary(&self) -> Value {
        let (h, d, err) = self.listening.lock().unwrap().clone();
        json!({"http_port": h, "dns_port": d, "error": err, "interactions": self.interactions.lock().unwrap().len()})
    }
}

/// A fresh payload for `ctx`, or None when the OOB server is off.
/// Returns (token, host-style payload, URL payload).
pub fn payload(state: &AppState, ctx: TokenCtx) -> Option<(String, String, String)> {
    let s = state.settings();
    let (http, dns, _) = state.oob.listening.lock().unwrap().clone();
    if http == 0 && dns == 0 {
        return None;
    }
    let token = random_token(20);
    let domain = s.oob_domain.trim().trim_matches('.').to_ascii_lowercase();
    let host = if s.oob_host.trim().is_empty() { "127.0.0.1".to_string() } else { s.oob_host.trim().to_string() };
    let port_part = if http == 80 || http == 0 { String::new() } else { format!(":{http}") };
    let (hostlike, url) = if !domain.is_empty() {
        let h = format!("{token}.{domain}");
        (h.clone(), format!("http://{h}{port_part}/"))
    } else {
        (format!("{host}{port_part}/{token}"), format!("http://{host}{port_part}/{token}"))
    };
    state.oob.tokens.lock().unwrap().insert(token.clone(), ctx);
    Some((token, hostlike, url))
}

fn record(state: &Arc<AppState>, kind: &str, client: String, text: &str, detail: String) {
    let lower = text.to_ascii_lowercase();
    let (token, ctx) = {
        let tokens = state.oob.tokens.lock().unwrap();
        match tokens.iter().find(|(t, _)| lower.contains(t.as_str())) {
            Some((t, c)) => (t.clone(), Some(c.clone())),
            None => (String::new(), None),
        }
    };
    let id = state.next_misc.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let it = Interaction {
        id,
        ts: now_ms(),
        kind: kind.into(),
        token: token.clone(),
        client,
        detail,
        owner: ctx.as_ref().map(|c| c.owner.clone()).unwrap_or_else(|| "unknown".into()),
        note: String::new(),
    };
    {
        let mut all = state.oob.interactions.lock().unwrap();
        all.push(it.clone());
        if all.len() > 5000 {
            all.remove(0);
        }
    }
    if let Some(c) = ctx.filter(|c| c.owner == "scanner") {
        state.add_issue(
            Found {
                key: "oob_interaction",
                detail: format!("A {kind} interaction from {} was received for a payload placed in parameter {}.", it.client, c.param),
                evidence: vec![token],
            },
            &c.url,
            c.flow_id,
        );
    }
    state.emit(json!({"type": "oob", "interaction": it}));
}

/// (Re)start the listeners to match the current settings.
pub async fn restart(state: Arc<AppState>) {
    for t in state.oob.tasks.lock().unwrap().drain(..) {
        t.abort();
    }
    let s = state.settings();
    let mut errors = Vec::new();
    let mut ports = (0u16, 0u16);
    if s.oob_http_port > 0 {
        match TcpListener::bind(("0.0.0.0", s.oob_http_port)).await {
            Ok(l) => {
                ports.0 = s.oob_http_port;
                let st = state.clone();
                state.oob.tasks.lock().unwrap().push(tokio::spawn(http_loop(st, l)));
            }
            Err(e) => errors.push(format!("HTTP port {}: {e}", s.oob_http_port)),
        }
    }
    if s.oob_dns_port > 0 {
        match UdpSocket::bind(("0.0.0.0", s.oob_dns_port)).await {
            Ok(sock) => {
                ports.1 = s.oob_dns_port;
                let st = state.clone();
                state.oob.tasks.lock().unwrap().push(tokio::spawn(dns_loop(st, sock)));
            }
            Err(e) => errors.push(format!("DNS port {}: {e}", s.oob_dns_port)),
        }
    }
    let err = errors.join("; ");
    if !err.is_empty() {
        state.log("error", "OOB", format!("Could not start the OOB server: {err}"));
    } else if ports != (0, 0) {
        state.log("info", "OOB", format!("OOB server listening (HTTP {}, DNS {})", ports.0, ports.1));
    }
    *state.oob.listening.lock().unwrap() = (ports.0, ports.1, err);
    state.emit_volatile(json!({"type": "oob_status", "status": state.oob.summary()}));
}

async fn http_loop(state: Arc<AppState>, l: TcpListener) {
    loop {
        let Ok((mut sock, peer)) = l.accept().await else { continue };
        let st = state.clone();
        tokio::spawn(async move {
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
            loop {
                let n = match tokio::time::timeout_at(deadline, sock.read(&mut chunk)).await {
                    Ok(Ok(n)) if n > 0 => n,
                    _ => break,
                };
                buf.extend_from_slice(&chunk[..n]);
                if buf.len() > 65536 || buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            let text = String::from_utf8_lossy(&buf).into_owned();
            let token = {
                let lower = text.to_ascii_lowercase();
                st.oob.tokens.lock().unwrap().keys().find(|t| lower.contains(t.as_str())).cloned().unwrap_or_default()
            };
            let body = format!("<html><body>{}</body></html>", if token.is_empty() { random_token(12) } else { token });
            let _ = sock
                .write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes())
                .await;
            if !text.trim().is_empty() {
                record(&st, "HTTP", peer.ip().to_string(), &text, text.clone());
            }
        });
    }
}

/// Parse the first question of a DNS query: (name, qtype, end offset).
pub fn dns_question(pkt: &[u8]) -> Option<(String, u16, usize)> {
    if pkt.len() < 12 {
        return None;
    }
    let mut i = 12;
    let mut labels = Vec::new();
    loop {
        let len = *pkt.get(i)? as usize;
        i += 1;
        if len == 0 {
            break;
        }
        if len > 63 {
            return None;
        }
        labels.push(String::from_utf8_lossy(pkt.get(i..i + len)?).into_owned());
        i += len;
    }
    let qtype = u16::from_be_bytes([*pkt.get(i)?, *pkt.get(i + 1)?]);
    Some((labels.join(".").to_ascii_lowercase(), qtype, i + 4))
}

fn dns_answer(pkt: &[u8], end: usize, qtype: u16, ip: Option<std::net::Ipv4Addr>) -> Vec<u8> {
    let mut out = pkt[..end].to_vec();
    out[2] = 0x84 | (pkt[2] & 0x01); // QR, AA, keep RD
    out[3] = 0x00;
    out[4] = 0;
    out[5] = 1; // QDCOUNT
    out[8] = 0;
    out[9] = 0;
    out[10] = 0;
    out[11] = 0;
    match (qtype, ip) {
        (1, Some(ip)) => {
            out[6] = 0;
            out[7] = 1; // ANCOUNT
            out.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 0, 0, 4]);
            out.extend_from_slice(&ip.octets());
        }
        _ => {
            out[6] = 0;
            out[7] = 0;
        }
    }
    out
}

async fn dns_loop(state: Arc<AppState>, sock: UdpSocket) {
    let mut buf = [0u8; 1500];
    loop {
        let Ok((n, peer)) = sock.recv_from(&mut buf).await else { continue };
        let pkt = &buf[..n];
        let Some((name, qtype, end)) = dns_question(pkt) else { continue };
        let ip = state.settings().oob_host.trim().parse::<std::net::Ipv4Addr>().ok();
        let _ = sock.send_to(&dns_answer(pkt, end, qtype, ip), peer).await;
        let qt = match qtype { 1 => "A", 28 => "AAAA", 5 => "CNAME", 15 => "MX", 16 => "TXT", 2 => "NS", _ => "other" };
        record(&state, "DNS", peer.ip().to_string(), &name, format!("{qt} {name}"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_roundtrip() {
        // query for abc.example.com A, id 0x1234, RD set
        let mut q = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for l in ["abc", "example", "com"] {
            q.push(l.len() as u8);
            q.extend_from_slice(l.as_bytes());
        }
        q.extend_from_slice(&[0, 0, 1, 0, 1]);
        let (name, qt, end) = dns_question(&q).unwrap();
        assert_eq!((name.as_str(), qt, end), ("abc.example.com", 1, q.len()));
        let a = dns_answer(&q, end, qt, Some("10.1.2.3".parse().unwrap()));
        assert_eq!(&a[..2], &[0x12, 0x34]);
        assert_eq!(a[7], 1);
        assert_eq!(&a[a.len() - 4..], &[10, 1, 2, 3]);
        assert_eq!(random_token(20).len(), 20);
    }
}
