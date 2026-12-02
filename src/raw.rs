//! Raw HTTP/1.1 client used for grouped Replay sends. For parallel sends it
//! uses last-byte synchronisation: every request is written except its final
//! byte, then all final bytes are released together so the server receives
//! the requests as close to simultaneously as the network allows.

use std::{sync::Arc, time::{Duration, Instant}};

use anyhow::{anyhow, bail, Context, Result};
use bytes::Bytes;
use rustls::pki_types::ServerName;
use tokio::{
    io::{AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpStream,
};

use crate::state::{AppState, ReqMsg, RespMsg};

trait Io: tokio::io::AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: tokio::io::AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

/// Serialize a request exactly as typed, except framing headers we must own:
/// Content-Length is recomputed, the connection is closed after the response,
/// and the body is requested without compression.
pub fn serialize(req: &ReqMsg) -> Result<Vec<u8>> {
    let u = reqwest::Url::parse(&req.url)?;
    let mut target = u.path().to_string();
    if let Some(q) = u.query() {
        target.push('?');
        target.push_str(q);
    }
    let mut out = format!("{} {} HTTP/1.1\r\n", req.method, target).into_bytes();
    let mut has_host = false;
    for (k, v) in &req.headers {
        let l = k.to_ascii_lowercase();
        if matches!(l.as_str(), "content-length" | "connection" | "keep-alive" | "transfer-encoding" | "accept-encoding" | "proxy-connection") {
            continue;
        }
        has_host |= l == "host";
        out.extend_from_slice(format!("{k}: {v}\r\n").as_bytes());
    }
    if !has_host {
        out.extend_from_slice(format!("Host: {}\r\n", u.host_str().unwrap_or("")).as_bytes());
    }
    if !req.body.is_empty() || !matches!(req.method.as_str(), "GET" | "HEAD" | "OPTIONS" | "TRACE") {
        out.extend_from_slice(format!("Content-Length: {}\r\n", req.body.len()).as_bytes());
    }
    out.extend_from_slice(b"Accept-Encoding: identity\r\nConnection: close\r\n\r\n");
    out.extend_from_slice(&req.body);
    Ok(out)
}

async fn connect(state: &AppState, url: &str) -> Result<Box<dyn Io>> {
    let u = reqwest::Url::parse(url)?;
    let host = u.host_str().ok_or_else(|| anyhow!("URL has no host"))?.trim_start_matches('[').trim_end_matches(']').to_string();
    let port = u.port_or_known_default().unwrap_or(80);
    let tcp = tokio::time::timeout(Duration::from_secs(15), TcpStream::connect((host.as_str(), port)))
        .await
        .map_err(|_| anyhow!("connect timed out"))??;
    let _ = tcp.set_nodelay(true);
    if u.scheme() == "https" {
        let name = ServerName::try_from(host)?;
        Ok(Box::new(state.tls_connector.connect(name, tcp).await?))
    } else {
        Ok(Box::new(tcp))
    }
}

/// Parse a complete HTTP/1 response read until EOF.
pub fn parse_response(data: &[u8]) -> Result<RespMsg> {
    let mut headers = [httparse::EMPTY_HEADER; 128];
    let mut resp = httparse::Response::new(&mut headers);
    let n = match resp.parse(data)? {
        httparse::Status::Complete(n) => n,
        httparse::Status::Partial => bail!("incomplete response ({} bytes)", data.len()),
    };
    let status = resp.code.unwrap_or(0);
    let hdrs: Vec<(String, String)> = resp
        .headers
        .iter()
        .map(|h| (h.name.to_string(), String::from_utf8_lossy(h.value).into_owned()))
        .collect();
    let mut body = data[n..].to_vec();
    let chunked = hdrs.iter().any(|(k, v)| k.eq_ignore_ascii_case("transfer-encoding") && v.to_ascii_lowercase().contains("chunked"));
    if chunked {
        body = dechunk(&body).context("bad chunked encoding")?;
    } else if let Some(len) = hdrs.iter().find(|(k, _)| k.eq_ignore_ascii_case("content-length")).and_then(|(_, v)| v.trim().parse::<usize>().ok()) {
        body.truncate(len);
    }
    let hdrs = hdrs.into_iter().filter(|(k, _)| !k.eq_ignore_ascii_case("transfer-encoding")).collect();
    Ok(RespMsg { status, headers: hdrs, body: Bytes::from(body) })
}

/// Decode a complete chunked body (must end with the zero-size chunk).
pub fn dechunk_strict(mut data: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let line_end = data.windows(2).position(|w| w == b"\r\n")?;
        let size_str = std::str::from_utf8(&data[..line_end]).ok()?;
        let size = usize::from_str_radix(size_str.split(';').next()?.trim(), 16).ok()?;
        data = &data[line_end + 2..];
        if size == 0 {
            return Some(out);
        }
        if data.len() < size + 2 || &data[size..size + 2] != b"\r\n" {
            return None;
        }
        out.extend_from_slice(&data[..size]);
        data = &data[size + 2..];
    }
}

fn dechunk(mut data: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let line_end = data.windows(2).position(|w| w == b"\r\n")?;
        let size_str = std::str::from_utf8(&data[..line_end]).ok()?;
        let size = usize::from_str_radix(size_str.split(';').next()?.trim(), 16).ok()?;
        data = &data[line_end + 2..];
        if size == 0 {
            return Some(out);
        }
        if data.len() < size {
            out.extend_from_slice(data);
            return Some(out);
        }
        out.extend_from_slice(&data[..size]);
        data = data.get(size + 2..).unwrap_or(&[]);
    }
}

async fn read_all(io: &mut Box<dyn Io>) -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    match tokio::time::timeout(Duration::from_secs(30), io.read_to_end(&mut buf)).await {
        Ok(Ok(_)) => Ok(buf),
        // TLS peers often close without close_notify; keep what arrived.
        Ok(Err(_)) if !buf.is_empty() => Ok(buf),
        Ok(Err(e)) => Err(e.into()),
        Err(_) if !buf.is_empty() => Ok(buf),
        Err(_) => bail!("timed out waiting for the response"),
    }
}

pub struct RawResult {
    pub resp: Result<RespMsg>,
    pub ms: u64,
}

/// Send requests one after another, each on its own connection.
pub async fn sequence(state: &AppState, reqs: &[ReqMsg]) -> Vec<RawResult> {
    let mut out = Vec::new();
    for r in reqs {
        let started = Instant::now();
        let resp = async {
            let bytes = serialize(r)?;
            let mut io = connect(state, &r.url).await?;
            io.write_all(&bytes).await?;
            io.flush().await?;
            parse_response(&read_all(&mut io).await?)
        }
        .await;
        out.push(RawResult { resp, ms: started.elapsed().as_millis() as u64 });
    }
    out
}

/// Send requests in parallel with last-byte synchronisation.
pub async fn parallel(state: Arc<AppState>, reqs: Vec<ReqMsg>) -> Vec<RawResult> {
    // 1. Connect and write everything except the last byte.
    let mut prepared = Vec::new();
    let mut set = tokio::task::JoinSet::new();
    for (i, r) in reqs.iter().cloned().enumerate() {
        let st = state.clone();
        set.spawn(async move {
            let res: Result<(Box<dyn Io>, u8)> = async {
                let bytes = serialize(&r)?;
                let (head, last) = bytes.split_at(bytes.len() - 1);
                let mut io = connect(&st, &r.url).await?;
                io.write_all(head).await?;
                io.flush().await?;
                Ok((io, last[0]))
            }
            .await;
            (i, res)
        });
    }
    while let Some(Ok(x)) = set.join_next().await {
        prepared.push(x);
    }
    prepared.sort_by_key(|(i, _)| *i);
    // Give servers a moment to process the partial requests.
    tokio::time::sleep(Duration::from_millis(100)).await;

    // 2. Release every final byte together, then read the responses.
    let started = Instant::now();
    let mut tasks = Vec::new();
    for (_, res) in prepared {
        tasks.push(async move {
            match res {
                Ok((mut io, last)) => {
                    let resp = async {
                        io.write_all(&[last]).await?;
                        io.flush().await?;
                        let data = read_all(&mut io).await?;
                        parse_response(&data)
                    }
                    .await;
                    RawResult { resp, ms: started.elapsed().as_millis() as u64 }
                }
                Err(e) => RawResult { resp: Err(e), ms: 0 },
            }
        });
    }
    futures_join_all(tasks).await
}

/// Minimal join_all: polls all futures concurrently on this task so the final
/// writes go out back to back.
async fn futures_join_all<F: std::future::Future<Output = RawResult>>(futs: Vec<F>) -> Vec<RawResult> {
    use std::{pin::Pin, task::Poll};
    let mut futs: Vec<Pin<Box<F>>> = futs.into_iter().map(Box::pin).collect();
    let mut out: Vec<Option<RawResult>> = (0..futs.len()).map(|_| None).collect();
    std::future::poll_fn(|cx| {
        let mut pending = false;
        for (i, f) in futs.iter_mut().enumerate() {
            if out[i].is_some() {
                continue;
            }
            match f.as_mut().poll(cx) {
                Poll::Ready(v) => out[i] = Some(v),
                Poll::Pending => pending = true,
            }
        }
        if pending { Poll::Pending } else { Poll::Ready(()) }
    })
    .await;
    out.into_iter().map(|o| o.unwrap()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_chunked() {
        let r = parse_response(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n").unwrap();
        assert_eq!(r.status, 200);
        assert_eq!(&r.body[..], b"hello world");
        let r = parse_response(b"HTTP/1.1 404 Not Found\r\nContent-Length: 3\r\n\r\nabcdef").unwrap();
        assert_eq!(&r.body[..], b"abc");
    }

    #[test]
    fn serializes_with_framing() {
        let req = ReqMsg {
            method: "POST".into(),
            url: "https://a.test/x?y=1".into(),
            headers: vec![("Host".into(), "a.test".into()), ("Content-Length".into(), "999".into())],
            body: Bytes::from("abc"),
        };
        let s = String::from_utf8(serialize(&req).unwrap()).unwrap();
        assert!(s.starts_with("POST /x?y=1 HTTP/1.1\r\nHost: a.test\r\n"));
        assert!(s.contains("Content-Length: 3\r\n") && !s.contains("999"));
        assert!(s.ends_with("Connection: close\r\n\r\nabc"));
    }
}
