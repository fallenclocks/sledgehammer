//! Model-agnostic loopback HTTP vision/JSON helper client (`[model] screens_endpoint`).
//!
//! Speaks the standard OpenAI-compatible `/v1/chat/completions` JSON protocol over plain
//! HTTP to a strictly loopback host (`127.0.0.1`, `localhost`, or `[::1]`) using only
//! `std::net::TcpStream` (zero extra crates). Compatible with Ollama, LM Studio, llama.cpp
//! server, vLLM, or any local loopback proxy relaying to Gemini/OpenAI/Anthropic vision
//! models.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::time::Duration;

use serde_json::{json, Value};

use crate::backend::HelperRequest;
use crate::helper::{self, HelperAnswer, RawHelper, MAX_ANSWER_BYTES};

/// Maximum total HTTP response bytes read from the loopback vision server.
const MAX_HTTP_RESPONSE_BYTES: usize = MAX_ANSWER_BYTES * 2;

/// Parsed loopback HTTP endpoint (`http://<host>:<port><path>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoopbackEndpoint {
    /// Original normalized URL.
    pub url: String,
    /// Hostname (`127.0.0.1`, `localhost`, or `[::1]`).
    pub host: String,
    /// TCP port.
    pub port: u16,
    /// Request path starting with `/` (for example `/v1/chat/completions`).
    pub path: String,
}

/// Validates and parses a loopback-only HTTP URL (`http://127.0.0.1:...`,
/// `http://localhost:...`, or `http://[::1]:...`).
///
/// # Errors
/// Refuses non-`http://` schemes, empty or non-loopback hosts, whitespace/control chars,
/// or invalid port numbers.
pub fn parse_loopback_http_url(raw: &str) -> Result<LoopbackEndpoint, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b.is_ascii_control() || b == b' ') {
        return Err(
            "screens_endpoint must be a valid URL without whitespace or control characters".into(),
        );
    }
    let rest = trimmed.strip_prefix("http://").ok_or_else(|| {
        "screens_endpoint must start with http:// and target a loopback host".to_owned()
    })?;
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/v1/chat/completions"),
    };
    if authority.contains('@') {
        return Err("screens_endpoint must not embed credentials".into());
    }
    let (host, port) = if let Some(bracket_rest) = authority.strip_prefix('[') {
        let (h, tail) = bracket_rest
            .split_once(']')
            .ok_or_else(|| "screens_endpoint has an unclosed IPv6 bracket".to_owned())?;
        if h != "::1" {
            return Err(format!(
                "screens_endpoint host [{h}] must be loopback (127.0.0.1, localhost, or [::1])"
            ));
        }
        let port = if let Some(p) = tail.strip_prefix(':') {
            p.parse::<u16>()
                .map_err(|_| format!("screens_endpoint has an invalid port {p:?}"))?
        } else if tail.is_empty() {
            80
        } else {
            return Err("screens_endpoint has invalid trailing characters after [::1]".into());
        };
        ("[::1]".to_owned(), port)
    } else {
        let (h, p_opt) = match authority.rsplit_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (authority, None),
        };
        if !h.eq_ignore_ascii_case("localhost") && h != "127.0.0.1" {
            return Err(format!(
                "screens_endpoint host {h:?} must be loopback (127.0.0.1, localhost, or [::1])"
            ));
        }
        let port = match p_opt {
            Some(p) => p
                .parse::<u16>()
                .map_err(|_| format!("screens_endpoint has an invalid port {p:?}"))?,
            None => 80,
        };
        (h.to_ascii_lowercase(), port)
    };
    if port == 0 {
        return Err("screens_endpoint port must be 1..=65535".into());
    }
    let path = if path.is_empty() {
        "/v1/chat/completions".to_owned()
    } else {
        path.to_owned()
    };
    Ok(LoopbackEndpoint {
        url: format!("http://{host}:{port}{path}"),
        host,
        port,
        path,
    })
}

/// Runs one helper call against a loopback OpenAI-compatible vision endpoint.
#[must_use]
pub fn call_loopback_vision(endpoint: &LoopbackEndpoint, req: &HelperRequest) -> HelperAnswer {
    let call = &req.call;
    let Some(schema_json) = helper::schema(&call.answer_schema) else {
        return HelperAnswer::no_answer(call, "unknown answer schema");
    };
    let prompt = format!(
        "{}\n\nReturn ONLY a single JSON object conforming strictly to this JSON Schema:\n{}",
        helper::prompt_for(call, &req.input),
        schema_json.trim()
    );
    let mut content = vec![json!({ "type": "text", "text": prompt })];
    for img in &call.images {
        content.push(json!({
            "type": "image_url",
            "image_url": {
                "url": format!("data:image/jpeg;base64,{img}")
            }
        }));
    }
    let body = json!({
        "model": call.model,
        "temperature": 0.0,
        "response_format": { "type": "json_object" },
        "messages": [
            {
                "role": "user",
                "content": content
            }
        ]
    });
    let Ok(body_bytes) = serde_json::to_vec(&body) else {
        return HelperAnswer::no_answer(call, "could not serialize loopback vision request");
    };

    let raw_http = match post_http_json(endpoint, &body_bytes, req.timeout) {
        Ok(b) => b,
        Err(e) => return HelperAnswer::no_answer(call, e),
    };
    let parsed: Value = match serde_json::from_slice(&raw_http) {
        Ok(v) => v,
        Err(e) => {
            return HelperAnswer::no_answer(
                call,
                format!("loopback vision endpoint returned invalid JSON: {e}"),
            )
        }
    };
    if let Some(err) = parsed.get("error") {
        let msg = err
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("loopback vision endpoint reported an error");
        return HelperAnswer::no_answer(call, msg);
    }
    let Some(msg_content) = extract_assistant_text(&parsed) else {
        return HelperAnswer::no_answer(
            call,
            "loopback vision response contained no choices[0].message.content",
        );
    };
    let trimmed = strip_json_fence(msg_content.trim());
    match serde_json::from_str::<Value>(trimmed) {
        Ok(val) => helper::finish(call, RawHelper::Json(val), Some(0.0)),
        Err(e) => helper::finish(
            call,
            RawHelper::Nothing(format!("loopback vision answer was not valid JSON: {e}")),
            Some(0.0),
        ),
    }
}

fn extract_assistant_text(v: &Value) -> Option<String> {
    let msg = v.get("choices")?.as_array()?.first()?.get("message")?;
    if let Some(s) = msg.get("content").and_then(Value::as_str) {
        return Some(s.to_owned());
    }
    if let Some(parts) = msg.get("content").and_then(Value::as_array) {
        let joined: String = parts
            .iter()
            .filter_map(|p| p.get("text").and_then(Value::as_str))
            .collect::<Vec<_>>()
            .join("\n");
        if !joined.is_empty() {
            return Some(joined);
        }
    }
    None
}

fn strip_json_fence(s: &str) -> &str {
    let s = s.trim();
    if let Some(rest) = s.strip_prefix("```json").or_else(|| s.strip_prefix("```")) {
        if let Some(inner) = rest.trim().strip_suffix("```") {
            return inner.trim();
        }
    }
    s
}

fn post_http_json(
    endpoint: &LoopbackEndpoint,
    body: &[u8],
    timeout: Duration,
) -> Result<Vec<u8>, String> {
    let connect_host = endpoint.host.trim_matches(|c| c == '[' || c == ']');
    let addrs: Vec<SocketAddr> = (connect_host, endpoint.port)
        .to_socket_addrs()
        .map_err(|e| format!("cannot resolve {}: {e}", endpoint.url))?
        .filter(|a| a.ip().is_loopback())
        .collect();
    let Some(&addr) = addrs.first() else {
        return Err(format!(
            "{} did not resolve to a loopback address",
            endpoint.url
        ));
    };
    let mut stream = TcpStream::connect_timeout(&addr, timeout.min(Duration::from_secs(10)))
        .map_err(|e| format!("cannot connect to {}: {e}", endpoint.url))?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout.min(Duration::from_secs(30))));

    let header = format!(
        "POST {} HTTP/1.1\r\nHost: {}:{}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        endpoint.path,
        endpoint.host,
        endpoint.port,
        body.len()
    );
    stream
        .write_all(header.as_bytes())
        .and_then(|()| stream.write_all(body))
        .map_err(|e| format!("failed writing HTTP request to {}: {e}", endpoint.url))?;

    let mut raw = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if raw.len() + n > MAX_HTTP_RESPONSE_BYTES {
                    return Err("loopback vision response exceeded maximum size".into());
                }
                raw.extend_from_slice(&chunk[..n]);
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => {
                return Err(format!(
                    "failed reading HTTP response from {}: {e}",
                    endpoint.url
                ))
            }
        }
    }
    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "malformed HTTP response from loopback vision endpoint".to_owned())?;
    let head = std::str::from_utf8(&raw[..sep])
        .map_err(|_| "non-UTF-8 HTTP headers from loopback vision endpoint".to_owned())?;
    let status_line = head.lines().next().unwrap_or("");
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    if !(200..300).contains(&status_code) {
        return Err(format!(
            "loopback vision endpoint returned HTTP {status_code}"
        ));
    }
    let is_chunked = head.lines().any(|l| {
        let low = l.to_ascii_lowercase();
        low.starts_with("transfer-encoding:") && low.contains("chunked")
    });
    let payload = &raw[sep + 4..];
    if is_chunked {
        decode_chunked(payload)
    } else {
        Ok(payload.to_vec())
    }
}

fn decode_chunked(mut src: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    loop {
        let Some(crlf) = src.windows(2).position(|w| w == b"\r\n") else {
            return Err("truncated chunked HTTP response".into());
        };
        let size_str = std::str::from_utf8(&src[..crlf])
            .map_err(|_| "invalid chunk size".to_owned())?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let n = usize::from_str_radix(size_str, 16)
            .map_err(|_| format!("invalid hex chunk size {size_str:?}"))?;
        src = &src[crlf + 2..];
        if n == 0 {
            break;
        }
        if src.len() < n + 2 {
            return Err("truncated chunk body".into());
        }
        out.extend_from_slice(&src[..n]);
        src = &src[n + 2..];
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use std::net::TcpListener;

    use super::*;
    use crate::helper::{HelperCall, Outcome, READ_SCREEN_HELPER, READ_SCREEN_SCHEMA_V2};

    #[test]
    fn parses_loopback_urls_and_rejects_remote_hosts() {
        let ep = parse_loopback_http_url("http://127.0.0.1:11434/v1/chat/completions").unwrap();
        assert_eq!(ep.host, "127.0.0.1");
        assert_eq!(ep.port, 11434);
        assert_eq!(ep.path, "/v1/chat/completions");

        assert!(parse_loopback_http_url("http://localhost:8080/v1/chat/completions").is_ok());
        assert!(parse_loopback_http_url("http://[::1]:8080/v1/chat/completions").is_ok());

        for bad in [
            "https://127.0.0.1:11434/v1/chat/completions",
            "http://example.com:8080/v1/chat/completions",
            "http://192.168.1.5:11434/v1/chat/completions",
            "http://user:pass@127.0.0.1:11434/v1/chat/completions",
            "http://127.0.0.1:0/v1/chat/completions",
        ] {
            assert!(parse_loopback_http_url(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn round_trips_openai_compatible_vision_read_screen_answer() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let _ = sock.set_read_timeout(Some(Duration::from_secs(2)));
            let mut req_bytes = Vec::new();
            let mut tmp = [0u8; 4096];
            let mut expected_total: Option<usize> = None;
            loop {
                let n = sock.read(&mut tmp).unwrap();
                if n == 0 {
                    break;
                }
                req_bytes.extend_from_slice(&tmp[..n]);
                if expected_total.is_none() {
                    if let Some(sep) = req_bytes.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = std::str::from_utf8(&req_bytes[..sep]).unwrap();
                        let cl = head
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.eq_ignore_ascii_case("content-length")
                                    .then(|| v.trim().parse::<usize>().ok())
                                    .flatten()
                            })
                            .unwrap_or(0);
                        expected_total = Some(sep + 4 + cl);
                    }
                }
                if let Some(want) = expected_total {
                    if req_bytes.len() >= want {
                        break;
                    }
                }
            }
            let req_text = String::from_utf8_lossy(&req_bytes);
            assert!(req_text.contains("POST /v1/chat/completions HTTP/1.1"));
            assert!(req_text.contains("data:image/jpeg;base64,/9j/2Q=="));
            let answer_json = json!({
                "state": "hud",
                "confidence": 0.95,
                "values": [{ "id": "ammo", "shown": "030", "number": 30, "unit": "" }],
                "hazards": []
            })
            .to_string();
            let resp_body = json!({
                "choices": [{
                    "message": { "role": "assistant", "content": answer_json }
                }]
            })
            .to_string();
            let http = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                resp_body.len(),
                resp_body
            );
            sock.write_all(http.as_bytes()).unwrap();
        });

        let ep = parse_loopback_http_url(&format!("http://{addr}/v1/chat/completions")).unwrap();
        let input = json!({ "game": "Test", "states": [{ "id": "hud" }] });
        let call = HelperCall::new(
            "rs-1",
            READ_SCREEN_HELPER,
            "qwen2.5-vl",
            input.clone(),
            READ_SCREEN_SCHEMA_V2,
        )
        .with_images(vec!["/9j/2Q==".into()]);
        let ans = call_loopback_vision(
            &ep,
            &HelperRequest {
                call,
                input,
                timeout: Duration::from_secs(5),
            },
        );
        server.join().unwrap();
        assert_eq!(ans.outcome, Outcome::Answer, "{ans:?}");
        assert_eq!(ans.answer.as_ref().unwrap()["state"], "hud");
    }
}
