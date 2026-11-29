//! The HTTP the providers speak, without doing any: the core builds
//! requests and reads answers, the caller sends them (spec principle 1).
//!
//! Headers and bodies carry secrets (admin keys, new keys). Their `Debug`
//! form prints header names and body lengths only.

use std::fmt;

use serde::de::DeserializeOwned;
use zeroize::Zeroizing;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    Get,
    Post,
    Delete,
}

impl Method {
    pub fn as_str(self) -> &'static str {
        match self {
            Method::Get => "GET",
            Method::Post => "POST",
            Method::Delete => "DELETE",
        }
    }
}

/// One request to a provider. `url` never holds a secret.
pub struct HttpRequest {
    pub method: Method,
    pub url: String,
    pub headers: Vec<(String, Zeroizing<String>)>,
    pub body: Zeroizing<Vec<u8>>,
}

impl HttpRequest {
    pub fn new(method: Method, url: String) -> HttpRequest {
        HttpRequest {
            method,
            url,
            headers: Vec::new(),
            body: Zeroizing::new(Vec::new()),
        }
    }

    pub fn header(mut self, name: &str, value: &str) -> HttpRequest {
        self.headers
            .push((name.to_owned(), Zeroizing::new(value.to_owned())));
        self
    }

    pub fn bearer(self, token: &str) -> HttpRequest {
        let value = Zeroizing::new(format!("Bearer {token}"));
        self.header("authorization", &value)
    }

    pub fn json(mut self, body: &serde_json::Value) -> HttpRequest {
        self.body = Zeroizing::new(body.to_string().into_bytes());
        self.header("content-type", "application/json")
    }

    pub fn form(mut self, pairs: &[(&str, &str)]) -> HttpRequest {
        let mut out = Zeroizing::new(String::new());
        for (i, (k, v)) in pairs.iter().enumerate() {
            if i > 0 {
                out.push('&');
            }
            form_escape(k, &mut out);
            out.push('=');
            form_escape(v, &mut out);
        }
        self.body = Zeroizing::new(out.as_bytes().to_vec());
        self.header("content-type", "application/x-www-form-urlencoded")
    }
}

/// `application/x-www-form-urlencoded` escape of one key or value.
fn form_escape(s: &str, out: &mut String) {
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'*' => {
                out.push(char::from(b));
            }
            b' ' => out.push('+'),
            _ => {
                out.push_str(&format!("%{b:02X}"));
            }
        }
    }
}

impl fmt::Debug for HttpRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let names: Vec<&str> = self.headers.iter().map(|(n, _)| n.as_str()).collect();
        f.debug_struct("HttpRequest")
            .field("method", &self.method)
            .field("url", &self.url)
            .field("headers", &names)
            .field("body_len", &self.body.len())
            .finish()
    }
}

/// One answer. The body may hold a new secret: it stays zeroizing.
pub struct HttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Zeroizing<Vec<u8>>,
}

impl HttpResponse {
    pub fn new(status: u16, body: &[u8]) -> HttpResponse {
        HttpResponse {
            status,
            headers: Vec::new(),
            body: Zeroizing::new(body.to_vec()),
        }
    }

    pub fn with_header(mut self, name: &str, value: &str) -> HttpResponse {
        self.headers.push((name.to_owned(), value.to_owned()));
        self
    }

    /// First header of that name, case-insensitive.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    pub fn ok(&self) -> bool {
        (200..300).contains(&self.status)
    }

    /// The body as `T`. A parse error says nothing of the body.
    pub(crate) fn parse<T: DeserializeOwned>(&self) -> Option<T> {
        serde_json::from_slice(&self.body).ok()
    }
}

impl fmt::Debug for HttpResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let names: Vec<&str> = self.headers.iter().map(|(n, _)| n.as_str()).collect();
        f.debug_struct("HttpResponse")
            .field("status", &self.status)
            .field("headers", &names)
            .field("body_len", &self.body.len())
            .finish()
    }
}

/// Why a request got no answer. Never carries text from the network.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpError {
    Offline,
    Tls,
    Refused,
    TooLarge,
}

impl fmt::Display for HttpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            HttpError::Offline => "provider unreachable",
            HttpError::Tls => "TLS failure",
            HttpError::Refused => "request refused before sending",
            HttpError::TooLarge => "answer too large",
        })
    }
}

/// What the caller gives the engine: one blocking request at a time.
pub trait Http {
    fn send(&self, req: HttpRequest) -> Result<HttpResponse, HttpError>;

    /// Waits between two verification attempts (Azure propagation). The
    /// default does not wait, which suits tests.
    fn pause(&self, _millis: u64) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_hides_headers_and_bodies() {
        let req = HttpRequest::new(Method::Post, "https://x.test/a".into())
            .bearer("tok-SECRET-123")
            .form(&[("client_secret", "pw SECRET&=")]);
        let d = format!("{req:?}");
        assert!(!d.contains("SECRET"), "{d}");
        assert!(d.contains("authorization"));
        assert_eq!(
            std::str::from_utf8(&req.body).unwrap(),
            "client_secret=pw+SECRET%26%3D"
        );
        let resp = HttpResponse::new(200, b"{\"k\":\"SECRET\"}").with_header("x", "y");
        assert!(!format!("{resp:?}").contains("SECRET"));
        assert_eq!(resp.header("X"), Some("y"));
    }
}
