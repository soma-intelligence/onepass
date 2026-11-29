//! Scripted HTTP for tests: no request ever leaves the process. Each
//! expected request names a method and a URL; the answer comes back in
//! order. An unexpected request fails with `HttpError::Refused` and is
//! recorded, so a test can assert that nothing else was called.

#![allow(clippy::unwrap_used, clippy::panic)]

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use super::http::{Http, HttpError, HttpRequest, HttpResponse, Method};

/// One request as the mock saw it. Headers and body are kept so tests can
/// check what was sent; tests use fake values only.
#[derive(Debug, Clone)]
pub struct Seen {
    pub method: Method,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: String,
}

impl Seen {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

type Step = (Method, String, Result<HttpResponse, HttpError>);

#[derive(Default)]
pub struct MockHttp {
    script: Mutex<VecDeque<Step>>,
    seen: Mutex<Vec<Seen>>,
    unexpected: Mutex<Vec<String>>,
    pauses: Mutex<Vec<u64>>,
}

impl MockHttp {
    pub fn new() -> MockHttp {
        MockHttp::default()
    }

    /// Expects `method url` next and answers `status` with `body`.
    pub fn expect(&self, method: Method, url: &str, status: u16, body: &str) -> &MockHttp {
        self.expect_response(method, url, HttpResponse::new(status, body.as_bytes()))
    }

    pub fn expect_response(&self, method: Method, url: &str, resp: HttpResponse) -> &MockHttp {
        self.script
            .lock()
            .unwrap()
            .push_back((method, url.to_owned(), Ok(resp)));
        self
    }

    pub fn expect_error(&self, method: Method, url: &str, e: HttpError) -> &MockHttp {
        self.script
            .lock()
            .unwrap()
            .push_back((method, url.to_owned(), Err(e)));
        self
    }

    pub fn seen(&self) -> Vec<Seen> {
        self.seen.lock().unwrap().clone()
    }

    pub fn pauses(&self) -> Vec<u64> {
        self.pauses.lock().unwrap().clone()
    }

    /// Every scripted request was made, and no other.
    pub fn assert_done(&self) {
        let left: Vec<String> = self
            .script
            .lock()
            .unwrap()
            .iter()
            .map(|(m, u, _)| format!("{} {u}", m.as_str()))
            .collect();
        assert!(left.is_empty(), "requests not made: {left:?}");
        let extra = self.unexpected.lock().unwrap();
        assert!(extra.is_empty(), "unexpected requests: {extra:?}");
    }
}

impl Http for MockHttp {
    fn send(&self, req: HttpRequest) -> Result<HttpResponse, HttpError> {
        self.seen.lock().unwrap().push(Seen {
            method: req.method,
            url: req.url.clone(),
            headers: req
                .headers
                .iter()
                .map(|(n, v)| (n.clone(), v.as_str().to_owned()))
                .collect(),
            body: String::from_utf8_lossy(&req.body).into_owned(),
        });
        let next = self.script.lock().unwrap().pop_front();
        match next {
            Some((m, u, answer)) if m == req.method && u == req.url => answer,
            Some(other) => {
                self.unexpected.lock().unwrap().push(format!(
                    "{} {} (expected {} {})",
                    req.method.as_str(),
                    req.url,
                    other.0.as_str(),
                    other.1
                ));
                self.script.lock().unwrap().push_front(other);
                Err(HttpError::Refused)
            }
            None => {
                self.unexpected.lock().unwrap().push(format!(
                    "{} {}",
                    req.method.as_str(),
                    req.url
                ));
                Err(HttpError::Refused)
            }
        }
    }

    fn pause(&self, millis: u64) {
        self.pauses.lock().unwrap().push(millis);
    }
}

/// Lets a test keep the mock while a host owns a boxed copy.
impl Http for Arc<MockHttp> {
    fn send(&self, req: HttpRequest) -> Result<HttpResponse, HttpError> {
        self.as_ref().send(req)
    }

    fn pause(&self, millis: u64) {
        self.as_ref().pause(millis);
    }
}
