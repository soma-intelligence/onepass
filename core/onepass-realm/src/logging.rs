//! One JSON line per event on stderr. `event` is snake_case, fields are
//! typed, and nothing secret or user-identifying is ever passed in: no
//! guard id, no key, no tag, no IP.

use std::io::Write;
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{Map, Value, json};

pub fn event(level: &str, event: &str, fields: &[(&str, Value)]) {
    let mut m = Map::new();
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    m.insert("ts_ms".into(), json!(ts));
    m.insert("level".into(), json!(level));
    m.insert("event".into(), json!(event));
    for (k, v) in fields {
        m.insert((*k).into(), v.clone());
    }
    let line = Value::Object(m).to_string();
    let _ = writeln!(std::io::stderr().lock(), "{line}");
}

pub fn info(name: &str, fields: &[(&str, Value)]) {
    event("info", name, fields);
}

pub fn warn(name: &str, fields: &[(&str, Value)]) {
    event("warn", name, fields);
}

pub fn error(name: &str, fields: &[(&str, Value)]) {
    event("error", name, fields);
}
