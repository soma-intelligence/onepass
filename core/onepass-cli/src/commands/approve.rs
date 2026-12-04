//! `onepass approve ...`: the owner's approval of an action outside the
//! vault (agent action approval spec 2026-11-29, section 5). The CLI holds
//! no vault for this: it finds the app's relay (`onepass-mcp`) and becomes
//! it with the same arguments, so the caller's process chain, which the
//! app uses to name the client, stays the same. Exit codes are the relay's:
//! 0 approved, 1 refused, 2 no answer in time, 3 refused by the app's
//! guards, 64 usage, 69 app unreachable.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

/// `EX_UNAVAILABLE` of sysexits.h: no relay found.
pub const EXIT_NO_RELAY: u8 = 69;

/// Where the relay is: `ONEPASS_MCP_RELAY`, else the app's helper in
/// `/Applications`, else in `~/Applications`.
pub fn find_relay(env: Option<OsString>, home: Option<OsString>) -> Option<PathBuf> {
    if let Some(p) = env.filter(|p| !p.is_empty()) {
        return Some(PathBuf::from(p));
    }
    let helper = Path::new("Cleon.app/Contents/Helpers/onepass-mcp");
    let mut places = vec![Path::new("/Applications").join(helper)];
    if let Some(h) = home.filter(|h| !h.is_empty()) {
        places.push(PathBuf::from(h).join("Applications").join(helper));
    }
    places.into_iter().find(|p| p.is_file())
}

/// Becomes the relay (`exec`), or returns the exit code of a failure.
pub fn exec(args: &[OsString]) -> u8 {
    let Some(relay) = find_relay(
        std::env::var_os("ONEPASS_MCP_RELAY"),
        std::env::var_os("HOME"),
    ) else {
        eprintln!("onepass: Cleon's relay was not found; install Cleon or set ONEPASS_MCP_RELAY");
        return EXIT_NO_RELAY;
    };
    let mut cmd = std::process::Command::new(&relay);
    cmd.arg("approve").args(args);
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        // Only returns on failure.
        let _ = cmd.exec();
        eprintln!("onepass: cannot start Cleon's relay");
        EXIT_NO_RELAY
    }
    #[cfg(not(unix))]
    {
        match cmd.status() {
            Ok(s) => s.code().and_then(|c| u8::try_from(c).ok()).unwrap_or(1),
            Err(_) => {
                eprintln!("onepass: cannot start Cleon's relay");
                EXIT_NO_RELAY
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_variable_wins() {
        assert_eq!(
            find_relay(Some("/opt/relay".into()), None),
            Some(PathBuf::from("/opt/relay"))
        );
        let dir = tempfile::tempdir().unwrap();
        let helper = dir.path().join("Applications/Cleon.app/Contents/Helpers");
        std::fs::create_dir_all(&helper).unwrap();
        std::fs::write(helper.join("onepass-mcp"), "").unwrap();
        let found = find_relay(Some("".into()), Some(dir.path().into())).unwrap();
        assert!(
            found.starts_with("/Applications") || found.starts_with(dir.path()),
            "{found:?}"
        );
    }
}
