//! Whether the Mac's screen is locked: the long-running servers (`onepass
//! mcp`, `onepass ssh-agent`) keep the vault open, and give nothing behind
//! a locked screen, like the app (spec
//! `docs/superpowers/specs/2026-12-21-account-environment-and-polish-design.md`
//! 2). The other commands ask for the password each time.

/// Tests only (debug builds): the screen counts as locked while the file
/// of this name exists, and the real one is not read.
const DEV_LOCK_FILE: &str = "ONEPASS_DEV_SCREEN_LOCK_FILE";

/// Whether the screen of this login session is locked. False where the
/// system does not say: no graphical session (SSH), or not a Mac.
pub fn locked() -> bool {
    if cfg!(debug_assertions)
        && let Some(file) = std::env::var_os(DEV_LOCK_FILE)
    {
        return std::path::Path::new(&file).exists();
    }
    system_locked()
}

#[cfg(not(target_os = "macos"))]
fn system_locked() -> bool {
    false
}

#[cfg(target_os = "macos")]
fn system_locked() -> bool {
    use core_foundation::base::{CFType, TCFType};
    use core_foundation::boolean::CFBoolean;
    use core_foundation::dictionary::{CFDictionary, CFDictionaryRef};
    use core_foundation::number::CFNumber;
    use core_foundation::string::CFString;

    #[link(name = "CoreGraphics", kind = "framework")]
    unsafe extern "C" {
        /// The window server session of the caller, under the create rule;
        /// null without one.
        fn CGSessionCopyCurrentDictionary() -> CFDictionaryRef;
    }

    // SAFETY: takes nothing, returns null or a dictionary the caller owns.
    let session = unsafe { CGSessionCopyCurrentDictionary() };
    if session.is_null() {
        return false;
    }
    // SAFETY: not null, owned (create rule), and its keys are strings.
    let session: CFDictionary<CFString, CFType> =
        unsafe { CFDictionary::wrap_under_create_rule(session) };
    // The key is there only while the screen is locked.
    session
        .find(CFString::from_static_string("CGSSessionScreenIsLocked"))
        .is_some_and(|v| {
            v.downcast::<CFBoolean>().is_some_and(bool::from)
                || v.downcast::<CFNumber>()
                    .and_then(|n| n.to_i32())
                    .is_some_and(|n| n != 0)
        })
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_system_answers() {
        // Its value depends on this Mac: only that asking works.
        let _ = super::system_locked();
    }
}
