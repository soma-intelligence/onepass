//! "Watch tap to approve" over the UniFFI surface (OP-42): an iPhone and its
//! Apple Watch, the transport played by passing the blobs. Synthetic data
//! only. Run with `--features dev-fast-kdf`.

use std::path::Path;
use std::sync::Arc;

use onepass_ffi::*;
use tempfile::TempDir;

const PASSWORD: &str = "Café-étoile";
const FAST: FfiKdfParams = FfiKdfParams {
    m_kib: 8192,
    t: 1,
    p: 1,
};

fn db_path(dir: &Path) -> String {
    dir.join("onepass.db").to_string_lossy().into_owned()
}

struct Phone {
    _dir: TempDir,
    path: String,
    session: Arc<Session>,
    secret_key: String,
    keys: FfiApproverKeys,
}

fn phone() -> Phone {
    let dir = TempDir::new().unwrap();
    let path = db_path(dir.path());
    let created = create_account_with_kdf(path.clone(), PASSWORD.into(), FAST).unwrap();
    created
        .session
        .register_this_device(
            "iPhone de Camille".into(),
            FfiDeviceKind::Phone,
            FfiDeviceMode::Personal,
        )
        .unwrap();
    Phone {
        _dir: dir,
        path,
        session: created.session,
        secret_key: created.secret_key,
        keys: generate_approver_keys().unwrap(),
    }
}

fn auk(p: &Phone) -> Vec<u8> {
    verify_password(p.path.clone(), PASSWORD.into(), p.secret_key.clone()).unwrap()
}

fn body() -> FfiRequestBody {
    FfiRequestBody {
        client: "Cleon".into(),
        client_verified: true,
        action: "unlock".into(),
        details: vec![FfiDetail {
            label: "device".into(),
            value: "iPhone de Camille".into(),
        }],
        targets: Vec::new(),
        remember_allowed: false,
        strong_required: false,
        confirm_code: String::new(),
        window_minutes: None,
    }
}

/// The Watch's keys, its approver once paired, and `K_w` and `C_w`.
struct Paired {
    watch: Arc<WatchApprover>,
    k_w: Vec<u8>,
    c_w: Vec<u8>,
    guard: Vec<u8>,
}

fn pair(p: &Phone) -> Paired {
    let watch_keys = generate_approver_keys().unwrap();
    let card = approver_public_card(watch_keys.clone()).unwrap();
    assert!(!p.session.has_watch_approver().unwrap());
    let e = p
        .session
        .watch_approver_enroll(p.keys.clone(), card, auk(p))
        .unwrap();
    assert!(p.session.has_watch_approver().unwrap());
    let roles: Vec<_> = p
        .session
        .approvers()
        .unwrap()
        .into_iter()
        .map(|a| a.role)
        .collect();
    assert_eq!(roles, vec![FfiApproverRole::Watch]);

    let watch = WatchApprover::new(watch_keys, e.host_id.clone(), e.host_card.clone()).unwrap();
    let prompt = watch.open(e.pair_request.blob.clone(), Vec::new()).unwrap();
    assert_eq!(prompt.kind, FfiWatchRequestKind::Pair);
    // The key share never shows in the prompt.
    assert!(!format!("{prompt:?}").contains("transfer"));
    let k_w = watch.accept_pair(e.pair_request.blob.clone()).unwrap();
    assert_eq!(k_w.len(), 32);
    Paired {
        watch,
        k_w,
        c_w: e.c,
        guard: prompt.replay_guard,
    }
}

#[test]
fn one_tap_on_the_watch_unlocks_the_phone() {
    let p = phone();
    let paired = pair(&p);
    let expected = auk(&p);
    p.session.lock();

    let unlocker = WatchUnlocker::new(p.path.clone(), p.keys.clone()).unwrap();
    let request = unlocker.begin(body()).unwrap();
    let prompt = paired
        .watch
        .open(request.blob.clone(), paired.guard.clone())
        .unwrap();
    assert_eq!(prompt.kind, FfiWatchRequestKind::Unlock);
    assert_eq!(prompt.body.details[0].value, "iPhone de Camille");
    let answer = paired
        .watch
        .answer_unlock(request.blob.clone(), true, Some(paired.k_w.clone()))
        .unwrap();
    let got = unlocker.finish(answer, paired.c_w.clone()).unwrap();
    assert_eq!(got, expected);
    let session = unlock_with_auk(p.path.clone(), got).unwrap();
    assert!(!session.is_agent_only());

    // The same request again is refused by the Watch (replay).
    assert!(
        paired
            .watch
            .open(request.blob, prompt.replay_guard)
            .is_err()
    );
}

#[test]
fn a_decline_unlocks_nothing() {
    let p = phone();
    let paired = pair(&p);
    let unlocker = WatchUnlocker::new(p.path.clone(), p.keys.clone()).unwrap();
    let request = unlocker.begin(body()).unwrap();
    let answer = paired
        .watch
        .answer_unlock(request.blob, false, None)
        .unwrap();
    let err = unlocker.finish(answer, paired.c_w.clone()).unwrap_err();
    assert!(matches!(err, OnePassError::Validation { ref reason, .. } if reason == "denied"));
    // The wait is over: nothing more is accepted.
    assert!(unlocker.finish(Vec::new(), paired.c_w).is_err());
}

#[test]
fn a_cancelled_wait_refuses_a_late_approval() {
    let p = phone();
    let paired = pair(&p);
    let unlocker = WatchUnlocker::new(p.path.clone(), p.keys.clone()).unwrap();
    let request = unlocker.begin(body()).unwrap();
    unlocker.cancel();
    let answer = paired
        .watch
        .answer_unlock(request.blob, true, Some(paired.k_w.clone()))
        .unwrap();
    assert!(unlocker.finish(answer, paired.c_w).is_err());
}

#[test]
fn a_forgotten_watch_cannot_be_asked() {
    let p = phone();
    let paired = pair(&p);
    p.session.watch_approver_forget().unwrap();
    assert!(!p.session.has_watch_approver().unwrap());
    let unlocker = WatchUnlocker::new(p.path.clone(), p.keys.clone()).unwrap();
    assert!(matches!(
        unlocker.begin(body()),
        Err(OnePassError::NotFound)
    ));
    let _ = paired;
}

#[test]
fn another_watch_cannot_answer() {
    let p = phone();
    let paired = pair(&p);
    let unlocker = WatchUnlocker::new(p.path.clone(), p.keys.clone()).unwrap();
    let request = unlocker.begin(body()).unwrap();
    // A stranger Watch that pinned the same phone card cannot even open it.
    let enrollment_card = approver_public_card(p.keys.clone()).unwrap();
    let stranger = WatchApprover::new(
        generate_approver_keys().unwrap(),
        p.session.approvers().unwrap()[0].device_id.clone(),
        enrollment_card,
    )
    .unwrap();
    assert!(stranger.open(request.blob.clone(), Vec::new()).is_err());
    // The real Watch still can.
    let answer = paired
        .watch
        .answer_unlock(request.blob, true, Some(paired.k_w.clone()))
        .unwrap();
    assert!(unlocker.finish(answer, paired.c_w).is_ok());
}

#[test]
fn a_wrong_key_share_reports_stale() {
    let p = phone();
    let paired = pair(&p);
    let unlocker = WatchUnlocker::new(p.path.clone(), p.keys.clone()).unwrap();
    let request = unlocker.begin(body()).unwrap();
    let answer = paired
        .watch
        .answer_unlock(request.blob, true, Some(vec![9; 32]))
        .unwrap();
    assert!(matches!(
        unlocker.finish(answer, paired.c_w),
        Err(OnePassError::RemoteUnlockStale)
    ));
}
