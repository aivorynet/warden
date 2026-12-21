//! The Microsoft Store rating request. Only the Store package asks, at a success moment in the
//! window (a rotation that the user started), at most once per version. The state lives in
//! `review.json` in the config directory.

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Store review page of Aivory Warden.
pub const REVIEW_LINK: &str = "ms-windows-store://review/?ProductId=9MZ0VQZ1V112";

/// What the app remembers about the rating request.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ReviewState {
    /// First start of the desktop app.
    pub first_seen: Option<DateTime<Utc>>,
    /// App version that last asked.
    pub asked_version: Option<String>,
}

/// The success-moment rule. The caller runs it only after a rotation that succeeded.
pub fn should_ask(
    store_build: bool,
    state: &ReviewState,
    now: DateTime<Utc>,
    version: &str,
) -> bool {
    store_build
        && state
            .first_seen
            .is_some_and(|first| now - first >= Duration::days(1))
        && state.asked_version.as_deref() != Some(version)
}

/// Path of the state file in the config directory.
pub fn path(config: &Path) -> PathBuf {
    config.join("review.json")
}

/// Load the file. A missing or bad file gives an empty state.
pub fn load(path: &Path) -> ReviewState {
    std::fs::read(path)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

fn save(path: &Path, state: &ReviewState) -> Result<(), String> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    }
    let body = serde_json::to_vec_pretty(state).map_err(|e| e.to_string())?;
    std::fs::write(path, body).map_err(|e| e.to_string())
}

/// Record the first start of the app. Later calls keep the first time.
pub fn remember_first_seen(path: &Path, now: DateTime<Utc>) {
    let mut state = load(path);
    if state.first_seen.is_none() {
        state.first_seen = Some(now);
        // A write failure only delays the request to a later start.
        let _ = save(path, &state);
    }
}

/// True when the window may ask now. The version is recorded first, so it asks once.
pub fn take(path: &Path, store_build: bool, now: DateTime<Utc>, version: &str) -> bool {
    let mut state = load(path);
    if !should_ask(store_build, &state, now, version) {
        return false;
    }
    state.asked_version = Some(version.to_owned());
    save(path, &state).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn day(d: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2027, 1, d, 10, 0, 0).unwrap()
    }

    #[test]
    fn first_time_asks_second_time_does_not_until_a_new_version() {
        let dir = std::env::temp_dir().join(format!("warden-review-{}", std::process::id()));
        let p = path(&dir);
        remember_first_seen(&p, day(1));
        remember_first_seen(&p, day(3));
        assert_eq!(load(&p).first_seen, Some(day(1)));
        assert!(take(&p, true, day(3), "1.0.0"));
        assert!(!take(&p, true, day(9), "1.0.0"));
        assert!(take(&p, true, day(9), "1.1.0"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn too_early_or_not_the_store_build_does_not_ask() {
        let state = ReviewState {
            first_seen: Some(day(1)),
            asked_version: None,
        };
        assert!(should_ask(true, &state, day(2), "1.0.0"));
        assert!(!should_ask(true, &state, day(1), "1.0.0"));
        assert!(!should_ask(false, &state, day(5), "1.0.0"));
        assert!(!should_ask(true, &ReviewState::default(), day(5), "1.0.0"));
    }
}
