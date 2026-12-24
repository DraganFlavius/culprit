// SPDX-License-Identifier: Apache-2.0
//! Is the agent at work? A crash is seen by whoever started it, a process that
//! hangs is not: for days nobody would be watching the node.
//!
//! The daemon marks a file while it measures, and `culprit health` looks how old
//! the mark is. Kubernetes asks that way. No port has to be open for it.

use std::{
    fs::File,
    path::Path,
    time::{Duration, Instant, SystemTime},
};

use anyhow::{ensure, Context, Result};

const FILE: &str = "alive";
/// How often the mark is renewed.
const EVERY: Duration = Duration::from_secs(20);
/// The longest the agent may be busy with something else: reading a large program,
/// an API server or a disk that is slow.
const LIMIT: Duration = Duration::from_secs(180);

pub struct Heartbeat {
    file: Option<File>,
    next: Instant,
}

impl Heartbeat {
    /// Marks at once: a mark from before a restart must not count against us.
    pub fn start(state: &Path) -> Result<Self> {
        let path = state.join(FILE);
        let file = File::create(&path).with_context(|| format!("write {}", path.display()))?;
        let mut h = Self {
            file: Some(file),
            next: Instant::now(),
        };
        h.beat();
        Ok(h)
    }

    /// For reports made by hand: nobody asks.
    pub fn none() -> Self {
        Self {
            file: None,
            next: Instant::now(),
        }
    }

    pub fn beat(&mut self) {
        let Some(file) = &self.file else { return };
        if Instant::now() >= self.next {
            // If the disk is gone, the mark grows old, and that is right.
            let _ = file.set_modified(SystemTime::now());
            self.next = Instant::now() + EVERY;
        }
    }
}

pub fn check(state: &Path) -> Result<Duration> {
    let path = state.join(FILE);
    let marked = path
        .metadata()
        .and_then(|m| m.modified())
        .with_context(|| format!("read {}", path.display()))?;
    // A clock that was set back makes it lie in the future: then it is new.
    let age = marked.elapsed().unwrap_or_default();
    ensure!(
        age < LIMIT,
        "nothing measured for {} seconds",
        age.as_secs()
    );
    Ok(age)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_hanging_agent_is_noticed_and_a_new_one_is_not_blamed_for_it() {
        let dir = std::env::temp_dir().join(format!("crh-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        assert!(check(&dir).is_err(), "never started");
        let mut h = Heartbeat::start(&dir).unwrap();
        assert!(check(&dir).is_ok());
        let long_ago = SystemTime::now() - LIMIT;
        h.file.as_ref().unwrap().set_modified(long_ago).unwrap();
        let said = check(&dir).unwrap_err().to_string();
        assert_eq!(said, "nothing measured for 180 seconds");
        h.beat();
        assert!(check(&dir).is_err(), "not due yet");
        h.next = Instant::now();
        h.beat();
        assert!(check(&dir).is_ok());
        h.file.as_ref().unwrap().set_modified(long_ago).unwrap();
        Heartbeat::start(&dir).unwrap();
        assert!(check(&dir).is_ok(), "restarted");
        std::fs::remove_dir_all(dir).unwrap();
    }
}
