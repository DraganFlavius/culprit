// SPDX-License-Identifier: Apache-2.0
//! Address -> function and line, cached per process so each stack is resolved once.

use std::collections::HashMap;

use blazesym::{
    symbolize::{
        source::{Process, Source},
        Input, Symbolizer,
    },
    Pid,
};

#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Function {
    pub name: String,
    pub location: Option<String>,
}

#[derive(Clone)]
struct Frame {
    name: String,
    module: String,
    location: Option<String>,
}

pub struct Symbols {
    inner: Symbolizer,
    frames: HashMap<(u32, u64), Frame>,
}

/// Runtime plumbing never "owns" a cost; the code that called it does.
fn is_runtime(name: &str) -> bool {
    const PREFIX: [&str; 9] = [
        "std::", "core::", "alloc::", "<core::", "<alloc::", "<std::", "__rust", "_start", "__libc",
    ];
    PREFIX.iter().any(|p| name.starts_with(p))
        || [" as std::", " as core::", " as alloc::"]
            .iter()
            .any(|p| name.contains(p))
}

impl Symbols {
    pub fn new() -> Self {
        Self {
            inner: Symbolizer::builder().enable_inlined_fns(true).build(),
            frames: HashMap::new(),
        }
    }

    /// The application function that owns this stack: the innermost frame inside
    /// the process's own executable, else the innermost frame we could name.
    pub fn owner(&mut self, tgid: u32, exe: &str, stack: &[u64]) -> Function {
        self.resolve(tgid, stack);
        let frames: Vec<&Frame> = stack
            .iter()
            .filter_map(|ip| self.frames.get(&(tgid, *ip)))
            .collect();
        let named = |f: &&&Frame| !f.name.is_empty();
        let app = |f: &&&Frame| named(f) && f.module == exe && !is_runtime(&f.name);
        match frames
            .iter()
            .find(app)
            .or_else(|| frames.iter().find(named))
        {
            Some(f) => Function {
                name: f.name.clone(),
                location: f.location.clone(),
            },
            None => Function {
                name: "[unresolved]".into(),
                location: None,
            },
        }
    }

    /// True when `ip` belongs to application code of this process.
    pub fn is_app(&mut self, tgid: u32, exe: &str, ip: u64) -> bool {
        self.resolve(tgid, &[ip]);
        self.frames
            .get(&(tgid, ip))
            .is_some_and(|f| !f.name.is_empty() && f.module == exe && !is_runtime(&f.name))
    }

    fn resolve(&mut self, tgid: u32, stack: &[u64]) {
        let missing: Vec<u64> = stack
            .iter()
            .copied()
            .filter(|ip| !self.frames.contains_key(&(tgid, *ip)))
            .collect();
        if missing.is_empty() {
            return;
        }
        // map_files also resolves deleted binaries but needs CAP_CHECKPOINT_RESTORE;
        // the plain path is enough for everything else.
        let results = [true, false].into_iter().find_map(|map_files| {
            let mut p = Process::new(Pid::from(tgid));
            p.map_files = map_files;
            let src = Source::Process(p);
            self.inner.symbolize(&src, Input::AbsAddr(&missing)).ok()
        });
        let Some(results) = results else {
            return; // process already gone
        };
        for (ip, sym) in missing.iter().zip(results) {
            let frame = match sym.as_sym() {
                // The emitted function, not a helper inlined into it: that is the
                // unit a developer can find, profile and fix.
                Some(s) => Frame {
                    name: s.name.to_string(),
                    module: s
                        .module
                        .as_ref()
                        .map(|m| m.to_string_lossy().into_owned())
                        .unwrap_or_default(),
                    location: s.code_info.as_deref().map(|c| {
                        let file = c.file.to_string_lossy();
                        c.line
                            .map_or_else(|| file.to_string(), |l| format!("{file}:{l}"))
                    }),
                },
                None => Frame {
                    name: String::new(),
                    module: String::new(),
                    location: None,
                },
            };
            self.frames.insert((tgid, *ip), frame);
        }
    }

    pub fn forget(&mut self, tgid: u32) {
        self.frames.retain(|(t, _), _| *t != tgid);
    }

    pub fn retain(&mut self, alive: impl Fn(u32) -> bool) {
        self.frames.retain(|(t, _), _| alive(*t));
    }
}

#[cfg(test)]
mod tests {
    use super::is_runtime;

    #[test]
    fn runtime_frames_are_never_owners() {
        for n in [
            "std::io::write",
            "<i32 as std::sys::IsMinusOne>::is_minus_one",
            "__libc_start_main",
        ] {
            assert!(is_runtime(n), "{n}");
        }
        for n in ["auth_worker::verify_token", "main", "standard_deviation"] {
            assert!(!is_runtime(n), "{n}");
        }
    }
}
