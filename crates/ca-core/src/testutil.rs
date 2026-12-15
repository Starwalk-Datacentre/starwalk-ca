//! Helpers for the unit tests: a private temp directory and `Paths` laid out inside it.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::paths::Paths;

static COUNTER: AtomicUsize = AtomicUsize::new(0);

/// A fresh directory under the system temp dir, removed again when dropped.
pub(crate) struct Dir(pub(crate) PathBuf);

impl Dir {
    pub(crate) fn new(tag: &str) -> Self {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!("ca-test-{}-{tag}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        let _ = std::fs::create_dir_all(&p);
        Self(p)
    }

    /// `Paths` for a single-directory install in here (`CA_HOME`), with `config/` made and the
    /// template overrides in `templates/`. Nothing is read from the real environment.
    pub(crate) fn paths(&self) -> Paths {
        let home = self.0.join("ca");
        let _ = std::fs::create_dir_all(home.join("config"));
        let env: HashMap<&str, String> = HashMap::from([
            ("CA_HOME", home.to_string_lossy().into_owned()),
            (
                "CA_TEMPLATE_DIR",
                self.0.join("templates").to_string_lossy().into_owned(),
            ),
        ]);
        Paths::resolve(&|k| env.get(k).cloned(), &|p| p.is_file())
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
