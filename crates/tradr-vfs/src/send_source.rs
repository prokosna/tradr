//! Which files on this device a send may read. The path comes from the user
//! interface, so nothing about it is assumed to be what a person picked.

use std::path::{Component, Path, PathBuf};

use tradr_core::VfsError;

use crate::sanitization::is_denied;

/// A directory nothing may be sent from, apart from the places inside it
/// where files wait to be sent.
#[derive(Debug)]
pub(crate) struct PrivateDir {
    pub(crate) dir: PathBuf,
    pub(crate) except: Vec<PathBuf>,
}

impl PrivateDir {
    fn holds(&self, real: &Path) -> bool {
        let is_under = |dir: &PathBuf| {
            dir.canonicalize()
                .is_ok_and(|real_dir| real.starts_with(real_dir))
        };
        is_under(&self.dir) && !self.except.iter().any(is_under)
    }
}

fn names_a_denied_entry(path: &Path) -> bool {
    let names: Vec<_> = path
        .components()
        .filter_map(|component| match component {
            Component::Normal(name) => Some(name.to_string_lossy()),
            _ => None,
        })
        .collect();
    let names: Vec<&str> = names.iter().map(|name| name.as_ref()).collect();
    is_denied(&names)
}

// A share root checks what lies below it, and a file sent by its full path is
// its own root, so the directories above it are checked here.
pub(crate) fn check(file: &Path, private: Option<&PrivateDir>) -> Result<(), VfsError> {
    let real = file.canonicalize().map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound => VfsError::NotFound,
        kind => VfsError::Io(kind),
    })?;
    if names_a_denied_entry(file)
        || names_a_denied_entry(&real)
        || private.is_some_and(|private| private.holds(&real))
    {
        return Err(VfsError::DenyListed);
    }
    Ok(())
}
