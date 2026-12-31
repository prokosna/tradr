#![cfg(windows)]

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::SeekFrom;
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};

use tradr_core::{
    BoxFuture, DirEntry, EntryKind, Metadata, ReadAt, RelPath, RootId, UnixTime, Vfs, VfsError,
    WriteAt,
};

use crate::sanitization::{
    check_deny_list, check_deny_list_rename, check_deny_list_write, gives_away, is_denied,
    is_denied_for_write, is_windows_reserved, partial_root_rel_path,
};
use crate::send_source::PrivateDir;

#[derive(Debug, Clone)]
struct RootEntry {
    canonical_path: PathBuf,
    read_only: bool,
}

fn map_io_err(err: std::io::Error) -> VfsError {
    match err.kind() {
        std::io::ErrorKind::NotFound => VfsError::NotFound,
        std::io::ErrorKind::DirectoryNotEmpty => VfsError::WrongKind,
        std::io::ErrorKind::PermissionDenied => VfsError::Io(std::io::ErrorKind::PermissionDenied),
        std::io::ErrorKind::AlreadyExists => VfsError::Io(std::io::ErrorKind::AlreadyExists),
        _ => VfsError::Io(err.kind()),
    }
}

fn check_stat_kind(meta: &std::fs::Metadata) -> Result<EntryKind, VfsError> {
    if meta.file_type().is_symlink() {
        return Err(VfsError::UnsupportedEntry);
    }
    if meta.is_dir() {
        Ok(EntryKind::Directory)
    } else if meta.is_file() {
        Ok(EntryKind::File)
    } else {
        Err(VfsError::UnsupportedEntry)
    }
}

// Opens a reparse point itself instead of what it points to, so the handle shows its true kind.
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

// `name:stream` opens an NTFS stream, and `name::$DATA` is a second spelling of `name`. The
// rest are names a verbatim path can create but no ordinary program can then open or delete.
fn check_component(component: &str) -> Result<(), VfsError> {
    let stem = component.split('.').next().unwrap_or(component);
    if component.contains(':') || component.ends_with(['.', ' ']) || is_windows_reserved(stem) {
        return Err(VfsError::DenyListed);
    }
    Ok(())
}

fn as_strs(names: &[String]) -> Vec<&str> {
    names.iter().map(String::as_str).collect()
}

// An 8.3 short name reaches an entry under a name the caller's own deny check never saw. Only
// a path asked for by its real names can be this device's own staging.
fn check_real_names(real: &[&str], asked: &[&str]) -> Result<(), VfsError> {
    let as_asked = real.len() == asked.len()
        && real
            .iter()
            .zip(asked)
            .all(|(real, asked)| real.eq_ignore_ascii_case(asked));
    if !as_asked && is_denied(real) {
        return Err(VfsError::DenyListed);
    }
    Ok(())
}

// Answers the names the filesystem itself gives the path.
fn check_real_path(root: &RootEntry, path: &Path, asked: &[&str]) -> Result<Vec<String>, VfsError> {
    let real = path.canonicalize().map_err(map_io_err)?;
    let inside = real
        .strip_prefix(&root.canonical_path)
        .map_err(|_| VfsError::OutsideRoot)?;
    let names: Vec<String> = inside
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect();
    check_real_names(&as_strs(&names), asked)?;
    Ok(names)
}

fn resolve_components(
    root: &RootEntry,
    components: &[&str],
) -> Result<(PathBuf, Vec<String>), VfsError> {
    let mut path = root.canonical_path.clone();
    for comp in components {
        check_component(comp)?;
        path.push(comp);
        let meta = std::fs::symlink_metadata(&path).map_err(map_io_err)?;
        if meta.file_type().is_symlink() {
            return Err(VfsError::UnsupportedEntry);
        }
    }
    let real = if components.is_empty() {
        Vec::new()
    } else {
        check_real_path(root, &path, components)?
    };
    Ok((path, real))
}

fn resolve_path(root: &RootEntry, at: &RelPath) -> Result<PathBuf, VfsError> {
    let components: Vec<&str> = at.components().collect();
    resolve_components(root, &components).map(|(path, _)| path)
}

// The target itself may be absent; one that exists has to be what it is called.
fn resolve_target(root: &RootEntry, target: &str, parents: &[&str]) -> Result<PathBuf, VfsError> {
    let (parent, real_parents) = resolve_components(root, parents)?;
    let path = parent.join(target);
    check_component(target)?;
    let asked = [parents, &[target]].concat();
    check_real_names(&[&as_strs(&real_parents)[..], &[target]].concat(), &asked)?;
    match std::fs::symlink_metadata(&path) {
        Ok(meta) => {
            check_stat_kind(&meta)?;
            check_real_path(root, &path, &asked)?;
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(map_io_err(e)),
    }
    Ok(path)
}

fn check_opened(file: File) -> Result<File, VfsError> {
    let meta = file.metadata().map_err(map_io_err)?;
    match check_stat_kind(&meta)? {
        EntryKind::File => Ok(file),
        EntryKind::Directory => Err(VfsError::WrongKind),
    }
}

fn open_read_sync(root: &RootEntry, at: &RelPath) -> Result<File, VfsError> {
    check_deny_list(at)?;
    if at.as_str().is_empty() {
        return Err(VfsError::WrongKind);
    }
    let path = resolve_path(root, at)?;
    let meta = std::fs::symlink_metadata(&path).map_err(map_io_err)?;
    let kind = check_stat_kind(&meta)?;
    if kind != EntryKind::File {
        return Err(VfsError::WrongKind);
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(&path)
        .map_err(map_io_err)?;
    check_opened(file)
}

fn open_write_sync(root: &RootEntry, at: &RelPath) -> Result<File, VfsError> {
    if root.read_only {
        return Err(VfsError::ReadOnly);
    }
    check_deny_list_write(at)?;
    let components: Vec<&str> = at.components().collect();
    let Some((target, parents)) = components.split_last() else {
        return Err(VfsError::WrongKind);
    };
    let path = resolve_target(root, target, parents)?;
    if let Ok(meta) = std::fs::symlink_metadata(&path)
        && check_stat_kind(&meta)? != EntryKind::File
    {
        return Err(VfsError::WrongKind);
    }
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(&path)
        .map_err(map_io_err)?;
    check_opened(file)
}

fn stat_sync(root: &RootEntry, at: &RelPath) -> Result<Metadata, VfsError> {
    check_deny_list(at)?;
    let path = resolve_path(root, at)?;
    let meta = std::fs::symlink_metadata(&path).map_err(map_io_err)?;
    let kind = check_stat_kind(&meta)?;
    let size_bytes = if kind == EntryKind::Directory {
        0
    } else {
        meta.len()
    };
    let modified_time = meta
        .modified()
        .map_err(map_io_err)?
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    Ok(Metadata {
        kind,
        size_bytes,
        modified: UnixTime::from_secs(modified_time as i64),
    })
}

fn create_dir_sync(root: &RootEntry, at: &RelPath) -> Result<(), VfsError> {
    if root.read_only {
        return Err(VfsError::ReadOnly);
    }
    check_deny_list_write(at)?;
    if at.as_str().is_empty() {
        return Ok(());
    }

    let mut current_path = root.canonical_path.clone();
    let mut walked = Vec::new();
    let mut real: Vec<String> = Vec::new();
    for comp in at.components() {
        check_component(comp)?;
        current_path.push(comp);
        walked.push(comp);

        match std::fs::symlink_metadata(&current_path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(VfsError::UnsupportedEntry);
                }
                if !meta.is_dir() {
                    return Err(VfsError::WrongKind);
                }
                real = check_real_path(root, &current_path, &walked)?;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                real.push(comp.to_string());
                check_real_names(&as_strs(&real), &walked)?;
                std::fs::create_dir_all(&current_path).map_err(map_io_err)?;
            }
            Err(e) => return Err(map_io_err(e)),
        }
    }

    Ok(())
}

fn remove_sync(root: &RootEntry, at: &RelPath) -> Result<(), VfsError> {
    if root.read_only {
        return Err(VfsError::ReadOnly);
    }
    check_deny_list_write(at)?;
    if at.as_str().is_empty() {
        return Err(VfsError::WrongKind);
    }
    let path = resolve_path(root, at)?;
    let meta = std::fs::symlink_metadata(&path).map_err(map_io_err)?;
    let kind = check_stat_kind(&meta)?;

    match kind {
        EntryKind::Directory => {
            std::fs::remove_dir(&path).map_err(map_io_err)?;
        }
        EntryKind::File => {
            std::fs::remove_file(&path).map_err(map_io_err)?;
        }
    }
    Ok(())
}

enum RenameMode<'a> {
    Replace,
    NoReplace(&'a Mutex<()>),
}

fn rename_internal(
    root: &RootEntry,
    from: &RelPath,
    to: &RelPath,
    mode: RenameMode<'_>,
) -> Result<(), VfsError> {
    if root.read_only {
        return Err(VfsError::ReadOnly);
    }
    check_deny_list_rename(from, to)?;
    if from.as_str().is_empty() || to.as_str().is_empty() {
        return Err(VfsError::WrongKind);
    }

    let from_components: Vec<&str> = from.components().collect();
    let (from_path, from_real) = resolve_components(root, &from_components)?;
    if gives_away(&as_strs(&from_real)) {
        return Err(VfsError::DenyListed);
    }

    let to_components: Vec<&str> = to.components().collect();
    let (to_target, to_parents) = match to_components.split_last() {
        Some(pair) => pair,
        None => return Err(VfsError::NotFound),
    };

    if !to_parents.is_empty() {
        let to_parent_rel = to_parents.join("/");
        if let Ok(rel) = RelPath::new(&to_parent_rel) {
            create_dir_sync(root, &rel)?;
        }
    }

    check_component(to_target)?;
    let (to_parent, real_parents) = resolve_components(root, to_parents)?;
    check_real_names(
        &[&as_strs(&real_parents)[..], &[to_target]].concat(),
        &to_components,
    )?;
    let to_path = to_parent.join(to_target);

    match mode {
        RenameMode::Replace => {
            resolve_target(root, to_target, to_parents)?;
            std::fs::rename(&from_path, &to_path).map_err(map_io_err)?;
        }
        RenameMode::NoReplace(lock) => {
            let _guard = lock
                .lock()
                .map_err(|_| VfsError::Io(std::io::ErrorKind::Other))?;
            match std::fs::symlink_metadata(&to_path) {
                Ok(_) => return Err(VfsError::AlreadyExists),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => return Err(map_io_err(err)),
            }
            std::fs::rename(&from_path, &to_path).map_err(map_io_err)?;
        }
    }
    Ok(())
}

fn rename_sync(root: &RootEntry, from: &RelPath, to: &RelPath) -> Result<(), VfsError> {
    rename_internal(root, from, to, RenameMode::Replace)
}

fn list_dir_sync(root: &RootEntry, at: &RelPath) -> Result<Vec<DirEntry>, VfsError> {
    let asked: Vec<&str> = at.components().collect();
    let (path, real) = resolve_components(root, &asked)?;
    let meta = std::fs::symlink_metadata(&path).map_err(map_io_err)?;
    let kind = check_stat_kind(&meta)?;
    if kind != EntryKind::Directory {
        return Err(VfsError::WrongKind);
    }

    let mut entries = Vec::new();
    let parent_components = as_strs(&real);

    let read_dir = std::fs::read_dir(&path).map_err(map_io_err)?;
    for entry_res in read_dir {
        let entry = entry_res.map_err(map_io_err)?;
        let file_name = entry.file_name();
        let name_str = match file_name.to_str() {
            Some(s) => s.to_string(),
            None => return Err(VfsError::Io(std::io::ErrorKind::InvalidData)),
        };

        let mut full_components = parent_components.clone();
        full_components.push(&name_str);
        if is_denied_for_write(&full_components) {
            continue;
        }

        let entry_meta = match std::fs::symlink_metadata(entry.path()) {
            Ok(m) => m,
            Err(_) => continue,
        };

        let entry_kind = match check_stat_kind(&entry_meta) {
            Ok(k) => k,
            Err(_) => continue,
        };

        let size_bytes = if entry_kind == EntryKind::Directory {
            0
        } else {
            entry_meta.len()
        };

        let modified_time = entry_meta
            .modified()
            .map_err(map_io_err)?
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        entries.push(DirEntry {
            name: name_str,
            kind: entry_kind,
            size_bytes,
            modified: UnixTime::from_secs(modified_time as i64),
        });
    }

    Ok(entries)
}

fn list_sync(root: &RootEntry, at: &RelPath) -> Result<Vec<DirEntry>, VfsError> {
    check_deny_list(at)?;
    list_dir_sync(root, at)
}

pub struct WindowsReadHandle {
    file: tokio::sync::Mutex<tokio::fs::File>,
}

impl WindowsReadHandle {
    pub fn new(file: tokio::fs::File) -> Self {
        Self {
            file: tokio::sync::Mutex::new(file),
        }
    }
}

impl ReadAt for WindowsReadHandle {
    fn read_at<'a>(
        &'a self,
        offset: u64,
        buf: &'a mut [u8],
    ) -> BoxFuture<'a, Result<usize, VfsError>> {
        Box::pin(async move {
            use tokio::io::{AsyncReadExt, AsyncSeekExt};
            let mut file = self.file.lock().await;
            file.seek(SeekFrom::Start(offset))
                .await
                .map_err(map_io_err)?;
            let n = file.read(buf).await.map_err(map_io_err)?;
            Ok(n)
        })
    }
}

pub struct WindowsWriteHandle {
    file: tokio::fs::File,
}

impl WindowsWriteHandle {
    pub fn new(file: tokio::fs::File) -> Self {
        Self { file }
    }
}

impl WriteAt for WindowsWriteHandle {
    fn write_at<'a>(
        &'a mut self,
        offset: u64,
        buf: &'a [u8],
    ) -> BoxFuture<'a, Result<(), VfsError>> {
        Box::pin(async move {
            use tokio::io::{AsyncSeekExt, AsyncWriteExt};
            self.file
                .seek(SeekFrom::Start(offset))
                .await
                .map_err(map_io_err)?;
            self.file.write_all(buf).await.map_err(map_io_err)?;
            Ok(())
        })
    }

    fn sync<'a>(&'a mut self) -> BoxFuture<'a, Result<(), VfsError>> {
        Box::pin(async move {
            self.file.sync_all().await.map_err(map_io_err)?;
            Ok(())
        })
    }
}

#[derive(Debug, Default)]
pub struct WindowsVfs {
    roots: RwLock<HashMap<u64, RootEntry>>,
    scratch_dir: Option<PathBuf>,
    private_dir: Option<PrivateDir>,
    placement_lock: Arc<Mutex<()>>,
}

impl WindowsVfs {
    pub fn new() -> Self {
        Self {
            roots: RwLock::new(HashMap::new()),
            scratch_dir: None,
            private_dir: None,
            placement_lock: Arc::new(Mutex::new(())),
        }
    }

    /// Configures the directory where anonymous scratch files are created.
    pub fn with_scratch_dir(mut self, dir: PathBuf) -> Self {
        self.scratch_dir = Some(dir);
        self
    }

    /// Names a directory nothing may be sent from, apart from `except`: the
    /// places inside it where files wait to be sent.
    pub fn with_private_dir(mut self, dir: PathBuf, except: Vec<PathBuf>) -> Self {
        self.private_dir = Some(PrivateDir { dir, except });
        self
    }

    /// Refuses a file no send may read: one the deny list names anywhere
    /// along its path, or one in this app's private directory (docs/06).
    pub fn check_send_source(&self, file: &std::path::Path) -> Result<(), VfsError> {
        crate::send_source::check(file, self.private_dir.as_ref())
    }

    /// Allocates an anonymous scratch file for spooling temporary data.
    pub fn scratch_file(&self) -> Result<std::fs::File, VfsError> {
        match &self.scratch_dir {
            Some(dir) => tempfile::tempfile_in(dir),
            None => tempfile::tempfile_in(std::env::temp_dir()),
        }
        .map_err(map_io_err)
    }

    pub fn register_root(
        &self,
        root: RootId,
        path: PathBuf,
        read_only: bool,
    ) -> Result<(), VfsError> {
        let canonical_path = path.canonicalize().map_err(map_io_err)?;
        let mut roots = self
            .roots
            .write()
            .map_err(|_| VfsError::Io(std::io::ErrorKind::Other))?;
        roots.insert(
            root.value(),
            RootEntry {
                canonical_path,
                read_only,
            },
        );
        Ok(())
    }

    fn get_root(&self, root: RootId) -> Result<RootEntry, VfsError> {
        let roots = self
            .roots
            .read()
            .map_err(|_| VfsError::Io(std::io::ErrorKind::Other))?;
        roots.get(&root.value()).cloned().ok_or(VfsError::NotFound)
    }

    /// Lists entries in the partial staging root directory.
    pub async fn list_partial_root(&self, root: RootId) -> Result<Vec<DirEntry>, VfsError> {
        let root_entry = self.get_root(root)?;
        let at = partial_root_rel_path();
        let res = tokio::task::spawn_blocking(move || list_dir_sync(&root_entry, &at))
            .await
            .map_err(|_| VfsError::Io(std::io::ErrorKind::Other))?;
        match res {
            Ok(entries) => Ok(entries),
            Err(VfsError::NotFound) => Ok(Vec::new()),
            Err(err) => Err(err),
        }
    }

    /// Hands the operating system a received file's validated location (ADR-0026).
    pub fn host_file_path(&self, root: RootId, at: &RelPath) -> Result<PathBuf, VfsError> {
        let root_entry = self.get_root(root)?;
        let file = open_read_sync(&root_entry, at)?;
        drop(file);
        let mut path = root_entry.canonical_path;
        for component in at.components() {
            path.push(component);
        }
        Ok(path)
    }
}

impl Vfs for WindowsVfs {
    fn list<'a>(
        &'a self,
        root: RootId,
        at: &'a RelPath,
    ) -> BoxFuture<'a, Result<Vec<DirEntry>, VfsError>> {
        let at = at.clone();
        Box::pin(async move {
            let root_entry = self.get_root(root)?;
            tokio::task::spawn_blocking(move || list_sync(&root_entry, &at))
                .await
                .map_err(|_| VfsError::Io(std::io::ErrorKind::Other))?
        })
    }

    fn stat<'a>(
        &'a self,
        root: RootId,
        at: &'a RelPath,
    ) -> BoxFuture<'a, Result<Metadata, VfsError>> {
        let at = at.clone();
        Box::pin(async move {
            let root_entry = self.get_root(root)?;
            tokio::task::spawn_blocking(move || stat_sync(&root_entry, &at))
                .await
                .map_err(|_| VfsError::Io(std::io::ErrorKind::Other))?
        })
    }

    fn open_read<'a>(
        &'a self,
        root: RootId,
        at: &'a RelPath,
    ) -> BoxFuture<'a, Result<Box<dyn ReadAt>, VfsError>> {
        let at = at.clone();
        Box::pin(async move {
            let root_entry = self.get_root(root)?;
            let std_file = tokio::task::spawn_blocking(move || open_read_sync(&root_entry, &at))
                .await
                .map_err(|_| VfsError::Io(std::io::ErrorKind::Other))??;
            let tokio_file = tokio::fs::File::from_std(std_file);
            Ok(Box::new(WindowsReadHandle::new(tokio_file)) as Box<dyn ReadAt>)
        })
    }

    fn create_dir<'a>(
        &'a self,
        root: RootId,
        at: &'a RelPath,
    ) -> BoxFuture<'a, Result<(), VfsError>> {
        let at = at.clone();
        Box::pin(async move {
            let root_entry = self.get_root(root)?;
            tokio::task::spawn_blocking(move || create_dir_sync(&root_entry, &at))
                .await
                .map_err(|_| VfsError::Io(std::io::ErrorKind::Other))?
        })
    }

    fn open_write<'a>(
        &'a self,
        root: RootId,
        at: &'a RelPath,
    ) -> BoxFuture<'a, Result<Box<dyn WriteAt>, VfsError>> {
        let at = at.clone();
        Box::pin(async move {
            let root_entry = self.get_root(root)?;
            let std_file = tokio::task::spawn_blocking(move || open_write_sync(&root_entry, &at))
                .await
                .map_err(|_| VfsError::Io(std::io::ErrorKind::Other))??;
            let tokio_file = tokio::fs::File::from_std(std_file);
            Ok(Box::new(WindowsWriteHandle::new(tokio_file)) as Box<dyn WriteAt>)
        })
    }

    fn rename<'a>(
        &'a self,
        root: RootId,
        from: &'a RelPath,
        to: &'a RelPath,
    ) -> BoxFuture<'a, Result<(), VfsError>> {
        let from = from.clone();
        let to = to.clone();
        Box::pin(async move {
            let root_entry = self.get_root(root)?;
            tokio::task::spawn_blocking(move || rename_sync(&root_entry, &from, &to))
                .await
                .map_err(|_| VfsError::Io(std::io::ErrorKind::Other))?
        })
    }

    fn rename_no_replace<'a>(
        &'a self,
        root: RootId,
        from: &'a RelPath,
        to: &'a RelPath,
    ) -> BoxFuture<'a, Result<(), VfsError>> {
        let from = from.clone();
        let to = to.clone();
        Box::pin(async move {
            let root_entry = self.get_root(root)?;
            let lock = Arc::clone(&self.placement_lock);
            tokio::task::spawn_blocking(move || {
                rename_internal(&root_entry, &from, &to, RenameMode::NoReplace(&lock))
            })
            .await
            .map_err(|_| VfsError::Io(std::io::ErrorKind::Other))?
        })
    }

    fn remove<'a>(&'a self, root: RootId, at: &'a RelPath) -> BoxFuture<'a, Result<(), VfsError>> {
        let at = at.clone();
        Box::pin(async move {
            let root_entry = self.get_root(root)?;
            tokio::task::spawn_blocking(move || remove_sync(&root_entry, &at))
                .await
                .map_err(|_| VfsError::Io(std::io::ErrorKind::Other))?
        })
    }
}
