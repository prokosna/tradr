//! Which files on this device a send may read, wherever the path came from.

use std::path::{Path, PathBuf};

use tradr_core::VfsError;
use tradr_vfs::NativeVfs;

fn file_at(dir: &Path, rel: &str) -> PathBuf {
    let path = dir.join(rel);
    std::fs::create_dir_all(path.parent().expect("a parent")).expect("create the parent");
    std::fs::write(&path, b"content").expect("write the file");
    path
}

#[test]
fn an_ordinary_file_may_be_sent() {
    let home = tempfile::tempdir().expect("tempdir");
    let file = file_at(home.path(), "Documents/report.pdf");
    assert_eq!(NativeVfs::new().check_send_source(&file), Ok(()));
}

#[test]
fn a_file_inside_a_denied_directory_may_not_be_sent() {
    let home = tempfile::tempdir().expect("tempdir");
    for rel in [
        ".ssh/config",
        ".config/gcloud/credentials.db",
        ".aws/sso/cache/token.json",
    ] {
        let file = file_at(home.path(), rel);
        assert_eq!(
            NativeVfs::new().check_send_source(&file),
            Err(VfsError::DenyListed),
            "{rel}"
        );
    }
}

// The parent is what a root resolves, so only the file's own name is
// protected from being a link by the open itself.
#[cfg(unix)]
#[test]
fn a_link_does_not_lead_a_send_into_a_denied_directory() {
    let home = tempfile::tempdir().expect("tempdir");
    file_at(home.path(), ".ssh/config");
    std::os::unix::fs::symlink(home.path().join(".ssh"), home.path().join("notes"))
        .expect("create the link");

    assert_eq!(
        NativeVfs::new().check_send_source(&home.path().join("notes/config")),
        Err(VfsError::DenyListed)
    );
}

#[test]
fn this_apps_own_files_may_not_be_sent_except_what_was_staged_to_be() {
    let data = tempfile::tempdir().expect("tempdir");
    let key = file_at(data.path(), "keys/device-key");
    let staged = file_at(data.path(), "cache/shared_incoming/1/photo.jpg");
    let sibling = file_at(data.path(), "cache/webview/history");
    let vfs = NativeVfs::new().with_private_dir(
        data.path().to_path_buf(),
        vec![data.path().join("cache/shared_incoming")],
    );

    assert_eq!(vfs.check_send_source(&key), Err(VfsError::DenyListed));
    assert_eq!(vfs.check_send_source(&sibling), Err(VfsError::DenyListed));
    assert_eq!(vfs.check_send_source(&staged), Ok(()));
}

#[test]
fn a_missing_file_is_reported_as_missing() {
    let home = tempfile::tempdir().expect("tempdir");
    assert_eq!(
        NativeVfs::new().check_send_source(&home.path().join("gone.txt")),
        Err(VfsError::NotFound)
    );
}
