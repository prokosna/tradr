//! Supervisor-authored tests for docs/06's default deny list.
//! Critical Module: boundary enforcement in tradr-vfs.
//! See docs/06-shares-and-browsing.md, "The default deny list" and
//! "How a pattern matches", and CLAUDE.md section 6.

use std::path::Path;
use tradr_core::{RelPath, RootId, Vfs, VfsError};
use tradr_vfs::NativeVfs;

fn rooted(dir: &Path) -> (NativeVfs, RootId) {
    let vfs = NativeVfs::new();
    let root = RootId::new(1);
    vfs.register_root(root, dir.to_path_buf(), false)
        .expect("register root");
    (vfs, root)
}

fn rel(s: &str) -> RelPath {
    RelPath::new(s).unwrap_or_else(|e| panic!("{s} must be a valid RelPath: {e}"))
}

// Every literal and glob docs/06 lists, each written as a path a peer
// could ask for. A miss here is a file a peer reads that the design
// says it may not.
const DENIED: &[&str] = &[
    ".ssh/config",
    ".ssh/id_rsa",
    "projects/.ssh/known_hosts",
    ".gnupg/secring.gpg",
    ".aws/credentials",
    ".kube/config",
    ".config/gcloud/credentials.db",
    ".docker/config.json",
    ".netrc",
    ".git-credentials",
    ".npmrc",
    ".pypirc",
    "server.pem",
    "certs/chain.pem",
    "server.key",
    "bundle.p12",
    "bundle.pfx",
    "release.keystore",
    "release.jks",
    ".env",
    ".env.production",
    ".env.local",
    "id_rsa",
    "id_rsa.pub",
    "id_rsa_backup",
    "id_ed25519",
    "id_ed25519_work",
    "id_ecdsa",
    "id_ecdsa.pub",
];

// docs/06 says these stay reachable. `.git`, `node_modules`, `target`
// and `__pycache__` are collapsed in listings and remain accessible, and
// `.bash_history` appears in no document at all.
const ALLOWED: &[&str] = &[
    ".git/config",
    ".git/HEAD",
    ".bash_history",
    "node_modules/left-pad/index.js",
    "target/debug/build.log",
    "__pycache__/module.pyc",
    ".config/settings.toml",
    ".config/other/file.txt",
    ".docker/daemon.json",
    "pem",
    "key",
    "notes.pem.txt",
    "my.env.txt",
    "keystore",
    "readme.md",
    "envelope.txt",
];

async fn deny_verdict(vfs: &NativeVfs, root: RootId, path: &str) -> Result<(), VfsError> {
    match vfs.open_read(root, &rel(path)).await {
        Err(VfsError::DenyListed) => Err(VfsError::DenyListed),
        _ => Ok(()),
    }
}

#[tokio::test]
async fn every_documented_pattern_is_denied() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (vfs, root) = rooted(dir.path());

    for path in DENIED {
        assert_eq!(
            deny_verdict(&vfs, root, path).await,
            Err(VfsError::DenyListed),
            "docs/06 denies {path}, and the deny list let it through"
        );
    }
}

#[tokio::test]
async fn matching_is_case_insensitive() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (vfs, root) = rooted(dir.path());

    for path in [
        "ID_RSA",
        "Id_Rsa.pub",
        ".SSH/config",
        ".Env.Production",
        "SERVER.PEM",
        "Release.JKS",
        ".NetRC",
    ] {
        assert_eq!(
            deny_verdict(&vfs, root, path).await,
            Err(VfsError::DenyListed),
            "{path} differs from a denied name only in case"
        );
    }
}

#[tokio::test]
async fn what_the_design_serves_is_not_denied() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (vfs, root) = rooted(dir.path());

    for path in ALLOWED {
        assert_eq!(
            deny_verdict(&vfs, root, path).await,
            Ok(()),
            "docs/06 keeps {path} accessible, and the deny list refused it"
        );
    }
}

#[tokio::test]
async fn a_star_does_not_cross_a_separator() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (vfs, root) = rooted(dir.path());

    assert_eq!(
        deny_verdict(&vfs, root, "pem/notes.txt").await,
        Ok(()),
        "a directory named pem is not a file matching *.pem"
    );
    assert_eq!(
        deny_verdict(&vfs, root, "id_rsa_dir/notes.txt").await,
        Err(VfsError::DenyListed),
        "id_rsa* matches a component whether it names a file or a directory"
    );
}

#[tokio::test]
async fn a_multi_component_pattern_matches_only_a_consecutive_run() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (vfs, root) = rooted(dir.path());

    assert_eq!(
        deny_verdict(&vfs, root, ".config/gcloud/x").await,
        Err(VfsError::DenyListed)
    );
    assert_eq!(
        deny_verdict(&vfs, root, "nested/.config/gcloud/x").await,
        Err(VfsError::DenyListed),
        "a run matches at any depth, not only at the Share Root"
    );
    assert_eq!(
        deny_verdict(&vfs, root, ".config/aws/gcloud/x").await,
        Ok(()),
        "the components must be consecutive"
    );
    assert_eq!(
        deny_verdict(&vfs, root, "gcloud/credentials.db").await,
        Ok(()),
        "gcloud alone is not a deny entry"
    );
}

#[tokio::test]
async fn denial_covers_every_operation_not_only_reads() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (vfs, root) = rooted(dir.path());
    let secret = rel(".ssh/id_rsa");
    let ordinary = rel("notes.txt");

    assert_eq!(
        vfs.open_write(root, &secret).await.err(),
        Some(VfsError::DenyListed)
    );
    assert_eq!(
        vfs.stat(root, &secret).await.err(),
        Some(VfsError::DenyListed)
    );
    assert_eq!(
        vfs.create_dir(root, &secret).await.err(),
        Some(VfsError::DenyListed)
    );
    assert_eq!(
        vfs.remove(root, &secret).await.err(),
        Some(VfsError::DenyListed)
    );
    assert_eq!(
        vfs.list(root, &rel(".ssh")).await.err(),
        Some(VfsError::DenyListed)
    );
    assert_eq!(
        vfs.rename(root, &secret, &ordinary).await.err(),
        Some(VfsError::DenyListed),
        "a rename must not be a way to read a denied file under another name"
    );
    assert_eq!(
        vfs.rename(root, &ordinary, &secret).await.err(),
        Some(VfsError::DenyListed),
        "nor a way to write one"
    );
}

#[tokio::test]
async fn a_listing_omits_denied_entries() {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::write(dir.path().join(".netrc"), b"secret").expect("write");
    std::fs::write(dir.path().join("id_rsa"), b"secret").expect("write");
    std::fs::write(dir.path().join("server.pem"), b"secret").expect("write");
    std::fs::write(dir.path().join(".bash_history"), b"ordinary").expect("write");
    std::fs::write(dir.path().join("readme.md"), b"ordinary").expect("write");
    std::fs::create_dir(dir.path().join(".ssh")).expect("mkdir");
    std::fs::create_dir(dir.path().join(".git")).expect("mkdir");
    let (vfs, root) = rooted(dir.path());

    let names: Vec<String> = vfs
        .list(root, &RelPath::root())
        .await
        .expect("listing the Share Root")
        .into_iter()
        .map(|entry| entry.name)
        .collect();

    for hidden in [".netrc", "id_rsa", "server.pem", ".ssh"] {
        assert!(
            !names.iter().any(|n| n == hidden),
            "docs/06: a denied entry is neither listed nor accessible, and {hidden} was listed"
        );
    }
    for shown in [".bash_history", "readme.md", ".git"] {
        assert!(
            names.iter().any(|n| n == shown),
            "{shown} is accessible under docs/06 and must appear in a listing"
        );
    }
}

// APFS and casefolded ext4/f2fs open `.ssh` under each of these spellings.
#[tokio::test]
async fn a_spelling_a_filesystem_folds_onto_a_denied_name_is_denied() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (vfs, root) = rooted(dir.path());
    for path in [
        ".\u{17f}\u{17f}h/config",
        ".\u{df}h/config",
        ".\u{1e9e}h/config",
        ".\u{212a}ube/config",
        "server.\u{212a}EY",
        ".s\u{200d}sh/config",
        ".env\u{fe0f}",
        ".e\u{ad}nv",
        "id_r\u{17f}a",
    ] {
        assert_eq!(
            deny_verdict(&vfs, root, path).await,
            Err(VfsError::DenyListed),
            "{path:?}"
        );
    }
}

#[tokio::test]
async fn ordinary_non_ascii_names_are_not_denied() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (vfs, root) = rooted(dir.path());
    for path in [
        "\u{914d}\u{7f6e}\u{56f3}.pdf",
        "stra\u{df}e.txt",
        "\u{17f}.key.txt",
        "\u{1f468}\u{200d}\u{1f469}.png",
    ] {
        assert_ne!(
            deny_verdict(&vfs, root, path).await,
            Err(VfsError::DenyListed),
            "{path:?}"
        );
    }
}

#[cfg(windows)]
mod windows_names {
    use super::*;

    // `name::$DATA` is another spelling of `name`, and `name:other` hides bytes behind it.
    #[tokio::test]
    async fn an_alternate_stream_is_never_opened() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(dir.path().join(".env"), b"SECRET").expect("write");
        std::fs::write(dir.path().join("note.txt"), b"hi").expect("write");
        let (vfs, root) = rooted(dir.path());
        for path in [".env::$DATA", "note.txt::$DATA", "note.txt:hidden"] {
            assert!(vfs.open_read(root, &rel(path)).await.is_err(), "{path}");
            assert!(vfs.stat(root, &rel(path)).await.is_err(), "{path}");
            assert!(vfs.open_write(root, &rel(path)).await.is_err(), "{path}");
            assert!(vfs.remove(root, &rel(path)).await.is_err(), "{path}");
        }
        for to in ["moved.txt:hidden", ".env::$DATA"] {
            assert!(
                vfs.rename(root, &rel("note.txt"), &rel(to)).await.is_err(),
                "{to}"
            );
        }
        assert_eq!(std::fs::read(dir.path().join(".env")).unwrap(), b"SECRET");
    }

    // Volumes that keep 8.3 names open `.ssh` as `SSH~1`; one that does not has nothing to refuse.
    #[tokio::test]
    async fn a_short_name_does_not_reach_a_denied_entry() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir(dir.path().join(".ssh")).expect("mkdir");
        std::fs::write(dir.path().join(".ssh/config"), b"SECRET").expect("write");
        let (vfs, root) = rooted(dir.path());
        if !dir.path().join("SSH~1").exists() {
            eprintln!("this volume keeps no 8.3 names");
            return;
        }
        assert!(vfs.open_read(root, &rel("SSH~1/config")).await.is_err());
        assert!(vfs.stat(root, &rel("SSH~1/config")).await.is_err());
        assert!(vfs.list(root, &rel("SSH~1")).await.is_err());
        assert!(vfs.open_write(root, &rel("SSH~1/new")).await.is_err());
        assert!(vfs.create_dir(root, &rel("SSH~1/new")).await.is_err());
        assert!(vfs.remove(root, &rel("SSH~1/config")).await.is_err());
        std::fs::write(dir.path().join("a.txt"), b"a").expect("write");
        assert!(
            vfs.rename(root, &rel("a.txt"), &rel("SSH~1/a.txt"))
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn a_short_name_does_not_reach_staging_or_the_parent_of_a_denied_entry() {
        let dir = tempfile::tempdir().expect("tempdir");
        for (parent, file) in [(".tradr-partial", "x.bin"), (".docker", "config.json")] {
            std::fs::create_dir(dir.path().join(parent)).expect("mkdir");
            std::fs::write(dir.path().join(parent).join(file), b"SECRET").expect("write");
        }
        let (vfs, root) = rooted(dir.path());
        if !dir.path().join("DOCKER~1").exists() {
            eprintln!("this volume keeps no 8.3 names");
            return;
        }
        assert!(vfs.list(root, &rel("TRADR-~1")).await.is_err());
        assert!(vfs.open_read(root, &rel("TRADR-~1/x.bin")).await.is_err());
        assert!(vfs.open_write(root, &rel("TRADR-~1/new")).await.is_err());
        assert!(vfs.create_dir(root, &rel("TRADR-~1/new")).await.is_err());
        assert!(
            vfs.open_read(root, &rel("DOCKER~1/config.json"))
                .await
                .is_err()
        );
        assert!(
            vfs.rename(root, &rel("DOCKER~1"), &rel("moved"))
                .await
                .is_err()
        );
        let listed = vfs.list(root, &rel("DOCKER~1")).await.expect("list");
        assert!(listed.is_empty(), "a denied entry was listed");
    }
}
