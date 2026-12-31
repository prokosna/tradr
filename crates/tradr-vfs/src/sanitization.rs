//! Destination path sanitization and partial file path construction.

use std::fmt;
use tradr_core::{ItemId, RelPath, RelPathError, RootId, TransferId, Vfs, VfsError};
use unicode_normalization::UnicodeNormalization;

const WINDOWS_RESERVED: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

/// One component of a deny pattern.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PatternPart {
    Exact(&'static str),
    Glob(&'static str, &'static str),
}

/// docs/06-shares-and-browsing.md, "The default deny list": the patterns
/// below are the whole list and nothing besides. A pattern with more than
/// one part denies only that consecutive run of components.
pub const DENY_PATTERNS: &[&[PatternPart]] = &[
    &[PatternPart::Exact(".tradr-partial")],
    &[PatternPart::Exact(".ssh")],
    &[PatternPart::Exact(".gnupg")],
    &[PatternPart::Exact(".aws")],
    &[PatternPart::Exact(".kube")],
    &[PatternPart::Exact(".config"), PatternPart::Exact("gcloud")],
    &[
        PatternPart::Exact(".docker"),
        PatternPart::Exact("config.json"),
    ],
    &[PatternPart::Exact(".netrc")],
    &[PatternPart::Exact(".git-credentials")],
    &[PatternPart::Exact(".npmrc")],
    &[PatternPart::Exact(".pypirc")],
    &[PatternPart::Glob("", ".pem")],
    &[PatternPart::Glob("", ".key")],
    &[PatternPart::Glob("", ".p12")],
    &[PatternPart::Glob("", ".pfx")],
    &[PatternPart::Glob("", ".keystore")],
    &[PatternPart::Glob("", ".jks")],
    &[PatternPart::Exact(".env")],
    &[PatternPart::Glob(".env.", "")],
    &[PatternPart::Glob("id_rsa", "")],
    &[PatternPart::Glob("id_ed25519", "")],
    &[PatternPart::Glob("id_ecdsa", "")],
];

// Unicode's Default_Ignorable_Code_Point, which a casefolding ext4 or f2fs drops from names.
fn is_ignorable(c: char) -> bool {
    matches!(
        c,
        '\u{ad}' | '\u{34f}' | '\u{61c}' | '\u{115f}' | '\u{1160}' | '\u{17b4}' | '\u{17b5}'
            | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}' | '\u{3164}' | '\u{fe00}'..='\u{fe0f}' | '\u{feff}'
            | '\u{ffa0}' | '\u{fff0}'..='\u{fff8}' | '\u{1bca0}'..='\u{1bca3}'
            | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}'
    )
}

// Case-insensitive filesystems open `.ssh` under spellings ASCII case folding does not join.
fn fold(component: &str) -> String {
    component
        .chars()
        .filter(|c| !is_ignorable(*c))
        // The first pass is for the capital sharp s, which is its own upper case.
        .flat_map(char::to_lowercase)
        .flat_map(char::to_uppercase)
        .flat_map(char::to_lowercase)
        .collect()
}

const PARTIAL_ROOT: &str = ".tradr-partial";

// Windows ignores spaces before the first dot, so `CON .txt` is the console too.
pub(crate) fn is_windows_reserved(stem: &str) -> bool {
    let stem = stem.trim_end_matches(' ');
    WINDOWS_RESERVED
        .iter()
        .any(|reserved| reserved.eq_ignore_ascii_case(stem))
}

fn part_matches(part: &PatternPart, folded: &str) -> bool {
    match part {
        PatternPart::Exact(pattern) => folded == *pattern,
        PatternPart::Glob(prefix, suffix) => folded
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.ends_with(suffix)),
    }
}

fn pattern_matches_run(pattern: &[PatternPart], components: &[String]) -> bool {
    if components.len() < pattern.len() {
        return false;
    }
    (0..=components.len() - pattern.len()).any(|start| {
        pattern
            .iter()
            .zip(&components[start..start + pattern.len()])
            .all(|(part, comp)| part_matches(part, comp))
    })
}

/// Checks whether a component slice matches any pattern in the default deny list.
pub fn is_denied(components: &[&str]) -> bool {
    let folded: Vec<String> = components.iter().map(|c| fold(c)).collect();
    DENY_PATTERNS
        .iter()
        .any(|pattern| pattern_matches_run(pattern, &folded))
}

/// Checks whether components represent a partial transfer staging path.
pub fn is_partial_staging(components: &[&str]) -> bool {
    components.len() > 1
        && matches!(components.first(), Some(c) if c.eq_ignore_ascii_case(".tradr-partial"))
}

/// Checks whether a component slice is denied for write operations.
pub fn is_denied_for_write(components: &[&str]) -> bool {
    if is_partial_staging(components) {
        let folded: Vec<String> = components.iter().map(|c| fold(c)).collect();
        DENY_PATTERNS
            .iter()
            .filter(|p| !matches!(p.first(), Some(PatternPart::Exact(name)) if *name == ".tradr-partial"))
            .any(|pattern| pattern_matches_run(pattern, &folded))
    } else {
        is_denied(components)
    }
}

/// Whether `at` is the staging area or inside it, which only this device's own transfers may touch.
pub fn is_staging_area(at: &RelPath) -> bool {
    at.components()
        .next()
        .is_some_and(|first| fold(first) == PARTIAL_ROOT)
}

/// Whether an entry holds a denied one only by its own name, as `.docker` does for `config.json`.
pub(crate) fn gives_away(components: &[&str]) -> bool {
    let folded: Vec<String> = components.iter().map(|c| fold(c)).collect();
    DENY_PATTERNS.iter().any(|pattern| {
        (1..pattern.len()).any(|held| {
            folded.len() >= held
                && pattern
                    .iter()
                    .zip(&folded[folded.len() - held..])
                    .take(held)
                    .all(|(part, comp)| part_matches(part, comp))
        })
    })
}

/// Validates a rename: both names against the deny list, and that moving `from` would not
/// carry a denied entry to an allowed name.
pub fn check_deny_list_rename(from: &RelPath, to: &RelPath) -> Result<(), VfsError> {
    check_deny_list_write(from)?;
    check_deny_list(to)?;
    if gives_away(&from.components().collect::<Vec<_>>()) {
        return Err(VfsError::DenyListed);
    }
    Ok(())
}

/// Validates that a path is not blocked by the default deny list.
pub fn check_deny_list(at: &RelPath) -> Result<(), VfsError> {
    let components: Vec<&str> = at.components().collect();
    if is_denied_for_write(&components) {
        return Err(VfsError::DenyListed);
    }
    Ok(())
}

/// Validates that a path is not blocked by the default deny list for writes.
pub fn check_deny_list_write(at: &RelPath) -> Result<(), VfsError> {
    let components: Vec<&str> = at.components().collect();
    if is_denied_for_write(&components) {
        return Err(VfsError::DenyListed);
    }
    Ok(())
}

/// Errors encountered when sanitizing destination file paths.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SanitizationError {
    /// Path was absolute, UNC, or began with a drive letter.
    AbsolutePath,
    /// Path contained a parent directory traversal component (`..`).
    ParentTraversal,
    /// Path contained ASCII control characters or NUL.
    ControlCharacters,
    /// Path contained bidirectional overrides, embeddings, or isolates.
    BidiOverride,
    /// Path named something the deny list keeps from every peer.
    DeniedName,
    /// Path failed validation as a relative path.
    InvalidRelPath(RelPathError),
}

impl fmt::Display for SanitizationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AbsolutePath => write!(f, "destination path is absolute"),
            Self::ParentTraversal => write!(f, "destination path contains parent traversal ('..')"),
            Self::ControlCharacters => {
                write!(f, "destination path contains control characters or NUL")
            }
            Self::BidiOverride => {
                write!(
                    f,
                    "destination path contains bidirectional overrides or isolates"
                )
            }
            Self::DeniedName => write!(f, "destination path is on the deny list"),
            Self::InvalidRelPath(err) => write!(f, "invalid relative path: {err}"),
        }
    }
}

impl std::error::Error for SanitizationError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::InvalidRelPath(err) => Some(err),
            _ => None,
        }
    }
}

impl From<RelPathError> for SanitizationError {
    fn from(err: RelPathError) -> Self {
        match err {
            RelPathError::Absolute | RelPathError::DriveLetter | RelPathError::Backslash => {
                Self::AbsolutePath
            }
            RelPathError::ControlCharacter(_) => Self::ControlCharacters,
            RelPathError::MisleadingDisplay(_) => Self::BidiOverride,
            RelPathError::DotComponent(ref s) if s == ".." => Self::ParentTraversal,
            other => Self::InvalidRelPath(other),
        }
    }
}

fn is_bidi_override_char(c: char) -> bool {
    matches!(
        c,
        '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{2028}' | '\u{2029}'
    )
}

fn has_drive_prefix(s: &str) -> bool {
    let mut chars = s.chars();
    matches!(
        (chars.next(), chars.next()),
        (Some(first), Some(':')) if first.is_ascii_alphabetic()
    )
}

/// Sanitizes a raw destination path from a peer according to protocol rules.
pub fn sanitize_destination_path(raw_path: &str) -> Result<RelPath, SanitizationError> {
    let normalized: String = raw_path.nfc().collect();
    if normalized.starts_with('/') || normalized.starts_with('\\') || has_drive_prefix(&normalized)
    {
        return Err(SanitizationError::AbsolutePath);
    }
    if normalized.chars().any(|c| c.is_control()) {
        return Err(SanitizationError::ControlCharacters);
    }
    if normalized.chars().any(is_bidi_override_char) {
        return Err(SanitizationError::BidiOverride);
    }
    if normalized.split('/').any(|comp| comp == "..") {
        return Err(SanitizationError::ParentTraversal);
    }

    let mut sanitized_components = Vec::new();
    for comp in normalized.split('/') {
        let trimmed = comp.trim_end_matches(['.', ' ']);
        if trimmed.is_empty() {
            continue;
        }
        if trimmed == ".." {
            return Err(SanitizationError::ParentTraversal);
        }

        // A colon on NTFS names an alternate data stream.
        let replaced = trimmed.replace(':', "_");
        let (stem, ext) = match replaced.find('.') {
            Some(idx) => (&replaced[..idx], &replaced[idx..]),
            None => (&replaced[..], ""),
        };

        if is_windows_reserved(stem) {
            sanitized_components.push(format!("{stem}_{ext}"));
        } else {
            sanitized_components.push(replaced);
        }
    }

    if sanitized_components.is_empty() {
        return RelPath::new("").map_err(SanitizationError::from);
    }

    let names: Vec<&str> = sanitized_components.iter().map(String::as_str).collect();
    if is_denied(&names) {
        return Err(SanitizationError::DeniedName);
    }

    let joined = sanitized_components.join("/");
    RelPath::new(&joined).map_err(SanitizationError::from)
}

/// Returns the relative path for the staging root of partial transfers.
pub fn partial_root_rel_path() -> RelPath {
    RelPath::new(PARTIAL_ROOT).expect("partial root path must be a valid RelPath")
}

/// Returns the relative path for a transfer's partial directory.
pub fn partial_dir_rel_path(transfer_id: TransferId) -> RelPath {
    RelPath::new(&format!("{}/{transfer_id}", partial_root_rel_path()))
        .expect("partial directory path must be a valid RelPath")
}

/// Returns the relative path for a transfer's partial file given its item id.
pub fn partial_file_rel_path(transfer_id: TransferId, item_id: &ItemId) -> RelPath {
    RelPath::new(&format!("{}/{item_id}", partial_dir_rel_path(transfer_id)))
        .expect("partial file path must be a valid RelPath")
}

/// Resolves destination collisions by appending numeric suffixes if the file exists.
pub async fn resolve_collision(
    vfs: &(impl Vfs + ?Sized),
    root: RootId,
    rel_path: &RelPath,
) -> Result<RelPath, VfsError> {
    match vfs.stat(root, rel_path).await {
        Ok(_) => {}
        Err(VfsError::NotFound) => return Ok(rel_path.clone()),
        Err(e) => return Err(e),
    }

    let rel_str = rel_path.as_str();
    let (parent_prefix, file_name) = match rel_str.rfind('/') {
        Some(idx) => (&rel_str[..=idx], &rel_str[idx + 1..]),
        None => ("", rel_str),
    };

    let (stem, ext) = if file_name.starts_with('.') && !file_name[1..].contains('.') {
        (file_name, "")
    } else if let Some(dot_idx) = file_name.rfind('.') {
        if dot_idx > 0 {
            (&file_name[..dot_idx], &file_name[dot_idx..])
        } else {
            (file_name, "")
        }
    } else {
        (file_name, "")
    };

    for counter in 2.. {
        let candidate_rel_str = format!("{parent_prefix}{stem} ({counter}){ext}");
        let candidate_rel = RelPath::new(&candidate_rel_str)
            .map_err(|_| VfsError::Io(std::io::ErrorKind::InvalidInput))?;
        match vfs.stat(root, &candidate_rel).await {
            Ok(_) => continue,
            Err(VfsError::NotFound) => return Ok(candidate_rel),
            Err(e) => return Err(e),
        }
    }

    unreachable!("infinite sequence of counter values");
}
