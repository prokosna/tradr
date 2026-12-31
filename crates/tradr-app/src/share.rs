//! Shared file definitions for platform intent payloads (WI-M2-002, WI-M2-003, WI-M2-004).

use serde::{Deserialize, Serialize};

/// A shared file entry received from the platform share sheet.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SharedFilePayload {
    /// Display name of the file.
    pub name: String,
    /// Size in bytes.
    pub size: u64,
    /// Absolute filesystem path in the application cache directory.
    pub cache_path: Option<String>,
    /// Detached raw file descriptor integer for large files.
    pub fd: Option<i32>,
    /// Opaque identifier into the plugin registry staged and sent back by the frontend.
    #[serde(default)]
    pub adopted_id: Option<String>,
}

/// What the platform pushes each time another app shares files into this one.
///
/// It names no destination: the person picks the device, so an app that forges
/// a share can put files in front of them and never send any.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ShareIntent {
    /// The files, opened or copied before the sharing app's grant ran out.
    #[serde(default)]
    pub files: Vec<SharedFilePayload>,
}

/// Result payload from picking files to send via the platform document picker.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PickFilesToSendResponse {
    /// List of shared files staged into cache copies or detached file descriptors.
    #[serde(default)]
    pub files: Vec<SharedFilePayload>,
}
