//! Shared file definitions for platform intent payloads (WI-M2-002, WI-M2-003, WI-M2-004).

use std::sync::Mutex;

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

/// Shared files waiting for the front end, which asks for them once it is listening. A share
/// can start the app, so it often arrives before there is anything to show it.
#[derive(Default)]
pub struct SharedFiles {
    waiting: Mutex<Vec<SharedFilePayload>>,
}

impl SharedFiles {
    /// Adds the files of one share.
    pub fn add(&self, files: Vec<SharedFilePayload>) {
        self.waiting
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .extend(files);
    }

    /// Hands over everything waiting, once.
    pub fn take(&self) -> Vec<SharedFilePayload> {
        std::mem::take(
            &mut *self
                .waiting
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()),
        )
    }
}

/// Result payload from picking files to send via the platform document picker.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PickFilesToSendResponse {
    /// List of shared files staged into cache copies or detached file descriptors.
    #[serde(default)]
    pub files: Vec<SharedFilePayload>,
}
