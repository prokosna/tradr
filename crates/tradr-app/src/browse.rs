//! Browse plane operations for peer directory listing and file download (docs/04-protocol.md).

use std::future::Future;

use serde::{Deserialize, Serialize};

use tradr_core::{
    Capabilities, Clock, DomainTag, KeyBinding, KeyStore, PublicIdentity, RecvStream,
    RefusalReason, RelPath, RootId, SecureChannel, SendStream, TransportError, TrustTier, UnixTime,
    UploadPaths, VersionRange, Vfs, VfsError,
};
use tradr_identity::hello::AttestationRequest;
use tradr_identity::{OsRng, SystemClock};
use tradr_proto::framing::{Frame, FrameDecoder};
use tradr_proto::message_type::MessageType;
use tradr_vfs::NativeVfs;

use crate::handshake::{HandshakeParams, perform_handshake};
use crate::send::SendItem;
use crate::upload_paths::PartialUploadPaths;

/// Information about a share visible on a peer device.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ShareInfo {
    /// The UUIDv7 share identifier.
    pub share_id: String,
    /// Human-readable label of the share.
    pub label: String,
    /// Access mode ("ro" for read-only, "rw" for read-write).
    pub mode: String,
}

/// Directory entry description returned to the frontend.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FileEntryDto {
    /// Relative filename.
    pub name: String,
    /// Type of entry: "file" or "directory".
    pub kind: String,
    /// Size in bytes.
    pub size_bytes: u64,
    /// Modification timestamp in seconds since UNIX epoch.
    pub modified: i64,
}

/// Paginated directory listing response for frontend browsing.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DirListingDto {
    /// List of file and directory entries.
    pub entries: Vec<FileEntryDto>,
    /// Cursor for requesting the next page.
    pub next_cursor: String,
    /// Total estimated number of entries in the directory.
    pub total_estimate: u64,
}

/// Authentication parameters for Browse plane operations.
pub struct BrowseAuth<'a> {
    /// Public identity of this device.
    pub identity: &'a PublicIdentity,
    /// Key store holding the device's private keys.
    pub key_store: &'a (dyn KeyStore + Sync),
    /// Current OIDC attestation token.
    pub attestation_token: String,
    /// Advertised local capabilities.
    pub capabilities: Capabilities,
    /// Optional recorder for storing devices met through a verified handshake.
    pub known_devices: Option<&'a dyn crate::known_store::KnownDeviceRecorder>,
}

struct BrowseSession {
    control_send: Box<dyn SendStream>,
    browse_send: Box<dyn SendStream>,
    browse_recv: Box<dyn RecvStream>,
    negotiated_frame_bound: u32,
}

async fn open_browse_session<F, Fut>(
    channel: &dyn SecureChannel,
    auth: &BrowseAuth<'_>,
    verify_attestation: F,
) -> Result<BrowseSession, String>
where
    F: FnOnce(AttestationRequest) -> Fut,
    Fut: Future<Output = Result<TrustTier, String>>,
{
    let (mut control_send, mut control_recv) = channel
        .open_bi()
        .await
        .map_err(|e| format!("failed to open control stream: {e}"))?;

    let clock = SystemClock;
    let not_after = UnixTime::from_secs(clock.now().as_secs() + 30 * 24 * 3600);
    let keybind_sig = auth
        .key_store
        .sign(DomainTag::KeyBind, auth.identity.agreement_pub().as_bytes())
        .map_err(|e| format!("failed to sign key binding: {e}"))?;
    let our_key_binding = KeyBinding::new(
        auth.identity.agreement_pub().clone(),
        keybind_sig,
        not_after,
    );

    let handshake_params = HandshakeParams {
        authenticated_peer: channel.peer(),
        our_channel_max_frame_size: channel.max_frame_size(),
        our_identity: auth.identity,
        our_attestation_token: auth.attestation_token.clone(),
        our_key_binding,
        our_versions: VersionRange::new(1, 1).map_err(|e| e.to_string())?,
        our_capabilities: auth.capabilities,
        known_devices: auth.known_devices,
    };

    let session = perform_handshake(
        control_send.as_mut(),
        control_recv.as_mut(),
        handshake_params,
        auth.key_store,
        &OsRng,
        &SystemClock,
        verify_attestation,
    )
    .await
    .map_err(|e| format!("handshake failed: {e}"))?;

    let (browse_send, browse_recv) = channel
        .open_bi()
        .await
        .map_err(|e| format!("failed to open browse stream: {e}"))?;

    let negotiated_frame_bound = session.peer_max_frame_size().min(channel.max_frame_size());

    Ok(BrowseSession {
        control_send,
        browse_send,
        browse_recv,
        negotiated_frame_bound,
    })
}

fn refusal_text(reason: RefusalReason) -> &'static str {
    match reason {
        RefusalReason::NoAccess => "no access to its folder",
        RefusalReason::NotFound => "it does not exist there",
        RefusalReason::AlreadyExists => "that name is already taken",
        RefusalReason::WrongKind => "a file and a folder were confused, or the folder is not empty",
        RefusalReason::NotAllowed => "that place is not allowed",
        RefusalReason::Failed => "the other device could not do it",
    }
}

// Bounded length and payload check protects against malicious frame allocations.
async fn read_exact(
    recv: &mut (impl RecvStream + ?Sized),
    mut buf: &mut [u8],
) -> Result<(), String> {
    while !buf.is_empty() {
        let n = recv
            .read(buf)
            .await
            .map_err(|e| format!("transport error: {e}"))?;
        if n == 0 {
            return Err("stream closed unexpectedly".to_string());
        }
        buf = &mut buf[n..];
    }
    Ok(())
}

async fn read_frame_or_eof(
    recv: &mut (impl RecvStream + ?Sized),
    max_frame_size: u32,
) -> Result<Option<Frame>, String> {
    let mut len_bytes = [0u8; 4];
    let mut read_bytes = 0;
    while read_bytes < 4 {
        let n = match recv.read(&mut len_bytes[read_bytes..]).await {
            Ok(n) => n,
            Err(TransportError::Closed) if read_bytes == 0 => return Ok(None),
            Err(e) => return Err(format!("transport error: {e}")),
        };
        if n == 0 {
            if read_bytes == 0 {
                return Ok(None);
            }
            return Err("stream closed unexpectedly".to_string());
        }
        read_bytes += n;
    }
    let announced = u32::from_be_bytes(len_bytes);
    if announced == 0 {
        return Err("empty frame announced".to_string());
    }
    if announced > max_frame_size {
        return Err(format!("frame oversized: {announced} > {max_frame_size}"));
    }

    let mut raw = vec![0u8; 4 + announced as usize];
    raw[..4].copy_from_slice(&len_bytes);
    read_exact(recv, &mut raw[4..]).await?;

    let mut decoder = FrameDecoder::new(max_frame_size);
    decoder.feed(&raw);
    let frame = decoder
        .next_frame()
        .map_err(|e| format!("frame decoder error: {e}"))?
        .ok_or_else(|| "incomplete frame in buffer".to_string())?;
    Ok(Some(frame))
}

#[cfg(test)]
async fn read_frame(
    recv: &mut (impl RecvStream + ?Sized),
    max_frame_size: u32,
) -> Result<Frame, String> {
    match read_frame_or_eof(recv, max_frame_size).await? {
        Some(frame) => Ok(frame),
        None => Err("stream closed unexpectedly".to_string()),
    }
}

enum Answer {
    Frame(Frame),
    Refused(RefusalReason),
    Ended,
}

async fn read_answer(
    recv: &mut (impl RecvStream + ?Sized),
    max_frame_size: u32,
) -> Result<Answer, String> {
    let maybe_frame = read_frame_or_eof(recv, max_frame_size).await?;
    let frame = match maybe_frame {
        Some(f) => f,
        None => return Ok(Answer::Ended),
    };
    if frame.type_code() == MessageType::Refused.code() {
        let refused = tradr_proto::browse::decode_refused_frame(&frame)
            .map_err(|e| format!("failed to decode Refused frame: {e}"))?;
        return Ok(Answer::Refused(refused.reason));
    }
    Ok(Answer::Frame(frame))
}

async fn read_answer_frame(
    recv: &mut (impl RecvStream + ?Sized),
    max_frame_size: u32,
    name: &str,
) -> Result<Frame, String> {
    match read_answer(recv, max_frame_size).await? {
        Answer::Frame(frame) => Ok(frame),
        Answer::Refused(reason) => {
            let text = refusal_text(reason);
            Err(format!("peer refused '{name}': {text}"))
        }
        Answer::Ended => Err(format!("peer did not answer '{name}'")),
    }
}

async fn read_refusal_or_write_error(
    recv: &mut (impl RecvStream + ?Sized),
    max_frame_size: u32,
    name: &str,
    write_err: impl std::fmt::Display,
) -> String {
    match read_answer(recv, max_frame_size).await {
        Ok(Answer::Refused(reason)) => {
            let text = refusal_text(reason);
            format!("peer refused '{name}': {text}")
        }
        _ => format!("failed to write '{name}': {write_err}"),
    }
}

/// Executes the browse plane listing operation over an open secure channel.
#[allow(clippy::too_many_arguments)]
pub async fn execute_list_peer_directory<F, Fut>(
    channel: &dyn SecureChannel,
    share_id: tradr_core::ShareId,
    path: RelPath,
    cursor: String,
    limit: u32,
    identity: &PublicIdentity,
    key_store: &(dyn KeyStore + Sync),
    attestation_token: String,
    capabilities: Capabilities,
    verify_attestation: F,
) -> Result<DirListingDto, String>
where
    F: FnOnce(AttestationRequest) -> Fut,
    Fut: Future<Output = Result<TrustTier, String>>,
{
    let auth = BrowseAuth {
        identity,
        key_store,
        attestation_token,
        capabilities,
        known_devices: None,
    };
    let mut session = open_browse_session(channel, &auth, verify_attestation).await?;

    let list_dir_msg = tradr_core::ListDir {
        share_id,
        path: path.clone(),
        cursor,
        limit,
        with_hash: false,
    };

    let frame_bytes =
        tradr_proto::browse::encode_list_dir_frame(&list_dir_msg, session.negotiated_frame_bound)
            .map_err(|e| format!("failed to encode ListDir frame: {e}"))?;
    if let Err(e) = session.browse_send.write_all(&frame_bytes).await {
        return Err(read_refusal_or_write_error(
            session.browse_recv.as_mut(),
            channel.max_frame_size(),
            path.as_str(),
            e,
        )
        .await);
    }

    let resp_frame = read_answer_frame(
        session.browse_recv.as_mut(),
        channel.max_frame_size(),
        path.as_str(),
    )
    .await?;

    let dir_listing = tradr_proto::browse::decode_dir_listing_frame(&resp_frame)
        .map_err(|e| format!("failed to decode DirListing frame: {e}"))?;

    let entries = dir_listing
        .entries
        .into_iter()
        // Any other name could not be asked for, and might not read as what it is.
        .filter(|entry| RelPath::new(&entry.name).is_ok_and(|name| name.components().count() == 1))
        .map(|entry| FileEntryDto {
            name: entry.name,
            kind: match entry.kind {
                tradr_core::EntryKind::File => "file".to_string(),
                tradr_core::EntryKind::Directory => "directory".to_string(),
            },
            size_bytes: entry.size_bytes,
            modified: entry.modified.as_secs(),
        })
        .collect();

    if let Err(e) = session.control_send.finish().await {
        eprintln!("browse directory: closing the control stream failed: {e}");
    }

    Ok(DirListingDto {
        entries,
        next_cursor: dir_listing.next_cursor,
        total_estimate: dir_listing.total_estimate,
    })
}

/// Uploads a sequence of items to a peer directory over a single browse stream.
pub async fn execute_upload_items<F, Fut>(
    channel: &dyn SecureChannel,
    share_id: tradr_core::ShareId,
    destination: RelPath,
    items: &[SendItem],
    vfs: &NativeVfs,
    auth: &BrowseAuth<'_>,
    verify_attestation: F,
) -> Result<Vec<String>, String>
where
    F: FnOnce(AttestationRequest) -> Fut,
    Fut: Future<Output = Result<TrustTier, String>>,
{
    if items.is_empty() {
        return Ok(Vec::new());
    }

    let mut session = open_browse_session(channel, auth, verify_attestation).await?;
    let mut uploaded_names = Vec::with_capacity(items.len());

    for item in items {
        let file_name = item
            .rel_path
            .as_str()
            .rsplit('/')
            .next()
            .unwrap_or(item.rel_path.as_str());

        let target_path_str = if destination.as_str().is_empty() {
            file_name.to_string()
        } else {
            format!("{}/{file_name}", destination.as_str())
        };
        let target_path = RelPath::new(&target_path_str)
            .map_err(|e| format!("invalid target path '{target_path_str}': {e}"))?;

        let write_msg = tradr_core::WriteFile {
            share_id,
            path: target_path,
            size: item.size_bytes,
            content_hash: tradr_core::ContentHash::from_bytes([0u8; 32]),
            mode: tradr_core::WriteMode::RenameIfExists,
        };

        let frame_bytes = tradr_proto::browse::encode_write_file_frame(
            &write_msg,
            session.negotiated_frame_bound,
        )
        .map_err(|e| format!("failed to encode WriteFile frame: {e}"))?;

        if let Err(write_err) = session.browse_send.write_all(&frame_bytes).await {
            return Err(read_refusal_or_write_error(
                session.browse_recv.as_mut(),
                channel.max_frame_size(),
                file_name,
                write_err,
            )
            .await);
        }

        let reader = vfs
            .open_read(item.root, &item.rel_path)
            .await
            .map_err(|e| format!("failed to open '{}' for reading: {e}", item.rel_path))?;

        let mut offset = 0u64;
        let chunk_size = 1024 * 1024;
        let mut buf = vec![0u8; chunk_size];

        while offset < item.size_bytes {
            let to_read = ((item.size_bytes - offset).min(buf.len() as u64)) as usize;
            let n = reader
                .read_at(offset, &mut buf[..to_read])
                .await
                .map_err(|e| format!("failed reading '{}': {e}", item.rel_path))?;
            if n == 0 {
                return Err(format!("unexpected EOF reading '{}'", item.rel_path));
            }
            if let Err(write_err) = session.browse_send.write_all(&buf[..n]).await {
                return Err(read_refusal_or_write_error(
                    session.browse_recv.as_mut(),
                    channel.max_frame_size(),
                    file_name,
                    write_err,
                )
                .await);
            }
            offset += n as u64;
        }

        let resp_frame = read_answer_frame(
            session.browse_recv.as_mut(),
            channel.max_frame_size(),
            file_name,
        )
        .await?;
        tradr_proto::browse::decode_ack_frame(&resp_frame)
            .map_err(|e| format!("failed to decode Ack frame: {e}"))?;
        uploaded_names.push(file_name.to_string());
    }

    if let Err(e) = session.browse_send.finish().await {
        eprintln!("upload items: closing browse send stream failed: {e}");
    }
    if let Err(e) = session.control_send.finish().await {
        eprintln!("upload items: closing control stream failed: {e}");
    }

    Ok(uploaded_names)
}

/// Creates a directory on the peer device with parent directories enabled.
pub async fn execute_make_directory<F, Fut>(
    channel: &dyn SecureChannel,
    share_id: tradr_core::ShareId,
    path: RelPath,
    auth: &BrowseAuth<'_>,
    verify_attestation: F,
) -> Result<(), String>
where
    F: FnOnce(AttestationRequest) -> Fut,
    Fut: Future<Output = Result<TrustTier, String>>,
{
    let mut session = open_browse_session(channel, auth, verify_attestation).await?;

    let mkdir_msg = tradr_core::Mkdir {
        share_id,
        path: path.clone(),
        parents: true,
    };

    let frame_bytes =
        tradr_proto::browse::encode_mkdir_frame(&mkdir_msg, session.negotiated_frame_bound)
            .map_err(|e| format!("failed to encode Mkdir frame: {e}"))?;

    if let Err(e) = session.browse_send.write_all(&frame_bytes).await {
        return Err(read_refusal_or_write_error(
            session.browse_recv.as_mut(),
            channel.max_frame_size(),
            path.as_str(),
            e,
        )
        .await);
    }

    let resp_frame = read_answer_frame(
        session.browse_recv.as_mut(),
        channel.max_frame_size(),
        path.as_str(),
    )
    .await?;
    tradr_proto::browse::decode_ack_frame(&resp_frame)
        .map_err(|e| format!("failed to decode Ack frame: {e}"))?;

    if let Err(e) = session.browse_send.finish().await {
        eprintln!("make directory: closing browse send stream failed: {e}");
    }
    if let Err(e) = session.control_send.finish().await {
        eprintln!("make directory: closing control stream failed: {e}");
    }

    Ok(())
}

/// Deletes a file or directory entry on the peer device.
pub async fn execute_delete_entry<F, Fut>(
    channel: &dyn SecureChannel,
    share_id: tradr_core::ShareId,
    path: RelPath,
    recursive: bool,
    auth: &BrowseAuth<'_>,
    verify_attestation: F,
) -> Result<(), String>
where
    F: FnOnce(AttestationRequest) -> Fut,
    Fut: Future<Output = Result<TrustTier, String>>,
{
    let mut session = open_browse_session(channel, auth, verify_attestation).await?;

    let delete_msg = tradr_core::Delete {
        share_id,
        path: path.clone(),
        recursive,
    };

    let frame_bytes =
        tradr_proto::browse::encode_delete_frame(&delete_msg, session.negotiated_frame_bound)
            .map_err(|e| format!("failed to encode Delete frame: {e}"))?;

    if let Err(e) = session.browse_send.write_all(&frame_bytes).await {
        return Err(read_refusal_or_write_error(
            session.browse_recv.as_mut(),
            channel.max_frame_size(),
            path.as_str(),
            e,
        )
        .await);
    }

    let resp_frame = read_answer_frame(
        session.browse_recv.as_mut(),
        channel.max_frame_size(),
        path.as_str(),
    )
    .await?;
    tradr_proto::browse::decode_ack_frame(&resp_frame)
        .map_err(|e| format!("failed to decode Ack frame: {e}"))?;

    if let Err(e) = session.browse_send.finish().await {
        eprintln!("delete entry: closing browse send stream failed: {e}");
    }
    if let Err(e) = session.control_send.finish().await {
        eprintln!("delete entry: closing control stream failed: {e}");
    }

    Ok(())
}

/// Renames a file or directory entry on the peer device.
pub async fn execute_rename_entry<F, Fut>(
    channel: &dyn SecureChannel,
    share_id: tradr_core::ShareId,
    from: RelPath,
    to: RelPath,
    auth: &BrowseAuth<'_>,
    verify_attestation: F,
) -> Result<(), String>
where
    F: FnOnce(AttestationRequest) -> Fut,
    Fut: Future<Output = Result<TrustTier, String>>,
{
    let mut session = open_browse_session(channel, auth, verify_attestation).await?;

    let rename_msg = tradr_core::Rename {
        share_id,
        from: from.clone(),
        to,
    };

    let frame_bytes =
        tradr_proto::browse::encode_rename_frame(&rename_msg, session.negotiated_frame_bound)
            .map_err(|e| format!("failed to encode Rename frame: {e}"))?;

    if let Err(e) = session.browse_send.write_all(&frame_bytes).await {
        return Err(read_refusal_or_write_error(
            session.browse_recv.as_mut(),
            channel.max_frame_size(),
            from.as_str(),
            e,
        )
        .await);
    }

    let resp_frame = read_answer_frame(
        session.browse_recv.as_mut(),
        channel.max_frame_size(),
        from.as_str(),
    )
    .await?;
    tradr_proto::browse::decode_ack_frame(&resp_frame)
        .map_err(|e| format!("failed to decode Ack frame: {e}"))?;

    if let Err(e) = session.browse_send.finish().await {
        eprintln!("rename entry: closing browse send stream failed: {e}");
    }
    if let Err(e) = session.control_send.finish().await {
        eprintln!("rename entry: closing control stream failed: {e}");
    }

    Ok(())
}

/// Executes the browse plane file download operation over an open secure channel.
#[allow(clippy::too_many_arguments)]
pub async fn execute_download_file<F, Fut>(
    channel: &dyn SecureChannel,
    share_id: tradr_core::ShareId,
    path: RelPath,
    vfs: &NativeVfs,
    root: RootId,
    dest: RelPath,
    identity: &PublicIdentity,
    key_store: &(dyn KeyStore + Sync),
    attestation_token: String,
    capabilities: Capabilities,
    verify_attestation: F,
) -> Result<(u64, RelPath), String>
where
    F: FnOnce(AttestationRequest) -> Fut,
    Fut: Future<Output = Result<TrustTier, String>>,
{
    let auth = BrowseAuth {
        identity,
        key_store,
        attestation_token,
        capabilities,
        known_devices: None,
    };
    let mut session = open_browse_session(channel, &auth, verify_attestation).await?;

    let read_file_msg = tradr_core::ReadFile {
        share_id,
        path: path.clone(),
        offset: 0,
        length: 0,
    };

    let frame_bytes =
        tradr_proto::browse::encode_read_file_frame(&read_file_msg, session.negotiated_frame_bound)
            .map_err(|e| format!("failed to encode ReadFile frame: {e}"))?;
    if let Err(e) = session.browse_send.write_all(&frame_bytes).await {
        return Err(read_refusal_or_write_error(
            session.browse_recv.as_mut(),
            channel.max_frame_size(),
            path.as_str(),
            e,
        )
        .await);
    }

    if let Err(e) = session.browse_send.finish().await {
        eprintln!("download file: closing the browse send stream failed: {e}");
    }

    let resp_frame = read_answer_frame(
        session.browse_recv.as_mut(),
        channel.max_frame_size(),
        path.as_str(),
    )
    .await?;

    let announced = tradr_proto::browse::decode_read_file_begin_frame(&resp_frame)
        .map_err(|e| format!("failed to decode ReadFileBegin frame: {e}"))?
        .total_size;

    // The name is the other device's, which may allow what this one must not create.
    let dest = tradr_vfs::sanitize_destination_path(dest.as_str())
        .map_err(|e| format!("the file's name cannot be used here: {e}"))?;

    // Written under `.tradr-partial` and moved into place only when whole, so
    // an interrupted download never leaves a partial file under a real name.
    let (staging_dir, staging_file) = PartialUploadPaths
        .staging()
        .map_err(|e| format!("failed to choose a staging file: {e}"))?;
    vfs.create_dir(root, &staging_dir)
        .await
        .map_err(|e| format!("failed to create the staging directory: {e}"))?;
    let received = receive_into(
        vfs,
        root,
        &staging_file,
        session.browse_recv.as_mut(),
        announced,
    )
    .await;
    let placed = match received {
        Ok(()) => place_download(vfs, root, &staging_file, &dest).await,
        Err(e) => Err(e),
    };
    if let Err(e) = remove_staging(vfs, root, &staging_dir, &staging_file).await {
        eprintln!("download file: failed to remove the staging directory: {e}");
    }
    let (total_bytes_written, target_path) = placed?;

    if let Err(e) = session.control_send.finish().await {
        eprintln!("download file: closing the control stream failed: {e}");
    }

    Ok((total_bytes_written, target_path))
}

const MAX_PLACEMENT_ATTEMPTS: usize = 32;

// Streams the rest of `recv` into `file`, returning only once it is synced. A
// stream that is not exactly `announced` bytes long is an error, not a file.
async fn receive_into(
    vfs: &NativeVfs,
    root: RootId,
    file: &RelPath,
    recv: &mut dyn tradr_core::RecvStream,
    announced: u64,
) -> Result<(), String> {
    let mut writer = vfs
        .open_write(root, file)
        .await
        .map_err(|e| format!("failed to open staging file for write: {e}"))?;
    let mut written = 0u64;
    let mut read_buf = vec![0u8; 64 * 1024];
    loop {
        let n = recv
            .read(&mut read_buf)
            .await
            .map_err(|e| format!("error reading file stream: {e}"))?;
        if n == 0 {
            break;
        }
        if n as u64 > announced - written {
            return Err(format!("the file is longer than its {announced} bytes"));
        }
        writer
            .write_at(written, &read_buf[..n])
            .await
            .map_err(|e| format!("error writing to staging file: {e}"))?;
        written += n as u64;
    }
    if written < announced {
        return Err(format!(
            "the file ended after {written} of {announced} bytes"
        ));
    }
    writer
        .sync()
        .await
        .map_err(|e| format!("failed to sync staging file: {e}"))
}

// Moves the finished staging file to a free name beside `dest`, never over an
// existing file, and returns its size and where it landed.
async fn place_download(
    vfs: &NativeVfs,
    root: RootId,
    staging_file: &RelPath,
    dest: &RelPath,
) -> Result<(u64, RelPath), String> {
    if let Some(idx) = dest.as_str().rfind('/') {
        let parent_str = &dest.as_str()[..idx];
        if !parent_str.is_empty() {
            let parent_rel = RelPath::new(parent_str)
                .map_err(|e| format!("invalid parent directory '{parent_str}': {e}"))?;
            vfs.create_dir(root, &parent_rel)
                .await
                .map_err(|e| format!("failed to create destination directory: {e}"))?;
        }
    }
    let size = vfs
        .stat(root, staging_file)
        .await
        .map_err(|e| format!("failed to read the staging file's size: {e}"))?
        .size_bytes;
    for _ in 0..MAX_PLACEMENT_ATTEMPTS {
        let target = tradr_vfs::resolve_collision(vfs, root, dest)
            .await
            .map_err(|e| format!("failed to resolve destination: {e}"))?;
        match vfs.rename_no_replace(root, staging_file, &target).await {
            Ok(()) => return Ok((size, target)),
            Err(VfsError::AlreadyExists) => continue,
            Err(e) => return Err(format!("failed to move the download into place: {e}")),
        }
    }
    Err("no free name was found for the download".to_string())
}

async fn remove_staging(
    vfs: &NativeVfs,
    root: RootId,
    dir: &RelPath,
    file: &RelPath,
) -> Result<(), VfsError> {
    match vfs.remove(root, file).await {
        Ok(()) | Err(VfsError::NotFound) => {}
        Err(e) => return Err(e),
    }
    match vfs.remove(root, dir).await {
        Ok(()) | Err(VfsError::NotFound) => Ok(()),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_recv::CountingRecvStream;

    #[tokio::test]
    async fn read_frame_refuses_oversized_announcement_before_payload() {
        let max = 64u32;
        let announced = max + 1;
        let mut stream = CountingRecvStream::new(announced.to_be_bytes().to_vec());
        let result = read_frame(&mut stream, max).await;
        let msg = result.expect_err("expected oversized frame refusal");
        assert!(msg.contains(&format!("frame oversized: {announced} > {max}")));
        // Distinguishes prefix refusal from decoder-side refusal after payload read.
        assert_eq!(stream.read_count(), 1);
    }

    // A peer that announces a little must not be able to fill the disk.
    #[tokio::test]
    async fn a_download_longer_than_announced_is_refused() {
        let dir = tempfile::tempdir().expect("tempdir");
        let vfs = NativeVfs::new();
        let root = RootId::new(1);
        vfs.register_root(root, dir.path().to_path_buf(), false)
            .expect("register root");
        let file = RelPath::new("staged").expect("rel path");

        for (announced, whole) in [(4, true), (3, false)] {
            let mut recv = CountingRecvStream::new(b"four".to_vec());
            let received = receive_into(&vfs, root, &file, &mut recv, announced).await;
            assert_eq!(received.is_ok(), whole, "{announced}: {received:?}");
        }
    }
}
