//! End-to-end file transfer session engine (docs/04-protocol.md, "The Data plane").
//! Drives chunk requests, stream parsing, partial-file writes, and atomic placement.

use std::fmt;

use tradr_core::{
    ChunkDataHeader, ChunkIndex, ChunkRequest, ContentHash, ContentVerifier, ItemComplete, ItemId,
    ItemResumption, REFERENCE_CHUNK_SIZE_BYTES, ReadAt, RecvStream, RelPath, RootId, SendStream,
    TransferId, TransportError, Vfs, VfsError,
};
use tradr_integrity::{OutboardBuilder, slice_from_window};
use tradr_proto::data::{
    TransferFrameError, decode_chunk_data_header_frame, decode_chunk_request_frame,
    decode_chunk_rerequest_frame, decode_item_complete_frame, encode_chunk_data_header_frame,
    encode_chunk_request_frame, encode_item_complete_frame,
};
use tradr_proto::framing::{Frame, FrameDecoder, FrameError};
use tradr_proto::message_type::{Classification, MessageType, Plane, classify};
use tradr_vfs::resolve_collision;
use tradr_vfs::sanitization::{
    partial_dir_rel_path, partial_file_rel_path, sanitize_destination_path,
};

/// Errors occurring during an end-to-end file transfer session.
#[derive(Debug)]
pub enum TransferSessionError {
    /// Transport-level failure during stream read or write.
    Transport(TransportError),
    /// Framing, encoding, or decoding failure.
    Proto(TransferFrameError),
    /// Filesystem error while reading, writing, or moving files.
    Vfs(VfsError),
    /// The stream closed unexpectedly before the transfer completed.
    StreamClosed,
    /// The peer sent an unexpected frame or invalid payload.
    ProtocolViolation(String),
    /// Content hash verification failed.
    VerificationFailed,
    /// The source file changed size between offer preparation and transfer.
    SourceChanged,
    /// The file is in place, but the sender could not be told.
    Unconfirmed {
        /// Where the file was placed.
        placed: RelPath,
        /// Why the confirmation failed.
        source: Box<TransferSessionError>,
    },
}

impl fmt::Display for TransferSessionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Transport(e) => write!(f, "transport error: {e}"),
            Self::Proto(e) => write!(f, "proto error: {e}"),
            Self::Vfs(e) => write!(f, "vfs error: {e}"),
            Self::StreamClosed => write!(f, "stream closed unexpectedly"),
            Self::ProtocolViolation(msg) => write!(f, "protocol violation: {msg}"),
            Self::VerificationFailed => write!(f, "verification failed"),
            Self::SourceChanged => write!(f, "the file changed size since it was offered"),
            Self::Unconfirmed { source, .. } => {
                write!(f, "confirming a received file failed: {source}")
            }
        }
    }
}

impl std::error::Error for TransferSessionError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Transport(e) => Some(e),
            Self::Proto(e) => Some(e),
            Self::Vfs(e) => Some(e),
            Self::Unconfirmed { source, .. } => Some(source.as_ref()),
            Self::StreamClosed
            | Self::ProtocolViolation(_)
            | Self::VerificationFailed
            | Self::SourceChanged => None,
        }
    }
}

impl From<TransportError> for TransferSessionError {
    fn from(err: TransportError) -> Self {
        match err {
            TransportError::Closed => Self::StreamClosed,
            other => Self::Transport(other),
        }
    }
}

impl From<TransferFrameError> for TransferSessionError {
    fn from(err: TransferFrameError) -> Self {
        Self::Proto(err)
    }
}

impl From<VfsError> for TransferSessionError {
    fn from(err: VfsError) -> Self {
        Self::Vfs(err)
    }
}

/// The two planes' stream pairs one Item's transfer runs over.
pub struct SessionStreams<'a> {
    pub control_send: &'a mut dyn SendStream,
    pub control_recv: &'a mut dyn RecvStream,
    pub data_send: &'a mut dyn SendStream,
    pub data_recv: &'a mut dyn RecvStream,
}

/// An item whose content hash and outboard tree have been computed and spooled to disk.
#[derive(Debug)]
pub struct PreparedItem {
    size: u64,
    hash: ContentHash,
    spool: std::fs::File,
}

impl PreparedItem {
    /// The size of the prepared item in bytes.
    pub fn size(&self) -> u64 {
        self.size
    }

    /// The content hash computed for the prepared item.
    pub fn hash(&self) -> &ContentHash {
        &self.hash
    }
}

/// Prepares a file for transfer by streaming it sequentially to compute its hash and spool its outboard tree.
pub async fn prepare_item(
    vfs: &impl Vfs,
    root: RootId,
    rel_path: &RelPath,
    spool: std::fs::File,
) -> Result<PreparedItem, TransferSessionError> {
    let mut noop = |_: u64| {};
    prepare_item_with_progress(vfs, root, rel_path, spool, &mut noop).await
}

/// Prepares a file for transfer while reporting cumulative bytes read via a progress callback.
pub async fn prepare_item_with_progress(
    vfs: &impl Vfs,
    root: RootId,
    rel_path: &RelPath,
    spool: std::fs::File,
    on_read: &mut (dyn FnMut(u64) + Send),
) -> Result<PreparedItem, TransferSessionError> {
    let read_handle = vfs.open_read(root, rel_path).await?;
    let mut builder = OutboardBuilder::new(spool);
    let mut buf = vec![0u8; REFERENCE_CHUNK_SIZE_BYTES as usize];
    let mut offset = 0u64;

    loop {
        let n = read_handle
            .read_at(offset, &mut buf)
            .await
            .map_err(TransferSessionError::Vfs)?;
        if n == 0 {
            break;
        }
        builder
            .update(&buf[..n])
            .map_err(|e| TransferSessionError::Vfs(VfsError::Io(e.kind())))?;
        offset = offset
            .checked_add(n as u64)
            .ok_or(TransferSessionError::Vfs(VfsError::Io(
                std::io::ErrorKind::FileTooLarge,
            )))?;
        on_read(offset);
    }

    let (spooled_file, hash) = builder
        .finish()
        .map_err(|e| TransferSessionError::Vfs(VfsError::Io(e.kind())))?;

    Ok(PreparedItem {
        size: offset,
        hash,
        spool: spooled_file,
    })
}

/// What the sending side needs to know about the Item it is sending.
pub struct SendRequest<'a> {
    pub root: RootId,
    pub rel_path: &'a RelPath,
    pub transfer_id: TransferId,
    pub item_id: ItemId,
    pub max_frame_size: u32,
    pub item: &'a PreparedItem,
}

/// What the receiving side needs to know about the Item it expects.
pub struct ReceiveRequest<'a> {
    pub root: RootId,
    pub dest_rel_path: &'a RelPath,
    pub total_bytes: u64,
    pub content_hash: &'a ContentHash,
    pub transfer_id: TransferId,
    pub item_id: ItemId,
    pub max_frame_size: u32,
}

// Reading exact byte count prevents unaligned stream offsets on subsequent frames.
async fn read_exact(
    recv: &mut (impl RecvStream + ?Sized),
    mut buf: &mut [u8],
) -> Result<(), TransferSessionError> {
    while !buf.is_empty() {
        let n = recv.read(buf).await.map_err(|e| match e {
            TransportError::Closed => TransferSessionError::StreamClosed,
            other => TransferSessionError::Transport(other),
        })?;
        if n == 0 {
            return Err(TransferSessionError::StreamClosed);
        }
        buf = &mut buf[n..];
    }
    Ok(())
}

// Length prefix is decoded before payload to enforce frame size boundaries.
async fn read_frame(
    recv: &mut (impl RecvStream + ?Sized),
    max_frame_size: u32,
) -> Result<Frame, TransferSessionError> {
    let mut len_bytes = [0u8; 4];
    read_exact(recv, &mut len_bytes).await?;
    let announced = u32::from_be_bytes(len_bytes);
    if announced == 0 {
        return Err(TransferSessionError::Proto(TransferFrameError::Framing(
            FrameError::Empty,
        )));
    }
    if announced > max_frame_size {
        return Err(TransferSessionError::Proto(TransferFrameError::Framing(
            FrameError::Oversized {
                announced: announced as u64,
                limit: max_frame_size,
            },
        )));
    }

    let mut raw = vec![0u8; 4 + announced as usize];
    raw[..4].copy_from_slice(&len_bytes);
    read_exact(recv, &mut raw[4..]).await?;

    let mut decoder = FrameDecoder::new(max_frame_size);
    decoder.feed(&raw);
    let frame = decoder
        .next_frame()
        .map_err(TransferFrameError::Framing)
        .map_err(TransferSessionError::Proto)?
        .ok_or_else(|| {
            TransferSessionError::ProtocolViolation("incomplete frame in buffer".to_string())
        })?;
    Ok(frame)
}

// Bounding consecutive unassigned frames defends against stream holding without breaking forward compatibility.
pub(crate) const MAX_CONSECUTIVE_IGNORABLE_FRAMES: u32 = 16;

const MAX_PLACEMENT_ATTEMPTS: usize = 32;

// Places verified partial file into destination, retrying on collision races up to 32 times.
pub(crate) async fn place_verified_file(
    vfs: &impl Vfs,
    root: RootId,
    partial_rel: &RelPath,
    dest_rel_path: &RelPath,
) -> Result<RelPath, TransferSessionError> {
    let sanitized = sanitize_destination_path(dest_rel_path.as_str())
        .map_err(|e| TransferSessionError::ProtocolViolation(e.to_string()))?;

    let mut attempts = 0;
    loop {
        let candidate = resolve_collision(vfs, root, &sanitized)
            .await
            .map_err(TransferSessionError::Vfs)?;
        match vfs.rename_no_replace(root, partial_rel, &candidate).await {
            Ok(()) => return Ok(candidate),
            Err(VfsError::AlreadyExists) => {
                attempts += 1;
                if attempts >= MAX_PLACEMENT_ATTEMPTS {
                    return Err(TransferSessionError::Vfs(VfsError::AlreadyExists));
                }
            }
            Err(e) => return Err(TransferSessionError::Vfs(e)),
        }
    }
}

/// Reads how much of an item an earlier attempt left on disk (docs/04, "Partial files").
///
/// The size alone decides, so a caller resuming from it must check the whole content before placing.
pub async fn derive_resumption(
    vfs: &impl Vfs,
    root: RootId,
    transfer_id: TransferId,
    item_id: ItemId,
    total_bytes: u64,
) -> Result<ItemResumption, VfsError> {
    let partial = partial_file_rel_path(transfer_id, &item_id);
    let mut resumption = ItemResumption::new(item_id, total_bytes);
    let on_disk = match vfs.stat(root, &partial).await {
        Ok(meta) => meta.size_bytes,
        Err(VfsError::NotFound) => return Ok(resumption),
        Err(e) => return Err(e),
    };
    if on_disk > total_bytes {
        // Opening for write never truncates, so the surplus would be placed with the file.
        vfs.remove(root, &partial).await?;
        return Ok(resumption);
    }
    let whole_chunks = if on_disk == total_bytes {
        resumption.total_chunks()
    } else {
        on_disk / REFERENCE_CHUNK_SIZE_BYTES
    };
    for idx in (0..whole_chunks).map(ChunkIndex::new) {
        resumption
            .mark_verified(idx)
            .map_err(|_| VfsError::Io(std::io::ErrorKind::InvalidData))?;
    }
    Ok(resumption)
}

// Bytes an earlier attempt left are known only by their count until this reads them back.
async fn partial_matches(session: &ReceiveSession<'_, impl Vfs>) -> Result<bool, VfsError> {
    let file = session
        .vfs
        .open_read(session.root, session.partial_file_rel)
        .await?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; REFERENCE_CHUNK_SIZE_BYTES as usize];
    let mut offset = 0u64;
    loop {
        let n = file.read_at(offset, &mut buf).await?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        offset += n as u64;
    }
    Ok(offset == session.total_bytes
        && hasher.finalize().as_bytes() == session.content_hash.as_bytes())
}

// Only a lost connection leaves bytes worth resuming from; any other failure doubts them.
fn keeps_partial(err: &TransferSessionError) -> bool {
    match err {
        TransferSessionError::StreamClosed
        | TransferSessionError::Transport(_)
        | TransferSessionError::Unconfirmed { .. } => true,
        TransferSessionError::Proto(_)
        | TransferSessionError::Vfs(_)
        | TransferSessionError::ProtocolViolation(_)
        | TransferSessionError::VerificationFailed
        | TransferSessionError::SourceChanged => false,
    }
}

// Removes abandoned partial files to prevent unverified artifacts remaining on disk.
async fn cleanup_partial(
    vfs: &impl Vfs,
    root: RootId,
    partial_file_rel: &RelPath,
    partial_dir: &RelPath,
) -> Result<(), VfsError> {
    match vfs.remove(root, partial_file_rel).await {
        Ok(()) | Err(VfsError::NotFound) => {}
        Err(e) => return Err(e),
    }
    match vfs.remove(root, partial_dir).await {
        Ok(()) | Err(VfsError::NotFound) | Err(VfsError::WrongKind) => {}
        Err(e) => return Err(e),
    }
    Ok(())
}

struct SendSession<'a> {
    item: &'a PreparedItem,
    total_bytes: u64,
    transfer_id: TransferId,
    item_id: ItemId,
    max_frame_size: u32,
}

async fn send_chunk_pieces<F>(
    session: &SendSession<'_>,
    read_handle: &mut (dyn ReadAt + Send),
    chunk_buf: &mut [u8],
    chunk_indices: impl Iterator<Item = u64>,
    send: &mut (impl SendStream + ?Sized),
    mut on_progress: F,
) -> Result<(), TransferSessionError>
where
    F: FnMut(u64, u64) + Send,
{
    for c in chunk_indices {
        let chunk_offset = c.saturating_mul(REFERENCE_CHUNK_SIZE_BYTES);
        if chunk_offset >= session.total_bytes {
            continue;
        }
        let remaining = session.total_bytes.saturating_sub(chunk_offset);
        let chunk_len = remaining.min(REFERENCE_CHUNK_SIZE_BYTES);

        let target_len = chunk_len as usize;
        let mut read_bytes = 0usize;
        while read_bytes < target_len {
            let n = read_handle
                .read_at(
                    chunk_offset + read_bytes as u64,
                    &mut chunk_buf[read_bytes..target_len],
                )
                .await
                .map_err(TransferSessionError::Vfs)?;
            if n == 0 {
                return Err(TransferSessionError::SourceChanged);
            }
            read_bytes += n;
        }
        let window = &chunk_buf[..target_len];

        let piece_slice = slice_from_window(
            window,
            chunk_offset,
            &session.item.spool,
            chunk_offset,
            chunk_len,
        )
        .map_err(|e| TransferSessionError::ProtocolViolation(e.to_string()))?;

        let is_last = (chunk_offset + chunk_len) >= session.total_bytes;
        let header = ChunkDataHeader::new(
            session.transfer_id,
            session.item_id,
            ChunkIndex::new(c),
            piece_slice.len() as u32,
            is_last,
            0,
        )
        .map_err(|e| TransferSessionError::ProtocolViolation(e.to_string()))?;

        let header_frame = encode_chunk_data_header_frame(&header, session.max_frame_size)
            .map_err(TransferSessionError::Proto)?;
        send.write_all(&header_frame)
            .await
            .map_err(TransferSessionError::from)?;
        send.write_all(&piece_slice)
            .await
            .map_err(TransferSessionError::from)?;

        let bytes_done = (chunk_offset + chunk_len).min(session.total_bytes);
        on_progress(bytes_done, session.total_bytes);
    }
    Ok(())
}

/// Drives the sending side of a file transfer session over connected streams, reporting progress.
pub async fn send_file_with_progress<F>(
    vfs: &impl Vfs,
    request: &SendRequest<'_>,
    streams: &mut SessionStreams<'_>,
    mut on_progress: F,
) -> Result<bool, TransferSessionError>
where
    F: FnMut(u64, u64) + Send,
{
    let meta = vfs.stat(request.root, request.rel_path).await?;
    if meta.size_bytes != request.item.size() {
        return Err(TransferSessionError::SourceChanged);
    }
    let total_bytes = request.item.size();
    let session = SendSession {
        item: request.item,
        total_bytes,
        transfer_id: request.transfer_id,
        item_id: request.item_id,
        max_frame_size: request.max_frame_size,
    };
    let mut read_handle = vfs.open_read(request.root, request.rel_path).await?;
    let mut chunk_buf = vec![0u8; REFERENCE_CHUNK_SIZE_BYTES as usize];

    let mut consecutive_ignorable = 0u32;
    loop {
        let frame = match read_frame(streams.data_recv, request.max_frame_size).await {
            Ok(f) => f,
            Err(TransferSessionError::StreamClosed) => break,
            Err(e) => return Err(e),
        };
        match classify(frame.type_code(), Plane::Data) {
            Classification::Known(MessageType::ChunkRequest) => {
                consecutive_ignorable = 0;
                let req =
                    decode_chunk_request_frame(&frame).map_err(TransferSessionError::Proto)?;
                // A peer names both numbers, and every index past the end costs a turn of the loop.
                let chunks = total_bytes.div_ceil(REFERENCE_CHUNK_SIZE_BYTES);
                let from = req.from_chunk().value().min(chunks);
                let end = from.saturating_add(req.count() as u64).min(chunks);
                send_chunk_pieces(
                    &session,
                    read_handle.as_mut(),
                    &mut chunk_buf,
                    from..end,
                    streams.data_send,
                    &mut on_progress,
                )
                .await?;
            }
            Classification::Known(MessageType::ChunkRerequest) => {
                consecutive_ignorable = 0;
                let req =
                    decode_chunk_rerequest_frame(&frame).map_err(TransferSessionError::Proto)?;
                send_chunk_pieces(
                    &session,
                    read_handle.as_mut(),
                    &mut chunk_buf,
                    req.chunks().iter().map(|idx| idx.value()),
                    streams.data_send,
                    &mut on_progress,
                )
                .await?;
            }
            Classification::Known(MessageType::FlowControl) => {
                consecutive_ignorable = 0;
            }
            Classification::Ignorable => {
                consecutive_ignorable += 1;
                if consecutive_ignorable > MAX_CONSECUTIVE_IGNORABLE_FRAMES {
                    return Err(TransferSessionError::ProtocolViolation(
                        "more than 16 unassigned frames in a row".to_string(),
                    ));
                }
            }
            Classification::Refused(e) => {
                return Err(TransferSessionError::ProtocolViolation(e.to_string()));
            }
            Classification::Known(other) => {
                return Err(TransferSessionError::ProtocolViolation(format!(
                    "unexpected message on data stream: {other:?}"
                )));
            }
        }
    }

    let control_frame = read_frame(streams.control_recv, request.max_frame_size).await?;
    match classify(control_frame.type_code(), Plane::Control) {
        Classification::Known(MessageType::ItemComplete) => {
            let item_complete =
                decode_item_complete_frame(&control_frame).map_err(TransferSessionError::Proto)?;
            if item_complete.is_verified() {
                Ok(true)
            } else {
                Err(TransferSessionError::VerificationFailed)
            }
        }
        Classification::Refused(e) => Err(TransferSessionError::ProtocolViolation(e.to_string())),
        Classification::Known(other) => Err(TransferSessionError::ProtocolViolation(format!(
            "unexpected message on control stream: {other:?}"
        ))),
        Classification::Ignorable => Err(TransferSessionError::ProtocolViolation(
            "unexpected unassigned message on control stream".to_string(),
        )),
    }
}

/// Drives the sending side of a file transfer session over connected streams.
pub async fn send_file(
    vfs: &impl Vfs,
    request: &SendRequest<'_>,
    streams: &mut SessionStreams<'_>,
) -> Result<bool, TransferSessionError> {
    send_file_with_progress(vfs, request, streams, |_, _| {}).await
}

struct ReceiveSession<'a, V: Vfs> {
    vfs: &'a V,
    root: RootId,
    dest_rel_path: &'a RelPath,
    total_bytes: u64,
    content_hash: &'a ContentHash,
    verifier: &'a dyn ContentVerifier,
    transfer_id: TransferId,
    item_id: ItemId,
    max_frame_size: u32,
    partial_file_rel: &'a RelPath,
}

// Processes incoming chunk streams and verifies cryptographic integrity before disk placement.
async fn receive_file_inner(
    session: &ReceiveSession<'_, impl Vfs>,
    streams: &mut SessionStreams<'_>,
) -> Result<RelPath, TransferSessionError> {
    let mut resumption = derive_resumption(
        session.vfs,
        session.root,
        session.transfer_id,
        session.item_id,
        session.total_bytes,
    )
    .await?;
    let resumed = resumption.bytes_received() > 0;
    let total_chunks = resumption.total_chunks();
    let mut write_handle = session
        .vfs
        .open_write(session.root, session.partial_file_rel)
        .await?;

    let mut consecutive_ignorable = 0u32;
    while !resumption.is_item_complete() {
        let (from_chunk, count) = match resumption.next_chunk_request(64) {
            Some(req) => req,
            None => break,
        };

        let req = ChunkRequest::new(session.transfer_id, session.item_id, from_chunk, count);
        let req_frame = encode_chunk_request_frame(&req, session.max_frame_size)
            .map_err(TransferSessionError::Proto)?;
        streams
            .data_send
            .write_all(&req_frame)
            .await
            .map_err(TransferSessionError::from)?;

        let mut received_count = 0;
        while received_count < count {
            let frame = read_frame(streams.data_recv, session.max_frame_size).await?;
            match classify(frame.type_code(), Plane::Data) {
                Classification::Known(MessageType::ChunkData) => {
                    consecutive_ignorable = 0;
                    let header = decode_chunk_data_header_frame(&frame)
                        .map_err(TransferSessionError::Proto)?;

                    if header.transfer_id() != session.transfer_id {
                        return Err(TransferSessionError::ProtocolViolation(format!(
                            "transfer_id mismatch: expected {}, got {}",
                            session.transfer_id,
                            header.transfer_id()
                        )));
                    }

                    if header.item_id() != &session.item_id {
                        return Err(TransferSessionError::ProtocolViolation(format!(
                            "item_id mismatch: expected {}, got {}",
                            session.item_id,
                            header.item_id()
                        )));
                    }

                    // Bounding payload length before buffer allocation prevents memory exhaustion from hostile peers.
                    let payload_len = header.payload_len();
                    let max_payload_bound = session.max_frame_size.max(2 * 1024 * 1024);
                    if payload_len > max_payload_bound {
                        return Err(TransferSessionError::ProtocolViolation(format!(
                            "payload_len {payload_len} exceeds max allowed bound {max_payload_bound}"
                        )));
                    }

                    let mut slice_payload = vec![0u8; payload_len as usize];
                    read_exact(streams.data_recv, &mut slice_payload).await?;

                    // Bounding chunk index against total chunks prevents sparse file expansion from huge indices.
                    if header.chunk_index().value() >= total_chunks {
                        return Err(TransferSessionError::ProtocolViolation(format!(
                            "chunk index {} is out of bounds for item with {total_chunks} chunks",
                            header.chunk_index().value()
                        )));
                    }

                    let offset = header.chunk_index().value() * REFERENCE_CHUNK_SIZE_BYTES
                        + header.offset_in_chunk() as u64;

                    if offset >= session.total_bytes {
                        return Err(TransferSessionError::ProtocolViolation(
                            "piece offset is beyond total item length".to_string(),
                        ));
                    }

                    // Computing expected content length locally prevents trusting peer size claims.
                    let remaining_item = session.total_bytes.saturating_sub(offset);
                    let remaining_chunk =
                        REFERENCE_CHUNK_SIZE_BYTES.saturating_sub(header.offset_in_chunk() as u64);
                    let content_len = remaining_item.min(remaining_chunk);

                    // Verifying before placement prevents unverified bytes from reaching durable storage.
                    let verified_bytes = session
                        .verifier
                        .verify(session.content_hash, offset, content_len, &slice_payload)
                        .map_err(|_| TransferSessionError::VerificationFailed)?;

                    write_handle
                        .write_at(offset, &verified_bytes)
                        .await
                        .map_err(TransferSessionError::Vfs)?;
                    write_handle
                        .sync()
                        .await
                        .map_err(TransferSessionError::Vfs)?;

                    // Resumption tracking is updated only after cryptographic proof succeeds.
                    let is_chunk_complete = resumption
                        .record_piece(
                            header.chunk_index(),
                            header.offset_in_chunk(),
                            verified_bytes.len() as u32,
                        )
                        .map_err(|e| TransferSessionError::ProtocolViolation(e.to_string()))?;

                    if is_chunk_complete {
                        resumption
                            .mark_verified(header.chunk_index())
                            .map_err(|e| TransferSessionError::ProtocolViolation(e.to_string()))?;
                    }

                    received_count += 1;

                    if resumption.is_item_complete() {
                        break;
                    }
                }
                Classification::Ignorable => {
                    consecutive_ignorable += 1;
                    if consecutive_ignorable > MAX_CONSECUTIVE_IGNORABLE_FRAMES {
                        return Err(TransferSessionError::ProtocolViolation(
                            "more than 16 unassigned frames in a row".to_string(),
                        ));
                    }
                    continue;
                }
                Classification::Known(other) => {
                    return Err(TransferSessionError::ProtocolViolation(format!(
                        "unexpected message on data stream: {other:?}"
                    )));
                }
                Classification::Refused(e) => {
                    return Err(TransferSessionError::ProtocolViolation(e.to_string()));
                }
            }
        }
    }

    drop(write_handle);

    let is_verified =
        resumption.is_item_complete() && (!resumed || partial_matches(session).await?);
    if !is_verified {
        // A lost link here must not pass for an interruption, which would keep the bad bytes.
        if let Err(e) = report_item(session, streams, None).await {
            eprintln!("transfer: reporting a damaged file failed: {e}");
        }
        return Err(TransferSessionError::VerificationFailed);
    }

    let final_path = place_verified_file(
        session.vfs,
        session.root,
        session.partial_file_rel,
        session.dest_rel_path,
    )
    .await?;

    match report_item(session, streams, Some(&final_path)).await {
        Ok(()) => Ok(final_path),
        Err(e) => Err(TransferSessionError::Unconfirmed {
            placed: final_path,
            source: Box::new(e),
        }),
    }
}

// Tells the sender where the item was placed, or that it did not verify.
async fn report_item(
    session: &ReceiveSession<'_, impl Vfs>,
    streams: &mut SessionStreams<'_>,
    placed: Option<&RelPath>,
) -> Result<(), TransferSessionError> {
    streams.data_send.finish().await?;
    let item_complete = ItemComplete::new(
        session.transfer_id,
        session.item_id,
        placed.is_some(),
        placed.cloned(),
    );
    let complete_bytes = encode_item_complete_frame(&item_complete, session.max_frame_size)?;
    streams.control_send.write_all(&complete_bytes).await?;
    Ok(())
}

/// Drives the receiving side of a file transfer session over connected streams.
///
/// A lost connection keeps the partial file for the next attempt; every other failure removes it.
pub async fn receive_file(
    vfs: &impl Vfs,
    request: &ReceiveRequest<'_>,
    verifier: &dyn ContentVerifier,
    streams: &mut SessionStreams<'_>,
) -> Result<RelPath, TransferSessionError> {
    let partial_dir = partial_dir_rel_path(request.transfer_id);
    vfs.create_dir(request.root, &partial_dir).await?;

    let partial_file_rel = partial_file_rel_path(request.transfer_id, &request.item_id);

    let session = ReceiveSession {
        vfs,
        root: request.root,
        dest_rel_path: request.dest_rel_path,
        total_bytes: request.total_bytes,
        content_hash: request.content_hash,
        verifier,
        transfer_id: request.transfer_id,
        item_id: request.item_id,
        max_frame_size: request.max_frame_size,
        partial_file_rel: &partial_file_rel,
    };

    let res = receive_file_inner(&session, streams).await;

    if let Err(e) = &res
        && !keeps_partial(e)
        && let Err(clean_err) =
            cleanup_partial(vfs, request.root, &partial_file_rel, &partial_dir).await
    {
        match clean_err {
            VfsError::NotFound | VfsError::WrongKind => {}
            other => return Err(TransferSessionError::Vfs(other)),
        }
    }

    res
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_recv::CountingRecvStream;
    use tradr_core::BoxFuture;

    #[tokio::test]
    async fn read_frame_refuses_oversized_announcement_before_payload() {
        let max = 64u32;
        let announced = max + 1;
        let mut stream = CountingRecvStream::new(announced.to_be_bytes().to_vec());
        let result = read_frame(&mut stream, max).await;
        match result {
            Err(TransferSessionError::Proto(TransferFrameError::Framing(
                FrameError::Oversized {
                    announced: actual_announced,
                    limit: actual_limit,
                },
            ))) => {
                assert_eq!(actual_announced, announced as u64);
                assert_eq!(actual_limit, max);
            }
            other => panic!("expected oversized frame refusal, got {other:?}"),
        }
        // Distinguishes prefix refusal from decoder-side refusal after payload read.
        assert_eq!(stream.read_count(), 1);
    }

    struct Sink;

    impl SendStream for Sink {
        fn write_all<'a>(&'a mut self, _: &'a [u8]) -> BoxFuture<'a, Result<(), TransportError>> {
            Box::pin(async { Ok(()) })
        }
        fn finish<'a>(&'a mut self) -> BoxFuture<'a, Result<(), TransportError>> {
            Box::pin(async { Ok(()) })
        }
    }

    // The far end counts in u64 and u32, and a file has as many chunks as it has.
    #[tokio::test]
    async fn chunks_requested_past_the_end_cost_the_sender_nothing() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(dir.path().join("doc.txt"), b"good").expect("write");
        let vfs = tradr_vfs::NativeVfs::new();
        let root = RootId::new(1);
        vfs.register_root(root, dir.path().to_path_buf(), true)
            .expect("register root");
        let rel_path = RelPath::new("doc.txt").expect("path");
        let spool = tempfile::tempfile().expect("spool");
        let item = prepare_item(&vfs, root, &rel_path, spool)
            .await
            .expect("prepare");
        let transfer_id = "017f22e2-79b0-7cc3-98c4-dc0c0c07398f"
            .parse()
            .expect("transfer id");
        let item_id = ItemId::new("item").expect("item id");

        let mut requests = Vec::new();
        for (from, count) in [(u64::MAX, 1), (1, u32::MAX), (0, u32::MAX)] {
            let request = ChunkRequest::new(transfer_id, item_id, ChunkIndex::new(from), count);
            requests.extend(encode_chunk_request_frame(&request, 1024).expect("encode"));
        }
        let mut served = 0;
        let request = SendRequest {
            root,
            rel_path: &rel_path,
            item: &item,
            transfer_id,
            item_id,
            max_frame_size: 1024,
        };
        let mut streams = SessionStreams {
            control_send: &mut Sink,
            control_recv: &mut CountingRecvStream::new(Vec::new()),
            data_send: &mut Sink,
            data_recv: &mut CountingRecvStream::new(requests),
        };
        let ended = send_file_with_progress(&vfs, &request, &mut streams, |_, _| served += 1).await;
        assert!(matches!(ended, Err(TransferSessionError::StreamClosed)));
        assert_eq!(
            served, 1,
            "only the last request reaches the file's one chunk"
        );
    }

    struct Dead;

    impl SendStream for Dead {
        fn write_all<'a>(&'a mut self, _: &'a [u8]) -> BoxFuture<'a, Result<(), TransportError>> {
            Box::pin(async { Err(TransportError::Closed) })
        }
        fn finish<'a>(&'a mut self) -> BoxFuture<'a, Result<(), TransportError>> {
            Box::pin(async { Err(TransportError::Closed) })
        }
    }

    // Receives a file whose bytes are all on disk already, with nobody left to tell.
    async fn finish_alone(on_disk: &[u8]) -> (Result<RelPath, TransferSessionError>, Vec<bool>) {
        let dir = tempfile::tempdir().expect("tempdir");
        let vfs = tradr_vfs::NativeVfs::new();
        let root = RootId::new(1);
        vfs.register_root(root, dir.path().to_path_buf(), false)
            .expect("register root");
        let transfer_id = "017f22e2-79b0-7cc3-98c4-dc0c0c07398f"
            .parse()
            .expect("transfer id");
        let item_id = ItemId::new("item").expect("item id");
        let partial = dir
            .path()
            .join(partial_file_rel_path(transfer_id, &item_id).as_str());
        std::fs::create_dir_all(partial.parent().expect("parent")).expect("create");
        std::fs::write(&partial, on_disk).expect("write");

        let dest = RelPath::new("doc.txt").expect("dest");
        let request = ReceiveRequest {
            root,
            dest_rel_path: &dest,
            total_bytes: 4,
            content_hash: &ContentHash::from_bytes(*blake3::hash(b"good").as_bytes()),
            transfer_id,
            item_id,
            max_frame_size: 1024,
        };
        let mut streams = SessionStreams {
            control_send: &mut Dead,
            control_recv: &mut CountingRecvStream::new(Vec::new()),
            data_send: &mut Dead,
            data_recv: &mut CountingRecvStream::new(Vec::new()),
        };
        let verifier = tradr_integrity::BaoVerifier;
        let received = receive_file(&vfs, &request, &verifier, &mut streams).await;
        let exists = vec![partial.exists(), dir.path().join("doc.txt").exists()];
        (received, exists)
    }

    #[tokio::test]
    async fn a_file_placed_without_the_sender_hearing_of_it_is_still_named() {
        let (received, exists) = finish_alone(b"good").await;
        match received {
            Err(TransferSessionError::Unconfirmed { placed, .. }) => {
                assert_eq!(placed.as_str(), "doc.txt");
            }
            other => panic!("expected an unconfirmed file, got {other:?}"),
        }
        assert_eq!(exists, [false, true]);
    }

    #[tokio::test]
    async fn damaged_bytes_are_discarded_even_when_the_link_is_gone_too() {
        let (received, exists) = finish_alone(b"baad").await;
        assert!(
            matches!(received, Err(TransferSessionError::VerificationFailed)),
            "{received:?}"
        );
        assert_eq!(exists, [false, false]);
    }
}
