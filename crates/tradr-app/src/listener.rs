//! Listener half of the composition root (docs/04-protocol.md, docs/03).
//! Accepts incoming channels, runs the Hello handshake, negotiates transfer offers,
//! derives chunk resumption from disk, and drives file reception.

use std::fmt;
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use futures_util::StreamExt;
use futures_util::stream::FuturesUnordered;

use tradr_core::{
    BoxFuture, Clock, ContentVerifier, DeviceId, DomainTag, Incoming, ItemAcceptance,
    ItemAcceptanceError, ItemResumption, KeyBinding, KeyStore, LinkReply, OfferItem,
    PublicIdentity, RecvStream, RelPath, Rng, RootId, SecureChannel, SendStream, TransferAccept,
    TransferAcceptError, TransferId, TransferOffer, TransportError, TrustTier, UnixTime,
    VersionRange, Vfs, VfsError,
};
use tradr_identity::hello::AttestationRequest;
use tradr_proto::control::{
    OfferFrameError, decode_transfer_offer_frame, encode_transfer_accept_frame,
};
use tradr_proto::framing::{Frame, FrameDecoder, FrameError};
use tradr_proto::hello::decode_hello_frame;
use tradr_proto::link::{LinkFrameError, decode_link_reply_frame};
use tradr_proto::message_type::{Classification, MessageType, Plane, classify};
use tradr_vfs::{NativeVfs, partial_dir_rel_path};

use crate::browse_access::BrowseAccess;
use crate::capabilities::LocalCapabilities;
use crate::handshake::{HandshakeError, HandshakeParams, perform_handshake_after_peer_hello};
use crate::inbound_transfers::InboundTransfers;
use crate::link_exchange::{LinkExchangeError, LinkOutcome};
use crate::partial_sweep::sweep_stale_partials;
use crate::peer_trust::OwnAttestation;
use crate::transfer::{
    MAX_CONSECUTIVE_IGNORABLE_FRAMES, ReceiveRequest, SessionStreams, TransferSessionError,
    derive_resumption, receive_file,
};

const CLOSE_WAIT_LIMIT: Duration = Duration::from_secs(2);
// An unauthenticated peer may not hold a connection slot indefinitely.
const HANDSHAKE_DEADLINE: Duration = Duration::from_secs(20);

/// Serves a Control stream that opened with a `LinkReply` (docs/04). A
/// listener with none refuses such a stream, which is what a device with
/// no open invite must do.
pub trait LinkStreamService: Send + Sync {
    /// Runs the exchange over `send`, given the `LinkReply` already read
    /// and decoded, the `DeviceId` the channel authenticated, and the
    /// peer's `max_frame_size`.
    fn serve<'a>(
        &'a self,
        send: &'a mut dyn SendStream,
        reply: LinkReply,
        authenticated_peer: DeviceId,
        max_frame_size: u32,
    ) -> BoxFuture<'a, Result<LinkOutcome, LinkExchangeError>>;
}

/// The ambient services the listener loop is handed rather than reaches
/// for, so a caller can pin all three.
#[derive(Clone, Copy)]
pub struct ListenerServices<'a> {
    /// Randomness for the Hello handshake.
    pub rng: &'a (dyn Rng + Sync),
    /// The clock Attestation freshness and key-binding expiry are read against.
    pub clock: &'a (dyn Clock + Sync),
    /// Verifies received content against its Content Hash.
    pub verifier: &'a (dyn ContentVerifier + Sync),
}

/// Configuration parameters for the listener half of the composition root.
#[derive(Clone)]
pub struct ListenerParams<'a> {
    /// The VFS root where incoming and partial files are placed.
    pub root: RootId,
    /// Our public identity (identity_pub and agreement_pub).
    pub our_identity: &'a PublicIdentity,
    /// Where this device's own OIDC provider-signed ID token is read from,
    /// fresh for each connection rather than captured once at startup.
    pub our_attestation_token: Arc<dyn OwnAttestation>,
    /// Our key binding linking agreement key to identity key.
    ///
    /// `listen_for_transfers` signs a fresh one per connection: a binding expires, and a
    /// listener can outlive it.
    pub our_key_binding: KeyBinding,
    /// Supported protocol version range.
    pub our_versions: VersionRange,
    /// Where this device's declared capability set is read from,
    /// fresh for each connection rather than captured once at startup.
    pub our_capabilities: Arc<LocalCapabilities>,
    /// Remembers per authenticated device whether it is permitted to browse this device's folder.
    pub browse_access: Arc<BrowseAccess>,
    /// Optional recorder for storing devices met through a verified handshake.
    pub known_devices: Option<&'a dyn crate::known_store::KnownDeviceRecorder>,
}

/// Errors occurring during incoming transfer acceptance and session execution.
#[derive(Debug)]
pub enum ListenerError {
    /// Transport-level error while performing stream I/O or accepting channels.
    Transport(TransportError),
    /// Handshake failure during the 4-step Hello exchange.
    Handshake(HandshakeError),
    /// Framing, encoding, or decoding error during Offer exchange.
    OfferFrame(OfferFrameError),
    /// Transfer acceptance validation error against the received offer.
    AcceptValidation(TransferAcceptError),
    /// Item acceptance construction error.
    ItemAcceptance(ItemAcceptanceError),
    /// Transfer session failure while receiving files.
    TransferSession(TransferSessionError),
    /// Filesystem error during resumption inspection or directory creation.
    Vfs(VfsError),
    /// A `LinkReply` frame failed to decode.
    LinkFrame(LinkFrameError),
    /// The link exchange service refused or failed to serve a `LinkReply`.
    LinkExchange(LinkExchangeError),
    /// Protocol violation or unexpected message on the control stream.
    ProtocolViolation(String),
    /// A Link or the signed-in account changed after this peer was verified.
    AccessChanged,
}

impl fmt::Display for ListenerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Transport(e) => write!(f, "transport error: {e}"),
            Self::Handshake(e) => write!(f, "handshake error: {e}"),
            Self::OfferFrame(e) => write!(f, "offer framing error: {e}"),
            Self::AcceptValidation(e) => write!(f, "transfer accept validation error: {e}"),
            Self::ItemAcceptance(e) => write!(f, "item acceptance error: {e}"),
            Self::TransferSession(e) => write!(f, "transfer session error: {e}"),
            Self::Vfs(e) => write!(f, "vfs error: {e}"),
            Self::LinkFrame(e) => write!(f, "link reply framing error: {e}"),
            Self::LinkExchange(e) => write!(f, "link exchange error: {e}"),
            Self::ProtocolViolation(msg) => write!(f, "protocol violation: {msg}"),
            Self::AccessChanged => {
                write!(
                    f,
                    "this device's accounts changed after the peer was verified"
                )
            }
        }
    }
}

impl std::error::Error for ListenerError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Transport(e) => Some(e),
            Self::Handshake(e) => Some(e),
            Self::OfferFrame(e) => Some(e),
            Self::AcceptValidation(e) => Some(e),
            Self::ItemAcceptance(e) => Some(e),
            Self::TransferSession(e) => Some(e),
            Self::Vfs(e) => Some(e),
            Self::LinkFrame(e) => Some(e),
            Self::LinkExchange(e) => Some(e),
            Self::ProtocolViolation(_) | Self::AccessChanged => None,
        }
    }
}

impl From<TransportError> for ListenerError {
    fn from(err: TransportError) -> Self {
        Self::Transport(err)
    }
}

impl From<HandshakeError> for ListenerError {
    fn from(err: HandshakeError) -> Self {
        Self::Handshake(err)
    }
}

impl From<OfferFrameError> for ListenerError {
    fn from(err: OfferFrameError) -> Self {
        Self::OfferFrame(err)
    }
}

impl From<TransferAcceptError> for ListenerError {
    fn from(err: TransferAcceptError) -> Self {
        Self::AcceptValidation(err)
    }
}

impl From<ItemAcceptanceError> for ListenerError {
    fn from(err: ItemAcceptanceError) -> Self {
        Self::ItemAcceptance(err)
    }
}

impl From<TransferSessionError> for ListenerError {
    fn from(err: TransferSessionError) -> Self {
        Self::TransferSession(err)
    }
}

impl From<VfsError> for ListenerError {
    fn from(err: VfsError) -> Self {
        Self::Vfs(err)
    }
}

impl From<LinkFrameError> for ListenerError {
    fn from(err: LinkFrameError) -> Self {
        Self::LinkFrame(err)
    }
}

impl From<LinkExchangeError> for ListenerError {
    fn from(err: LinkExchangeError) -> Self {
        Self::LinkExchange(err)
    }
}

/// Connection phase reached before a channel failure occurred.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChannelPhase {
    /// Before the control stream is accepted.
    BeforeStream,
    /// Authenticating the peer and negotiating capabilities.
    Handshake,
    /// Negotiating items and resumption before transfer begins.
    Offer,
    /// Receiving file chunks for an accepted item.
    Item {
        /// 1-based index among accepted items.
        ordinal: usize,
        /// Total number of accepted items.
        count: usize,
    },
    /// Direct link exchange without transfer session.
    LinkExchange,
}

impl fmt::Display for ChannelPhase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BeforeStream => write!(f, "before any stream"),
            Self::Handshake => write!(f, "handshake"),
            Self::Offer => write!(f, "offer"),
            Self::Item { ordinal, count } => write!(f, "item {ordinal} of {count}"),
            Self::LinkExchange => write!(f, "link exchange"),
        }
    }
}

/// Incoming channel failure carrying the peer and the phase reached.
#[derive(Debug)]
pub struct ChannelFailure {
    /// Device identifier authenticated by the transport.
    pub peer: DeviceId,
    /// Connection phase during which the error occurred.
    pub phase: ChannelPhase,
    /// Underlying error that terminated the connection.
    pub error: ListenerError,
    /// Files that had arrived whole before the error.
    pub placed: Vec<RelPath>,
}

impl fmt::Display for ChannelFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "transfer from {} failed during {}: {}",
            self.peer, self.phase, self.error
        )
    }
}

// Reading exact byte count prevents stream offset misalignment on subsequent frames.
async fn read_exact(
    recv: &mut (impl RecvStream + ?Sized),
    mut buf: &mut [u8],
) -> Result<(), ListenerError> {
    while !buf.is_empty() {
        let n = recv.read(buf).await.map_err(ListenerError::Transport)?;
        if n == 0 {
            return Err(ListenerError::Transport(TransportError::Closed));
        }
        buf = &mut buf[n..];
    }
    Ok(())
}

// Length prefix is bounded before buffer allocation to prevent memory exhaustion.
async fn read_frame(
    recv: &mut (impl RecvStream + ?Sized),
    max_frame_size: u32,
) -> Result<Frame, ListenerError> {
    let mut len_bytes = [0u8; 4];
    read_exact(recv, &mut len_bytes).await?;
    let announced = u32::from_be_bytes(len_bytes);
    if announced == 0 {
        return Err(ListenerError::OfferFrame(OfferFrameError::Framing(
            FrameError::Empty,
        )));
    }
    if announced > max_frame_size {
        return Err(ListenerError::OfferFrame(OfferFrameError::Framing(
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
        .map_err(OfferFrameError::Framing)
        .map_err(ListenerError::OfferFrame)?
        .ok_or_else(|| {
            ListenerError::ProtocolViolation("incomplete frame in buffer".to_string())
        })?;
    Ok(frame)
}

// Ignores unassigned control messages for forward compatibility while refusing bad planes.
async fn read_transfer_offer(
    control_recv: &mut (impl RecvStream + ?Sized),
    max_frame_size: u32,
) -> Result<TransferOffer, ListenerError> {
    let mut consecutive_ignorable = 0u32;
    loop {
        let frame = read_frame(control_recv, max_frame_size).await?;
        match classify(frame.type_code(), Plane::Control) {
            Classification::Known(MessageType::TransferOffer) => {
                let offer =
                    decode_transfer_offer_frame(&frame).map_err(ListenerError::OfferFrame)?;
                return Ok(offer);
            }
            Classification::Ignorable => {
                consecutive_ignorable += 1;
                if consecutive_ignorable > MAX_CONSECUTIVE_IGNORABLE_FRAMES {
                    return Err(ListenerError::ProtocolViolation(
                        "more than 16 unassigned frames in a row".to_string(),
                    ));
                }
                continue;
            }
            Classification::Refused(e) => {
                return Err(ListenerError::ProtocolViolation(e.to_string()));
            }
            Classification::Known(other) => {
                return Err(ListenerError::ProtocolViolation(format!(
                    "unexpected control plane message: {other:?}"
                )));
            }
        }
    }
}

/// Derives the resumption state for an offered item by inspecting partial files on disk.
pub async fn derive_item_resumption(
    vfs: &impl Vfs,
    root: RootId,
    transfer_id: TransferId,
    item: &OfferItem,
) -> Result<ItemResumption, VfsError> {
    derive_resumption(vfs, root, transfer_id, *item.item_id(), item.size()).await
}

// A peer that already closed its connection has nothing left in flight to it.
fn should_report_control_close_error(err: &TransportError) -> bool {
    match err {
        TransportError::Closed => false,
        TransportError::Unreachable
        | TransportError::TimedOut
        | TransportError::Rejected
        | TransportError::AuthenticationFailed
        | TransportError::Io(_) => true,
    }
}

async fn finish_and_wait_for_control_close(
    control_send: &mut (impl SendStream + ?Sized),
    control_recv: &mut (impl RecvStream + ?Sized),
) {
    if let Err(e) = control_send.finish().await {
        eprintln!("listener: closing the control stream failed: {e}");
    }

    let mut dummy = [0u8; 1];
    if let Err(e) = control_recv.read(&mut dummy).await
        && should_report_control_close_error(&e)
    {
        eprintln!("listener: waiting for control stream close failed: {e}");
    }
}

// For a peer with nothing left to receive but an answer: QUIC keep-alives would hold a
// connection, and its slot, open for as long as the peer likes.
async fn wait_briefly_for_control_close(
    control_send: &mut (impl SendStream + ?Sized),
    control_recv: &mut (impl RecvStream + ?Sized),
) {
    let closed = finish_and_wait_for_control_close(control_send, control_recv);
    if tokio::time::timeout(CLOSE_WAIT_LIMIT, closed)
        .await
        .is_err()
    {
        eprintln!("listener: peer did not close within the limit");
    }
}

/// Removes the transfer's partial directory when empty, tolerating non-empty directories for resumption.
pub async fn remove_partial_dir(
    vfs: &impl Vfs,
    root: RootId,
    transfer_id: TransferId,
) -> Result<(), VfsError> {
    let partial_dir = partial_dir_rel_path(transfer_id);
    match vfs.remove(root, &partial_dir).await {
        // A non-empty directory preserves partial files for resumption.
        Ok(()) | Err(VfsError::WrongKind | VfsError::NotFound) => Ok(()),
        Err(other) => Err(other),
    }
}

/// Handles a single incoming secure channel through handshake, offer exchange, and file reception.
#[allow(clippy::too_many_arguments, clippy::result_large_err)]
pub async fn handle_incoming_channel<V, F, Fut>(
    channel: &dyn SecureChannel,
    vfs: &V,
    params: ListenerParams<'_>,
    key_store: &(dyn KeyStore + Sync),
    rng: &(dyn Rng + Sync),
    clock: &(dyn Clock + Sync),
    verifier: &(dyn ContentVerifier + Sync),
    verify_attestation: F,
    item_filter: Option<&(dyn Fn(&OfferItem) -> bool + Send + Sync)>,
    link_service: Option<&dyn LinkStreamService>,
) -> Result<Vec<RelPath>, ChannelFailure>
where
    V: Vfs,
    F: FnOnce(AttestationRequest) -> Fut,
    Fut: Future<Output = Result<TrustTier, String>>,
{
    handle_channel_with_inbound(
        channel,
        vfs,
        params,
        key_store,
        rng,
        clock,
        verifier,
        verify_attestation,
        item_filter,
        link_service,
        &InboundTransfers::default(),
    )
    .await
}

/// Handles a single incoming secure channel through handshake, offer exchange, and file reception,
/// where `inbound` is shared by every channel that may carry the same transfer.
#[allow(clippy::too_many_arguments, clippy::result_large_err)]
pub async fn handle_channel_with_inbound<V, F, Fut>(
    channel: &dyn SecureChannel,
    vfs: &V,
    params: ListenerParams<'_>,
    key_store: &(dyn KeyStore + Sync),
    rng: &(dyn Rng + Sync),
    clock: &(dyn Clock + Sync),
    verifier: &(dyn ContentVerifier + Sync),
    verify_attestation: F,
    item_filter: Option<&(dyn Fn(&OfferItem) -> bool + Send + Sync)>,
    link_service: Option<&dyn LinkStreamService>,
    inbound: &InboundTransfers,
) -> Result<Vec<RelPath>, ChannelFailure>
where
    V: Vfs,
    F: FnOnce(AttestationRequest) -> Fut,
    Fut: Future<Output = Result<TrustTier, String>>,
{
    let peer = channel.peer();
    let mut phase = ChannelPhase::BeforeStream;

    enum HandshakeOutcome {
        Session(tradr_identity::hello::Session),
        LinkReply(LinkReply),
    }

    let verified_as_of = params.browse_access.epoch();
    let (mut control_send, mut control_recv, handshake_outcome) =
        match tokio::time::timeout(HANDSHAKE_DEADLINE, async {
            // Read fresh per connection rather than trusting a value captured at
            // startup; a device with no completed sign-in has nothing to put on
            // the wire and must say so rather than send an empty token.
            let our_token = params.our_attestation_token.id_token().ok_or_else(|| {
                ListenerError::Handshake(HandshakeError::Attestation(
                    "sign in on this device before accepting a transfer".to_string(),
                ))
            })?;

            let (mut control_send, mut control_recv) = channel
                .accept_bi()
                .await
                .map_err(ListenerError::Transport)?;

            phase = ChannelPhase::Handshake;

            // docs/04: the receiver reads before it writes, and only on this one
            // frame, to decide whether this stream is an ordinary session or the
            // no-session link exchange. Nothing is skipped to reach that decision
            //: an unassigned code here names no shape at all.
            let first_frame = read_frame(control_recv.as_mut(), channel.max_frame_size()).await?;

            match classify(first_frame.type_code(), Plane::Control) {
                Classification::Known(MessageType::Hello) => {
                    let peer_hello = decode_hello_frame(&first_frame)
                        .map_err(HandshakeError::Proto)
                        .map_err(ListenerError::Handshake)?;

                    let handshake_params = HandshakeParams {
                        authenticated_peer: channel.peer(),
                        our_channel_max_frame_size: channel.max_frame_size(),
                        our_identity: params.our_identity,
                        our_attestation_token: our_token,
                        our_key_binding: params.our_key_binding,
                        our_versions: params.our_versions,
                        our_capabilities: params.our_capabilities.get(),
                        known_devices: params.known_devices,
                    };

                    let session = perform_handshake_after_peer_hello(
                        control_send.as_mut(),
                        control_recv.as_mut(),
                        peer_hello,
                        handshake_params,
                        key_store,
                        rng,
                        clock,
                        verify_attestation,
                    )
                    .await
                    .map_err(ListenerError::Handshake)?;

                    Ok((
                        control_send,
                        control_recv,
                        HandshakeOutcome::Session(session),
                    ))
                }
                Classification::Known(MessageType::LinkReply) => {
                    let reply =
                        decode_link_reply_frame(&first_frame).map_err(ListenerError::LinkFrame)?;
                    Ok((
                        control_send,
                        control_recv,
                        HandshakeOutcome::LinkReply(reply),
                    ))
                }
                other => Err(ListenerError::ProtocolViolation(format!(
                    "unexpected first frame on control stream: {other}"
                ))),
            }
        })
        .await
        {
            Ok(Ok(outcome)) => outcome,
            Ok(Err(error)) => {
                return Err(ChannelFailure {
                    peer,
                    phase,
                    error,
                    placed: Vec::new(),
                });
            }
            Err(_) => {
                return Err(ChannelFailure {
                    peer,
                    phase,
                    error: ListenerError::Transport(TransportError::TimedOut),
                    placed: Vec::new(),
                });
            }
        };

    let mut placed_paths: Vec<RelPath> = Vec::new();
    let res: Result<Vec<RelPath>, ListenerError> = async {
        match handshake_outcome {
            HandshakeOutcome::Session(session) => {
                phase = ChannelPhase::Offer;

                tokio::select! {
                    offer_res = read_transfer_offer(control_recv.as_mut(), channel.max_frame_size()) => {
                        let offer = offer_res?;
                        // An account verified before a Link was removed is no longer known to be ours.
                        if params.browse_access.epoch() != verified_as_of {
                            return Err(ListenerError::AccessChanged);
                        }
                        let claim = inbound
                            .claim(channel.peer(), offer.transfer_id())
                            .await
                            .map_err(ListenerError::Transport)?;

                        let mut accepted_items = Vec::new();
                        let mut items_to_receive = Vec::new();

                        for item in offer.items() {
                            let is_accepted = item_filter.is_none_or(|f| f(item));
                            if is_accepted {
                                let resumption =
                                    derive_item_resumption(vfs, params.root, offer.transfer_id(), item).await?;
                                let resume_chunk = match resumption.next_chunk_request(1) {
                                    Some((c, _)) => c.value(),
                                    None => item.chunk_count().saturating_sub(1),
                                };
                                let item_acc = ItemAcceptance::new(*item.item_id(), true, resume_chunk, Vec::new())
                                    .map_err(ListenerError::ItemAcceptance)?;
                                accepted_items.push(item_acc);
                                items_to_receive.push(item);
                            }
                        }

                        if accepted_items.is_empty() {
                            for item in offer.items() {
                                let item_acc = ItemAcceptance::new(*item.item_id(), false, 0, Vec::new())
                                    .map_err(ListenerError::ItemAcceptance)?;
                                accepted_items.push(item_acc);
                            }
                        }

                        let transfer_accept = TransferAccept::new(offer.transfer_id(), accepted_items, None)
                            .map_err(ListenerError::AcceptValidation)?;
                        transfer_accept
                            .for_offer(&offer)
                            .map_err(ListenerError::AcceptValidation)?;

                        let accept_frame =
                            encode_transfer_accept_frame(&transfer_accept, session.peer_max_frame_size())
                                .map_err(ListenerError::OfferFrame)?;
                        let mut control = claim.guard_send(control_send.as_mut());
                        control
                            .write_all(&accept_frame)
                            .await
                            .map_err(ListenerError::Transport)?;

                        let negotiated_frame_bound = session.peer_max_frame_size().min(channel.max_frame_size());
                        let total_items = items_to_receive.len();

                        for (idx, item) in items_to_receive.into_iter().enumerate() {
                            phase = ChannelPhase::Item {
                                ordinal: idx + 1,
                                count: total_items,
                            };

                            let (mut data_send, mut data_recv) = tokio::select! {
                                biased;
                                () = claim.superseded() => Err(TransportError::Closed),
                                accepted = channel.accept_bi() => accepted,
                            }
                            .map_err(ListenerError::Transport)?;
                            let mut data_recv = claim.guard(data_recv.as_mut());
                            let mut data_send = claim.guard_send(data_send.as_mut());

                            let recv_req = ReceiveRequest {
                                root: params.root,
                                dest_rel_path: item.rel_path(),
                                total_bytes: item.size(),
                                content_hash: item.content_hash(),
                                transfer_id: offer.transfer_id(),
                                item_id: *item.item_id(),
                                max_frame_size: negotiated_frame_bound,
                            };

                            let mut streams = SessionStreams {
                                control_send: &mut control,
                                control_recv: control_recv.as_mut(),
                                data_send: &mut data_send,
                                data_recv: &mut data_recv,
                            };

                            match receive_file(vfs, &recv_req, verifier, &mut streams).await {
                                Ok(placed) => placed_paths.push(placed),
                                Err(e) => {
                                    if let TransferSessionError::Unconfirmed { placed, .. } = &e {
                                        placed_paths.push(placed.clone());
                                    }
                                    return Err(ListenerError::TransferSession(e));
                                }
                            }
                        }

                        if let Err(e) = remove_partial_dir(vfs, params.root, offer.transfer_id()).await
                        {
                            eprintln!("listener: removing partial directory failed: {e}");
                        }
                        drop(claim);

                        finish_and_wait_for_control_close(
                            control_send.as_mut(),
                            control_recv.as_mut(),
                        )
                        .await;

                        Ok(Vec::new())
                    }
                    stream_res = channel.accept_bi() => {
                        let (mut browse_send, mut browse_recv) =
                            stream_res.map_err(ListenerError::Transport)?;
                        // Files a peer wrote here are arrivals like any transfer's.
                        let mut uploaded = Vec::new();
                        if !params.browse_access.allowed(channel.peer()) {
                            eprintln!("listener: peer {} has no access", channel.peer());
                            let refused = tradr_core::Refused {
                                request_id: String::new(),
                                reason: tradr_core::RefusalReason::NoAccess,
                            };
                            match tradr_proto::browse::encode_refused_frame(
                                &refused,
                                session.peer_max_frame_size(),
                            ) {
                                Ok(frame) => {
                                    if let Err(e) = browse_send.write_all(&frame).await {
                                        eprintln!("listener: writing refused frame failed: {e}");
                                    }
                                }
                                Err(e) => {
                                    eprintln!("listener: encoding refused frame failed: {e}");
                                }
                            }
                            if let Err(e) = browse_send.finish().await {
                                eprintln!("listener: closing browse stream failed: {e}");
                            }
                        } else {
                            let codec = tradr_proto::browse::ProtoBrowseCodec::new(channel.max_frame_size());
                            let uploads = crate::upload_paths::PartialUploadPaths;
                            let still_allowed = || params.browse_access.allowed(channel.peer());
                            let (placed, ended) = tradr_core::handle_browse_stream(
                                browse_recv.as_mut(),
                                browse_send.as_mut(),
                                &codec,
                                vfs,
                                params.root,
                                channel.max_frame_size(),
                                session.peer_max_frame_size(),
                                &uploads,
                                &still_allowed,
                            )
                            .await;
                            if let Err(e) = ended {
                                eprintln!("listener: handle browse stream failed: {e}");
                            }
                            uploaded = placed;
                        }
                        drop(browse_recv);
                        drop(browse_send);
                        wait_briefly_for_control_close(control_send.as_mut(), control_recv.as_mut())
                            .await;
                        Ok(uploaded)
                    }
                }
            }
            HandshakeOutcome::LinkReply(reply) => {
                phase = ChannelPhase::LinkExchange;

                let service = link_service.ok_or_else(|| {
                    ListenerError::ProtocolViolation("no invite is open on this device".to_string())
                })?;
                let served = service
                    .serve(
                        control_send.as_mut(),
                        reply,
                        channel.peer(),
                        channel.max_frame_size(),
                    )
                    .await;

                wait_briefly_for_control_close(control_send.as_mut(), control_recv.as_mut()).await;

                served.map_err(ListenerError::LinkExchange)?;
                Ok(Vec::new())
            }
        }
    }
    .await;

    match res {
        Ok(others) => {
            placed_paths.extend(others);
            Ok(placed_paths)
        }
        Err(error) => Err(ChannelFailure {
            peer,
            phase,
            error,
            placed: placed_paths,
        }),
    }
}

/// Accepts the next channel from `incoming` and handles the transfer session.
#[allow(clippy::too_many_arguments)]
pub async fn accept_and_handle_transfer<V, F, Fut>(
    incoming: &mut (impl Incoming + ?Sized),
    vfs: &V,
    params: ListenerParams<'_>,
    key_store: &(dyn KeyStore + Sync),
    rng: &(dyn Rng + Sync),
    clock: &(dyn Clock + Sync),
    verifier: &(dyn ContentVerifier + Sync),
    verify_attestation: F,
    item_filter: Option<&(dyn Fn(&OfferItem) -> bool + Send + Sync)>,
    link_service: Option<&dyn LinkStreamService>,
) -> Result<Vec<RelPath>, ListenerError>
where
    V: Vfs,
    F: FnOnce(AttestationRequest) -> Fut,
    Fut: Future<Output = Result<TrustTier, String>>,
{
    let channel = incoming.accept().await.map_err(ListenerError::Transport)?;
    handle_incoming_channel(
        channel.as_ref(),
        vfs,
        params,
        key_store,
        rng,
        clock,
        verifier,
        verify_attestation,
        item_filter,
        link_service,
    )
    .await
    .map_err(|failure| failure.error)
}

// Bounds concurrent channel memory and resources (docs/04).
const MAX_CONCURRENT_CHANNELS: usize = 8;

/// Continuously accepts incoming channels from `incoming` and processes transfers.
#[allow(clippy::too_many_arguments, clippy::type_complexity)]
pub async fn listen_for_transfers<V, F, Fut>(
    incoming: &mut (impl Incoming + ?Sized),
    vfs: &V,
    params: ListenerParams<'_>,
    key_store: &(dyn KeyStore + Sync),
    rng: &(dyn Rng + Sync),
    clock: &(dyn Clock + Sync),
    verifier: &(dyn ContentVerifier + Sync),
    verify_attestation: F,
    item_filter: Option<&(dyn Fn(&OfferItem) -> bool + Send + Sync)>,
    link_service: Option<&dyn LinkStreamService>,
    on_arrival: Option<&(dyn Fn(DeviceId, &[RelPath]) + Send + Sync)>,
) -> Result<(), ListenerError>
where
    V: Vfs,
    F: Fn(AttestationRequest) -> Fut + Clone,
    Fut: Future<Output = Result<TrustTier, String>>,
{
    let inbound = &InboundTransfers::default();
    let mut in_flight = FuturesUnordered::new();

    let report_completion = |peer: DeviceId, outcome: Result<Vec<RelPath>, ChannelFailure>| {
        let placed = outcome.unwrap_or_else(|failure| {
            eprintln!("{failure}");
            failure.placed
        });
        // A browse stream and a link exchange each place nothing, so an empty placement is not an arrival.
        if let Some(cb) = on_arrival
            && !placed.is_empty()
        {
            cb(peer, &placed);
        }
    };

    // Polling accept by reference preserves a handshake across in-flight completions.
    let incoming = tokio::sync::Mutex::new(incoming);
    let mut pending_accept: Option<BoxFuture<'_, Result<Box<dyn SecureChannel>, TransportError>>> =
        None;

    let accept_err = loop {
        if pending_accept.is_none() && in_flight.len() < MAX_CONCURRENT_CHANNELS {
            pending_accept = Some(Box::pin(async {
                let mut guard = incoming.lock().await;
                guard.accept().await
            }));
        }

        tokio::select! {
            channel_res = async {
                match pending_accept.as_mut() {
                    Some(fut) => fut.as_mut().await,
                    None => std::future::pending().await,
                }
            }, if pending_accept.is_some() => {
                pending_accept = None;
                match channel_res {
                    Ok(channel) => {
                        let mut params = params.clone();
                        let verify_attestation = verify_attestation.clone();
                        in_flight.push(async move {
                            let peer = channel.peer();
                            match build_key_binding(key_store, params.our_identity, clock) {
                                Ok(fresh) => params.our_key_binding = fresh,
                                Err(e) => eprintln!("listener: key binding not renewed: {e}"),
                            }
                            let outcome = handle_channel_with_inbound(
                                channel.as_ref(),
                                vfs,
                                params,
                                key_store,
                                rng,
                                clock,
                                verifier,
                                verify_attestation,
                                item_filter,
                                link_service,
                                inbound,
                            )
                            .await;
                            (peer, outcome)
                        });
                    }
                    Err(e) => break e,
                }
            }
            Some((peer, outcome)) = in_flight.next(), if !in_flight.is_empty() => {
                report_completion(peer, outcome);
            }
        }
    };

    while let Some((peer, outcome)) = in_flight.next().await {
        report_completion(peer, outcome);
    }

    match accept_err {
        TransportError::Closed => Ok(()),
        other => Err(ListenerError::Transport(other)),
    }
}

/// Builds the key binding for this node linking its agreement key to its identity key.
pub fn build_key_binding(
    key_store: &dyn KeyStore,
    identity: &PublicIdentity,
    clock: &(dyn Clock + Sync),
) -> Result<KeyBinding, HandshakeError> {
    let not_after = UnixTime::from_secs(clock.now().as_secs() + 30 * 24 * 3600);
    let keybind_sig = key_store
        .sign(DomainTag::KeyBind, identity.agreement_pub().as_bytes())
        .map_err(HandshakeError::KeyStore)?;
    Ok(KeyBinding::new(
        identity.agreement_pub().clone(),
        keybind_sig,
        not_after,
    ))
}

/// Runs the listener loop for incoming transfers on an `Incoming` stream.
#[allow(clippy::too_many_arguments, clippy::type_complexity)]
pub async fn run_listener<F, Fut>(
    mut incoming: Box<dyn Incoming>,
    vfs: Arc<NativeVfs>,
    key_store: Arc<dyn KeyStore>,
    identity: PublicIdentity,
    our_attestation: Arc<dyn OwnAttestation>,
    root: RootId,
    capabilities: Arc<LocalCapabilities>,
    browse_access: Arc<BrowseAccess>,
    services: ListenerServices<'_>,
    verify_attestation: F,
    link_service: Option<Arc<dyn LinkStreamService>>,
    on_arrival: Option<Arc<dyn Fn(DeviceId, &[RelPath]) + Send + Sync>>,
) -> Result<(), ListenerError>
where
    F: Fn(AttestationRequest) -> Fut + Clone,
    Fut: Future<Output = Result<TrustTier, String>>,
{
    let key_binding = build_key_binding(key_store.as_ref(), &identity, services.clock)?;

    match vfs.list_partial_root(root).await {
        Ok(entries) => {
            if let Err(e) =
                sweep_stale_partials(vfs.as_ref(), root, services.clock.now(), &entries).await
            {
                eprintln!("listener: sweeping stale partial files failed: {e}");
            }
        }
        Err(e) => {
            eprintln!("listener: sweeping stale partial files failed: {e}");
        }
    }

    let versions = VersionRange::new(1, 1)
        .map_err(|_| ListenerError::ProtocolViolation("invalid version range".to_string()))?;

    let params = ListenerParams {
        root,
        our_identity: &identity,
        our_attestation_token: our_attestation,
        our_key_binding: key_binding,
        our_versions: versions,
        our_capabilities: capabilities,
        browse_access,
        known_devices: None,
    };

    listen_for_transfers(
        incoming.as_mut(),
        vfs.as_ref(),
        params,
        key_store.as_ref(),
        services.rng,
        services.clock,
        services.verifier,
        verify_attestation,
        None,
        link_service.as_deref(),
        on_arrival.as_deref(),
    )
    .await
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
        match result {
            Err(ListenerError::OfferFrame(OfferFrameError::Framing(FrameError::Oversized {
                announced: actual_announced,
                limit: actual_limit,
            }))) => {
                assert_eq!(actual_announced, announced as u64);
                assert_eq!(actual_limit, max);
            }
            other => panic!("expected oversized frame refusal, got {other:?}"),
        }
        // Distinguishes prefix refusal from decoder-side refusal after payload read.
        assert_eq!(stream.read_count(), 1);
    }

    #[test]
    fn closed_transport_error_is_not_reported_on_control_close() {
        assert!(!should_report_control_close_error(&TransportError::Closed));
    }

    #[test]
    fn non_closed_transport_errors_are_reported_on_control_close() {
        let check = |err: TransportError| match err {
            TransportError::Closed => unreachable!(),
            TransportError::Unreachable => assert!(should_report_control_close_error(&err)),
            TransportError::TimedOut => assert!(should_report_control_close_error(&err)),
            TransportError::Rejected => assert!(should_report_control_close_error(&err)),
            TransportError::AuthenticationFailed => {
                assert!(should_report_control_close_error(&err))
            }
            TransportError::Io(_) => assert!(should_report_control_close_error(&err)),
        };

        check(TransportError::Unreachable);
        check(TransportError::TimedOut);
        check(TransportError::Rejected);
        check(TransportError::AuthenticationFailed);
        check(TransportError::Io(std::io::ErrorKind::ConnectionReset));
    }
}
