//! An interrupted transfer continues where it stopped (docs/04, "Partial files").
//! The real sender talks to the real listener over a channel that can die at any byte.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::mpsc;
use tradr_app::browse_access::BrowseAccess;
use tradr_app::capabilities::LocalCapabilities;
use tradr_app::inbound_transfers::InboundTransfers;
use tradr_app::listener::{
    ChannelFailure, ListenerError, ListenerParams, build_key_binding, handle_channel_with_inbound,
    listen_for_transfers,
};
use tradr_app::peer_trust::OwnAttestation;
use tradr_app::send::{execute_send_files_with_progress, resolve_send_items};
use tradr_app::unfinished_sends::UnfinishedSends;
use tradr_core::{
    BoxFuture, Capabilities, Clock, DeviceId, Incoming, KeyStore, Monotonic, PublicIdentity,
    REFERENCE_CHUNK_SIZE_BYTES, RecvStream, RelPath, RootId, SecureChannel, SendStream,
    TransportError, TransportId, TrustTier, UnixTime, VersionRange,
};
use tradr_identity::{OsRng, SoftwareKeyStore, SystemClock};
use tradr_integrity::BaoVerifier;
use tradr_secrets::FileStore;
use tradr_vfs::NativeVfs;

const MAX_FRAME: u32 = 1024 * 1024;
const MIB: usize = REFERENCE_CHUNK_SIZE_BYTES as usize;

fn sender_root() -> RootId {
    RootId::new(1)
}

fn receiver_root() -> RootId {
    RootId::new(2)
}

type StreamPair = (Box<dyn SendStream>, Box<dyn RecvStream>);

#[derive(Clone, Copy, PartialEq)]
enum Death {
    /// Both ends learn of the loss.
    Closed,
    /// The sender gives up while the receiver still waits, as before an idle timeout.
    Silent,
}

// Counts Data-plane bytes and ends the link once its allowance is spent.
struct Link {
    allowance: u64,
    death: Death,
    sent: AtomicU64,
    held_open: Mutex<Vec<mpsc::Sender<Vec<u8>>>>,
}

impl Link {
    fn healthy() -> Arc<Self> {
        Self::dying_after(u64::MAX, Death::Closed)
    }

    fn dying_after(allowance: u64, death: Death) -> Arc<Self> {
        Arc::new(Self {
            allowance,
            death,
            sent: AtomicU64::new(0),
            held_open: Mutex::new(Vec::new()),
        })
    }
}

struct Tx {
    to: Option<mpsc::Sender<Vec<u8>>>,
    link: Option<Arc<Link>>,
}

impl SendStream for Tx {
    fn write_all<'a>(&'a mut self, buf: &'a [u8]) -> BoxFuture<'a, Result<(), TransportError>> {
        Box::pin(async move {
            let to = self.to.as_ref().ok_or(TransportError::Closed)?;
            let mut deliverable = buf.len();
            if let Some(link) = &self.link {
                let before = link.sent.load(Ordering::SeqCst);
                let left = link.allowance.saturating_sub(before);
                deliverable = deliverable.min(usize::try_from(left).unwrap_or(usize::MAX));
                link.sent
                    .store(before + deliverable as u64, Ordering::SeqCst);
            }
            if deliverable > 0 {
                to.send(buf[..deliverable].to_vec())
                    .await
                    .map_err(|_| TransportError::Closed)?;
            }
            if deliverable == buf.len() {
                return Ok(());
            }
            let to = self.to.take();
            if let (Some(link), Some(to)) = (&self.link, to)
                && link.death == Death::Silent
            {
                link.held_open.lock().unwrap().push(to);
            }
            Err(TransportError::Closed)
        })
    }

    fn finish<'a>(&'a mut self) -> BoxFuture<'a, Result<(), TransportError>> {
        Box::pin(async move {
            self.to = None;
            Ok(())
        })
    }
}

struct Rx {
    from: mpsc::Receiver<Vec<u8>>,
    buffered: Vec<u8>,
}

impl RecvStream for Rx {
    fn read<'a>(&'a mut self, buf: &'a mut [u8]) -> BoxFuture<'a, Result<usize, TransportError>> {
        Box::pin(async move {
            if self.buffered.is_empty() {
                match self.from.recv().await {
                    Some(bytes) => self.buffered = bytes,
                    None => return Ok(0),
                }
            }
            let n = self.buffered.len().min(buf.len());
            buf[..n].copy_from_slice(&self.buffered[..n]);
            self.buffered.drain(..n);
            Ok(n)
        })
    }
}

struct Channel {
    peer: DeviceId,
    opened: AtomicU64,
    link: Arc<Link>,
    /// Carries what the other end writes on the Control stream.
    replies: Arc<Link>,
    to_peer: mpsc::Sender<StreamPair>,
    from_peer: tokio::sync::Mutex<mpsc::Receiver<StreamPair>>,
}

impl SecureChannel for Channel {
    fn peer(&self) -> DeviceId {
        self.peer
    }
    fn transport(&self) -> TransportId {
        TransportId::new("memory")
    }
    fn rtt(&self) -> Duration {
        Duration::from_millis(1)
    }
    fn max_frame_size(&self) -> u32 {
        MAX_FRAME
    }
    fn open_bi(&self) -> BoxFuture<'_, Result<StreamPair, TransportError>> {
        Box::pin(async move {
            // The first stream is Control; only Data streams carry the allowance.
            let is_data = self.opened.fetch_add(1, Ordering::SeqCst) > 0;
            let (to_b, from_a) = mpsc::channel(64);
            let (to_a, from_b) = mpsc::channel(64);
            let rx = |from| {
                Box::new(Rx {
                    from,
                    buffered: Vec::new(),
                }) as Box<dyn RecvStream>
            };
            let far: StreamPair = (
                Box::new(Tx {
                    to: Some(to_a),
                    link: (!is_data).then(|| self.replies.clone()),
                }),
                rx(from_a),
            );
            self.to_peer
                .send(far)
                .await
                .map_err(|_| TransportError::Closed)?;
            let near: StreamPair = (
                Box::new(Tx {
                    to: Some(to_b),
                    link: is_data.then(|| self.link.clone()),
                }),
                rx(from_b),
            );
            Ok(near)
        })
    }
    fn accept_bi(&self) -> BoxFuture<'_, Result<StreamPair, TransportError>> {
        Box::pin(async move {
            self.from_peer
                .lock()
                .await
                .recv()
                .await
                .ok_or(TransportError::Closed)
        })
    }
    fn open_uni(&self) -> BoxFuture<'_, Result<Box<dyn SendStream>, TransportError>> {
        Box::pin(async { Err(TransportError::Closed) })
    }
    fn accept_uni(&self) -> BoxFuture<'_, Result<Box<dyn RecvStream>, TransportError>> {
        Box::pin(async { Err(TransportError::Closed) })
    }
    fn close(&self) -> BoxFuture<'_, Result<(), TransportError>> {
        Box::pin(async { Ok(()) })
    }
}

struct Accepting(mpsc::Receiver<Box<dyn SecureChannel>>);

impl Incoming for Accepting {
    fn accept(&mut self) -> BoxFuture<'_, Result<Box<dyn SecureChannel>, TransportError>> {
        Box::pin(async move { self.0.recv().await.ok_or(TransportError::Closed) })
    }
}

struct Signed;

impl OwnAttestation for Signed {
    fn id_token(&self) -> Option<String> {
        Some("token".to_string())
    }
}

struct Device {
    dir: tempfile::TempDir,
    keys: SoftwareKeyStore,
    identity: PublicIdentity,
    vfs: NativeVfs,
}

impl Device {
    fn new(root: RootId) -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let rung = FileStore::new(dir.path().join("keys"));
        let keys = SoftwareKeyStore::open(&rung, "device-key", &OsRng).expect("key store");
        let identity = keys.public_identity().expect("identity");
        let files = dir.path().join("files");
        std::fs::create_dir(&files).expect("files dir");
        let vfs = NativeVfs::new();
        vfs.register_root(root, files, false).expect("root");
        Self {
            dir,
            keys,
            identity,
            vfs,
        }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join("files").join(name)
    }

    fn names(&self) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(self.dir.path().join("files"))
            .expect("read files dir")
            .map(|e| e.expect("entry").file_name().into_string().expect("utf-8"))
            .filter(|n| n != ".tradr-partial")
            .collect();
        names.sort();
        names
    }

    // Every partial file, as (path, size).
    fn partials(&self) -> Vec<(PathBuf, u64)> {
        let Ok(transfers) = std::fs::read_dir(self.path(".tradr-partial")) else {
            return Vec::new();
        };
        let mut found = Vec::new();
        for transfer in transfers {
            for item in std::fs::read_dir(transfer.expect("dir").path()).expect("transfer dir") {
                let item = item.expect("item");
                found.push((item.path(), item.metadata().expect("metadata").len()));
            }
        }
        found
    }
}

struct Attempt {
    sent: Result<Vec<String>, String>,
    received: Result<Vec<RelPath>, ChannelFailure>,
    /// How many chunks crossed the wire, per item name.
    chunks: Vec<String>,
}

struct Pair {
    sender: Device,
    receiver: Device,
    unfinished: UnfinishedSends,
    inbound: InboundTransfers,
    access: Arc<BrowseAccess>,
    link_removed_while_verifying: AtomicBool,
}

impl Pair {
    fn new() -> Self {
        Self {
            sender: Device::new(sender_root()),
            receiver: Device::new(receiver_root()),
            unfinished: UnfinishedSends::default(),
            inbound: InboundTransfers::default(),
            access: Arc::new(BrowseAccess::new()),
            link_removed_while_verifying: AtomicBool::new(false),
        }
    }

    fn connect(&self, link: &Arc<Link>) -> (Channel, Channel) {
        self.connect_with_replies(link, &Link::healthy())
    }

    fn connect_with_replies(&self, link: &Arc<Link>, replies: &Arc<Link>) -> (Channel, Channel) {
        let (to_receiver, from_sender) = mpsc::channel(16);
        let (to_sender, from_receiver) = mpsc::channel(16);
        let near = Channel {
            peer: self.receiver.identity.device_id(),
            opened: AtomicU64::new(0),
            link: link.clone(),
            replies: replies.clone(),
            to_peer: to_receiver,
            from_peer: tokio::sync::Mutex::new(from_receiver),
        };
        let far = Channel {
            peer: self.sender.identity.device_id(),
            opened: AtomicU64::new(0),
            link: Link::healthy(),
            replies: Link::healthy(),
            to_peer: to_sender,
            from_peer: tokio::sync::Mutex::new(from_sender),
        };
        (near, far)
    }

    fn params(&self) -> ListenerParams<'_> {
        ListenerParams {
            root: receiver_root(),
            our_identity: &self.receiver.identity,
            our_attestation_token: Arc::new(Signed),
            our_key_binding: build_key_binding(
                &self.receiver.keys,
                &self.receiver.identity,
                &SystemClock,
            )
            .expect("key binding"),
            our_versions: VersionRange::new(1, 1).expect("versions"),
            our_capabilities: Arc::new(LocalCapabilities::new(Capabilities::empty())),
            browse_access: self.access.clone(),
            known_devices: None,
        }
    }

    // Takes the channel so that a sender giving up drops it, as a real one does.
    async fn send(
        &self,
        channel: Channel,
        files: &[&str],
    ) -> (Result<Vec<String>, String>, Vec<String>) {
        let names: Vec<String> = files.iter().map(|f| f.to_string()).collect();
        let items = resolve_send_items(&self.sender.vfs, sender_root(), &names)
            .await
            .expect("resolve");
        let mut chunks = Vec::new();
        let sent = execute_send_files_with_progress(
            &channel,
            &self.sender.vfs,
            &items,
            &self.sender.identity,
            &self.sender.keys,
            "token".to_string(),
            Capabilities::empty(),
            None,
            &self.unfinished,
            |_| async { Ok(TrustTier::SameAccount) },
            |p| {
                if p.status == "transferring" {
                    chunks.push(p.rel_path);
                }
            },
        )
        .await;
        (sent, chunks)
    }

    #[allow(clippy::result_large_err)]
    async fn receive(&self, channel: &Channel) -> Result<Vec<RelPath>, ChannelFailure> {
        handle_channel_with_inbound(
            channel,
            &self.receiver.vfs,
            self.params(),
            &self.receiver.keys,
            &OsRng,
            &SystemClock,
            &BaoVerifier,
            |_| async {
                if self.link_removed_while_verifying.load(Ordering::SeqCst) {
                    self.access.revoke_all();
                }
                Ok(TrustTier::SameAccount)
            },
            None,
            None,
            &self.inbound,
        )
        .await
    }

    async fn attempt(&self, link: Arc<Link>, files: &[&str]) -> Attempt {
        let (near, far) = self.connect(&link);
        let ((sent, chunks), received) = tokio::join!(self.send(near, files), self.receive(&far));
        Attempt {
            sent,
            received,
            chunks,
        }
    }
}

fn content(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| ((i / 7 + i % 251) as u8).wrapping_add(seed))
        .collect()
}

async fn data_bytes_of_a_whole_transfer(name: &str, body: &[u8]) -> u64 {
    let pair = Pair::new();
    std::fs::write(pair.sender.path(name), body).expect("write");
    let link = Link::healthy();
    pair.attempt(link.clone(), &[name])
        .await
        .sent
        .expect("uninterrupted send");
    link.sent.load(Ordering::SeqCst)
}

#[tokio::test]
async fn a_transfer_cut_at_any_byte_resumes_and_resends_only_the_missing_chunks() {
    let body = content(3 * MIB + 12_345, 1);
    let total = data_bytes_of_a_whole_transfer("video.mp4", &body).await;

    let mut cuts: Vec<u64> = (0..24).map(|i| total * i / 24).collect();
    cuts.extend([1, 40, total - 1]);
    let mut most_kept = 0;
    for cut in cuts {
        let pair = Pair::new();
        std::fs::write(pair.sender.path("video.mp4"), &body).expect("write");

        let first = pair
            .attempt(Link::dying_after(cut, Death::Closed), &["video.mp4"])
            .await;
        assert!(first.sent.is_err(), "cut at {cut}");
        assert!(first.received.is_err(), "cut at {cut}");
        assert!(pair.receiver.names().is_empty(), "cut at {cut}");
        let kept: u64 = pair.receiver.partials().iter().map(|p| p.1).sum();
        let kept_chunks = kept as usize / MIB;
        most_kept = most_kept.max(kept_chunks);

        let second = pair.attempt(Link::healthy(), &["video.mp4"]).await;
        assert_eq!(
            second.sent,
            Ok(vec!["video.mp4".to_string()]),
            "cut at {cut}"
        );
        assert_eq!(second.received.expect("received").len(), 1);
        assert_eq!(second.chunks.len(), 4 - kept_chunks, "cut at {cut}");
        assert_eq!(
            std::fs::read(pair.receiver.path("video.mp4")).expect("read"),
            body,
            "cut at {cut}"
        );
        assert!(pair.receiver.partials().is_empty(), "cut at {cut}");
    }
    assert_eq!(
        most_kept, 3,
        "a late cut must leave three chunks to resume from"
    );
}

#[tokio::test]
async fn a_transfer_interrupted_at_every_chunk_still_completes() {
    let body = content(4 * MIB, 2);
    let total = data_bytes_of_a_whole_transfer("a.bin", &body).await;
    let one_chunk_and_a_bit = total / 4 + 1000;
    let pair = Pair::new();
    std::fs::write(pair.sender.path("a.bin"), &body).expect("write");

    for done in 1..4u64 {
        let attempt = pair
            .attempt(
                Link::dying_after(one_chunk_and_a_bit, Death::Closed),
                &["a.bin"],
            )
            .await;
        assert!(attempt.sent.is_err());
        let partials = pair.receiver.partials();
        assert_eq!(
            partials.len(),
            1,
            "every attempt continues the same partial"
        );
        assert_eq!(partials[0].1, done * REFERENCE_CHUNK_SIZE_BYTES);
    }
    let last = pair
        .attempt(
            Link::dying_after(one_chunk_and_a_bit, Death::Closed),
            &["a.bin"],
        )
        .await;
    assert!(last.sent.is_ok());
    assert_eq!(
        std::fs::read(pair.receiver.path("a.bin")).expect("read"),
        body
    );
}

#[tokio::test]
async fn files_the_receiver_confirmed_are_not_sent_again() {
    let (a, b, c) = (content(500, 3), content(2 * MIB, 4), content(700, 5));
    let first_two = data_bytes_of_a_whole_transfer("a.txt", &a).await
        + data_bytes_of_a_whole_transfer("b.bin", &b).await;
    let pair = Pair::new();
    for (name, body) in [("a.txt", &a), ("b.bin", &b), ("c.txt", &c)] {
        std::fs::write(pair.sender.path(name), body).expect("write");
    }
    let files = ["a.txt", "b.bin", "c.txt"];

    let first = pair
        .attempt(Link::dying_after(first_two - 10, Death::Closed), &files)
        .await;
    assert!(first.sent.is_err());
    let failure = first.received.expect_err("interrupted");
    assert_eq!(failure.placed, vec![RelPath::new("a.txt").unwrap()]);

    let second = pair.attempt(Link::healthy(), &files).await;
    assert_eq!(second.sent.expect("sent"), files);
    assert_eq!(
        second.chunks,
        ["b.bin", "c.txt"],
        "b.bin resumes at its last chunk"
    );
    assert_eq!(pair.receiver.names(), files, "no `a (2).txt`");
    for (name, body) in [("a.txt", a), ("b.bin", b), ("c.txt", c)] {
        assert_eq!(std::fs::read(pair.receiver.path(name)).expect("read"), body);
    }
}

#[tokio::test]
async fn a_file_changed_between_attempts_is_sent_whole() {
    let old = content(3 * MIB, 6);
    let new = content(3 * MIB, 7);
    let pair = Pair::new();
    std::fs::write(pair.sender.path("doc.bin"), &old).expect("write");
    let total = data_bytes_of_a_whole_transfer("doc.bin", &old).await;
    let first = pair
        .attempt(Link::dying_after(total - 10, Death::Closed), &["doc.bin"])
        .await;
    assert!(first.sent.is_err());

    std::fs::write(pair.sender.path("doc.bin"), &new).expect("write");
    let second = pair.attempt(Link::healthy(), &["doc.bin"]).await;
    assert!(second.sent.is_ok());
    assert_eq!(second.chunks.len(), 3);
    assert_eq!(
        std::fs::read(pair.receiver.path("doc.bin")).expect("read"),
        new
    );
}

// The size of a partial file says nothing about its bytes, so the whole is hashed before placing.
#[tokio::test]
async fn a_damaged_partial_is_refused_discarded_and_then_sent_whole() {
    let body = content(3 * MIB, 8);
    let total = data_bytes_of_a_whole_transfer("doc.bin", &body).await;
    let pair = Pair::new();
    std::fs::write(pair.sender.path("doc.bin"), &body).expect("write");
    let first = pair
        .attempt(Link::dying_after(total - 10, Death::Closed), &["doc.bin"])
        .await;
    assert!(first.sent.is_err());

    let (partial, _) = pair.receiver.partials().remove(0);
    let mut bytes = std::fs::read(&partial).expect("read partial");
    bytes[MIB + 5] ^= 1;
    std::fs::write(&partial, bytes).expect("damage");

    let second = pair.attempt(Link::healthy(), &["doc.bin"]).await;
    assert!(second.sent.is_err());
    assert!(second.received.is_err());
    assert!(
        pair.receiver.names().is_empty(),
        "damaged bytes were placed"
    );
    assert!(pair.receiver.partials().is_empty(), "the damage was kept");

    let third = pair.attempt(Link::healthy(), &["doc.bin"]).await;
    assert!(third.sent.is_ok());
    assert_eq!(third.chunks.len(), 3);
    assert_eq!(
        std::fs::read(pair.receiver.path("doc.bin")).expect("read"),
        body
    );
}

#[tokio::test]
async fn a_partial_holding_every_byte_is_placed_without_resending() {
    let body = content(2 * MIB + 9, 9);
    let pair = Pair::new();
    std::fs::write(pair.sender.path("doc.bin"), &body).expect("write");
    let first = pair
        .attempt(Link::dying_after(0, Death::Closed), &["doc.bin"])
        .await;
    assert!(first.sent.is_err());
    let (partial, _) = pair.receiver.partials().remove(0);
    std::fs::write(&partial, &body).expect("complete the partial");

    let second = pair.attempt(Link::healthy(), &["doc.bin"]).await;
    assert!(second.sent.is_ok());
    assert!(second.chunks.is_empty());
    assert_eq!(
        std::fs::read(pair.receiver.path("doc.bin")).expect("read"),
        body
    );
}

#[tokio::test]
async fn a_partial_longer_than_the_file_is_started_over() {
    let body = content(2 * MIB, 10);
    let pair = Pair::new();
    std::fs::write(pair.sender.path("doc.bin"), &body).expect("write");
    let first = pair
        .attempt(Link::dying_after(0, Death::Closed), &["doc.bin"])
        .await;
    assert!(first.sent.is_err());
    let (partial, _) = pair.receiver.partials().remove(0);
    std::fs::write(&partial, content(2 * MIB + 1, 10)).expect("overgrow");

    let second = pair.attempt(Link::healthy(), &["doc.bin"]).await;
    assert!(second.sent.is_ok());
    assert_eq!(second.chunks.len(), 2);
    assert_eq!(
        std::fs::read(pair.receiver.path("doc.bin")).expect("read"),
        body
    );
}

// The receiver learns of a silent loss only at the idle timeout, long after a person has retried.
#[tokio::test]
async fn a_retry_takes_over_from_a_session_still_waiting_on_the_dead_link() {
    let (a, b) = (content(100, 11), content(3 * MIB, 12));
    let total = data_bytes_of_a_whole_transfer("a.txt", &a).await
        + data_bytes_of_a_whole_transfer("b.bin", &b).await;
    let pair = Pair::new();
    std::fs::write(pair.sender.path("a.txt"), &a).expect("write");
    std::fs::write(pair.sender.path("b.bin"), &b).expect("write");
    let files = ["a.txt", "b.bin"];

    let silent = Link::dying_after(total - 10, Death::Silent);
    let (near, far) = pair.connect(&silent);
    let stale = pair.receive(&far);
    tokio::pin!(stale);
    let (sent, _) = tokio::select! {
        _ = &mut stale => panic!("the receiver cannot know the link is dead"),
        sent = pair.send(near, &files) => sent,
    };
    assert!(sent.is_err());

    let (retry, stale) = tokio::join!(pair.attempt(Link::healthy(), &files), stale);
    assert!(retry.sent.is_ok(), "{:?}", retry.sent);
    assert_eq!(retry.received.expect("received").len(), 1);
    assert_eq!(retry.chunks, ["b.bin"], "the kept chunks were sent again");
    let failure = stale.expect_err("superseded");
    assert_eq!(failure.placed, vec![RelPath::new("a.txt").unwrap()]);
    assert_eq!(pair.receiver.names(), files);
    assert_eq!(std::fs::read(pair.receiver.path("b.bin")).expect("read"), b);
    assert!(pair.receiver.partials().is_empty());
}

#[tokio::test]
async fn a_file_placed_as_the_link_dies_is_reported_though_the_sender_never_hears() {
    let pair = Pair::new();
    std::fs::write(pair.sender.path("a.txt"), content(100, 15)).expect("write");
    let replies = Link::healthy();
    let (near, far) = pair.connect_with_replies(&Link::healthy(), &replies);
    let files = ["a.txt"];
    let ((sent, _), _) = tokio::join!(pair.send(near, &files), pair.receive(&far));
    sent.expect("measured send");
    let all_replies = replies.sent.load(Ordering::SeqCst);

    let pair = Pair::new();
    std::fs::write(pair.sender.path("a.txt"), content(100, 15)).expect("write");
    let replies = Link::dying_after(all_replies - 1, Death::Closed);
    let (near, far) = pair.connect_with_replies(&Link::healthy(), &replies);
    let ((sent, _), received) = tokio::join!(pair.send(near, &files), pair.receive(&far));
    assert!(sent.is_err());
    let failure = received.expect_err("the confirmation was lost");
    assert_eq!(failure.placed, vec![RelPath::new("a.txt").unwrap()]);
    assert_eq!(pair.receiver.names(), files);
}

#[tokio::test]
async fn every_placed_file_is_reported_once_across_an_interruption() {
    for death in [Death::Closed, Death::Silent] {
        arrivals_across(death).await;
    }
}

async fn arrivals_across(death: Death) {
    let (a, b) = (content(100, 13), content(MIB, 14));
    let cut = data_bytes_of_a_whole_transfer("a.txt", &a).await + 500;
    let pair = Pair::new();
    std::fs::write(pair.sender.path("a.txt"), &a).expect("write");
    std::fs::write(pair.sender.path("b.bin"), &b).expect("write");
    let files = ["a.txt", "b.bin"];

    let arrived = Mutex::new(Vec::new());
    let on_arrival = |_: DeviceId, placed: &[RelPath]| {
        arrived
            .lock()
            .unwrap()
            .extend(placed.iter().map(|p| p.as_str().to_string()));
    };
    let (channels, incoming) = mpsc::channel(4);
    let mut incoming = Accepting(incoming);
    let listening = listen_for_transfers(
        &mut incoming,
        &pair.receiver.vfs,
        pair.params(),
        &pair.receiver.keys,
        &OsRng,
        &SystemClock,
        &BaoVerifier,
        |_| async { Ok(TrustTier::SameAccount) },
        None,
        None,
        Some(&on_arrival),
    );
    // Outlives the retry, because dropping a silent link would close what it holds open.
    let links = [Link::dying_after(cut, death), Link::healthy()];
    let sending = async {
        for link in &links {
            let (near, far) = pair.connect(link);
            channels.send(Box::new(far)).await.expect("listening");
            let (sent, _) = pair.send(near, &files).await;
            assert_eq!(sent.is_ok(), link.allowance == u64::MAX);
        }
        drop(channels);
    };
    let (listened, ()) = tokio::join!(listening, sending);
    listened.expect("listener ends cleanly");
    let mut arrived = arrived.into_inner().unwrap();
    arrived.sort();
    assert_eq!(arrived, files);
}

#[tokio::test]
async fn a_peer_verified_before_a_link_was_removed_cannot_send_after_it() {
    let pair = Pair::new();
    std::fs::write(pair.sender.path("a.txt"), content(100, 16)).expect("write");
    pair.link_removed_while_verifying
        .store(true, Ordering::SeqCst);
    let refused = pair.attempt(Link::healthy(), &["a.txt"]).await;
    assert!(refused.sent.is_err());
    let failure = refused.received.expect_err("refused");
    assert!(matches!(failure.error, ListenerError::AccessChanged));
    assert!(pair.receiver.names().is_empty());

    pair.link_removed_while_verifying
        .store(false, Ordering::SeqCst);
    let again = pair.attempt(Link::healthy(), &["a.txt"]).await;
    assert!(again.sent.is_ok(), "{:?}", again.sent);
}

struct At(i64);

impl Clock for At {
    fn now(&self) -> UnixTime {
        UnixTime::from_secs(self.0)
    }
    fn monotonic_now(&self) -> Monotonic {
        SystemClock.monotonic_now()
    }
}

#[tokio::test]
async fn a_listener_running_longer_than_a_key_binding_lasts_still_receives() {
    let pair = Pair::new();
    std::fs::write(pair.sender.path("a.txt"), content(100, 17)).expect("write");
    let mut params = pair.params();
    params.our_key_binding =
        build_key_binding(&pair.receiver.keys, &pair.receiver.identity, &At(0)).expect("binding");

    let (channels, incoming) = mpsc::channel(1);
    let mut incoming = Accepting(incoming);
    let listening = listen_for_transfers(
        &mut incoming,
        &pair.receiver.vfs,
        params,
        &pair.receiver.keys,
        &OsRng,
        &SystemClock,
        &BaoVerifier,
        |_| async { Ok(TrustTier::SameAccount) },
        None,
        None,
        None,
    );
    let sending = async {
        let (near, far) = pair.connect(&Link::healthy());
        channels.send(Box::new(far)).await.expect("listening");
        drop(channels);
        pair.send(near, &["a.txt"]).await.0
    };
    let (listened, sent) = tokio::join!(listening, sending);
    listened.expect("listener ends cleanly");
    assert_eq!(sent.expect("sent"), ["a.txt"]);
}
