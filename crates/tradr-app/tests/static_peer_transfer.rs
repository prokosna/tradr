//! WI-M5-003: a transfer reached through a Static Peer entry rather than
//! mDNS. The entry names the listener's own bound port, never a fixed
//! one (rule E3); the first connection dials under `Unpinned`, since the
//! entry starts out empty; and the registry holds the authenticated
//! `DeviceId` once the transfer completes (docs/03, "The pin").

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tradr_app::browse_access::BrowseAccess;
use tradr_app::capabilities::LocalCapabilities;
use tradr_app::listener::{ListenerParams, handle_incoming_channel};
use tradr_app::peer_trust::OwnAttestation;
use tradr_app::peers::{connect_to_peer, peer_sources, pin_once_verified, resolve_peer};
use tradr_app::send::{execute_send_files, resolve_send_items};
use tradr_core::{
    Capabilities, Clock, DeviceId, DiscoveryEvent, DiscoverySource, DomainTag, KeyBinding,
    KeyStore, ObservationId, ObservationKey, PeerExpectation, PeerList, PeerObservation, RootId,
    Transport, TrustTier, UnixTime, VersionRange,
};
use tradr_discovery::{MDNS_SOURCE_ID, STATIC_PEER_SOURCE_ID, StaticPeerRegistry};
use tradr_identity::{OsRng, SoftwareKeyStore, SystemClock};
use tradr_integrity::BaoVerifier;
use tradr_secrets::FileStore;
use tradr_transport::quic::QuicTransport;
use tradr_transport::set::TransportSet;
use tradr_vfs::NativeVfs;

fn setup_key_store(dir: &std::path::Path) -> Arc<SoftwareKeyStore> {
    let rung = FileStore::new(dir.join("keys"));
    let store = SoftwareKeyStore::open(&rung, "device-key", &OsRng).expect("open key store");
    Arc::new(store)
}

// `resolve_peer` needs a set holding the transport a Static Peer's
// endpoints name. Nothing here dials it.
fn quic_only_set(dir: &std::path::Path) -> TransportSet {
    let addr: SocketAddr = "127.0.0.1:0".parse().expect("parse addr");
    let transport = QuicTransport::new(setup_key_store(dir), addr).expect("transport");
    TransportSet::new(vec![Arc::new(transport) as Arc<dyn Transport>])
}

// A fixed own-attestation for tests that never exercise sign-in itself.
struct FixedAttestation(String);

impl OwnAttestation for FixedAttestation {
    fn id_token(&self) -> Option<String> {
        Some(self.0.clone())
    }
}

#[tokio::test]
async fn transfer_through_a_static_peer_pins_the_device_on_first_connection() {
    // One timeout around the whole body turns a hang into a failure
    // rather than a wait on wall-clock time (rule E3).
    tokio::time::timeout(Duration::from_secs(30), run_test(true))
        .await
        .expect("test did not hang");
}

// Whoever answers the address first would otherwise own the entry for good,
// signed in to the right account or not.
#[tokio::test]
async fn a_static_peer_whose_attestation_is_refused_is_not_pinned() {
    tokio::time::timeout(Duration::from_secs(30), run_test(false))
        .await
        .expect("test did not hang");
}

async fn run_test(attestation_holds: bool) {
    let sender_dir = tempfile::tempdir().expect("sender tempdir");
    let receiver_dir = tempfile::tempdir().expect("receiver tempdir");
    let registry_dir = tempfile::tempdir().expect("registry tempdir");

    let sender_store = setup_key_store(sender_dir.path());
    let receiver_store = setup_key_store(receiver_dir.path());
    let sender_id = sender_store.public_identity().expect("sender id");
    let receiver_id = receiver_store.public_identity().expect("receiver id");

    let file_content = b"content carried over a static peer entry".to_vec();
    std::fs::write(sender_dir.path().join("file1.txt"), &file_content).expect("write file1");

    let sender_vfs = NativeVfs::new();
    let root_sender = RootId::new(1);
    sender_vfs
        .register_root(root_sender, sender_dir.path().to_path_buf(), false)
        .expect("register sender root");

    let receiver_vfs = Arc::new(NativeVfs::new());
    let root_receiver = RootId::new(2);
    receiver_vfs
        .register_root(root_receiver, receiver_dir.path().to_path_buf(), false)
        .expect("register receiver root");

    // The listener is constructed, and its port read back, before
    // anything dials it -- never a fixed port (rule E3).
    let bind_addr: SocketAddr = "127.0.0.1:0".parse().expect("parse addr");
    let receiver_transport =
        QuicTransport::new(receiver_store.clone(), bind_addr).expect("rx transport");
    let rx_addr = receiver_transport.local_addr().expect("rx local addr");
    let sender_transport =
        QuicTransport::new(sender_store.clone(), bind_addr).expect("tx transport");
    let sender_transports =
        TransportSet::new(vec![Arc::new(sender_transport) as Arc<dyn Transport>]);

    let mut incoming = receiver_transport.listen().await.expect("rx listen");

    let rx_identity = receiver_id.clone();
    let rx_store_clone = receiver_store.clone();
    let rx_vfs_clone = receiver_vfs.clone();
    let rx_handle = tokio::spawn(async move {
        let channel = incoming.accept().await.expect("accept channel");
        let clock = SystemClock;
        let not_after = UnixTime::from_secs(clock.now().as_secs() + 30 * 24 * 3600);
        let keybind_sig = rx_store_clone
            .sign(DomainTag::KeyBind, rx_identity.agreement_pub().as_bytes())
            .expect("sign");
        let our_key_binding =
            KeyBinding::new(rx_identity.agreement_pub().clone(), keybind_sig, not_after);

        let params = ListenerParams {
            root: root_receiver,
            our_identity: &rx_identity,
            our_attestation_token: Arc::new(FixedAttestation(String::new())),
            our_key_binding,
            our_versions: VersionRange::new(1, 1).expect("version range"),
            our_capabilities: Arc::new(LocalCapabilities::new(Capabilities::DIRECT_QUIC)),
            browse_access: Arc::new(BrowseAccess::new()),
            known_devices: None,
        };

        let res = handle_incoming_channel(
            channel.as_ref(),
            rx_vfs_clone.as_ref(),
            params,
            rx_store_clone.as_ref(),
            &OsRng,
            &SystemClock,
            &BaoVerifier,
            |_| async { Ok(TrustTier::SameAccount) },
            None,
            None,
        )
        .await;
        (res, channel)
    });

    // The registry starts empty; the entry names the listener's real
    // address, exactly what a user would type for an overlay network.
    let registry_path = registry_dir.path().join("static-peers.json");
    let (mut registry, mut source) =
        StaticPeerRegistry::load(&registry_path).expect("load empty registry");
    let static_id = registry
        .add(Some("test peer"), &[rx_addr.to_string()], &OsRng)
        .expect("add static peer entry");
    assert!(
        registry
            .entry(&static_id)
            .expect("entry present")
            .expect_device_id()
            .is_none(),
        "a freshly added entry pins nothing yet"
    );

    let mut list = PeerList::new();
    let event = source.next_event().await.expect("initial observed event");
    list.apply(STATIC_PEER_SOURCE_ID, event)
        .expect("apply static peer observation");

    // What `get_peers` would hand the frontend as `PeerInfo::key` for an
    // entry nothing has identified yet.
    let peer_id = list
        .peers()
        .into_iter()
        .find(|peer| peer.device_id().is_none())
        .expect("the static peer is present and unidentified")
        .observations()
        .first()
        .expect("one observation")
        .id()
        .to_string();

    let resolved =
        resolve_peer(&peer_id, &list, &registry, &sender_transports).expect("resolve static peer");
    assert_eq!(resolved.expectation, PeerExpectation::Unpinned);

    let registry_mutex = tokio::sync::Mutex::new(registry);
    let (channel, pending_pin) = connect_to_peer(&sender_transports, resolved)
        .await
        .expect("connect");

    let files_to_send = vec!["file1.txt".to_string()];
    let sent_result = execute_send_files(
        channel.as_ref(),
        &sender_vfs,
        root_sender,
        &files_to_send,
        &sender_id,
        sender_store.as_ref(),
        String::new(),
        Capabilities::DIRECT_QUIC,
        None,
        pin_once_verified(&registry_mutex, pending_pin, move |_| async move {
            if attestation_holds {
                Ok(TrustTier::SameAccount)
            } else {
                Err("another account".to_string())
            }
        }),
    )
    .await;
    let pinned = registry_mutex
        .into_inner()
        .entry(&static_id)
        .expect("entry present")
        .expect_device_id();

    if !attestation_holds {
        sent_result.expect_err("an unverified peer is sent nothing");
        assert_eq!(pinned, None);
        rx_handle.abort();
        return;
    }

    let sent_result = sent_result.expect("execute_send_files");
    assert_eq!(sent_result, vec!["file1.txt"]);

    let (rx_result, _rx_channel) = rx_handle.await.expect("rx join");
    rx_result.expect("rx handle channel");

    let received = std::fs::read(receiver_dir.path().join("file1.txt")).expect("read rx file1");
    assert_eq!(received, file_content);

    assert_eq!(
        pinned,
        Some(receiver_id.device_id()),
        "the first connection's authenticated device id is written back"
    );
}

// The pin a Static Peer's source re-reports does not reach the peer list
// until the next `drain_peer_sources`. In that window `resolve_peer` must
// still refuse `Unpinned` -- the case docs/03's "The pin" and DCR-063
// exist for, where a stale read would authenticate a hijacked address to
// whatever key answers.
#[tokio::test]
async fn resolve_peer_uses_the_registrys_pin_before_the_peer_list_sees_it() {
    let registry_dir = tempfile::tempdir().expect("registry tempdir");
    let registry_path = registry_dir.path().join("static-peers.json");
    let (mut registry, mut source) =
        StaticPeerRegistry::load(&registry_path).expect("load empty registry");
    let static_id = registry
        .add(None, &["127.0.0.1:9".to_string()], &OsRng)
        .expect("add static peer entry");

    let mut list = PeerList::new();
    let event = source.next_event().await.expect("initial observed event");
    list.apply(STATIC_PEER_SOURCE_ID, event)
        .expect("apply static peer observation");

    let peer_id = list
        .peers()
        .into_iter()
        .find(|peer| peer.device_id().is_none())
        .expect("the static peer is present and unidentified")
        .observations()
        .first()
        .expect("one observation")
        .id()
        .to_string();

    // The pin is written directly, without draining the re-emitted
    // `Observed` event: the peer list still holds this observation as
    // unidentified, exactly the gap between `registry.pin` and the next
    // `drain_peer_sources` that a running command can be in.
    let pinned_device = DeviceId::from_bytes(&[7u8; 16]).expect("valid device id");
    registry
        .pin(&static_id, pinned_device)
        .expect("pin the static peer entry");

    let transports = quic_only_set(&registry_dir.path().join("dial"));
    let resolved =
        resolve_peer(&peer_id, &list, &registry, &transports).expect("resolve static peer");
    assert_eq!(resolved.expectation, PeerExpectation::Device(pinned_device));
    assert_eq!(
        resolved.pin_target, None,
        "an entry the registry already pins has nothing left to pin"
    );
}

#[tokio::test]
async fn resolve_send_items_sums_to_actual_file_lengths() {
    let dir = tempfile::tempdir().expect("tempdir");
    let vfs = NativeVfs::new();
    let root = RootId::new(42);
    vfs.register_root(root, dir.path().to_path_buf(), false)
        .expect("register root");

    let content_a = b"alpha payload bytes";
    let content_b = b"beta payload carries a longer byte array";
    assert_ne!(content_a.len(), content_b.len());

    std::fs::write(dir.path().join("alpha.txt"), content_a).expect("write alpha");
    std::fs::write(dir.path().join("beta.txt"), content_b).expect("write beta");

    let files = vec!["alpha.txt".to_string(), "beta.txt".to_string()];
    let items = resolve_send_items(&vfs, root, &files)
        .await
        .expect("resolve send items");

    assert_eq!(items.len(), 2);
    let total_bytes: u64 = items.iter().map(|item| item.size_bytes).sum();
    let expected_bytes = (content_a.len() + content_b.len()) as u64;
    assert_eq!(total_bytes, expected_bytes);
}

#[tokio::test]
async fn a_relative_path_on_the_deny_list_is_not_sent() {
    let dir = tempfile::tempdir().expect("tempdir");
    let vfs = NativeVfs::new();
    let root = RootId::new(42);
    vfs.register_root(root, dir.path().to_path_buf(), false)
        .expect("register root");
    std::fs::create_dir(dir.path().join(".tradr-partial")).expect("mkdir");
    for name in [".env", ".tradr-partial/half.bin"] {
        std::fs::write(dir.path().join(name), b"SECRET").expect("write");
        let refused = resolve_send_items(&vfs, root, &[name.to_string()]).await;
        assert!(
            matches!(&refused, Err(e) if e.contains("cannot be sent")),
            "{name}: {refused:?}"
        );
    }
}

#[test]
fn peer_sources_merges_distinct_sources_in_observation_order() {
    let mut list = PeerList::new();
    let shared_device = DeviceId::from_bytes(&[1u8; 16]).expect("valid device id");

    let static_key = ObservationKey::new("static-peer-1").expect("valid key");
    let static_obs = PeerObservation::new(
        ObservationId::new(STATIC_PEER_SOURCE_ID, static_key),
        Vec::new(),
    )
    .with_device_id(shared_device);

    let mdns_key = ObservationKey::new("mdns-peer-1").expect("valid key");
    let mdns_obs = PeerObservation::new(ObservationId::new(MDNS_SOURCE_ID, mdns_key), Vec::new())
        .with_device_id(shared_device);

    list.apply(STATIC_PEER_SOURCE_ID, DiscoveryEvent::Observed(static_obs))
        .expect("apply static");
    list.apply(MDNS_SOURCE_ID, DiscoveryEvent::Observed(mdns_obs))
        .expect("apply mdns");

    let peers = list.peers();
    assert_eq!(
        peers.len(),
        1,
        "observations sharing a device id merge into one peer"
    );
    let sources = peer_sources(&peers[0]);
    assert_eq!(sources, vec!["mdns", "static-peer"]);
}

#[test]
fn peer_sources_deduplicates_repeated_source() {
    let mut list = PeerList::new();
    let shared_device = DeviceId::from_bytes(&[2u8; 16]).expect("valid device id");

    let key_1 = ObservationKey::new("mdns-inst-1").expect("valid key");
    let obs_1 = PeerObservation::new(ObservationId::new(MDNS_SOURCE_ID, key_1), Vec::new())
        .with_device_id(shared_device);

    let key_2 = ObservationKey::new("mdns-inst-2").expect("valid key");
    let obs_2 = PeerObservation::new(ObservationId::new(MDNS_SOURCE_ID, key_2), Vec::new())
        .with_device_id(shared_device);

    list.apply(MDNS_SOURCE_ID, DiscoveryEvent::Observed(obs_1))
        .expect("apply mdns 1");
    list.apply(MDNS_SOURCE_ID, DiscoveryEvent::Observed(obs_2))
        .expect("apply mdns 2");

    let peers = list.peers();
    assert_eq!(peers.len(), 1, "two observations from same source merge");
    let sources = peer_sources(&peers[0]);
    assert_eq!(sources, vec!["mdns"]);
}
