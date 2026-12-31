//! Frontend command surface for discovery and outgoing file transfers (WI-M1-025).

use std::sync::Arc;

use serde::{Deserialize, Serialize};
use tauri::{Emitter, State};
use tradr_app::received_history::{ReceivedHistory, ReceivedHow};

use tradr_core::{BoxFuture, PeerList, PublicIdentity, RelPath, SecureChannel, TrustTier};
use tradr_discovery::{
    MdnsRecheck, MdnsSource, StaticPeerId, StaticPeerRegistry, StaticPeerSource,
};
use tradr_identity::hello::AttestationRequest;
use tradr_identity::{OsRng, SystemClock};
use tradr_transport::set::TransportSet;
use tradr_vfs::NativeVfs;

use crate::identity::IdentityState;
use crate::lifecycle::downloads_root_id;
use crate::link_registry::LinkRegistryState;
use crate::peer_trust::PeerTrustState;
use tradr_app::browse::{
    BrowseAuth, DirListingDto, ShareInfo, execute_delete_entry, execute_download_file,
    execute_list_peer_directory, execute_make_directory, execute_rename_entry,
    execute_upload_items,
};
use tradr_app::capabilities::LocalCapabilities;
use tradr_app::known_store::{KnownDeviceRecorder, KnownDevicesStore};
use tradr_app::peers::{
    PeerInfo, StaticPeerInfo, connect_and_pin, drain_peer_sources, peer_info, recheck_mdns_peers,
    resolve_peer,
};
use tradr_app::send::{execute_send_files_with_progress, resolve_send_items};
use tradr_app::share::SharedFilePayload;
use tradr_app::sign_in::{SignInState, peer_verifier};
use tradr_app::unfinished_sends::UnfinishedSends;

/// Polls discovered peers from every source and returns the current merged list.
#[tauri::command]
pub async fn get_peers(
    identity_state: State<'_, IdentityState>,
    mdns_source: State<'_, tokio::sync::Mutex<MdnsSource>>,
    static_peer_source: State<'_, tokio::sync::Mutex<StaticPeerSource>>,
    peer_list: State<'_, Arc<tokio::sync::Mutex<PeerList>>>,
    known_devices: State<'_, Arc<KnownDevicesStore>>,
) -> Result<Vec<PeerInfo>, String> {
    let self_id = identity_state.public_identity()?.device_id();
    let mut mdns = mdns_source.lock().await;
    let mut static_source = static_peer_source.lock().await;
    let mut list = peer_list.lock().await;

    drain_peer_sources(&mut mdns, &mut static_source, &mut list, self_id).await?;

    for peer in list.peers() {
        if let Some(device_id) = peer.device_id()
            && let Some(display_name) = peer
                .observations()
                .iter()
                .find_map(|o| o.display_name().cloned())
            && let Err(e) = known_devices.set_display_name(&device_id, Some(display_name))
        {
            eprintln!("failed to update display name for known device {device_id}: {e}");
        }
    }

    Ok(list.peers().iter().map(peer_info).collect())
}

/// Drains peer sources and asks every mDNS peer whether it is still present.
#[tauri::command]
pub async fn refresh_peers(
    identity_state: State<'_, IdentityState>,
    mdns_source: State<'_, tokio::sync::Mutex<MdnsSource>>,
    static_peer_source: State<'_, tokio::sync::Mutex<StaticPeerSource>>,
    peer_list: State<'_, Arc<tokio::sync::Mutex<PeerList>>>,
    mdns_recheck: State<'_, Arc<MdnsRecheck>>,
) -> Result<u32, String> {
    let self_id = identity_state.public_identity()?.device_id();
    let mut mdns = mdns_source.lock().await;
    let mut static_source = static_peer_source.lock().await;
    let mut list = peer_list.lock().await;

    drain_peer_sources(&mut mdns, &mut static_source, &mut list, self_id).await?;

    let count = recheck_mdns_peers(&list, None, &|key| {
        mdns_recheck.recheck(key).map_err(|e| e.to_string())
    })?;
    u32::try_from(count).map_err(|e| e.to_string())
}

/// Lists every Static Peer entry currently registered.
#[tauri::command]
pub async fn list_static_peers(
    static_peer_registry: State<'_, tokio::sync::Mutex<StaticPeerRegistry>>,
) -> Result<Vec<StaticPeerInfo>, String> {
    let registry = static_peer_registry.lock().await;
    Ok(registry
        .entries()
        .iter()
        .map(|entry| StaticPeerInfo {
            id: entry.id().to_string(),
            label: entry.label().map(str::to_string),
            endpoints: entry.endpoints().to_vec(),
            expect_device_id: entry.expect_device_id().map(|d| d.to_string()),
        })
        .collect())
}

/// Registers a new Static Peer entry, returning its generated id.
#[tauri::command]
pub async fn add_static_peer(
    label: Option<String>,
    endpoints: Vec<String>,
    static_peer_registry: State<'_, tokio::sync::Mutex<StaticPeerRegistry>>,
) -> Result<String, String> {
    let mut registry = static_peer_registry.lock().await;
    let id = registry
        .add(label.as_deref(), &endpoints, &OsRng)
        .map_err(|e| format!("failed to add static peer: {e}"))?;
    Ok(id.to_string())
}

/// Removes a Static Peer entry by id, along with any pin it held.
#[tauri::command]
pub async fn remove_static_peer(
    id: String,
    static_peer_registry: State<'_, tokio::sync::Mutex<StaticPeerRegistry>>,
) -> Result<(), String> {
    let static_id =
        StaticPeerId::new(&id).map_err(|e| format!("invalid static peer id '{id}': {e}"))?;
    let mut registry = static_peer_registry.lock().await;
    registry
        .remove(&static_id)
        .map_err(|e| format!("failed to remove static peer: {e}"))
}

/// Queries the visible shares for a specific discovered peer.
#[tauri::command]
pub async fn get_visible_shares(
    #[allow(unused_variables)] peer_id: String,
) -> Result<Vec<ShareInfo>, String> {
    Ok(vec![ShareInfo {
        share_id: "017f22e2-79b0-7cc3-98c4-dc0c0c07398f".to_string(),
        label: "Shared Files".to_string(),
        mode: "ro".to_string(),
    }])
}

/// Dials a discovered peer, negotiates a transfer offer, and transmits the selected files.
#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn send_files<R: tauri::Runtime>(
    app: tauri::AppHandle<R>,
    peer_id: String,
    files: Vec<String>,
    adopted_ids: Option<Vec<String>>,
    identity_state: State<'_, IdentityState>,
    sign_in_state: State<'_, Arc<SignInState>>,
    peer_trust_state: State<'_, PeerTrustState>,
    link_registry: State<'_, LinkRegistryState>,
    mdns_source: State<'_, tokio::sync::Mutex<MdnsSource>>,
    static_peer_source: State<'_, tokio::sync::Mutex<StaticPeerSource>>,
    static_peer_registry: State<'_, tokio::sync::Mutex<StaticPeerRegistry>>,
    peer_list: State<'_, Arc<tokio::sync::Mutex<PeerList>>>,
    mdns_recheck: State<'_, Arc<MdnsRecheck>>,
    transports: State<'_, Arc<TransportSet>>,
    vfs: State<'_, Arc<NativeVfs>>,
    capabilities: State<'_, Arc<LocalCapabilities>>,
    known_devices: State<'_, Arc<KnownDevicesStore>>,
    unfinished_sends: State<'_, UnfinishedSends>,
) -> Result<Vec<String>, String> {
    #[cfg(not(target_os = "android"))]
    if let Some(ref ids) = adopted_ids
        && !ids.is_empty()
    {
        return Err("adopted files exist only on Android".to_string());
    }

    let self_id = identity_state.public_identity()?.device_id();
    {
        let mut mdns = mdns_source.lock().await;
        let mut static_source = static_peer_source.lock().await;
        let mut list = peer_list.lock().await;
        drain_peer_sources(&mut mdns, &mut static_source, &mut list, self_id).await?;
    }

    let items = resolve_send_items(vfs.as_ref(), downloads_root_id(), &files).await?;

    #[cfg(target_os = "android")]
    let (items, staged_count, adopted_ctx) = {
        use tauri::Manager;
        let mut items = items;
        let ids = adopted_ids.unwrap_or_default();
        if !ids.is_empty() {
            let adopted = app
                .try_state::<Arc<tradr_app::adopted::AdoptedFiles>>()
                .ok_or_else(|| "adopted files not found".to_string())?;
            let staged = adopted.send_items(vfs.as_ref(), &ids).await?;
            let count = staged.len();
            items.extend(staged);
            (items, count, Some((adopted, ids)))
        } else {
            (items, 0, None)
        }
    };

    let send_result =
        async {
            let resolved = {
                let list = peer_list.lock().await;
                let registry = static_peer_registry.lock().await;
                resolve_peer(&peer_id, &list, &registry, transports.as_ref())?
            };
            let channel =
                match connect_and_pin(transports.as_ref(), static_peer_registry.inner(), resolved)
                    .await
                {
                    Ok(channel) => channel,
                    Err(dial_err) => {
                        let list = peer_list.lock().await;
                        if let Err(e) = recheck_mdns_peers(&list, Some(&peer_id), &|key| {
                            mdns_recheck.recheck(key).map_err(|err| err.to_string())
                        }) {
                            eprintln!("failed to recheck peer {peer_id}: {e}");
                        }
                        return Err(dial_err);
                    }
                };

            let public_identity = identity_state.public_identity()?;
            let key_store = identity_state.key_store()?;
            let attestation_token = sign_in_state
                .id_token()
                .ok_or_else(|| "sign in before sending files".to_string())?;
            let verify_attestation = peer_verifier(
                peer_trust_state.peer_trust()?,
                sign_in_state.inner().clone(),
                link_registry.registry()?,
                Arc::new(SystemClock),
            );

            let app_handle = app.clone();
            execute_send_files_with_progress(
                channel.as_ref(),
                vfs.as_ref(),
                &items,
                &public_identity,
                key_store.as_ref(),
                attestation_token,
                capabilities.get(),
                Some(known_devices.inner().as_ref() as &dyn KnownDeviceRecorder),
                unfinished_sends.inner(),
                verify_attestation,
                move |progress| {
                    use tauri::Emitter;
                    if let Err(e) = app_handle.emit("transfer-progress", &progress) {
                        eprintln!("emit transfer-progress event failed: {e}");
                    }
                },
            )
            .await
        }
        .await;

    #[cfg(target_os = "android")]
    if let Some((adopted, ids)) = adopted_ctx {
        let staged = &items[items.len() - staged_count..];
        if let Err(e) = adopted.unstage(vfs.as_ref(), staged) {
            eprintln!("failed to unstage adopted files: {e}");
        }
        if send_result.is_ok() {
            for id in &ids {
                if let Err(e) = adopted.release(id) {
                    eprintln!("failed to release adopted file {id}: {e}");
                }
            }
        }
    }

    send_result
}

struct BrowseContext<'a> {
    public_identity: &'a PublicIdentity,
    key_store: &'a (dyn tradr_core::KeyStore + Sync),
    sign_in_state: Arc<SignInState>,
    peer_trust_state: &'a PeerTrustState,
    link_registry: &'a LinkRegistryState,
    mdns_source: &'a tokio::sync::Mutex<MdnsSource>,
    static_peer_source: &'a tokio::sync::Mutex<StaticPeerSource>,
    static_peer_registry: &'a tokio::sync::Mutex<StaticPeerRegistry>,
    peer_list: &'a tokio::sync::Mutex<PeerList>,
    transports: &'a TransportSet,
    capabilities: &'a LocalCapabilities,
    known_devices: &'a (dyn KnownDeviceRecorder + 'a),
}

async fn prepare_browse<'a>(
    ctx: &'a BrowseContext<'a>,
    peer_id: &str,
    sign_in_action: &str,
) -> Result<
    (
        Box<dyn SecureChannel>,
        BrowseAuth<'a>,
        impl FnOnce(AttestationRequest) -> BoxFuture<'static, Result<TrustTier, String>>,
    ),
    String,
> {
    let self_id = ctx.public_identity.device_id();
    {
        let mut mdns = ctx.mdns_source.lock().await;
        let mut static_source = ctx.static_peer_source.lock().await;
        let mut list = ctx.peer_list.lock().await;
        drain_peer_sources(&mut mdns, &mut static_source, &mut list, self_id).await?;
    }

    let resolved = {
        let list = ctx.peer_list.lock().await;
        let registry = ctx.static_peer_registry.lock().await;
        resolve_peer(peer_id, &list, &registry, ctx.transports)?
    };
    let channel = connect_and_pin(ctx.transports, ctx.static_peer_registry, resolved).await?;

    let attestation_token = ctx
        .sign_in_state
        .id_token()
        .ok_or_else(|| format!("sign in before {sign_in_action}"))?;
    let auth = BrowseAuth {
        identity: ctx.public_identity,
        key_store: ctx.key_store,
        attestation_token,
        capabilities: ctx.capabilities.get(),
        known_devices: Some(ctx.known_devices),
    };
    let verify_attestation = peer_verifier(
        ctx.peer_trust_state.peer_trust()?,
        ctx.sign_in_state.clone(),
        ctx.link_registry.registry()?,
        Arc::new(SystemClock),
    );

    Ok((channel, auth, verify_attestation))
}

/// Dials a peer over QUIC, runs the Hello handshake, opens a Browse stream, and lists directory entries.
#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn list_peer_directory(
    peer_id: String,
    share_id: String,
    path: Option<String>,
    cursor: Option<String>,
    limit: Option<u32>,
    identity_state: State<'_, IdentityState>,
    sign_in_state: State<'_, Arc<SignInState>>,
    peer_trust_state: State<'_, PeerTrustState>,
    link_registry: State<'_, LinkRegistryState>,
    mdns_source: State<'_, tokio::sync::Mutex<MdnsSource>>,
    static_peer_source: State<'_, tokio::sync::Mutex<StaticPeerSource>>,
    static_peer_registry: State<'_, tokio::sync::Mutex<StaticPeerRegistry>>,
    peer_list: State<'_, Arc<tokio::sync::Mutex<PeerList>>>,
    transports: State<'_, Arc<TransportSet>>,
    capabilities: State<'_, Arc<LocalCapabilities>>,
    known_devices: State<'_, Arc<KnownDevicesStore>>,
) -> Result<DirListingDto, String> {
    let public_identity = identity_state.public_identity()?;
    let key_store = identity_state.key_store()?;
    let ctx = BrowseContext {
        public_identity: &public_identity,
        key_store: key_store.as_ref(),
        sign_in_state: sign_in_state.inner().clone(),
        peer_trust_state: &peer_trust_state,
        link_registry: &link_registry,
        mdns_source: &mdns_source,
        static_peer_source: &static_peer_source,
        static_peer_registry: &static_peer_registry,
        peer_list: &peer_list,
        transports: &transports,
        capabilities: &capabilities,
        known_devices: known_devices.inner().as_ref(),
    };
    let (channel, auth, verify_attestation) =
        prepare_browse(&ctx, &peer_id, "browsing a peer's share").await?;

    let parsed_share_id: tradr_core::ShareId = share_id
        .parse()
        .map_err(|e| format!("invalid share_id '{share_id}': {e}"))?;
    let path_str = path.unwrap_or_default();
    let parsed_path = if path_str.is_empty() {
        RelPath::root()
    } else {
        RelPath::new(&path_str).map_err(|e| format!("invalid relative path '{path_str}': {e}"))?
    };

    execute_list_peer_directory(
        channel.as_ref(),
        parsed_share_id,
        parsed_path,
        cursor.unwrap_or_default(),
        limit.unwrap_or(500),
        auth.identity,
        auth.key_store,
        auth.attestation_token,
        auth.capabilities,
        verify_attestation,
    )
    .await
}

/// Downloads a file from a peer's share into this device's folder, returning its relative path.
#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn download_file<R: tauri::Runtime>(
    app: tauri::AppHandle<R>,
    peer_id: String,
    share_id: String,
    path: String,
    identity_state: State<'_, IdentityState>,
    sign_in_state: State<'_, Arc<SignInState>>,
    peer_trust_state: State<'_, PeerTrustState>,
    link_registry: State<'_, LinkRegistryState>,
    mdns_source: State<'_, tokio::sync::Mutex<MdnsSource>>,
    static_peer_source: State<'_, tokio::sync::Mutex<StaticPeerSource>>,
    static_peer_registry: State<'_, tokio::sync::Mutex<StaticPeerRegistry>>,
    peer_list: State<'_, Arc<tokio::sync::Mutex<PeerList>>>,
    transports: State<'_, Arc<TransportSet>>,
    vfs: State<'_, Arc<NativeVfs>>,
    capabilities: State<'_, Arc<LocalCapabilities>>,
    known_devices: State<'_, Arc<KnownDevicesStore>>,
    received_history: State<'_, Arc<ReceivedHistory>>,
) -> Result<String, String> {
    let public_identity = identity_state.public_identity()?;
    let key_store = identity_state.key_store()?;
    let ctx = BrowseContext {
        public_identity: &public_identity,
        key_store: key_store.as_ref(),
        sign_in_state: sign_in_state.inner().clone(),
        peer_trust_state: &peer_trust_state,
        link_registry: &link_registry,
        mdns_source: &mdns_source,
        static_peer_source: &static_peer_source,
        static_peer_registry: &static_peer_registry,
        peer_list: &peer_list,
        transports: &transports,
        capabilities: &capabilities,
        known_devices: known_devices.inner().as_ref(),
    };
    let (channel, auth, verify_attestation) =
        prepare_browse(&ctx, &peer_id, "downloading from a peer's share").await?;

    let parsed_share_id: tradr_core::ShareId = share_id
        .parse()
        .map_err(|e| format!("invalid share_id '{share_id}': {e}"))?;
    let parsed_path =
        RelPath::new(&path).map_err(|e| format!("invalid relative path '{path}': {e}"))?;
    let file_name = path
        .rsplit('/')
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or(&path);
    let dest = RelPath::new(file_name)
        .map_err(|e| format!("invalid destination file name '{file_name}': {e}"))?;

    let (_bytes_written, placed_at) = execute_download_file(
        channel.as_ref(),
        parsed_share_id,
        parsed_path,
        vfs.as_ref(),
        downloads_root_id(),
        dest,
        auth.identity,
        auth.key_store,
        auth.attestation_token,
        auth.capabilities,
        verify_attestation,
    )
    .await?;

    let peer_dev_id = channel.peer();
    let snapshot = known_devices.snapshot();
    let name = crate::received::known_name(&snapshot, &peer_dev_id);
    if let Err(e) = crate::received::record_received(
        &received_history,
        name,
        &SystemClock,
        peer_dev_id,
        std::slice::from_ref(&placed_at),
        ReceivedHow::Downloaded,
    ) {
        eprintln!("failed to record downloaded file: {e}");
    }
    let payload = crate::lifecycle::FilesReceivedPayload {
        device_id: peer_dev_id.to_string(),
        files: vec![placed_at.as_str().to_string()],
    };
    if let Err(e) = app.emit("files-received", payload) {
        eprintln!("failed to emit files-received event: {e}");
    }

    Ok(placed_at.as_str().to_string())
}

/// Uploads files from the local receive directory or adopted paths into a peer's folder.
#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn upload_to_peer<R: tauri::Runtime>(
    #[allow(unused_variables)] app: tauri::AppHandle<R>,
    peer_id: String,
    share_id: String,
    dest_dir: String,
    files: Vec<String>,
    adopted_ids: Option<Vec<String>>,
    identity_state: State<'_, IdentityState>,
    sign_in_state: State<'_, Arc<SignInState>>,
    peer_trust_state: State<'_, PeerTrustState>,
    link_registry: State<'_, LinkRegistryState>,
    mdns_source: State<'_, tokio::sync::Mutex<MdnsSource>>,
    static_peer_source: State<'_, tokio::sync::Mutex<StaticPeerSource>>,
    static_peer_registry: State<'_, tokio::sync::Mutex<StaticPeerRegistry>>,
    peer_list: State<'_, Arc<tokio::sync::Mutex<PeerList>>>,
    transports: State<'_, Arc<TransportSet>>,
    vfs: State<'_, Arc<NativeVfs>>,
    capabilities: State<'_, Arc<LocalCapabilities>>,
    known_devices: State<'_, Arc<KnownDevicesStore>>,
) -> Result<Vec<String>, String> {
    #[cfg(not(target_os = "android"))]
    if let Some(ref ids) = adopted_ids
        && !ids.is_empty()
    {
        return Err("adopted files exist only on Android".to_string());
    }

    let items = resolve_send_items(vfs.as_ref(), downloads_root_id(), &files).await?;

    #[cfg(target_os = "android")]
    let (items, staged_count, adopted_ctx) = {
        use tauri::Manager;
        let mut items = items;
        let ids = adopted_ids.unwrap_or_default();
        if !ids.is_empty() {
            let adopted = app
                .try_state::<Arc<tradr_app::adopted::AdoptedFiles>>()
                .ok_or_else(|| "adopted files not found".to_string())?;
            let staged = adopted.send_items(vfs.as_ref(), &ids).await?;
            let count = staged.len();
            items.extend(staged);
            (items, count, Some((adopted, ids)))
        } else {
            (items, 0, None)
        }
    };

    let public_identity = identity_state.public_identity()?;
    let key_store = identity_state.key_store()?;
    let ctx = BrowseContext {
        public_identity: &public_identity,
        key_store: key_store.as_ref(),
        sign_in_state: sign_in_state.inner().clone(),
        peer_trust_state: &peer_trust_state,
        link_registry: &link_registry,
        mdns_source: &mdns_source,
        static_peer_source: &static_peer_source,
        static_peer_registry: &static_peer_registry,
        peer_list: &peer_list,
        transports: &transports,
        capabilities: &capabilities,
        known_devices: known_devices.inner().as_ref(),
    };

    let upload_result = async {
        let (channel, auth, verify_attestation) =
            prepare_browse(&ctx, &peer_id, "browsing a peer's share").await?;

        let parsed_share_id: tradr_core::ShareId = share_id
            .parse()
            .map_err(|e| format!("invalid share_id '{share_id}': {e}"))?;
        let dest_path = if dest_dir.is_empty() {
            RelPath::root()
        } else {
            RelPath::new(&dest_dir)
                .map_err(|e| format!("invalid destination path '{dest_dir}': {e}"))?
        };

        execute_upload_items(
            channel.as_ref(),
            parsed_share_id,
            dest_path,
            &items,
            vfs.as_ref(),
            &auth,
            verify_attestation,
        )
        .await
    }
    .await;

    #[cfg(target_os = "android")]
    if let Some((adopted, ids)) = adopted_ctx {
        let staged = &items[items.len() - staged_count..];
        if let Err(e) = adopted.unstage(vfs.as_ref(), staged) {
            eprintln!("failed to unstage adopted files: {e}");
        }
        if upload_result.is_ok() {
            for id in &ids {
                if let Err(e) = adopted.release(id) {
                    eprintln!("failed to release adopted file {id}: {e}");
                }
            }
        }
    }

    upload_result
}

/// Creates a directory at the specified path in a peer's folder.
#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn make_peer_directory(
    peer_id: String,
    share_id: String,
    path: String,
    identity_state: State<'_, IdentityState>,
    sign_in_state: State<'_, Arc<SignInState>>,
    peer_trust_state: State<'_, PeerTrustState>,
    link_registry: State<'_, LinkRegistryState>,
    mdns_source: State<'_, tokio::sync::Mutex<MdnsSource>>,
    static_peer_source: State<'_, tokio::sync::Mutex<StaticPeerSource>>,
    static_peer_registry: State<'_, tokio::sync::Mutex<StaticPeerRegistry>>,
    peer_list: State<'_, Arc<tokio::sync::Mutex<PeerList>>>,
    transports: State<'_, Arc<TransportSet>>,
    capabilities: State<'_, Arc<LocalCapabilities>>,
    known_devices: State<'_, Arc<KnownDevicesStore>>,
) -> Result<(), String> {
    let public_identity = identity_state.public_identity()?;
    let key_store = identity_state.key_store()?;
    let ctx = BrowseContext {
        public_identity: &public_identity,
        key_store: key_store.as_ref(),
        sign_in_state: sign_in_state.inner().clone(),
        peer_trust_state: &peer_trust_state,
        link_registry: &link_registry,
        mdns_source: &mdns_source,
        static_peer_source: &static_peer_source,
        static_peer_registry: &static_peer_registry,
        peer_list: &peer_list,
        transports: &transports,
        capabilities: &capabilities,
        known_devices: known_devices.inner().as_ref(),
    };
    let (channel, auth, verify_attestation) =
        prepare_browse(&ctx, &peer_id, "browsing a peer's share").await?;

    let parsed_share_id: tradr_core::ShareId = share_id
        .parse()
        .map_err(|e| format!("invalid share_id '{share_id}': {e}"))?;
    let parsed_path =
        RelPath::new(&path).map_err(|e| format!("invalid relative path '{path}': {e}"))?;

    execute_make_directory(
        channel.as_ref(),
        parsed_share_id,
        parsed_path,
        &auth,
        verify_attestation,
    )
    .await
}

/// Deletes a file or directory entry in a peer's folder.
#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn delete_peer_entry(
    peer_id: String,
    share_id: String,
    path: String,
    recursive: bool,
    identity_state: State<'_, IdentityState>,
    sign_in_state: State<'_, Arc<SignInState>>,
    peer_trust_state: State<'_, PeerTrustState>,
    link_registry: State<'_, LinkRegistryState>,
    mdns_source: State<'_, tokio::sync::Mutex<MdnsSource>>,
    static_peer_source: State<'_, tokio::sync::Mutex<StaticPeerSource>>,
    static_peer_registry: State<'_, tokio::sync::Mutex<StaticPeerRegistry>>,
    peer_list: State<'_, Arc<tokio::sync::Mutex<PeerList>>>,
    transports: State<'_, Arc<TransportSet>>,
    capabilities: State<'_, Arc<LocalCapabilities>>,
    known_devices: State<'_, Arc<KnownDevicesStore>>,
) -> Result<(), String> {
    let public_identity = identity_state.public_identity()?;
    let key_store = identity_state.key_store()?;
    let ctx = BrowseContext {
        public_identity: &public_identity,
        key_store: key_store.as_ref(),
        sign_in_state: sign_in_state.inner().clone(),
        peer_trust_state: &peer_trust_state,
        link_registry: &link_registry,
        mdns_source: &mdns_source,
        static_peer_source: &static_peer_source,
        static_peer_registry: &static_peer_registry,
        peer_list: &peer_list,
        transports: &transports,
        capabilities: &capabilities,
        known_devices: known_devices.inner().as_ref(),
    };
    let (channel, auth, verify_attestation) =
        prepare_browse(&ctx, &peer_id, "browsing a peer's share").await?;

    let parsed_share_id: tradr_core::ShareId = share_id
        .parse()
        .map_err(|e| format!("invalid share_id '{share_id}': {e}"))?;
    let parsed_path =
        RelPath::new(&path).map_err(|e| format!("invalid relative path '{path}': {e}"))?;

    execute_delete_entry(
        channel.as_ref(),
        parsed_share_id,
        parsed_path,
        recursive,
        &auth,
        verify_attestation,
    )
    .await
}

/// Renames or moves a file or directory in a peer's folder.
#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn rename_peer_entry(
    peer_id: String,
    share_id: String,
    from: String,
    to: String,
    identity_state: State<'_, IdentityState>,
    sign_in_state: State<'_, Arc<SignInState>>,
    peer_trust_state: State<'_, PeerTrustState>,
    link_registry: State<'_, LinkRegistryState>,
    mdns_source: State<'_, tokio::sync::Mutex<MdnsSource>>,
    static_peer_source: State<'_, tokio::sync::Mutex<StaticPeerSource>>,
    static_peer_registry: State<'_, tokio::sync::Mutex<StaticPeerRegistry>>,
    peer_list: State<'_, Arc<tokio::sync::Mutex<PeerList>>>,
    transports: State<'_, Arc<TransportSet>>,
    capabilities: State<'_, Arc<LocalCapabilities>>,
    known_devices: State<'_, Arc<KnownDevicesStore>>,
) -> Result<(), String> {
    let public_identity = identity_state.public_identity()?;
    let key_store = identity_state.key_store()?;
    let ctx = BrowseContext {
        public_identity: &public_identity,
        key_store: key_store.as_ref(),
        sign_in_state: sign_in_state.inner().clone(),
        peer_trust_state: &peer_trust_state,
        link_registry: &link_registry,
        mdns_source: &mdns_source,
        static_peer_source: &static_peer_source,
        static_peer_registry: &static_peer_registry,
        peer_list: &peer_list,
        transports: &transports,
        capabilities: &capabilities,
        known_devices: known_devices.inner().as_ref(),
    };
    let (channel, auth, verify_attestation) =
        prepare_browse(&ctx, &peer_id, "browsing a peer's share").await?;

    let parsed_share_id: tradr_core::ShareId = share_id
        .parse()
        .map_err(|e| format!("invalid share_id '{share_id}': {e}"))?;
    let parsed_from =
        RelPath::new(&from).map_err(|e| format!("invalid relative path '{from}': {e}"))?;
    let parsed_to = RelPath::new(&to).map_err(|e| format!("invalid relative path '{to}': {e}"))?;

    execute_rename_entry(
        channel.as_ref(),
        parsed_share_id,
        parsed_from,
        parsed_to,
        &auth,
        verify_attestation,
    )
    .await
}

/// Publishes dynamic sharing shortcuts to the platform share sheet.
#[tauri::command]
pub async fn publish_sharing_shortcuts<R: tauri::Runtime>(
    #[allow(unused_variables)] app: tauri::AppHandle<R>,
    #[allow(unused_variables)] peers: Vec<tradr_app::share::PeerShortcut>,
) -> Result<(), String> {
    if peers.is_empty() {
        return Ok(());
    }

    #[cfg(target_os = "android")]
    {
        use tauri::Manager;
        if let Some(handle_state) = app.try_state::<crate::android::AndroidPluginHandle<R>>() {
            crate::android::publish_sharing_shortcuts(&handle_state.0, peers)?;
        }
    }

    Ok(())
}

/// Launches the platform directory picker to choose a share root.
///
/// On Android, this delegates to SAF `ACTION_OPEN_DOCUMENT_TREE`, requests persistable permissions,
/// and returns the `content://` URI string. If cancelled, returns `None`.
#[tauri::command]
pub async fn pick_share_root<R: tauri::Runtime>(
    #[allow(unused_variables)] app: tauri::AppHandle<R>,
) -> Result<Option<String>, String> {
    #[cfg(target_os = "android")]
    {
        use tauri::Manager;
        let handle_state = app
            .try_state::<crate::android::AndroidPluginHandle<R>>()
            .ok_or_else(|| "android plugin handle not found".to_string())?;
        crate::android::pick_share_root(&handle_state.0).await
    }
    #[cfg(not(target_os = "android"))]
    {
        Ok(None)
    }
}

/// Launches the platform document picker on Android, or returns None on desktop.
#[tauri::command]
pub async fn pick_files_to_send<R: tauri::Runtime>(
    #[allow(unused_variables)] app: tauri::AppHandle<R>,
) -> Result<Option<Vec<SharedFilePayload>>, String> {
    #[cfg(target_os = "android")]
    {
        use tauri::Manager;
        let handle_state = app
            .try_state::<crate::android::AndroidPluginHandle<R>>()
            .ok_or_else(|| "android plugin handle not found".to_string())?;
        let adopted = app
            .try_state::<Arc<tradr_app::adopted::AdoptedFiles>>()
            .ok_or_else(|| "adopted files not found".to_string())?;
        let files = crate::android::pick_files_to_send(&handle_state.0, &adopted).await?;
        Ok(Some(files))
    }
    #[cfg(not(target_os = "android"))]
    {
        Ok(None)
    }
}

/// Permission response mapping alias or name to granted state.
pub type PermissionResponse = std::collections::HashMap<String, PermissionState>;

/// Request argument specifying which permissions to request.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RequestPermissionsArgs {
    /// Optional list of permission names or aliases to request.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub permissions: Option<Vec<String>>,
}

/// State of a requested permission.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PermissionState {
    /// Permission is granted.
    Granted,
    /// Permission is denied.
    Denied,
    /// Permission needs to be prompted.
    Prompt,
    /// Permission prompt with rationale explanation.
    PromptWithRationale,
}

/// Requests specified permissions or all plugin permissions on mobile, or returns granted on desktop.
#[tauri::command]
pub async fn request_permissions<R: tauri::Runtime>(
    #[allow(unused_variables)] app: tauri::AppHandle<R>,
    permissions: Option<Vec<String>>,
) -> Result<PermissionResponse, String> {
    #[cfg(target_os = "android")]
    {
        use tauri::Manager;
        let handle_state = app
            .try_state::<crate::android::AndroidPluginHandle<R>>()
            .ok_or_else(|| "android plugin handle not found".to_string())?;
        crate::mobile::request_permissions(&handle_state.0, permissions).await
    }
    #[cfg(not(target_os = "android"))]
    {
        crate::desktop::request_permissions(permissions).await
    }
}

/// Whether the Android receive service is keeping this process alive, and why not.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReceiveServiceStatus {
    /// The service reached the foreground.
    pub running: bool,
    /// The last refusal Android gave when starting it.
    pub error: Option<String>,
}

/// Reports the Android receive service; `None` on desktop, where the
/// listener lives exactly as long as the app.
#[tauri::command]
pub async fn receive_service_status<R: tauri::Runtime>(
    #[allow(unused_variables)] app: tauri::AppHandle<R>,
) -> Result<Option<ReceiveServiceStatus>, String> {
    #[cfg(target_os = "android")]
    {
        use tauri::Manager;
        let handle_state = app
            .try_state::<crate::android::AndroidPluginHandle<R>>()
            .ok_or_else(|| "android plugin handle not found".to_string())?;
        crate::android::receive_service_status(&handle_state.0)
            .await
            .map(Some)
    }
    #[cfg(not(target_os = "android"))]
    {
        Ok(None)
    }
}

/// Checks current status of plugin permissions without prompting the user.
#[tauri::command]
pub async fn check_permissions<R: tauri::Runtime>(
    #[allow(unused_variables)] app: tauri::AppHandle<R>,
) -> Result<PermissionResponse, String> {
    #[cfg(target_os = "android")]
    {
        use tauri::Manager;
        let handle_state = app
            .try_state::<crate::android::AndroidPluginHandle<R>>()
            .ok_or_else(|| "android plugin handle not found".to_string())?;
        crate::mobile::check_permissions(&handle_state.0).await
    }
    #[cfg(not(target_os = "android"))]
    {
        crate::desktop::check_permissions().await
    }
}

/// Request argument for triggering an incoming transfer notification.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ShowIncomingTransferNotificationArgs {
    /// Optional transfer session identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transfer_id: Option<String>,
    /// Optional display name of the sending peer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sender_name: Option<String>,
}

/// Triggers an incoming transfer notification with Accept and Decline actions on supported platforms.
#[tauri::command]
pub async fn show_incoming_transfer_notification<R: tauri::Runtime>(
    #[allow(unused_variables)] app: tauri::AppHandle<R>,
    transfer_id: Option<String>,
    sender_name: Option<String>,
) -> Result<(), String> {
    #[cfg(target_os = "android")]
    {
        use tauri::Manager;
        let handle_state = app
            .try_state::<crate::android::AndroidPluginHandle<R>>()
            .ok_or_else(|| "android plugin handle not found".to_string())?;
        crate::android::show_incoming_transfer_notification(
            &handle_state.0,
            transfer_id,
            sender_name,
        )
        .await
    }
    #[cfg(not(target_os = "android"))]
    {
        crate::desktop::show_incoming_transfer_notification(transfer_id, sender_name).await
    }
}
