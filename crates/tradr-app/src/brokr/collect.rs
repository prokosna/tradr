use std::sync::Mutex;

use futures_util::StreamExt;
use tradr_core::{
    Clock, DeviceId, KeyStoreError, PublicIdentity, PublicKeyPoint, RelPath, RootId, SharedSecret,
    UnixTime, Vfs, VfsError, WriteAt,
};
use tradr_identity::AccountId;
use tradr_identity::envelope::{EnvelopeReader, ReaderEvent};
use tradr_vfs::sanitize_destination_path;

use crate::peer_trust::{ClassifyCachedError, PeerTrust};
use crate::transfer::{TransferSessionError, place_verified_file};

use super::api::{BrokrApi, BrokrError, InboxEntry, Session};
use super::placed::PlacedDeliveries;

const MAX_DELIVERY_ID_LEN: usize = 64;

/// What one collecting pass needs of this device.
pub struct CollectContext<'a, V: Vfs> {
    /// Where deliveries are placed.
    pub vfs: &'a V,
    /// The root they are placed in.
    pub root: RootId,
    /// The recipient's own identity, which envelopes are sealed to.
    pub recipient: &'a PublicIdentity,
    /// `KeyStore::agree` for the recipient's agreement key.
    pub agree: &'a (dyn Fn(&PublicKeyPoint) -> Result<SharedSecret, KeyStoreError> + Sync),
    /// The device's clock.
    pub clock: &'a (dyn Clock + Sync),
    /// Classifies each sender's Attestation and holds the JWKS cache.
    pub trust: &'a PeerTrust,
    /// The account this device is signed in to.
    pub own_account: &'a AccountId,
    /// The accounts of this device's Links.
    pub linked_accounts: &'a [AccountId],
    /// Called with the sender and the placed paths once a delivery is complete.
    pub on_arrival: &'a (dyn Fn(DeviceId, &[RelPath]) + Send + Sync),
    /// Tracks placed delivery identifiers to prevent duplicated downloads.
    pub placed: &'a PlacedDeliveries,
}

/// What one collecting pass did.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct CollectReport {
    /// Deliveries opened, placed and acknowledged.
    pub delivered: usize,
    /// Deliveries that could never verify, each with its id and a one-line reason.
    pub refused: Vec<(String, String)>,
}

enum Step {
    Opened {
        sender: DeviceId,
        placed: Vec<RelPath>,
    },
    Refused(String),
    JwksNeeded(String),
}

struct Partials {
    dir: RelPath,
    dests: Vec<RelPath>,
    current: Option<(usize, Box<dyn WriteAt>, u64)>,
}

fn local(e: impl std::fmt::Display) -> BrokrError {
    BrokrError::Local(e.to_string())
}

fn partial_path(dir: &RelPath, index: usize) -> Result<RelPath, BrokrError> {
    RelPath::new(&format!("{dir}/item-{index}")).map_err(local)
}

/// Collects every delivery waiting in the inbox, oldest first. A failure to
/// reach the Brokr ends the pass. One to write locally leaves that delivery in
/// place and is the answer once the others were tried. A delivery that cannot
/// verify is acknowledged and reported instead. `report` holds what was done
/// even when the answer is an error.
pub async fn collect_once<V: Vfs>(
    api: &dyn BrokrApi,
    session: &Session,
    ctx: &CollectContext<'_, V>,
    report: &mut CollectReport,
) -> Result<(), BrokrError> {
    let mut entries = api.inbox(session).await?;
    entries.sort_by_key(|e| e.uploaded_at);

    let listed: Vec<&str> = entries.iter().map(|e| e.id.as_str()).collect();
    ctx.placed.retain_listed(&listed).map_err(local)?;

    let mut failed = None;
    for entry in &entries {
        match collect_delivery(api, session, ctx, entry).await {
            Ok(None) => report.delivered += 1,
            Ok(Some(reason)) => {
                eprintln!("brokr: a delivery was refused: {reason}");
                report.refused.push((entry.id.clone(), reason));
            }
            Err(e @ BrokrError::Local(_)) => {
                eprintln!("brokr: a delivery could not be placed: {e}");
                failed.get_or_insert(e);
            }
            Err(e) => return Err(e),
        }
    }
    match failed {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

// Answers `None` when delivered and the refusal reason otherwise.
async fn collect_delivery<V: Vfs>(
    api: &dyn BrokrApi,
    session: &Session,
    ctx: &CollectContext<'_, V>,
    entry: &InboxEntry,
) -> Result<Option<String>, BrokrError> {
    // The id comes from the Brokr and becomes a path component.
    let id = entry.id.as_str();
    if id.is_empty() || id.len() > MAX_DELIVERY_ID_LEN || !id.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Ok(Some("the delivery id is not hex".to_string()));
    }
    let dir = RelPath::new(&format!(".tradr-partial/deferred-{id}")).map_err(local)?;

    if ctx.placed.contains(id).map_err(local)? {
        remove_partial(ctx, &dir).await?;
        api.acknowledge(session, id).await?;
        ctx.placed.forget(id).map_err(local)?;
        return Ok(None);
    }

    let mut step = attempt(api, session, ctx, id, &dir).await;
    if let Ok(Step::JwksNeeded(uri)) = &step {
        ctx.trust
            .warm(uri)
            .await
            .map_err(|e| BrokrError::Network(format!("the provider's keys: {e}")))?;
        step = attempt(api, session, ctx, id, &dir).await.map(|s| match s {
            Step::JwksNeeded(_) => {
                Step::Refused("the provider's keys do not verify this token".to_string())
            }
            other => other,
        });
    }

    match step {
        Err(e) => {
            remove_partial(ctx, &dir).await?;
            Err(e)
        }
        Ok(Step::Refused(reason)) => {
            remove_partial(ctx, &dir).await?;
            api.acknowledge(session, id).await?;
            Ok(Some(reason))
        }
        Ok(Step::Opened { sender, placed }) => {
            ctx.placed.remember(id).map_err(local)?;
            (ctx.on_arrival)(sender, &placed);
            remove_partial(ctx, &dir).await?;
            api.acknowledge(session, id).await?;
            ctx.placed.forget(id).map_err(local)?;
            Ok(None)
        }
        Ok(Step::JwksNeeded(_)) => Err(BrokrError::Malformed(
            "a retry reported a missing key twice".to_string(),
        )),
    }
}

async fn attempt<V: Vfs>(
    api: &dyn BrokrApi,
    session: &Session,
    ctx: &CollectContext<'_, V>,
    id: &str,
    dir: &RelPath,
) -> Result<Step, BrokrError> {
    // A partial left by an interrupted pass would be written over, not truncated.
    remove_partial(ctx, dir).await?;

    let jwks_needed: Mutex<Option<String>> = Mutex::new(None);
    let verify = |token: &str, sender: &PublicIdentity, created_at: UnixTime| {
        ctx.trust
            .classify_cached(
                token,
                sender.identity_pub(),
                sender.agreement_pub(),
                ctx.own_account,
                ctx.linked_accounts,
                created_at,
            )
            .map_err(|e| {
                if let ClassifyCachedError::JwksNeeded { jwks_uri } = &e {
                    *jwks_needed.lock().unwrap_or_else(|p| p.into_inner()) = Some(jwks_uri.clone());
                }
                e.to_string()
            })
    };
    let mut reader = EnvelopeReader::new(ctx.recipient, ctx.agree, ctx.clock.now(), &verify);

    let mut stream = api.download(session, id).await?;
    let mut partials = Partials {
        dir: dir.clone(),
        dests: Vec::new(),
        current: None,
    };

    while let Some(chunk) = stream.next().await {
        let bytes = chunk?;
        let events = match reader.feed(&bytes) {
            Ok(events) => events,
            Err(e) => {
                let needed = jwks_needed.lock().unwrap_or_else(|p| p.into_inner()).take();
                return Ok(match needed {
                    Some(uri) => Step::JwksNeeded(uri),
                    None => Step::Refused(e.to_string()),
                });
            }
        };
        for event in events {
            if let Some(step) = apply(ctx, &mut partials, event).await? {
                return Ok(step);
            }
        }
    }
    drop(stream);

    let sender = match reader.finish() {
        Ok(manifest) => manifest.sender().device_id(),
        Err(e) => return Ok(Step::Refused(e.to_string())),
    };
    place_all(ctx, partials, sender).await
}

// Runs only once the whole envelope verified, so a cut-off one places nothing.
async fn place_all<V: Vfs>(
    ctx: &CollectContext<'_, V>,
    partials: Partials,
    sender: DeviceId,
) -> Result<Step, BrokrError> {
    let mut placed = Vec::with_capacity(partials.dests.len());
    for (index, dest) in partials.dests.iter().enumerate() {
        let from = partial_path(&partials.dir, index)?;
        match place_verified_file(ctx.vfs, ctx.root, &from, dest).await {
            Ok(path) => placed.push(path),
            Err(e) => {
                take_back(ctx, &partials.dir, &placed).await?;
                return match e {
                    TransferSessionError::Vfs(e) => Err(local(e)),
                    e => Ok(Step::Refused(e.to_string())),
                };
            }
        }
    }
    Ok(Step::Opened { sender, placed })
}

// The delivery is tried again on the next pass, which would place these twice.
async fn take_back<V: Vfs>(
    ctx: &CollectContext<'_, V>,
    dir: &RelPath,
    placed: &[RelPath],
) -> Result<(), BrokrError> {
    let mut failed = None;
    for (index, path) in placed.iter().enumerate() {
        let back = partial_path(dir, index)?;
        match ctx.vfs.rename_no_replace(ctx.root, path, &back).await {
            Ok(()) | Err(VfsError::NotFound) => {}
            Err(e) => {
                failed.get_or_insert(local(e));
            }
        }
    }
    failed.map_or(Ok(()), Err)
}

async fn apply<V: Vfs>(
    ctx: &CollectContext<'_, V>,
    partials: &mut Partials,
    event: ReaderEvent,
) -> Result<Option<Step>, BrokrError> {
    match event {
        ReaderEvent::Manifest(manifest) => {
            for item in manifest.items() {
                match sanitize_destination_path(item.rel_path().as_str()) {
                    Ok(dest) => partials.dests.push(dest),
                    Err(e) => return Ok(Some(Step::Refused(e.to_string()))),
                }
            }
            ctx.vfs
                .create_dir(ctx.root, &partials.dir)
                .await
                .map_err(local)?;
        }
        ReaderEvent::ItemData { index, bytes } => {
            ensure_open(ctx, partials, index).await?;
            if let Some((_, writer, offset)) = partials.current.as_mut() {
                writer.write_at(*offset, &bytes).await.map_err(local)?;
                *offset += bytes.len() as u64;
            }
        }
        ReaderEvent::ItemVerified { index } => {
            ensure_open(ctx, partials, index).await?;
            if let Some((_, mut writer, _)) = partials.current.take() {
                writer.sync().await.map_err(local)?;
            }
        }
    }
    Ok(None)
}

async fn ensure_open<V: Vfs>(
    ctx: &CollectContext<'_, V>,
    partials: &mut Partials,
    index: usize,
) -> Result<(), BrokrError> {
    if matches!(&partials.current, Some((open, _, _)) if *open == index) {
        return Ok(());
    }
    let path = partial_path(&partials.dir, index)?;
    let writer = ctx.vfs.open_write(ctx.root, &path).await.map_err(local)?;
    partials.current = Some((index, writer, 0));
    Ok(())
}

async fn remove_partial<V: Vfs>(
    ctx: &CollectContext<'_, V>,
    dir: &RelPath,
) -> Result<(), BrokrError> {
    let entries = match ctx.vfs.list(ctx.root, dir).await {
        Ok(entries) => entries,
        Err(VfsError::NotFound) => return Ok(()),
        Err(e) => return Err(local(e)),
    };
    for entry in entries {
        let path = RelPath::new(&format!("{dir}/{}", entry.name)).map_err(local)?;
        match ctx.vfs.remove(ctx.root, &path).await {
            Ok(()) | Err(VfsError::NotFound) => {}
            Err(e) => return Err(local(e)),
        }
    }
    match ctx.vfs.remove(ctx.root, dir).await {
        Ok(()) | Err(VfsError::NotFound) => Ok(()),
        Err(e) => Err(local(e)),
    }
}
