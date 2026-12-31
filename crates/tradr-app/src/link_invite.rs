//! The composition root for the account-linking exchange (WI-M6-006e):
//! the invite window a person's device holds open, and the `LinkService`
//! that runs `serve_link_reply` against it. Everything here is reachable
//! from a test; the four Tauri commands that open a window and answer a
//! decision from a person are `WI-M6-006f` (docs/11-account-linking.md).

use std::fmt;
use std::sync::{Arc, Mutex};

use serde::Serialize;
use tokio::sync::oneshot;

use tradr_core::{
    BoxFuture, Clock, DeviceId, Invite, InviteId, LinkReply, LinkSecret, SecretStore, SendStream,
};
use tradr_identity::{Link, LinkRegistry};

use crate::link_exchange::{
    InviterParams, LinkDecision, LinkExchangeError, LinkOutcome, LinkProposal, serve_link_reply,
};
use crate::listener::LinkStreamService;
use crate::peer_trust::PeerTrust;

/// What the inviter's device shows a person for one replier, and what
/// `WI-M6-006f`'s command surface serializes to the frontend.
#[derive(Debug, Clone, Serialize)]
pub struct LinkProposalDto {
    /// The replier's account issuer.
    pub peer_iss: String,
    /// The replier's account subject.
    pub peer_sub: String,
    /// The replier's Fingerprint, as its twelve words.
    pub peer_fingerprint: Vec<String>,
    /// The name the replier published about itself, if any.
    pub peer_label: Option<String>,
    /// The `LinkId` both sides will derive, as lowercase hex.
    pub link_id: String,
}

fn proposal_dto(proposal: &LinkProposal) -> LinkProposalDto {
    LinkProposalDto {
        peer_iss: proposal.peer_account.iss().to_string(),
        peer_sub: proposal.peer_account.sub().to_string(),
        peer_fingerprint: proposal
            .peer_fingerprint
            .words()
            .iter()
            .map(|word| word.to_string())
            .collect(),
        peer_label: proposal.peer_label.clone(),
        link_id: proposal.link_id.to_string(),
    }
}

/// Announces a `LinkProposal` to a person, on whatever channel this
/// device's frontend listens on. `WI-M6-006f`'s Tauri event is the
/// production implementation; a test double is what the pinned test file
/// answers a decision from.
pub trait ProposalSink: Send + Sync {
    /// Announces `proposal`, or the reason it could not be delivered. An
    /// `Err` here is not a decline: the proposal stays parked and the
    /// exchange keeps waiting on its own deadline.
    fn announce(&self, proposal: &LinkProposalDto) -> Result<(), String>;
}

/// Why `LinkInviteState::open` or `LinkInviteState::answer` refused.
#[derive(Debug)]
pub enum InviteWindowError {
    /// `open` was called while a reply is being verified or a decision from
    /// a person is still parked. A second exchange beside the first could put
    /// its proposal under a press meant for the other.
    DecisionPending,
    /// `answer` named a proposal that is not the one parked, or whose
    /// exchange is no longer listening.
    NoPendingDecision,
    /// This device changed accounts after the caller read its token.
    AccountChanged,
}

impl fmt::Display for InviteWindowError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DecisionPending => {
                write!(
                    f,
                    "a reply to the last invite is still waiting to be answered"
                )
            }
            Self::NoPendingDecision => write!(f, "no decision is waiting to be answered"),
            Self::AccountChanged => write!(f, "this device changed accounts while linking"),
        }
    }
}

impl std::error::Error for InviteWindowError {}

// The decision a person has not yet answered: the proposal it belongs to,
// beside the one-shot sender `answer` sends on.
struct Parked {
    proposal: LinkProposalDto,
    sender: oneshot::Sender<LinkDecision>,
}

#[derive(Default)]
struct Inner {
    open: Option<Invite>,
    // Set from the moment a reply takes the invite until its exchange ends.
    serving: bool,
    // Set by a switch while an exchange is served, so that one ends as declined.
    closed: bool,
    // Counts closings, so an exchange this device started can tell that one came between.
    generation: u64,
    // Set while the previous account's Links are being removed.
    switching: bool,
    pending: Option<Parked>,
}

/// This device's invite window (docs/11): the invite currently
/// offered, single-use, and the one decision from a person it may be
/// waiting on at a time. One `std::sync::Mutex` over both slots: showing
/// a fresh invite must never discard a proposal someone is still reading,
/// and closing the window on a `LinkReply` must never race anything else.
pub struct LinkInviteState {
    inner: Mutex<Inner>,
}

/// An account switch in progress.
#[must_use]
pub struct AccountSwitch<'a> {
    window: &'a LinkInviteState,
}

impl Drop for AccountSwitch<'_> {
    // Until now a caller could still read the token of the account that just left.
    fn drop(&mut self) {
        let mut inner = self.window.lock();
        inner.close();
        inner.switching = false;
    }
}

impl Inner {
    fn close(&mut self) {
        self.open = None;
        self.pending = None;
        self.closed = true;
        self.generation += 1;
    }

    fn check(&self, generation: u64) -> Result<(), InviteWindowError> {
        if self.switching || self.generation != generation {
            return Err(InviteWindowError::AccountChanged);
        }
        Ok(())
    }
}

impl LinkInviteState {
    /// Builds an empty window: nothing open, nothing pending.
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(Inner::default()),
        }
    }

    // A poisoned mutex still holds a usable window; recovering it here
    // keeps a panic in one caller from locking every later one out.
    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Opens `invite`, replacing whatever was open. Refused while an
    /// exchange is being served (docs/11): its end, by an answer or by its
    /// deadline, is what frees this window to be opened again. Refused too when the
    /// window was closed since `generation`, whose token the invite carries.
    pub fn open(&self, generation: u64, invite: Invite) -> Result<(), InviteWindowError> {
        let mut inner = self.lock();
        inner.check(generation)?;
        if inner.serving {
            return Err(InviteWindowError::DecisionPending);
        }
        inner.open = Some(invite);
        Ok(())
    }

    /// The invite currently open, if any.
    pub fn open_invite(&self) -> Option<Invite> {
        self.lock().open.clone()
    }

    /// Closes the window for an account switch; an exchange being served ends as declined.
    /// Nothing is opened or recorded until the guard is dropped, nor by anyone who read the
    /// generation before that.
    pub fn switch_accounts(&self) -> AccountSwitch<'_> {
        let mut inner = self.lock();
        inner.close();
        inner.switching = true;
        drop(inner);
        AccountSwitch { window: self }
    }

    /// What `open` and `record_since` compare. Read before the account's token is.
    pub fn generation(&self) -> u64 {
        self.lock().generation
    }

    /// Runs `record` for an exchange this device started at `generation`, unless the
    /// window was closed since.
    pub fn record_since(
        &self,
        generation: u64,
        record: impl FnOnce() -> Result<(), String>,
    ) -> Result<(), String> {
        let inner = self.lock();
        inner.check(generation).map_err(|e| e.to_string())?;
        record()
    }

    // Takes the invite to serve one reply, but only when the window holds
    // `id`. A `LinkReply` is the first frame on a stream with no session, so
    // closing on an unnamed invite would let a stranger close someone else's
    // window for one connection (docs/11).
    fn serve_one(&self, id: &InviteId) -> Option<Serving<'_>> {
        let mut inner = self.lock();
        let invite = inner.open.take_if(|open| open.invite_id() == id)?;
        inner.serving = true;
        inner.closed = false;
        Some(Serving {
            window: self,
            invite,
        })
    }

    // Parks `proposal` and a fresh channel for a person's decision on it.
    // `serving` keeps this the only exchange that can. `None` once closed.
    fn park(&self, proposal: LinkProposalDto) -> Option<oneshot::Receiver<LinkDecision>> {
        let mut inner = self.lock();
        if inner.closed {
            return None;
        }
        let (sender, receiver) = oneshot::channel();
        inner.pending = Some(Parked { proposal, sender });
        Some(receiver)
    }

    // Runs `record` unless the window was closed. The lock is held across it,
    // so a switch comes either before the Link exists or after it is there.
    fn unless_closed(&self, record: impl FnOnce() -> Result<(), String>) -> Result<(), String> {
        let inner = self.lock();
        if inner.closed {
            return Err("the invite was withdrawn".to_string());
        }
        record()
    }

    /// The proposal currently waiting on a person, if any.
    pub fn pending(&self) -> Option<LinkProposalDto> {
        self.lock()
            .pending
            .as_ref()
            .map(|parked| parked.proposal.clone())
    }

    /// Sends `decision` on the parked proposal carrying `link_id`, the one
    /// the person was looking at. Any other is left waiting: a proposal can
    /// expire on screen and another take its place before the press lands.
    pub fn answer(&self, link_id: &str, decision: LinkDecision) -> Result<(), InviteWindowError> {
        let sender = self
            .lock()
            .pending
            .take_if(|parked| parked.proposal.link_id == link_id)
            .ok_or(InviteWindowError::NoPendingDecision)?
            .sender;
        sender
            .send(decision)
            .map_err(|_| InviteWindowError::NoPendingDecision)
    }
}

// The one exchange an invite authorises. Dropping it frees the window on
// every way out, a cancelled connection included.
struct Serving<'a> {
    window: &'a LinkInviteState,
    invite: Invite,
}

impl Drop for Serving<'_> {
    fn drop(&mut self) {
        let mut inner = self.window.lock();
        inner.serving = false;
        inner.pending = None;
    }
}

impl Default for LinkInviteState {
    fn default() -> Self {
        Self::new()
    }
}

/// The three things `LinkService` needs, each carrying its own build
/// failure rather than a shared one: a device whose Link registry could
/// not load must still classify ordinary connections through `PeerTrust`,
/// so failing all three together would understate what still works.
pub struct LinkServiceParts {
    /// This device's `PeerTrust`, for `verify_link`.
    pub trust: Result<Arc<PeerTrust>, String>,
    /// This device's Link registry, for `LinkRegistry::add`.
    pub registry: Result<Arc<Mutex<LinkRegistry>>, String>,
    /// This device's secret store, for the Link Secret `add` stores.
    pub secrets: Result<Arc<dyn SecretStore + Send + Sync>, String>,
}

/// Runs the inviter's side of the account-linking exchange against this
/// device's invite window (docs/11). Takes no `AppHandle`: a `ProposalSink`
/// is how it reaches a person, which is what keeps it reachable from every
/// test in this workspace (DF-35).
pub struct LinkService {
    invites: Arc<LinkInviteState>,
    parts: LinkServiceParts,
    sink: Arc<dyn ProposalSink>,
    clock: Arc<dyn Clock + Send + Sync>,
}

impl LinkService {
    /// Builds a `LinkService` over `invites`, announcing proposals through
    /// `sink` and reading time through `clock`.
    pub fn new(
        invites: Arc<LinkInviteState>,
        parts: LinkServiceParts,
        sink: Arc<dyn ProposalSink>,
        clock: Arc<dyn Clock + Send + Sync>,
    ) -> Self {
        Self {
            invites,
            parts,
            sink,
            clock,
        }
    }
}

impl LinkStreamService for LinkService {
    fn serve<'a>(
        &'a self,
        send: &'a mut dyn SendStream,
        reply: LinkReply,
        authenticated_peer: DeviceId,
        max_frame_size: u32,
    ) -> BoxFuture<'a, Result<LinkOutcome, LinkExchangeError>> {
        Box::pin(async move {
            // Step 0, ahead of docs/11's own numbering: an unrecognised
            // invite id is refused here, before verification or a person
            // is ever reached, and the window belonging to a live exchange
            // is never disturbed by a reply naming a different one.
            let serving = match self.invites.serve_one(reply.invite_id()) {
                Some(serving) => serving,
                None => return Err(LinkExchangeError::UnknownInvite),
            };

            let trust = self.parts.trust.clone();
            let clock_for_verify = self.clock.clone();
            let verify = move |request: crate::link_exchange::LinkAttestationRequest| async move {
                let trust = trust?;
                trust
                    .verify_link(
                        &request.token,
                        &request.identity_pub,
                        &request.agreement_pub,
                        request.authenticated_peer,
                        clock_for_verify.as_ref(),
                    )
                    .await
            };

            let invites_for_decide = self.invites.clone();
            let sink = self.sink.clone();
            let decide = move |proposal: LinkProposal| {
                let dto = proposal_dto(&proposal);
                async move {
                    // Parked before announced: an answer may arrive during
                    // the announce call itself, and the window's lock is
                    // never held while it runs.
                    let Some(receiver) = invites_for_decide.park(dto.clone()) else {
                        return LinkDecision::Decline;
                    };
                    if let Err(e) = sink.announce(&dto) {
                        eprintln!("link proposal announce failed: {e}");
                    }
                    match receiver.await {
                        Ok(decision) => decision,
                        // `close`, or this device going away.
                        Err(_) => LinkDecision::Decline,
                    }
                }
            };

            let registry = self.parts.registry.clone();
            let secrets = self.parts.secrets.clone();
            let invites_for_record = self.invites.clone();
            let record = move |link: Link, secret: LinkSecret| -> Result<(), String> {
                let registry = registry?;
                let secrets = secrets?;
                invites_for_record.unless_closed(|| {
                    registry
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .add(link, &secret, secrets.as_ref())
                        .map_err(|e| e.to_string())
                })
            };

            serve_link_reply(
                send,
                InviterParams {
                    invite: &serving.invite,
                    reply,
                    authenticated_peer,
                    max_frame_size,
                },
                self.clock.as_ref(),
                verify,
                decide,
                record,
            )
            .await
        })
    }
}
