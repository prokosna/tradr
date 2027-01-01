//! Holds the shell-free half of sign-in: everything decided once an ID
//! token is in hand, including JWKS warming, token verification, and
//! account classification. The Android bridge stays in the composition
//! root.

#[cfg(not(target_os = "android"))]
use std::net::{SocketAddr, TcpListener, TcpStream};
#[cfg(not(target_os = "android"))]
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(not(target_os = "android"))]
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
#[cfg(not(target_os = "android"))]
use std::thread;
#[cfg(not(target_os = "android"))]
use std::time::Duration;

use serde::Serialize;
use tokio::sync::watch;

#[cfg(not(target_os = "android"))]
use tradr_core::Rng;
use tradr_core::{BoxFuture, Clock, DeviceId, PublicIdentity, TrustTier, UnixTime};
use tradr_identity::hello::AttestationRequest;
use tradr_identity::{
    AccountId, AttestationError, AttestationPolicy, LinkRegistry, Platform, ProviderProfile,
    classify_with_profile, google, oauth_client, parse_jwks, verify_id_token,
};
#[cfg(not(target_os = "android"))]
use tradr_identity::{OsRng, SystemClock, attestation_nonce};
#[cfg(not(target_os = "android"))]
use tradr_oidc::{
    Pkce, authorization_url, callback_redirect_uri, exchange_code, serve_one_callback,
};

use crate::attestation::{FUTURE_SKEW_LIMIT_SECS, STALENESS_LIMIT_SECS};
use crate::browse_access::BrowseAccess;
use crate::kept_sign_in::SIGN_IN_REUSE_LIMIT_SECS;
#[cfg(not(target_os = "android"))]
use crate::kept_sign_in::{keep_token, load_kept_token};
use crate::peer_trust::{OwnAttestation, PeerTrust};

const ENV_CLIENT_IDS: &str = "TRADR_OAUTH_CLIENT_IDS";
const ENV_CLIENT_SECRET: &str = "TRADR_OAUTH_CLIENT_SECRET";

/// This device's configured OAuth client. Both fields are
/// `None` on a fresh clone: build.rs bakes an empty string when
/// `.tradr-deployment.env` is absent, and the composition root maps that
/// to `None` before managing this.
pub struct OAuthConfig {
    pub client_ids: Option<String>,
    pub client_secret: Option<String>,
}

impl OAuthConfig {
    /// Normalises the OAuth client configuration by trimming whitespace and
    /// mapping empty values to `None`.
    pub fn new(client_ids: Option<String>, client_secret: Option<String>) -> Self {
        let normalize =
            |val: Option<String>| val.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
        Self {
            client_ids: normalize(client_ids),
            client_secret: normalize(client_secret),
        }
    }

    /// Reads the OAuth client configuration from environment variables.
    pub fn from_env() -> Self {
        Self::new(
            std::env::var(ENV_CLIENT_IDS).ok(),
            std::env::var(ENV_CLIENT_SECRET).ok(),
        )
    }
}

/// Which OAuth client registration a build for `target_os` authenticates as.
pub fn platform_for(target_os: &str) -> Platform {
    match target_os {
        "android" => Platform::Android,
        _ => Platform::Desktop,
    }
}

/// Builds this build's `ProviderProfile` from runtime OAuth configuration.
pub fn provider_profile(oauth: &OAuthConfig) -> Result<ProviderProfile, String> {
    let platform = platform_for(std::env::consts::OS);

    let client = oauth_client(
        platform,
        oauth.client_ids.as_deref(),
        oauth.client_secret.as_deref(),
    )
    .map_err(|e| e.to_string())?;
    Ok(google(client))
}

/// Which account this device belongs to, once a sign-in completes.
#[derive(Debug, Clone, Serialize)]
pub struct SignInOutcome {
    pub issuer: String,
    pub subject: String,
    pub tier: String,
    /// For display only; never used to identify the account.
    pub email: Option<String>,
}

// The outcome plus the id_token that earned it, held together so the two
// can never fall out of sync with each other.
struct SignedIn {
    outcome: SignInOutcome,
    id_token: String,
    iat: UnixTime,
}

/// The most recently completed sign-in, plus whether one is running right
/// now. Kept as managed state, distinct from `IdentityState`, since both
/// change at runtime while the Device Key does not. Also holds the
/// `id_token` the flow obtained (WI-M0-016): it is this device's own
/// Attestation, and a peer needs it to verify this device.
pub struct SignInState {
    signed_in: Mutex<Option<SignedIn>>,
    in_progress: AtomicBool,
    completed: watch::Sender<u64>,
}

/// Marks a sign-in as finished when dropped -- on the success path, on an
/// error `?` returns early on, and on a panic unwind alike -- so a single
/// abandoned attempt can never block every attempt after it.
pub struct InProgressGuard<'a>(&'a AtomicBool);

impl Drop for InProgressGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

impl SignInState {
    /// Starts idle, with no sign-in on record.
    pub fn empty() -> Self {
        Self {
            signed_in: Mutex::new(None),
            in_progress: AtomicBool::new(false),
            completed: watch::Sender::new(0),
        }
    }

    /// Changes each time a sign-in is recorded, a restored or renewed one included.
    pub fn completed(&self) -> watch::Receiver<u64> {
        self.completed.subscribe()
    }

    /// Claims the single sign-in slot, or None if one is already running.
    /// compare_exchange makes the check and the set one atomic step, so
    /// two concurrent presses cannot both believe they won it.
    pub fn begin(&self) -> Option<InProgressGuard<'_>> {
        self.in_progress
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .ok()
            .map(|_| InProgressGuard(&self.in_progress))
    }

    fn set_signed_in(&self, outcome: SignInOutcome, id_token: String, iat: UnixTime) {
        *self.recover() = Some(SignedIn {
            outcome,
            id_token,
            iat,
        });
        self.completed.send_modify(|count| *count += 1);
    }

    // A poisoned mutex still holds a usable value; recovering it here
    // keeps a panic in one call from making every later call fail too.
    fn recover(&self) -> std::sync::MutexGuard<'_, Option<SignedIn>> {
        self.signed_in
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// The sign-in most recently completed, read by the shell so a
    /// reloaded screen can show it again without repeating the flow.
    pub fn outcome(&self) -> Option<SignInOutcome> {
        self.recover().as_ref().map(|s| s.outcome.clone())
    }

    /// This device's own account, from its own sign-in.
    pub fn own_account(&self) -> Option<AccountId> {
        self.recover()
            .as_ref()
            .map(|s| AccountId::new(&s.outcome.issuer, &s.outcome.subject))
    }

    /// When the current `id_token` was issued, for deciding on renewal.
    pub fn iat(&self) -> Option<UnixTime> {
        self.recover().as_ref().map(|s| s.iat)
    }

    /// The `id_token` the sign-in flow obtained -- this device's own
    /// Attestation, kept for `crate::attestation::bundle_for` to
    /// hand to a peer.
    pub fn id_token(&self) -> Option<String> {
        self.recover().as_ref().map(|s| s.id_token.clone())
    }
}

impl OwnAttestation for SignInState {
    // Read fresh on every connection (WI-M6-001): a listener started
    // before sign-in must see today's token, not an empty one captured at
    // process start.
    fn id_token(&self) -> Option<String> {
        self.id_token()
    }
}

/// Octets of entropy behind the OAuth `state` parameter, rendered as
/// lowercase hex.
#[cfg(not(target_os = "android"))]
const STATE_ENTROPY_BYTES: usize = 16;

/// How long a sign-in may wait for the browser's callback. Generous for a
/// human signing in, short enough that an attempt someone abandons frees
/// its thread and its port on its own rather than for the life of the
/// process.
#[cfg(not(target_os = "android"))]
const CALLBACK_TIMEOUT: Duration = Duration::from_secs(5 * 60);

#[cfg(not(target_os = "android"))]
// Runs serve_one_callback with a bound on how long it may block: accept()
// has no timeout of its own, so once `timeout` elapses with nobody having
// connected, a second thread wakes it by connecting to the same loopback
// port -- the only way to make an abandoned accept() return at all.
// `timed_out` decides the result below, not that connection's own parse.
fn serve_one_callback_with_timeout(
    listener: TcpListener,
    port: u16,
    expected_state: String,
    timeout: Duration,
) -> Result<String, String> {
    let (finished_tx, finished_rx) = mpsc::channel::<()>();
    let timed_out = Arc::new(AtomicBool::new(false));
    let waker_timed_out = Arc::clone(&timed_out);

    thread::spawn(move || {
        if let Err(mpsc::RecvTimeoutError::Timeout) = finished_rx.recv_timeout(timeout) {
            waker_timed_out.store(true, Ordering::SeqCst);
            if let Err(e) = TcpStream::connect(("127.0.0.1", port)) {
                eprintln!("sign_in: could not wake the abandoned callback listener: {e}");
            }
        }
    });

    let result = serve_one_callback(&listener, &expected_state);
    // Dropping the sender (rather than sending on it) wakes a still-waiting
    // receiver immediately with Disconnected, distinct from its Timeout
    // outcome, so the waker thread never mistakes "we finished" for
    // "nobody came" even when the two race close together.
    drop(finished_tx);

    if timed_out.load(Ordering::SeqCst) {
        return Err("sign-in was not completed in time; try again".to_string());
    }
    result.map_err(|e| e.to_string())
}

#[cfg(not(target_os = "android"))]
// A port chosen freshly on every run cannot be forwarded in advance.
pub const CALLBACK_PORT: u16 = 21821;

#[cfg(not(target_os = "android"))]
/// Composes the SSH port-forwarding command to reach the callback listener from another machine.
pub fn ssh_forward_command(port: u16) -> String {
    format!("ssh -L {port}:localhost:{port} USER@HOST")
}

#[cfg(not(target_os = "android"))]
/// Composes the sign-in instructions when a local browser cannot be opened.
pub fn browser_unavailable_message(
    auth_url: &str,
    launcher_error: &str,
    port: u16,
    paste: bool,
) -> String {
    let redacted = launcher_error.replace(auth_url, "<url>");
    let forward = ssh_forward_command(port);
    if !paste {
        format!(
            "could not open a browser here ({redacted})\n\nopen this address in a browser on any device and sign in:\n\n{auth_url}\n\nfor sign-in to finish, first run this on that device, where USER@HOST is this machine:\n{forward}"
        )
    } else {
        format!(
            "could not open a browser here ({redacted})\n\nopen this address in a browser on any device and sign in:\n\n{auth_url}\n\nto have sign-in finish by itself, first run this on that device, where USER@HOST is this machine:\n{forward}\n\notherwise that browser ends on a page that cannot load; copy its whole address and paste it here:"
        )
    }
}

#[cfg(not(target_os = "android"))]
/// Supplies a line pasted by a person when no browser could be opened locally.
pub type PasteSource = Box<dyn FnOnce() -> Result<String, String> + Send>;

#[cfg(not(target_os = "android"))]
/// Extracts the authorization code from an address or query pasted after sign-in.
pub fn code_from_pasted(line: &str, expected_state: &str) -> Result<String, String> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return Err("nothing was pasted".to_string());
    }
    let query = match trimmed.find('?') {
        Some(idx) => &trimmed[idx + 1..],
        None => trimmed,
    };
    tradr_oidc::parse_callback(query, expected_state).map_err(|e| e.to_string())
}

#[cfg(not(target_os = "android"))]
/// Reads a pasted redirect address from standard input.
pub fn stdin_paste_source() -> PasteSource {
    Box::new(|| {
        let mut line = String::new();
        let bytes_read = std::io::stdin()
            .read_line(&mut line)
            .map_err(|e| e.to_string())?;
        if bytes_read == 0 {
            return Err("standard input closed before an address was pasted".to_string());
        }
        Ok(line)
    })
}

#[cfg(not(target_os = "android"))]
/// Answers the two addresses the loopback callback listener tries: the fixed
/// default port and the ephemeral fallback, in that order.
pub fn callback_bind_addresses() -> Result<(SocketAddr, SocketAddr), String> {
    let default_addr: SocketAddr = format!("127.0.0.1:{CALLBACK_PORT}")
        .parse()
        .map_err(|e: std::net::AddrParseError| e.to_string())?;
    let ephemeral_addr: SocketAddr = "127.0.0.1:0"
        .parse()
        .map_err(|e: std::net::AddrParseError| e.to_string())?;
    Ok((default_addr, ephemeral_addr))
}

#[cfg(not(target_os = "android"))]
/// Binds `default_addr`, falling back to `fallback_addr` when the default is
/// unavailable, and reports the refusal that caused the fallback.
pub fn bind_callback_with_fallback(
    default_addr: SocketAddr,
    fallback_addr: SocketAddr,
) -> Result<TcpListener, String> {
    match TcpListener::bind(default_addr) {
        Ok(listener) => Ok(listener),
        Err(e) => {
            eprintln!(
                "sign_in: default callback port {default_addr} unavailable ({e}), falling back to an ephemeral port"
            );
            TcpListener::bind(fallback_addr)
                .map_err(|e| format!("failed to bind callback listener: {e}"))
        }
    }
}

#[cfg(not(target_os = "android"))]
/// Binds the loopback callback listener, falling back to an ephemeral port if the default is taken.
pub fn bind_callback_listener() -> Result<TcpListener, String> {
    let (default_addr, fallback_addr) = callback_bind_addresses()?;
    bind_callback_with_fallback(default_addr, fallback_addr)
}

/// How long a silent renewal waits for the callback. With `prompt=none` the
/// provider answers at once or never, so a person is never being waited on.
#[cfg(not(target_os = "android"))]
pub const RENEWAL_CALLBACK_TIMEOUT: Duration = Duration::from_secs(60);

// Everything one loopback authorization attempt needs before the browser opens.
#[cfg(not(target_os = "android"))]
struct LoopbackFlow {
    listener: TcpListener,
    port: u16,
    redirect_uri: String,
    pkce: Pkce,
    state: String,
}

#[cfg(not(target_os = "android"))]
impl LoopbackFlow {
    // Binds before the url is built, so the port is known first.
    fn start() -> Result<Self, String> {
        let listener = bind_callback_listener()?;
        let port = listener.local_addr().map_err(|e| e.to_string())?.port();
        let pkce = Pkce::generate(&OsRng).map_err(|e| e.to_string())?;

        let mut state_bytes = [0u8; STATE_ENTROPY_BYTES];
        OsRng
            .fill_bytes(&mut state_bytes)
            .map_err(|e| e.to_string())?;
        let state = state_bytes.iter().map(|b| format!("{b:02x}")).collect();

        Ok(Self {
            listener,
            port,
            redirect_uri: callback_redirect_uri(port),
            pkce,
            state,
        })
    }

    fn authorization_url(&self, profile: &ProviderProfile, nonce: &str) -> Result<String, String> {
        authorization_url(
            &profile.authorization_uri,
            &profile.client_id,
            &self.redirect_uri,
            "openid email",
            nonce,
            &self.state,
            self.pkce.challenge(),
        )
        .map_err(|e| e.to_string())
    }
}

/// Asks the provider for a fresh ID token with the same nonce without showing
/// the user anything. `open` receives the authorization url; the callback must
/// arrive within `timeout`. Any provider refusal (`login_required`,
/// `consent_required`, ...) is an `Err` and no code is exchanged. Never reads
/// standard input.
#[cfg(not(target_os = "android"))]
pub async fn obtain_id_token_silent_desktop(
    profile: &ProviderProfile,
    nonce: &str,
    login_hint: &str,
    open: impl FnOnce(&str) -> Result<(), String>,
    timeout: Duration,
) -> Result<String, String> {
    let flow = LoopbackFlow::start()?;
    let interactive_url = flow.authorization_url(profile, nonce)?;
    let auth_url = tradr_oidc::silent_authorization_url(&interactive_url, login_hint)
        .map_err(|e| e.to_string())?;

    open(&auth_url)?;

    let LoopbackFlow {
        listener,
        port,
        redirect_uri,
        pkce,
        state,
    } = flow;
    let code = tokio::task::spawn_blocking(move || {
        serve_one_callback_with_timeout(listener, port, state, timeout)
    })
    .await
    .map_err(|e| e.to_string())??;

    exchange_code(
        &profile.token_uri,
        &profile.client_id,
        profile.client_secret.as_deref(),
        &redirect_uri,
        &code,
        pkce.verifier(),
    )
    .await
    .map_err(|e| e.to_string())
}

/// Silent renewal as the desktop GUI runs it: opens the default browser on
/// the `prompt=none` url and waits `RENEWAL_CALLBACK_TIMEOUT` for the answer.
#[cfg(not(target_os = "android"))]
pub async fn renew_id_token_desktop(
    profile: &ProviderProfile,
    nonce: &str,
    login_hint: &str,
) -> Result<String, String> {
    obtain_id_token_silent_desktop(
        profile,
        nonce,
        login_hint,
        |url| open::that(url).map_err(|e| format!("could not open a browser: {e}")),
        RENEWAL_CALLBACK_TIMEOUT,
    )
    .await
}

/// Returns the ID token obtained from the desktop sign-in flow,
/// blocking on a person to authenticate in the browser.
#[cfg(not(target_os = "android"))]
pub async fn obtain_id_token_desktop(
    profile: &ProviderProfile,
    nonce: &str,
    paste: Option<PasteSource>,
) -> Result<String, String> {
    let flow = LoopbackFlow::start()?;
    let auth_url = flow.authorization_url(profile, nonce)?;
    let LoopbackFlow {
        listener,
        port,
        redirect_uri,
        pkce,
        state: state_value,
    } = flow;

    let code = match open::that(&auth_url) {
        Ok(()) => {
            drop(paste);
            let expected_state = state_value.clone();
            tokio::task::spawn_blocking(move || {
                serve_one_callback_with_timeout(listener, port, expected_state, CALLBACK_TIMEOUT)
            })
            .await
            .map_err(|e| e.to_string())??
        }
        Err(e) => match paste {
            None => {
                eprintln!(
                    "{}",
                    browser_unavailable_message(&auth_url, &e.to_string(), port, false)
                );
                let expected_state = state_value.clone();
                tokio::task::spawn_blocking(move || {
                    serve_one_callback_with_timeout(
                        listener,
                        port,
                        expected_state,
                        CALLBACK_TIMEOUT,
                    )
                })
                .await
                .map_err(|e| e.to_string())??
            }
            Some(src) => {
                eprintln!(
                    "{}",
                    browser_unavailable_message(&auth_url, &e.to_string(), port, true)
                );
                let expected_state = state_value.clone();
                let (cb_tx, cb_rx) = tokio::sync::oneshot::channel();
                let (paste_tx, paste_rx) = tokio::sync::oneshot::channel();
                // Detached OS threads avoid holding up runtime drop on the losing racer.
                std::thread::spawn(move || {
                    let res = serve_one_callback_with_timeout(
                        listener,
                        port,
                        expected_state,
                        CALLBACK_TIMEOUT,
                    );
                    let _sent = cb_tx.send(res);
                });
                std::thread::spawn(move || {
                    let res = src();
                    let _sent = paste_tx.send(res);
                });
                tokio::select! {
                    cb_res = cb_rx => {
                        let res = cb_res.map_err(|_| "sign-in wait ended without a result".to_string())?;
                        res?
                    }
                    paste_res = paste_rx => {
                        let res = paste_res.map_err(|_| "sign-in wait ended without a result".to_string())?;
                        let line = res?;
                        code_from_pasted(&line, &state_value)?
                    }
                }
            }
        },
    };

    exchange_code(
        &profile.token_uri,
        &profile.client_id,
        profile.client_secret.as_deref(),
        &redirect_uri,
        &code,
        pkce.verifier(),
    )
    .await
    .map_err(|e| e.to_string())
}

fn verify_and_classify_token(
    profile: &ProviderProfile,
    public_identity: &PublicIdentity,
    id_token: &str,
    keys: &[tradr_identity::Jwk],
    clock: &(dyn Clock + Sync),
) -> Result<(tradr_identity::VerifiedClaims, SignInOutcome), String> {
    let claims = verify_id_token(profile, keys, id_token).map_err(|e| e.to_string())?;
    // docs/05 step 1. Peers match the issuer exactly, so any other spelling signs in to nothing.
    if claims.iss != profile.issuer {
        return Err(AttestationError::UnknownIssuer.to_string());
    }

    // The moment this device learns which account it belongs to.
    let account = AccountId::new(&claims.iss, &claims.sub);

    // The security checks above -- signature, audience, nonce binding,
    // staleness -- do not depend on own_account at all. Only the tier
    // does, and for our own token the tier is definitionally SameAccount,
    // which is what the check below verifies rather than assumes.
    let policy = AttestationPolicy {
        profiles: std::slice::from_ref(profile),
        own_account: &account,
        linked_accounts: &[],
        staleness_limit_secs: STALENESS_LIMIT_SECS,
        future_skew_limit_secs: FUTURE_SKEW_LIMIT_SECS,
        ephemeral_receive: false,
    };
    let tier = classify_with_profile(
        profile,
        &policy,
        &claims,
        public_identity.identity_pub(),
        public_identity.agreement_pub(),
        clock.now(),
    )
    .map_err(|e| e.to_string())?;

    if tier != TrustTier::SameAccount {
        return Err(format!(
            "token names this device's own account but classified as {tier:?}, not SameAccount"
        ));
    }

    let outcome = SignInOutcome {
        issuer: claims.iss.clone(),
        subject: claims.sub.clone(),
        tier: format!("{tier:?}"),
        email: claims.email.clone(),
    };

    Ok((claims, outcome))
}

/// A sign-in whose token verified and classified, not yet this device's
/// account: `SignInState::adopt` makes it so.
pub struct VerifiedSignIn {
    outcome: SignInOutcome,
    id_token: String,
    iat: UnixTime,
}

impl VerifiedSignIn {
    /// The account the token names.
    pub fn account(&self) -> AccountId {
        AccountId::new(&self.outcome.issuer, &self.outcome.subject)
    }

    /// The verified ID token, for keeping on disk once adopted.
    pub fn id_token(&self) -> &str {
        &self.id_token
    }
}

impl SignInState {
    /// Makes a verified sign-in this device's account and Attestation.
    pub fn adopt(&self, verified: VerifiedSignIn) -> SignInOutcome {
        let outcome = verified.outcome.clone();
        self.set_signed_in(verified.outcome, verified.id_token, verified.iat);
        outcome
    }
}

/// Warms the JWKS cache, verifies and classifies an ID token without
/// touching `SignInState`. The cache it warms is the one a later peer
/// connection reads from rather than a cache of its own.
pub async fn verify_sign_in(
    profile: &ProviderProfile,
    public_identity: &PublicIdentity,
    id_token: String,
    peer_trust: &PeerTrust,
    clock: &(dyn Clock + Sync),
) -> Result<VerifiedSignIn, String> {
    let jwks_document = peer_trust.warm(&profile.jwks_uri).await?;
    let keys = parse_jwks(&jwks_document).map_err(|e| e.to_string())?;

    let (claims, outcome) =
        verify_and_classify_token(profile, public_identity, &id_token, &keys, clock)?;

    Ok(VerifiedSignIn {
        outcome,
        id_token,
        iat: claims.iat,
    })
}

/// Everything sign-in decides once an ID token is in hand: verify, then adopt.
pub async fn finish_sign_in(
    profile: &ProviderProfile,
    public_identity: &PublicIdentity,
    id_token: String,
    peer_trust: &PeerTrust,
    sign_in_state: &SignInState,
    clock: &(dyn Clock + Sync),
) -> Result<SignInOutcome, String> {
    let verified = verify_sign_in(profile, public_identity, id_token, peer_trust, clock).await?;
    Ok(sign_in_state.adopt(verified))
}

/// Verifies a renewed ID token like `finish_sign_in`, and adopts it only when it
/// names the account already signed in; a renewal never switches accounts.
pub async fn finish_renewal(
    profile: &ProviderProfile,
    public_identity: &PublicIdentity,
    id_token: String,
    peer_trust: &PeerTrust,
    sign_in_state: &SignInState,
    current: &AccountId,
    clock: &(dyn Clock + Sync),
) -> Result<SignInOutcome, String> {
    let jwks_document = peer_trust.warm(&profile.jwks_uri).await?;
    let keys = parse_jwks(&jwks_document).map_err(|e| e.to_string())?;

    let (claims, outcome) =
        verify_and_classify_token(profile, public_identity, &id_token, &keys, clock)?;

    if &AccountId::new(&claims.iss, &claims.sub) != current {
        return Err("the renewed sign-in names a different account".to_string());
    }

    sign_in_state.set_signed_in(outcome.clone(), id_token, claims.iat);

    Ok(outcome)
}

/// Re-verifies a kept ID token against current device keys and bounds reuse to 21 days.
pub async fn resume_sign_in(
    profile: &ProviderProfile,
    public_identity: &PublicIdentity,
    id_token: String,
    peer_trust: &PeerTrust,
    sign_in_state: &SignInState,
    clock: &(dyn Clock + Sync),
) -> Result<SignInOutcome, String> {
    let jwks_document = peer_trust.warm(&profile.jwks_uri).await?;
    let keys = parse_jwks(&jwks_document).map_err(|e| e.to_string())?;

    let (claims, outcome) =
        verify_and_classify_token(profile, public_identity, &id_token, &keys, clock)?;

    if let Ok(age) = clock.now().elapsed_since(claims.iat)
        && age > SIGN_IN_REUSE_LIMIT_SECS
    {
        let days = age / (24 * 60 * 60);
        let limit = SIGN_IN_REUSE_LIMIT_SECS / (24 * 60 * 60);
        return Err(format!(
            "kept sign-in is {days} days old, past the {limit} day reuse limit"
        ));
    }

    sign_in_state.set_signed_in(outcome.clone(), id_token, claims.iat);

    Ok(outcome)
}

/// Attempts to resume from a kept ID token on disk, falling back to interactive sign-in.
#[cfg(not(target_os = "android"))]
pub async fn sign_in_keeping(
    label: &str,
    profile: &ProviderProfile,
    public_identity: &PublicIdentity,
    peer_trust: &PeerTrust,
    sign_in_state: &SignInState,
    attestation_path: &Path,
) -> Result<SignInOutcome, String> {
    match load_kept_token(attestation_path) {
        Ok(Some(token)) => {
            match resume_sign_in(
                profile,
                public_identity,
                token,
                peer_trust,
                sign_in_state,
                &SystemClock,
            )
            .await
            {
                Ok(outcome) => {
                    eprintln!("{label}: signed in with the kept sign-in");
                    return Ok(outcome);
                }
                Err(e) => {
                    eprintln!("{label}: kept sign-in not used: {e}");
                }
            }
        }
        Ok(None) => {}
        Err(e) => {
            eprintln!("{label}: kept sign-in unreadable: {e}");
        }
    }

    eprintln!("{label}: opening browser for sign-in...");
    let nonce = attestation_nonce(profile.nonce_binding, public_identity);
    let id_token = obtain_id_token_desktop(profile, &nonce, Some(stdin_paste_source())).await?;
    let outcome = finish_sign_in(
        profile,
        public_identity,
        id_token.clone(),
        peer_trust,
        sign_in_state,
        &SystemClock,
    )
    .await?;

    if let Err(e) = keep_token(attestation_path, &id_token) {
        eprintln!("{label}: could not keep the sign-in: {e}");
    }

    Ok(outcome)
}

// Builds the closure `perform_handshake` calls once the peer's Hello
// arrives: reads `own_account` fresh at call time and delegates to
// `PeerTrust::classify`. A free function rather than four inlined copies,
// since every call site builds the identical closure over its own
// `trust`/`sign_in` pair.
pub fn peer_verifier(
    trust: Arc<PeerTrust>,
    sign_in: Arc<SignInState>,
    links: Arc<std::sync::Mutex<LinkRegistry>>,
    clock: Arc<dyn Clock + Send + Sync>,
) -> impl FnOnce(AttestationRequest) -> BoxFuture<'static, Result<TrustTier, String>> {
    move |req: AttestationRequest| {
        Box::pin(async move {
            let own_account = sign_in.own_account();
            // Read out and drop the guard before classifying: the registry
            // must never stay locked across `PeerTrust::classify`'s await,
            // and a `std::sync::Mutex` guard held across one is now a
            // compile error rather than a rule to remember.
            let linked_accounts = links
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .linked_accounts();
            trust
                .classify(
                    req.token(),
                    req.identity_pub(),
                    req.agreement_pub(),
                    own_account.as_ref(),
                    &linked_accounts,
                    &*clock,
                )
                .await
        })
    }
}

/// Builds the verifier closure for the transfer listener, recording whether authenticated peers may access the folder.
pub fn listener_peer_verifier(
    trust: Arc<PeerTrust>,
    sign_in: Arc<SignInState>,
    links: Arc<std::sync::Mutex<LinkRegistry>>,
    clock: Arc<dyn Clock + Send + Sync>,
    access: Arc<BrowseAccess>,
) -> impl FnOnce(AttestationRequest) -> BoxFuture<'static, Result<TrustTier, String>> {
    move |req: AttestationRequest| {
        Box::pin(async move {
            let as_of = access.epoch();
            let own_account = sign_in.own_account();
            // Read out and drop the guard before classifying: the registry must never stay locked across an await.
            let (linked_accounts, full_access_accounts) = {
                let registry = links
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                (registry.linked_accounts(), registry.full_access_accounts())
            };
            let tier = trust
                .classify(
                    req.token(),
                    req.identity_pub(),
                    req.agreement_pub(),
                    own_account.as_ref(),
                    &linked_accounts,
                    &*clock,
                )
                .await?;

            let device = DeviceId::from_identity_digest(
                blake3::hash(req.identity_pub().as_bytes()).as_bytes(),
            );
            match tier {
                TrustTier::SameAccount => {
                    access.record(as_of, device, true);
                }
                TrustTier::Linked => {
                    let full_access_result = trust
                        .classify(
                            req.token(),
                            req.identity_pub(),
                            req.agreement_pub(),
                            own_account.as_ref(),
                            &full_access_accounts,
                            &*clock,
                        )
                        .await;
                    let granted = matches!(full_access_result, Ok(TrustTier::Linked));
                    access.record(as_of, device, granted);
                }
                _ => {
                    access.record(as_of, device, false);
                }
            }
            Ok(tier)
        })
    }
}

#[cfg(all(test, not(target_os = "android")))]
mod tests {
    use super::*;

    #[test]
    fn a_callback_nobody_completes_is_refused_rather_than_waited_on() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("binding loopback listener");
        let port = listener.local_addr().expect("local address").port();
        let result = serve_one_callback_with_timeout(
            listener,
            port,
            "expected-state".to_string(),
            Duration::ZERO,
        );
        assert_eq!(
            result,
            Err("sign-in was not completed in time; try again".to_string())
        );
    }

    #[test]
    fn a_completed_callback_returns_its_code_rather_than_a_timeout() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("binding loopback listener");
        let port = listener.local_addr().expect("local address").port();
        let client = std::thread::spawn(move || {
            use std::io::Write;
            let mut stream =
                TcpStream::connect(("127.0.0.1", port)).expect("connect to callback listener");
            stream
                .write_all(
                    b"GET /?code=the-code&state=expected-state HTTP/1.1\r\nHost: localhost\r\n\r\n",
                )
                .expect("write request line");
        });
        let result = serve_one_callback_with_timeout(
            listener,
            port,
            "expected-state".to_string(),
            Duration::from_secs(30),
        );
        assert_eq!(result, Ok("the-code".to_string()));
        client.join().expect("client thread must not panic");
    }
}
