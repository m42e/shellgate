mod agent;
mod config;
mod crypto;
mod forward;
mod host_runtime;
mod hub;
mod opener;
mod protocol;
mod service;
mod store;
mod terminal;

use std::{
    collections::HashMap, convert::Infallible, fmt, io, net::SocketAddr, sync::Arc, time::Duration,
};

use axum::{
    Json, Router,
    body::Body,
    extract::{ConnectInfo, FromRequestParts, State},
    http::{HeaderMap, HeaderValue, StatusCode, header, request::Parts},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::{
    net::TcpListener,
    sync::{Mutex, mpsc},
    time::Instant,
};
use uuid::Uuid;
use webauthn_rs::{WebauthnBuilder, prelude::*};

use crate::{
    config::{CliCommand, Config},
    host_runtime::{HostRuntime, HostRuntimeConfig, MAX_RUNTIME_UPLOAD_BYTES, PinnedPasskeys},
    hub::{ConnectedHost, HubRegistry},
    protocol::WireFrame,
    store::{PersistentState, StoredPasskey, store, unix_now},
};

const SESSION_COOKIE: &str = "shellgate_session";
/// With this prefix, browsers only accept the cookie from this exact host over
/// HTTPS, so other subdomains cannot set it.
const SECURE_SESSION_COOKIE: &str = "__Host-shellgate_session";
const SESSION_TTL: Duration = Duration::from_secs(12 * 60 * 60);
const FRESH_AUTH_WINDOW: Duration = Duration::from_secs(5 * 60);
const CHALLENGE_TTL: Duration = Duration::from_secs(5 * 60);
const BOOTSTRAP_TTL: Duration = Duration::from_secs(15 * 60);
const MAX_PASSKEYS: usize = 8;
const MAX_PENDING_CHALLENGES: usize = 32;
const MAX_PASSKEY_NAME_CHARS: usize = 64;

pub(crate) type SharedState = Arc<AppState>;

pub(crate) struct AppState {
    pub(crate) config: Config,
    pub(crate) webauthn: Webauthn,
    pub(crate) persistent: Mutex<PersistentState>,
    bootstrap: Mutex<Option<Bootstrap>>,
    pending_registration: Mutex<HashMap<String, PendingRegistration>>,
    pending_authentication: Mutex<HashMap<String, PendingAuthentication>>,
    sessions: Mutex<HashMap<[u8; 32], Session>>,
    forward_ports: Mutex<forward::ForwardPorts>,
    pub(crate) hub: Arc<HubRegistry>,
}

struct Bootstrap {
    token_hash: [u8; 32],
    expires_at: Instant,
}

/// Identifies a session. This is the hash of its first token and stays the same
/// when signing in again replaces the token, so that open terminals carry on.
type SessionId = [u8; 32];

struct Session {
    id: SessionId,
    /// The passkey last used to sign in; removing it ends the session.
    credential_id: CredentialID,
    authenticated_at: Instant,
    last_seen_at: Instant,
    expires_at: Instant,
}

#[derive(Clone, PartialEq)]
enum RegistrationOwner {
    Bootstrap,
    Session(SessionId),
}

struct PendingRegistration {
    state: PasskeyRegistration,
    owner: RegistrationOwner,
    expires_at: Instant,
}

struct PendingAuthentication {
    state: PasskeyAuthentication,
    expires_at: Instant,
}

/// The address of the connecting client, for log messages. This is the proxy
/// when one is in front, because forwarded headers are not trusted.
pub(crate) struct Peer(Option<SocketAddr>);

impl<S: Sync> FromRequestParts<S> for Peer {
    type Rejection = Infallible;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Self::Rejection> {
        let info = parts.extensions.get::<ConnectInfo<SocketAddr>>();
        Ok(Self(info.map(|info| info.0)))
    }
}

impl fmt::Display for Peer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            Some(address) => address.fmt(f),
            None => f.write_str("unknown"),
        }
    }
}

impl AppState {
    fn new(
        config: Config,
        persistent: PersistentState,
    ) -> Result<(SharedState, Option<String>), String> {
        let origin = config.origin.clone();
        let webauthn = WebauthnBuilder::new(&config.rp_id, &origin)
            .map_err(|e| format!("configure WebAuthn: {e}"))?
            .rp_name("Shellgate")
            .build()
            .map_err(|e| format!("build WebAuthn configuration: {e}"))?;

        let setup_code = if persistent.passkeys.is_empty() {
            Some(new_opaque_token())
        } else {
            None
        };
        let bootstrap = setup_code.as_ref().map(|token| Bootstrap {
            token_hash: token_hash(token),
            expires_at: Instant::now() + BOOTSTRAP_TTL,
        });

        Ok((
            Arc::new(Self {
                config,
                webauthn,
                forward_ports: Mutex::new(forward::ForwardPorts::new(&persistent.forward_ports)),
                persistent: Mutex::new(persistent),
                bootstrap: Mutex::new(bootstrap),
                pending_registration: Mutex::new(HashMap::new()),
                pending_authentication: Mutex::new(HashMap::new()),
                sessions: Mutex::new(HashMap::new()),
                hub: Arc::new(HubRegistry::new()),
            }),
            setup_code,
        ))
    }

    async fn start_local_host(self: &Arc<Self>) -> Result<(), String> {
        if !self.config.enable_local {
            return Ok(());
        }
        let (local_id, local_key, user_id, passkeys) = {
            let p = self.persistent.lock().await;
            let local_id = p
                .local_host_id
                .ok_or_else(|| "missing local_host_id in persistent state".to_owned())?;
            let local_key = p.local_identity()?;
            (local_id, Arc::new(local_key), p.user_id, p.passkey_keys())
        };

        let runtime = HostRuntime::new(HostRuntimeConfig {
            host_id: local_id,
            identity_key: local_key.clone(),
            webauthn: Some(self.webauthn.clone()),
            require_passkey: false,
            max_sessions: 16,
            max_upload_total_bytes: MAX_RUNTIME_UPLOAD_BYTES,
            pinned_passkeys: PinnedPasskeys { user_id, passkeys },
            persist_passkeys: None,
        })?;
        let mut from_local_rx = runtime
            .take_outbound_rx()
            .await
            .ok_or_else(|| "local runtime outbound channel missing".to_owned())?;

        let (to_local_tx, mut to_local_rx) = mpsc::channel::<WireFrame>(256);
        let conn = ConnectedHost::new(
            local_id,
            self.config.host_name.clone(),
            local_key.public_key_b64(),
            local_key.fingerprint(),
            false,
            false,
            std::env::consts::OS.to_owned(),
            std::env::consts::ARCH.to_owned(),
            to_local_tx,
        );

        let conn_clone = conn.clone();
        let runtime_clone = runtime.clone();
        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    inbound = to_local_rx.recv() => {
                        let Some(frame) = inbound else { break; };
                        runtime_clone.handle_frame(frame).await;
                    }
                    outbound = from_local_rx.recv() => {
                        let Some(frame) = outbound else { break; };
                        conn_clone.handle_from_agent(frame).await;
                    }
                }
            }
            runtime_clone.close_all_sessions().await;
        });
        conn.set_task(task).await;
        self.hub.register_local_host(conn).await;
        Ok(())
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    if let Some(code) = opener::dispatch() {
        std::process::exit(code);
    }

    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("shellgate=info")),
        )
        .init();

    let Some(command) = CliCommand::parse(std::env::args().skip(1))? else {
        return Ok(());
    };

    match command {
        CliCommand::Hub(config) => run_hub(config).await?,
        CliCommand::Install(config) => service::install_service(&config)?,
        CliCommand::AgentJoin(join_cfg) => {
            agent::run_join(join_cfg).await.map_err(io::Error::other)?;
        }
        CliCommand::AgentRun(run_cfg) => {
            agent::run_agent(run_cfg).await.map_err(io::Error::other)?;
        }
        CliCommand::HostsList { state_file } => {
            let persistent = PersistentState::load_or_create(&state_file)?;
            if persistent.hosts.is_empty() {
                println!("No remote hosts enrolled.");
            } else {
                for host in persistent.hosts {
                    println!(
                        "{}\t{}\tfingerprint={}\trequire_passkey={}\trequire_fresh_auth={}",
                        host.id,
                        host.name,
                        host.agent_fingerprint,
                        host.require_passkey,
                        host.require_fresh_auth
                    );
                }
            }
        }
        CliCommand::HostsRevoke { state_file, target } => {
            let mut persistent = PersistentState::load_or_create(&state_file)?;
            let target_uuid = Uuid::parse_str(&target).ok();
            let Some(pos) = persistent
                .hosts
                .iter()
                .position(|h| target_uuid == Some(h.id) || h.name == target)
            else {
                return Err(io::Error::other(format!("no enrolled host matching `{target}`")).into());
            };
            let removed = persistent.hosts.remove(pos);
            store(&state_file, &persistent).map_err(io::Error::other)?;
            println!("Revoked host `{}` ({})", removed.name, removed.id);
        }
    }
    Ok(())
}

async fn run_hub(config: Config) -> Result<(), Box<dyn std::error::Error>> {
    let persistent = PersistentState::load_or_create(&config.state_file)?;
    let (state, setup_code) = AppState::new(config, persistent)?;
    state.start_local_host().await?;

    if let Some(code) = setup_code {
        eprintln!("\nFirst-run passkey setup code (valid for 15 minutes):\n\n  {code}\n");
    }
    let display_origin = state.config.origin.clone();
    let listen = state.config.listen;
    let app = build_router(state.clone());

    if let (Some(cert), Some(key)) = (&state.config.tls_cert, &state.config.tls_key) {
        let tls = axum_server::tls_rustls::RustlsConfig::from_pem_file(cert, key).await?;
        tracing::info!(address = %listen, origin = %display_origin, "Shellgate hub listening with HTTPS");
        axum_server::bind_rustls(listen, tls)
            .serve(app.into_make_service_with_connect_info::<SocketAddr>())
            .await?;
    } else {
        let listener = TcpListener::bind(listen).await?;
        tracing::info!(address = %listen, origin = %display_origin, "Shellgate hub listening on loopback");
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await?;
    }
    Ok(())
}

fn build_router(state: SharedState) -> Router {
    Router::new()
        .route("/", get(index))
        .route("/favicon.svg", get(favicon_svg))
        .route("/app.js", get(app_js))
        .route("/webauthn.js", get(webauthn_js))
        .route("/e2ee.js", get(e2ee_js))
        .route("/style.css", get(style_css))
        .route(
            "/fonts/HackNerdFontMono-Regular.ttf",
            get(hack_nerd_font_regular),
        )
        .route("/fonts/HackNerdFontMono-Bold.ttf", get(hack_nerd_font_bold))
        .route("/fonts/LICENSE.md", get(hack_nerd_font_license))
        .route("/fonts/README.md", get(hack_nerd_font_readme))
        .route("/vendor/xterm.js", get(xterm_js))
        .route("/vendor/xterm.css", get(xterm_css))
        .route("/vendor/addon-fit.js", get(addon_fit_js))
        .route("/vendor/LICENSE-xterm.txt", get(xterm_license))
        .route("/vendor/LICENSE-addon-fit.txt", get(addon_fit_license))
        .route("/api/status", get(status))
        .route("/api/session", get(session_status))
        .route("/api/setup/register/start", post(setup_register_start))
        .route("/api/setup/register/finish", post(setup_register_finish))
        .route("/api/auth/start", post(auth_start))
        .route("/api/auth/finish", post(auth_finish))
        .route("/api/passkeys", get(list_passkeys))
        .route("/api/passkeys/remove", post(remove_passkey))
        .route("/api/passkeys/register/start", post(extra_register_start))
        .route("/api/passkeys/register/finish", post(extra_register_finish))
        .route("/api/logout", post(logout))
        .route("/api/logout/all", post(logout_all))
        .merge(hub::routes())
        .merge(forward::management_routes())
        .layer(axum::extract::DefaultBodyLimit::max(512 * 1024))
        .layer(middleware::from_fn(security_headers))
        // Forwarded apps supply their own content security policy.
        .merge(forward::proxy_routes())
        .with_state(state)
}

fn asset(bytes: &'static [u8], content_type: &'static str) -> Response {
    asset_with_cache(bytes, content_type, "no-store")
}

fn cached_asset(bytes: &'static [u8], content_type: &'static str) -> Response {
    asset_with_cache(bytes, content_type, "public, max-age=86400")
}

fn asset_with_cache(
    bytes: &'static [u8],
    content_type: &'static str,
    cache_control: &'static str,
) -> Response {
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, content_type)
        .header(header::CACHE_CONTROL, cache_control)
        .body(Body::from(bytes))
        .expect("static response headers are valid")
}

async fn index() -> Response {
    asset(
        include_bytes!(concat!(env!("OUT_DIR"), "/static/index.html")),
        "text/html; charset=utf-8",
    )
}
async fn favicon_svg() -> Response {
    cached_asset(
        include_bytes!(concat!(env!("OUT_DIR"), "/static/favicon.svg")),
        "image/svg+xml",
    )
}
async fn app_js() -> Response {
    asset(
        include_bytes!(concat!(env!("OUT_DIR"), "/static/app.js")),
        "text/javascript; charset=utf-8",
    )
}
async fn webauthn_js() -> Response {
    asset(
        include_bytes!(concat!(env!("OUT_DIR"), "/static/webauthn.js")),
        "text/javascript; charset=utf-8",
    )
}
async fn e2ee_js() -> Response {
    asset(
        include_bytes!(concat!(env!("OUT_DIR"), "/static/e2ee.js")),
        "text/javascript; charset=utf-8",
    )
}
async fn style_css() -> Response {
    asset(
        include_bytes!(concat!(env!("OUT_DIR"), "/static/style.css")),
        "text/css; charset=utf-8",
    )
}
async fn hack_nerd_font_regular() -> Response {
    cached_asset(
        include_bytes!(concat!(
            env!("OUT_DIR"),
            "/static/fonts/HackNerdFontMono-Regular.ttf"
        )),
        "font/ttf",
    )
}
async fn hack_nerd_font_bold() -> Response {
    cached_asset(
        include_bytes!(concat!(
            env!("OUT_DIR"),
            "/static/fonts/HackNerdFontMono-Bold.ttf"
        )),
        "font/ttf",
    )
}
async fn hack_nerd_font_license() -> Response {
    asset(
        include_bytes!(concat!(env!("OUT_DIR"), "/static/fonts/LICENSE.md")),
        "text/markdown; charset=utf-8",
    )
}
async fn hack_nerd_font_readme() -> Response {
    asset(
        include_bytes!(concat!(env!("OUT_DIR"), "/static/fonts/README.md")),
        "text/markdown; charset=utf-8",
    )
}
async fn xterm_js() -> Response {
    asset(
        include_bytes!(concat!(env!("OUT_DIR"), "/static/vendor/xterm.js")),
        "text/javascript; charset=utf-8",
    )
}
async fn xterm_css() -> Response {
    asset(
        include_bytes!(concat!(env!("OUT_DIR"), "/static/vendor/xterm.css")),
        "text/css; charset=utf-8",
    )
}
async fn addon_fit_js() -> Response {
    asset(
        include_bytes!(concat!(env!("OUT_DIR"), "/static/vendor/addon-fit.js")),
        "text/javascript; charset=utf-8",
    )
}
async fn xterm_license() -> Response {
    asset(
        include_bytes!(concat!(env!("OUT_DIR"), "/static/vendor/LICENSE-xterm.txt")),
        "text/plain; charset=utf-8",
    )
}
async fn addon_fit_license() -> Response {
    asset(
        include_bytes!(concat!(
            env!("OUT_DIR"),
            "/static/vendor/LICENSE-addon-fit.txt"
        )),
        "text/plain; charset=utf-8",
    )
}

async fn security_headers(request: axum::extract::Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
        ),
    );
    headers.insert(
        axum::http::HeaderName::from_static("permissions-policy"),
        HeaderValue::from_static(
            "publickey-credentials-get=(self), publickey-credentials-create=(self)",
        ),
    );
    response
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct StatusResponse {
    initialized: bool,
    setup_code_expires_in_seconds: Option<u64>,
}

async fn status(State(state): State<SharedState>) -> Json<StatusResponse> {
    let initialized = !state.persistent.lock().await.passkeys.is_empty();
    let bootstrap = state.bootstrap.lock().await;
    let remaining = bootstrap.as_ref().map(|b| {
        b.expires_at
            .saturating_duration_since(Instant::now())
            .as_secs()
    });
    Json(StatusResponse {
        initialized,
        setup_code_expires_in_seconds: if initialized { None } else { remaining },
    })
}

async fn session_status(State(state): State<SharedState>, headers: HeaderMap) -> StatusCode {
    if authenticated_session(&state, &headers, false)
        .await
        .is_some()
    {
        StatusCode::NO_CONTENT
    } else {
        StatusCode::UNAUTHORIZED
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SetupStartRequest {
    bootstrap_token: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ChallengeResponse<T> {
    challenge_id: String,
    options: T,
}

async fn setup_register_start(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Json(request): Json<SetupStartRequest>,
) -> Response {
    if !origin_is_valid(&state, &headers) {
        return api_error(StatusCode::FORBIDDEN, "origin_rejected");
    }
    if !bootstrap_is_valid(&state, &request.bootstrap_token).await {
        return api_error(StatusCode::UNAUTHORIZED, "setup_code_invalid_or_expired");
    }
    match begin_registration(&state, RegistrationOwner::Bootstrap).await {
        Ok(challenge) => Json(challenge).into_response(),
        Err(status) => api_error(status, "registration_unavailable"),
    }
}

async fn extra_register_start(State(state): State<SharedState>, headers: HeaderMap) -> Response {
    if !origin_is_valid(&state, &headers) {
        return api_error(StatusCode::FORBIDDEN, "origin_rejected");
    }
    let Some(session) = authenticated_session(&state, &headers, true).await else {
        return api_error(StatusCode::UNAUTHORIZED, "recent_passkey_sign_in_required");
    };
    match begin_registration(&state, RegistrationOwner::Session(session)).await {
        Ok(challenge) => Json(challenge).into_response(),
        Err(status) => api_error(status, "registration_unavailable"),
    }
}

async fn begin_registration(
    state: &SharedState,
    owner: RegistrationOwner,
) -> Result<ChallengeResponse<CreationChallengeResponse>, StatusCode> {
    let persistent = state.persistent.lock().await;
    match owner {
        RegistrationOwner::Bootstrap if !persistent.passkeys.is_empty() => {
            return Err(StatusCode::CONFLICT);
        }
        RegistrationOwner::Session(_) if persistent.passkeys.is_empty() => {
            return Err(StatusCode::UNAUTHORIZED);
        }
        _ => {}
    }
    if persistent.passkeys.len() >= MAX_PASSKEYS {
        return Err(StatusCode::CONFLICT);
    }
    let user_id = persistent.user_id;
    let exclude: Vec<_> = persistent
        .passkeys
        .iter()
        .map(|stored| stored.key.cred_id().clone())
        .collect();
    drop(persistent);

    let (options, registration_state) = state
        .webauthn
        .start_passkey_registration(
            user_id,
            "operator",
            "Shellgate operator",
            if exclude.is_empty() {
                None
            } else {
                Some(exclude)
            },
        )
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    let mut pending = state.pending_registration.lock().await;
    let now = Instant::now();
    pending.retain(|_, value| value.expires_at > now);
    if pending.len() >= MAX_PENDING_CHALLENGES {
        return Err(StatusCode::TOO_MANY_REQUESTS);
    }
    let challenge_id = new_opaque_token();
    pending.insert(
        challenge_id.clone(),
        PendingRegistration {
            state: registration_state,
            owner,
            expires_at: now + CHALLENGE_TTL,
        },
    );
    Ok(ChallengeResponse {
        challenge_id,
        options,
    })
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RegistrationFinishRequest {
    challenge_id: String,
    credential: RegisterPublicKeyCredential,
    bootstrap_token: Option<String>,
    name: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AuthenticationFinishRequest {
    challenge_id: String,
    credential: PublicKeyCredential,
}

/// Writes the state file without blocking the async threads.
///
/// Callers keep `persistent` locked meanwhile, so that writes stay in order, and
/// run under `to_completion`.
pub(crate) async fn persist(state: &AppState, persistent: &PersistentState) -> Result<(), String> {
    let path = state.config.state_file.clone();
    let snapshot = persistent.clone();
    tokio::task::spawn_blocking(move || store::store(&path, &snapshot))
        .await
        .map_err(|error| format!("state writer failed: {error}"))?
}

/// Finishes a request even if the client disconnects, which would otherwise
/// cancel it at the next await. Without this, a passkey could be removed while
/// its sessions stay valid.
pub(crate) async fn to_completion(request: impl Future<Output = Response> + Send + 'static) -> Response {
    tokio::spawn(request).await.unwrap_or_else(|error| {
        tracing::error!(%error, "request handler failed");
        api_error(StatusCode::INTERNAL_SERVER_ERROR, "internal_error")
    })
}

async fn setup_register_finish(
    State(state): State<SharedState>,
    peer: Peer,
    headers: HeaderMap,
    Json(request): Json<RegistrationFinishRequest>,
) -> Response {
    to_completion(finish_registration(state, peer, headers, request, true)).await
}

async fn extra_register_finish(
    State(state): State<SharedState>,
    peer: Peer,
    headers: HeaderMap,
    Json(request): Json<RegistrationFinishRequest>,
) -> Response {
    to_completion(finish_registration(state, peer, headers, request, false)).await
}

async fn finish_registration(
    state: SharedState,
    peer: Peer,
    headers: HeaderMap,
    request: RegistrationFinishRequest,
    is_setup: bool,
) -> Response {
    if !origin_is_valid(&state, &headers) {
        return api_error(StatusCode::FORBIDDEN, "origin_rejected");
    }
    let pending = state
        .pending_registration
        .lock()
        .await
        .remove(&request.challenge_id);
    let Some(pending) = pending else {
        return api_error(StatusCode::BAD_REQUEST, "challenge_missing_or_used");
    };
    if pending.expires_at <= Instant::now() {
        return api_error(StatusCode::BAD_REQUEST, "challenge_expired");
    }
    let current_session = authenticated_session(&state, &headers, false).await;
    match (&pending.owner, is_setup) {
        (RegistrationOwner::Bootstrap, true) => {
            let Some(token) = request.bootstrap_token.as_deref() else {
                return api_error(StatusCode::UNAUTHORIZED, "setup_code_required");
            };
            if !bootstrap_is_valid(&state, token).await {
                return api_error(StatusCode::UNAUTHORIZED, "setup_code_invalid_or_expired");
            }
        }
        (RegistrationOwner::Session(owner), false) if Some(*owner) == current_session => {}
        _ => return api_error(StatusCode::FORBIDDEN, "registration_owner_mismatch"),
    }

    let passkey = match state
        .webauthn
        .finish_passkey_registration(&request.credential, &pending.state)
    {
        Ok(passkey) => passkey,
        Err(error) => {
            tracing::warn!(%peer, %error, "passkey registration failed");
            return api_error(StatusCode::BAD_REQUEST, "passkey_registration_failed");
        }
    };
    let credential_id = passkey.cred_id().clone();
    let name = request.name.as_deref().and_then(passkey_name);

    {
        let mut persistent = state.persistent.lock().await;
        let bootstrap_owner = matches!(pending.owner, RegistrationOwner::Bootstrap);
        if (bootstrap_owner && !persistent.passkeys.is_empty())
            || (!bootstrap_owner && persistent.passkeys.is_empty())
            || persistent.passkeys.len() >= MAX_PASSKEYS
        {
            return api_error(StatusCode::CONFLICT, "passkey_state_changed");
        }
        if persistent
            .passkeys
            .iter()
            .any(|existing| existing.key.cred_id() == &credential_id)
        {
            return api_error(StatusCode::CONFLICT, "passkey_already_registered");
        }
        persistent.passkeys.push(StoredPasskey {
            key: passkey,
            name: name.clone(),
            created_at: Some(unix_now()),
            last_used_at: None,
        });
        if let Err(error) = persist(&state, &persistent).await {
            persistent.passkeys.pop();
            tracing::error!(%error, "failed to persist passkey");
            return api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "passkey_persistence_failed",
            );
        }
    }

    tracing::info!(%peer, name = name.as_deref().unwrap_or("unnamed"), "passkey added");

    if matches!(pending.owner, RegistrationOwner::Bootstrap) {
        *state.bootstrap.lock().await = None;
        let token = issue_session(&state, &headers, credential_id).await;
        with_session_cookie(&state, json!({ "ok": true }), &token, SESSION_TTL)
    } else {
        Json(json!({ "ok": true })).into_response()
    }
}

/// Cleans up a user-supplied passkey name; `None` if nothing usable is left.
fn passkey_name(raw: &str) -> Option<String> {
    let name: String = raw
        .trim()
        .chars()
        .filter(|character| !character.is_control())
        .take(MAX_PASSKEY_NAME_CHARS)
        .collect();
    (!name.is_empty()).then_some(name)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PasskeySummary {
    id: CredentialID,
    name: Option<String>,
    created_at: Option<u64>,
    last_used_at: Option<u64>,
    /// Whether this passkey was used to sign in to the current session.
    current: bool,
}

async fn list_passkeys(State(state): State<SharedState>, headers: HeaderMap) -> Response {
    let Some(session) = authenticated_session(&state, &headers, false).await else {
        return api_error(StatusCode::UNAUTHORIZED, "sign_in_required");
    };
    let persistent = state.persistent.lock().await;
    let current = session_credential(&state, &session).await;
    let passkeys: Vec<_> = persistent
        .passkeys
        .iter()
        .map(|stored| PasskeySummary {
            id: stored.key.cred_id().clone(),
            name: stored.name.clone(),
            created_at: stored.created_at,
            last_used_at: stored.last_used_at,
            current: current.as_ref() == Some(stored.key.cred_id()),
        })
        .collect();
    Json(json!({ "passkeys": passkeys })).into_response()
}

#[derive(Deserialize)]
struct RemovePasskeyRequest {
    id: CredentialID,
}

/// Removes a passkey and ends every session that was signed in with it.
async fn remove_passkey(
    State(state): State<SharedState>,
    peer: Peer,
    headers: HeaderMap,
    Json(request): Json<RemovePasskeyRequest>,
) -> Response {
    to_completion(remove_passkey_now(state, peer, headers, request)).await
}

async fn remove_passkey_now(
    state: SharedState,
    peer: Peer,
    headers: HeaderMap,
    request: RemovePasskeyRequest,
) -> Response {
    if !origin_is_valid(&state, &headers) {
        return api_error(StatusCode::FORBIDDEN, "origin_rejected");
    }
    let Some(session) = authenticated_session(&state, &headers, true).await else {
        return api_error(StatusCode::UNAUTHORIZED, "recent_passkey_sign_in_required");
    };

    let mut persistent = state.persistent.lock().await;
    let Some(index) = persistent
        .passkeys
        .iter()
        .position(|stored| stored.key.cred_id() == &request.id)
    else {
        return api_error(StatusCode::NOT_FOUND, "passkey_not_registered");
    };
    if persistent.passkeys.len() == 1 {
        return api_error(StatusCode::CONFLICT, "last_passkey");
    }
    let removed = persistent.passkeys.remove(index);
    if let Err(error) = persist(&state, &persistent).await {
        persistent.passkeys.insert(index, removed);
        tracing::error!(%error, "failed to persist passkey removal");
        return api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "passkey_persistence_failed",
        );
    }

    // `persistent` is still locked, so no sign-in with the removed passkey can
    // slip in between.
    let mut sessions = state.sessions.lock().await;
    let ended: Vec<SessionId> = sessions
        .extract_if(|_, session| session.credential_id == request.id)
        .map(|(_, session)| session.id)
        .collect();
    drop(sessions);
    drop(persistent);
    for id in &ended {
        state.hub.close_browser_sessions_for_cookie(id).await;
    }
    let signed_out = ended.contains(&session);
    tracing::info!(%peer, name = removed.name.as_deref().unwrap_or("unnamed"), "passkey removed");
    Json(json!({ "ok": true, "signedOut": signed_out })).into_response()
}

async fn auth_start(State(state): State<SharedState>, headers: HeaderMap) -> Response {
    if !origin_is_valid(&state, &headers) {
        return api_error(StatusCode::FORBIDDEN, "origin_rejected");
    }
    let persistent = state.persistent.lock().await;
    if persistent.passkeys.is_empty() {
        return api_error(StatusCode::CONFLICT, "passkey_setup_required");
    }
    let keys = persistent.passkey_keys();
    drop(persistent);
    let (options, auth_state) = match state.webauthn.start_passkey_authentication(&keys) {
        Ok(result) => result,
        Err(_) => {
            return api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "authentication_unavailable",
            );
        }
    };

    let mut pending = state.pending_authentication.lock().await;
    let now = Instant::now();
    pending.retain(|_, value| value.expires_at > now);
    if pending.len() >= MAX_PENDING_CHALLENGES {
        // Refusing lets anyone who can reach this endpoint block sign-in by
        // filling the list. Evicting avoids that, but a flood can then push out
        // a sign-in that is in progress.
        if !state.config.evict_oldest_challenge {
            return api_error(StatusCode::TOO_MANY_REQUESTS, "too_many_pending_challenges");
        }
        if let Some(oldest) = pending
            .iter()
            .min_by_key(|(_, value)| value.expires_at)
            .map(|(id, _)| id.clone())
        {
            pending.remove(&oldest);
        }
    }
    let challenge_id = new_opaque_token();
    pending.insert(
        challenge_id.clone(),
        PendingAuthentication {
            state: auth_state,
            expires_at: now + CHALLENGE_TTL,
        },
    );
    Json(ChallengeResponse {
        challenge_id,
        options,
    })
    .into_response()
}

async fn auth_finish(
    State(state): State<SharedState>,
    peer: Peer,
    headers: HeaderMap,
    Json(request): Json<AuthenticationFinishRequest>,
) -> Response {
    to_completion(finish_authentication(state, peer, headers, request)).await
}

async fn finish_authentication(
    state: SharedState,
    peer: Peer,
    headers: HeaderMap,
    request: AuthenticationFinishRequest,
) -> Response {
    if !origin_is_valid(&state, &headers) {
        return api_error(StatusCode::FORBIDDEN, "origin_rejected");
    }
    let pending = state
        .pending_authentication
        .lock()
        .await
        .remove(&request.challenge_id);
    let Some(pending) = pending else {
        return api_error(StatusCode::BAD_REQUEST, "challenge_missing_or_used");
    };
    if pending.expires_at <= Instant::now() {
        return api_error(StatusCode::BAD_REQUEST, "challenge_expired");
    }
    let mut persistent = state.persistent.lock().await;
    let result = match state
        .webauthn
        .finish_passkey_authentication(&request.credential, &pending.state)
    {
        Ok(result) => result,
        Err(error) => {
            tracing::warn!(%peer, %error, "sign-in failed");
            return api_error(StatusCode::UNAUTHORIZED, "passkey_authentication_failed");
        }
    };
    let Some(stored) = persistent
        .passkeys
        .iter_mut()
        .find(|stored| stored.key.cred_id() == result.cred_id())
    else {
        tracing::warn!(%peer, "sign-in failed: passkey was removed");
        return api_error(StatusCode::UNAUTHORIZED, "passkey_not_registered");
    };
    let credential_changed = stored.key.update_credential(&result) == Some(true);
    stored.last_used_at = Some(unix_now());
    let name = stored.name.clone();
    if let Err(error) = persist(&state, &persistent).await {
        tracing::error!(%error, "failed to persist updated passkey state");
        // Losing only the last-used time is no reason to refuse the sign-in.
        if credential_changed {
            return api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "passkey_persistence_failed",
            );
        }
    }
    // Issued while `persistent` is locked, so that removing this passkey cannot
    // miss the new session.
    let token = issue_session(&state, &headers, result.cred_id().clone()).await;
    drop(persistent);
    tracing::info!(%peer, name = name.as_deref().unwrap_or("unnamed"), "signed in");
    with_session_cookie(&state, json!({ "ok": true }), &token, SESSION_TTL)
}

async fn logout(State(state): State<SharedState>, peer: Peer, headers: HeaderMap) -> Response {
    if !origin_is_valid(&state, &headers) {
        return api_error(StatusCode::FORBIDDEN, "origin_rejected");
    }
    if let Some(token) = cookie_value(&state, &headers) {
        let ended = state.sessions.lock().await.remove(&token_hash(&token));
        if let Some(session) = ended {
            state.hub.close_browser_sessions_for_cookie(&session.id).await;
            tracing::info!(%peer, "signed out");
        }
    }
    with_session_cookie(&state, json!({ "ok": true }), "", Duration::ZERO)
}

async fn logout_all(State(state): State<SharedState>, peer: Peer, headers: HeaderMap) -> Response {
    if !origin_is_valid(&state, &headers) {
        return api_error(StatusCode::FORBIDDEN, "origin_rejected");
    }
    if authenticated_session(&state, &headers, false).await.is_none() {
        return api_error(StatusCode::UNAUTHORIZED, "session_expired");
    }
    state.sessions.lock().await.clear();
    state.hub.close_all_browser_sessions().await;
    tracing::info!(%peer, "signed out all sessions");
    with_session_cookie(&state, json!({ "ok": true }), "", Duration::ZERO)
}

fn session_cookie_name(config: &Config) -> &'static str {
    if config.origin.scheme() == "https" {
        SECURE_SESSION_COOKIE
    } else {
        SESSION_COOKIE
    }
}

/// A JSON response that also sets the session cookie; a zero `max_age` deletes it.
fn with_session_cookie(
    state: &AppState,
    body: serde_json::Value,
    token: &str,
    max_age: Duration,
) -> Response {
    let name = session_cookie_name(&state.config);
    let secure = if state.config.origin.scheme() == "https" {
        "; Secure"
    } else {
        ""
    };
    let cookie = format!(
        "{name}={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={}{secure}",
        max_age.as_secs(),
    );
    match HeaderValue::from_str(&cookie) {
        Ok(value) => ([(header::SET_COOKIE, value)], Json(body)).into_response(),
        Err(_) => api_error(StatusCode::INTERNAL_SERVER_ERROR, "session_cookie_failed"),
    }
}

pub(crate) fn api_error(status: StatusCode, code: &'static str) -> Response {
    (status, Json(json!({ "error": code }))).into_response()
}

pub(crate) fn origin_is_valid(state: &AppState, headers: &HeaderMap) -> bool {
    headers
        .get(header::ORIGIN)
        .and_then(|value| value.to_str().ok())
        == Some(state.config.origin_header.as_str())
}

async fn bootstrap_is_valid(state: &AppState, token: &str) -> bool {
    let bootstrap = state.bootstrap.lock().await;
    let Some(bootstrap) = bootstrap.as_ref() else {
        return false;
    };
    if bootstrap.expires_at <= Instant::now() {
        return false;
    }
    bool::from(token_hash(token).ct_eq(&bootstrap.token_hash))
}

pub(crate) fn token_hash(token: &str) -> [u8; 32] {
    Sha256::digest(token.as_bytes()).into()
}

pub(crate) fn new_opaque_token() -> String {
    format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple())
}

fn cookie_value(state: &AppState, headers: &HeaderMap) -> Option<String> {
    let name = session_cookie_name(&state.config);
    headers
        .get(header::COOKIE)?
        .to_str()
        .ok()?
        .split(';')
        .map(str::trim)
        .find_map(|cookie| cookie.strip_prefix(name)?.strip_prefix('='))
        .filter(|token| token.len() == 64 && token.bytes().all(|byte| byte.is_ascii_hexdigit()))
        .map(ToOwned::to_owned)
}

fn idle_ttl(state: &AppState) -> Duration {
    if state.config.session_idle_secs == 0 {
        SESSION_TTL
    } else {
        Duration::from_secs(state.config.session_idle_secs)
    }
}

/// Returns the ID of the session that the request's cookie belongs to.
pub(crate) async fn authenticated_session(
    state: &AppState,
    headers: &HeaderMap,
    require_fresh: bool,
) -> Option<SessionId> {
    let token = cookie_value(state, headers)?;
    let digest = token_hash(&token);
    let now = Instant::now();
    let max_idle = idle_ttl(state);
    let mut sessions = state.sessions.lock().await;
    sessions.retain(|_, session| {
        session.expires_at > now && now.duration_since(session.last_seen_at) <= max_idle
    });
    let session = sessions.get_mut(&digest)?;
    if require_fresh && now.duration_since(session.authenticated_at) > FRESH_AUTH_WINDOW {
        return None;
    }
    session.last_seen_at = now;
    Some(session.id)
}

pub(crate) async fn session_is_active(state: &AppState, id: &SessionId) -> bool {
    let now = Instant::now();
    let max_idle = idle_ttl(state);
    let mut sessions = state.sessions.lock().await;
    sessions.retain(|_, session| {
        session.expires_at > now && now.duration_since(session.last_seen_at) <= max_idle
    });
    sessions.values().any(|session| &session.id == id)
}

pub(crate) async fn touch_session(state: &AppState, id: &SessionId) {
    let now = Instant::now();
    let mut sessions = state.sessions.lock().await;
    if let Some(session) = sessions.values_mut().find(|session| &session.id == id) {
        session.last_seen_at = now;
    }
}

async fn session_credential(state: &AppState, id: &SessionId) -> Option<CredentialID> {
    let sessions = state.sessions.lock().await;
    sessions
        .values()
        .find(|session| &session.id == id)
        .map(|session| session.credential_id.clone())
}

/// Starts a session, or renews the request's current one under a new token.
async fn issue_session(
    state: &AppState,
    headers: &HeaderMap,
    credential_id: CredentialID,
) -> String {
    let token = new_opaque_token();
    let digest = token_hash(&token);
    let now = Instant::now();
    let max_idle = idle_ttl(state);
    let mut sessions = state.sessions.lock().await;
    sessions.retain(|_, session| {
        session.expires_at > now && now.duration_since(session.last_seen_at) <= max_idle
    });
    let renewed = cookie_value(state, headers).and_then(|old| sessions.remove(&token_hash(&old)));
    if sessions.len() >= 32
        && let Some(oldest) = sessions
            .iter()
            .min_by_key(|(_, session)| session.authenticated_at)
            .map(|(digest, _)| *digest)
    {
        sessions.remove(&oldest);
    }
    sessions.insert(
        digest,
        Session {
            id: renewed.map_or(digest, |session| session.id),
            credential_id,
            authenticated_at: now,
            last_seen_at: now,
            expires_at: now + SESSION_TTL,
        },
    );
    token
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        config::{AgentJoinConfig, TokenSource},
        crypto::{
            EphemeralP256, P256IdentityKey, decode_b64, e2ee_handshake_transcript,
            sha256_bytes, verify_p256_signature,
        },
        host_runtime::MAX_UPLOAD_BYTES,
        protocol::{
            BrowserE2eeHello, BrowserSessionChallenge, EncryptedWebAuthnAssertion, PTY_PLAIN_INPUT,
            PTY_PLAIN_OUTPUT, PTY_PLAIN_READY, PTY_PLAIN_WEBAUTHN_ASSERTION, UploadMetaPlain,
            UploadResultPlain,
        },
    };
    use axum::{body::Body, http::Request};
    use futures_util::{SinkExt, StreamExt};
    use http_body_util::BodyExt;
    use std::path::Path;
    use tempfile::tempdir;
    use tokio::time::timeout;
    use tokio_tungstenite::{
        connect_async,
        tungstenite::{Message as WsMessage, client::IntoClientRequest},
    };
    use tower::ServiceExt;
    use url::Url;
    use webauthn_authenticator_rs::{prelude::WebauthnAuthenticator, softpasskey::SoftPasskey};

    fn test_config(state_file: &Path) -> Config {
        Config::parse([
            "--origin".to_owned(),
            "http://localhost:4173".to_owned(),
            "--state".to_owned(),
            state_file.to_string_lossy().into_owned(),
        ])
        .unwrap()
        .unwrap()
    }

    async fn response_json(response: Response) -> serde_json::Value {
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        serde_json::from_slice(&bytes).unwrap()
    }

    fn post(path: &str, body: serde_json::Value) -> Request<Body> {
        Request::post(path)
            .header(header::ORIGIN, "http://localhost:4173")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .unwrap()
    }

    async fn setup_passkey_on_app(
        app: &Router,
        setup_code: &str,
        authenticator: &mut SoftPasskey,
        origin: &Url,
    ) -> String {
        let origin_hdr = origin.origin().ascii_serialization();
        let start_response = app
            .clone()
            .oneshot(
                Request::post("/api/setup/register/start")
                    .header(header::ORIGIN, &origin_hdr)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(json!({ "bootstrapToken": setup_code }).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(start_response.status(), StatusCode::OK);
        let start = response_json(start_response).await;
        let challenge_id = start["challengeId"].as_str().unwrap().to_owned();
        let reg_opts: CreationChallengeResponse =
            serde_json::from_value(start["options"].clone()).unwrap();
        let cred = authenticator
            .do_registration(origin.clone(), reg_opts)
            .unwrap();
        let finish = app
            .clone()
            .oneshot(
                Request::post("/api/setup/register/finish")
                    .header(header::ORIGIN, &origin_hdr)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "challengeId": challenge_id,
                            "bootstrapToken": setup_code,
                            "credential": cred,
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(finish.status(), StatusCode::OK);
        finish
            .headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned()
    }

    #[tokio::test]
    async fn passkey_setup_add_key_login_logout_and_replay_rejection() {
        let dir = tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        let config = test_config(&state_path);
        let persistent = PersistentState::load_or_create(&state_path).unwrap();
        let (state, setup_code) = AppState::new(config, persistent).unwrap();
        let setup_code = setup_code.unwrap();
        let app = build_router(state.clone());
        let origin = Url::parse("http://localhost:4173").unwrap();
        let mut authenticator = SoftPasskey::new(true);

        let cookie = setup_passkey_on_app(&app, &setup_code, &mut authenticator, &origin).await;

        let status = app
            .clone()
            .oneshot(Request::get("/api/status").body(Body::empty()).unwrap())
            .await
            .unwrap();
        let status = response_json(status).await;
        assert_eq!(status["initialized"], true);

        let add_start = app
            .clone()
            .oneshot(
                Request::post("/api/passkeys/register/start")
                    .header(header::ORIGIN, "http://localhost:4173")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(add_start.status(), StatusCode::OK);
        let add_start_json = response_json(add_start).await;
        let add_challenge_id = add_start_json["challengeId"].as_str().unwrap();
        let add_options: CreationChallengeResponse =
            serde_json::from_value(add_start_json["options"].clone()).unwrap();
        let additional_credential = authenticator
            .do_registration(origin.clone(), add_options)
            .unwrap();
        let additional_finish = app
            .clone()
            .oneshot(
                Request::post("/api/passkeys/register/finish")
                    .header(header::ORIGIN, "http://localhost:4173")
                    .header(header::COOKIE, &cookie)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "challengeId": add_challenge_id,
                            "credential": additional_credential,
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(additional_finish.status(), StatusCode::OK);
        assert_eq!(state.persistent.lock().await.passkeys.len(), 2);

        let login_start = app
            .clone()
            .oneshot(
                Request::post("/api/auth/start")
                    .header(header::ORIGIN, "http://localhost:4173")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(login_start.status(), StatusCode::OK);
        let login_json = response_json(login_start).await;
        let login_challenge_id = login_json["challengeId"].as_str().unwrap();
        let request_options: RequestChallengeResponse =
            serde_json::from_value(login_json["options"].clone()).unwrap();
        let assertion = authenticator
            .do_authentication(origin, request_options)
            .unwrap();

        let login_finish = app
            .clone()
            .oneshot(post(
                "/api/auth/finish",
                json!({
                    "challengeId": login_challenge_id,
                    "credential": assertion,
                }),
            ))
            .await
            .unwrap();
        assert_eq!(login_finish.status(), StatusCode::OK);
        assert!(login_finish.headers().contains_key(header::SET_COOKIE));

        let replay = app
            .oneshot(post(
                "/api/auth/finish",
                json!({
                    "challengeId": login_challenge_id,
                    "credential": assertion,
                }),
            ))
            .await
            .unwrap();
        assert_eq!(replay.status(), StatusCode::BAD_REQUEST);

        let logout_response = build_router(state)
            .oneshot(
                Request::post("/api/logout")
                    .header(header::ORIGIN, "http://localhost:4173")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(logout_response.status(), StatusCode::OK);
        assert!(
            logout_response.headers()[header::SET_COOKIE]
                .to_str()
                .unwrap()
                .contains("Max-Age=0")
        );
    }

    #[tokio::test]
    async fn origin_is_required_on_state_changing_requests() {
        let dir = tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        let persistent = PersistentState::load_or_create(&state_path).unwrap();
        let (state, _) = AppState::new(test_config(&state_path), persistent).unwrap();
        let response = build_router(state)
            .oneshot(
                Request::post("/api/auth/start")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn status_and_static_page_are_available_without_a_session() {
        let dir = tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        let persistent = PersistentState::load_or_create(&state_path).unwrap();
        let (state, _) = AppState::new(test_config(&state_path), persistent).unwrap();
        let app = build_router(state);
        let page = app
            .clone()
            .oneshot(Request::get("/").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(page.status(), StatusCode::OK);
        assert!(
            page.headers()[header::CONTENT_SECURITY_POLICY]
                .to_str()
                .unwrap()
                .contains("script-src 'self'")
        );
        let font = app
            .clone()
            .oneshot(
                Request::get("/fonts/HackNerdFontMono-Regular.ttf")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(font.status(), StatusCode::OK);
        assert_eq!(
            font.headers()[header::CACHE_CONTROL],
            "public, max-age=86400"
        );
        let e2ee = app
            .clone()
            .oneshot(Request::get("/e2ee.js").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(e2ee.status(), StatusCode::OK);
        let status = app
            .oneshot(Request::get("/api/status").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response_json(status).await["initialized"], false);
    }

    #[tokio::test]
    async fn session_status_and_logout_all_and_idle_expiry() {
        let dir = tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        let mut config = test_config(&state_path);
        config.session_idle_secs = 1;
        let persistent = PersistentState::load_or_create(&state_path).unwrap();
        let (state, _) = AppState::new(config, persistent).unwrap();
        let app = build_router(state.clone());

        let unauthenticated = app
            .clone()
            .oneshot(Request::get("/api/session").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(unauthenticated.status(), StatusCode::UNAUTHORIZED);

        let token1 = issue_session(&state, &HeaderMap::new(), CredentialID::from(vec![1])).await;
        let token2 = issue_session(&state, &HeaderMap::new(), CredentialID::from(vec![1])).await;
        let authenticated = app
            .clone()
            .oneshot(
                Request::get("/api/session")
                    .header(header::COOKIE, format!("{SESSION_COOKIE}={token1}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(authenticated.status(), StatusCode::NO_CONTENT);

        // Logout-all clears every session
        let out_all = app
            .clone()
            .oneshot(
                Request::post("/api/logout/all")
                    .header(header::ORIGIN, "http://localhost:4173")
                    .header(header::COOKIE, format!("{SESSION_COOKIE}={token1}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(out_all.status(), StatusCode::OK);

        let check_t2 = app
            .clone()
            .oneshot(
                Request::get("/api/session")
                    .header(header::COOKIE, format!("{SESSION_COOKIE}={token2}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(check_t2.status(), StatusCode::UNAUTHORIZED);

        // Test idle expiry
        let token3 = issue_session(&state, &HeaderMap::new(), CredentialID::from(vec![1])).await;
        tokio::time::sleep(Duration::from_millis(1100)).await;
        let expired = app
            .oneshot(
                Request::get("/api/session")
                    .header(header::COOKIE, format!("{SESSION_COOKIE}={token3}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(expired.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn e2ee_host_upload_enforces_auth_origin_size_and_session_cleanup() {
        let dir = tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        let persistent = PersistentState::load_or_create(&state_path).unwrap();
        let local_id = persistent.local_host_id.unwrap();
        let (state, _) = AppState::new(test_config(&state_path), persistent).unwrap();
        state.start_local_host().await.unwrap();
        let app = build_router(state.clone());
        let token = issue_session(&state, &HeaderMap::new(), CredentialID::from(vec![1])).await;

        // Unauthenticated and bad-origin uploads must fail
        let bad_origin = app
            .clone()
            .oneshot(
                Request::post(format!("/api/hosts/{local_id}/upload/start"))
                    .header(header::ORIGIN, "https://evil.example")
                    .header(header::COOKIE, format!("{SESSION_COOKIE}={token}"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_origin.status(), StatusCode::FORBIDDEN);

        let unauth = app
            .clone()
            .oneshot(
                Request::post(format!("/api/hosts/{local_id}/upload/start"))
                    .header(header::ORIGIN, "http://localhost:4173")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "sessionId": Uuid::new_v4(),
                            "uploadId": Uuid::new_v4(),
                            "totalBytes": 10,
                            "encryptedMeta": [1, 2, 3],
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

        // Oversized totalBytes is rejected before touching the host
        let oversized = app
            .oneshot(
                Request::post(format!("/api/hosts/{local_id}/upload/start"))
                    .header(header::ORIGIN, "http://localhost:4173")
                    .header(header::COOKIE, format!("{SESSION_COOKIE}={token}"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "sessionId": Uuid::new_v4(),
                            "uploadId": Uuid::new_v4(),
                            "totalBytes": MAX_UPLOAD_BYTES + 1,
                            "encryptedMeta": [1, 2, 3],
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(oversized.status(), StatusCode::PAYLOAD_TOO_LARGE);
    }

    #[tokio::test]
    async fn full_e2ee_hub_agent_lifecycle_with_passkey_gate_upload_and_revocation() {
        let dir = tempdir().unwrap();
        let hub_state_path = dir.path().join("hub.json");
        let agent_state_path = dir.path().join("agent.json");
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let origin_str = format!("http://localhost:{}", addr.port());
        let origin = Url::parse(&origin_str).unwrap();

        let config = Config::parse([
            "--listen".to_owned(),
            addr.to_string(),
            "--origin".to_owned(),
            origin_str.clone(),
            "--state".to_owned(),
            hub_state_path.to_string_lossy().into_owned(),
        ])
        .unwrap()
        .unwrap();
        let persistent = PersistentState::load_or_create(&hub_state_path).unwrap();
        let (state, setup_code) = AppState::new(config, persistent).unwrap();
        state.start_local_host().await.unwrap();
        let app = build_router(state.clone());

        let server_task = tokio::spawn(async move {
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .unwrap();
        });

        let mut authenticator = SoftPasskey::new(true);
        let setup_code = setup_code.unwrap();
        let app_ref = build_router(state.clone());
        let cookie =
            setup_passkey_on_app(&app_ref, &setup_code, &mut authenticator, &origin).await;

        // Browser Origin header must be rejected on agent endpoints (anti-CSWSH)
        let mut bad_req = format!("ws://{addr}/api/agent/ws")
            .into_client_request()
            .unwrap();
        bad_req
            .headers_mut()
            .insert("Origin", origin_str.parse().unwrap());
        assert!(connect_async(bad_req).await.is_err());

        // Mint host enrollment token
        let enroll_resp = app_ref
            .clone()
            .oneshot(
                Request::post("/api/hosts/enrollment")
                    .header(header::ORIGIN, &origin_str)
                    .header(header::COOKIE, &cookie)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "name": "worker-1",
                            "requirePasskey": true,
                            "requireFreshAuth": true,
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(enroll_resp.status(), StatusCode::OK);
        let enroll_json = response_json(enroll_resp).await;
        let join_token = enroll_json["token"].as_str().unwrap().to_owned();
        let hub_pubkey_pin = enroll_json["hubPublicKey"].as_str().unwrap().to_owned();

        // Write token to temp file for agent join
        let token_file = dir.path().join("join.token");
        std::fs::write(&token_file, &join_token).unwrap();

        let join_cfg = AgentJoinConfig {
            hub_url: Url::parse(&format!("ws://{addr}")).unwrap(),
            expected_name: Some("worker-1".to_owned()),
            state_file: agent_state_path.clone(),
            hub_fingerprint: None,
            hub_pubkey: Some(hub_pubkey_pin),
            hub_ca: None,
            require_passkey: true,
            token_source: TokenSource::File(token_file),
        };
        agent::run_join(join_cfg.clone()).await.unwrap();

        // Replaying the same join token must fail!
        assert!(agent::run_join(join_cfg).await.is_err());

        let agent_state = crate::store::AgentState::load(&agent_state_path).unwrap();
        let host_id = agent_state.host_id;
        let agent_identity = Arc::new(agent_state.identity_key().unwrap());
        let hub_pub_bytes = decode_b64(&agent_state.hub_public_key).unwrap();

        // Mismatched hub pubkey must be rejected by agent
        let wrong_hub_pub = P256IdentityKey::generate().unwrap().public_key_bytes().to_vec();
        let dummy_rt = HostRuntime::new(HostRuntimeConfig {
            host_id,
            identity_key: agent_identity.clone(),
            webauthn: None,
            require_passkey: true,
            max_sessions: 4,
            max_upload_total_bytes: MAX_UPLOAD_BYTES,
            pinned_passkeys: PinnedPasskeys {
                user_id: agent_state.operator_user_id,
                passkeys: Vec::new(),
            },
            persist_passkeys: None,
        })
        .unwrap();
        let mut ws_url = Url::parse(&format!("ws://{addr}")).unwrap();
        ws_url.set_path("/api/agent/ws");
        assert!(
            agent::run_agent_connection(
                &ws_url,
                None,
                host_id,
                &agent_identity,
                &wrong_hub_pub,
                &dummy_rt
            )
            .await
            .is_err()
        );

        // Start real agent runtime connection
        let agent_webauthn =
            HostRuntimeConfig::build_webauthn(&agent_state.rp_id, &origin).unwrap();
        let agent_rt = HostRuntime::new(HostRuntimeConfig {
            host_id,
            identity_key: agent_identity.clone(),
            webauthn: Some(agent_webauthn),
            require_passkey: true,
            max_sessions: 4,
            max_upload_total_bytes: MAX_UPLOAD_BYTES,
            pinned_passkeys: PinnedPasskeys {
                user_id: agent_state.operator_user_id,
                passkeys: agent_state.operator_passkeys.clone(),
            },
            persist_passkeys: None,
        })
        .unwrap();
        let agent_rt_clone = agent_rt.clone();
        let agent_id_clone = agent_identity.clone();
        let ws_url_clone = ws_url.clone();
        let agent_task = tokio::spawn(async move {
            let _ = agent::run_agent_connection(
                &ws_url_clone,
                None,
                host_id,
                &agent_id_clone,
                &hub_pub_bytes,
                &agent_rt_clone,
            )
            .await;
        });

        // Wait until worker-1 appears online
        for _ in 0..50 {
            let hosts_resp = app_ref
                .clone()
                .oneshot(
                    Request::get("/api/hosts")
                        .header(header::COOKIE, &cookie)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            let list = response_json(hosts_resp).await;
            if list["hosts"]
                .as_array()
                .unwrap()
                .iter()
                .any(|h| h["name"] == "worker-1" && h["online"] == true)
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }

        // Open browser WebSocket to worker-1 over real TCP
        let mut browser_ws_req = format!("ws://{addr}/api/hosts/{host_id}/terminal")
            .into_client_request()
            .unwrap();
        browser_ws_req
            .headers_mut()
            .insert("Origin", origin_str.parse().unwrap());
        browser_ws_req
            .headers_mut()
            .insert("Cookie", cookie.parse().unwrap());
        let (mut browser_ws, _) = connect_async(browser_ws_req).await.unwrap();

        let client_eph = EphemeralP256::generate().unwrap();
        let hello = BrowserE2eeHello {
            client_ephemeral_pubkey: client_eph.public_key_b64(),
            cols: 80,
            rows: 24,
        };
        browser_ws
            .send(WsMessage::Text(serde_json::to_string(&hello).unwrap().into()))
            .await
            .unwrap();

        let challenge_msg = timeout(Duration::from_secs(5), browser_ws.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let WsMessage::Text(challenge_text) = challenge_msg else {
            panic!("expected BrowserSessionChallenge");
        };
        let challenge: BrowserSessionChallenge = serde_json::from_str(challenge_text.as_str()).unwrap();
        assert!(challenge.require_passkey);
        let session_id = challenge.session_id;
        let opts = challenge.webauthn_options.unwrap();
        let agent_eph_bytes = decode_b64(&challenge.agent_ephemeral_pubkey).unwrap();
        let challenge_hash = sha256_bytes(opts.public_key.challenge.as_ref());
        let transcript = e2ee_handshake_transcript(
            host_id,
            session_id,
            client_eph.public_key_bytes(),
            &agent_eph_bytes,
            &challenge_hash,
        );
        verify_p256_signature(
            &decode_b64(&challenge.agent_public_key).unwrap(),
            &transcript,
            &decode_b64(&challenge.signature).unwrap(),
        )
        .unwrap();

        let mut client_e2ee = client_eph
            .derive_client_session(host_id, session_id, &agent_eph_bytes)
            .unwrap();

        // Complete agent-side WebAuthn verification inside E2EE
        let assertion = authenticator.do_authentication(origin.clone(), opts).unwrap();
        let mut assertion_plain = vec![PTY_PLAIN_WEBAUTHN_ASSERTION];
        assertion_plain.extend_from_slice(
            &serde_json::to_vec(&EncryptedWebAuthnAssertion {
                credential: assertion,
            })
            .unwrap(),
        );
        let enc_assertion = client_e2ee.encrypt(&assertion_plain).unwrap();
        browser_ws
            .send(WsMessage::Binary(enc_assertion.into()))
            .await
            .unwrap();

        // Wait for PTY_PLAIN_READY
        let ready_msg = timeout(Duration::from_secs(5), browser_ws.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let WsMessage::Binary(ready_bin) = ready_msg else {
            panic!("expected encrypted ready frame");
        };
        let ready_plain = client_e2ee.decrypt(&ready_bin).unwrap();
        assert_eq!(ready_plain[0], PTY_PLAIN_READY);

        // Execute a real shell command inside remote PTY over E2EE
        let mut cmd_plain = vec![PTY_PLAIN_INPUT];
        cmd_plain.extend_from_slice(b"printf REMOTE_PTY_OK\n");
        let enc_cmd = client_e2ee.encrypt(&cmd_plain).unwrap();
        browser_ws
            .send(WsMessage::Binary(enc_cmd.into()))
            .await
            .unwrap();

        let mut observed = Vec::new();
        for _ in 0..30 {
            let msg = timeout(Duration::from_secs(5), browser_ws.next())
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            if let WsMessage::Binary(bin) = msg {
                let plain = client_e2ee.decrypt(&bin).unwrap();
                if plain.first().copied() == Some(PTY_PLAIN_OUTPUT) {
                    observed.extend_from_slice(&plain[1..]);
                    if String::from_utf8_lossy(&observed).contains("REMOTE_PTY_OK") {
                        break;
                    }
                }
            }
        }
        assert!(
            String::from_utf8_lossy(&observed).contains("REMOTE_PTY_OK"),
            "did not observe remote PTY output: {:?}",
            String::from_utf8_lossy(&observed)
        );

        // Perform an E2EE chunked upload through the Hub to the remote agent
        let upload_id = Uuid::new_v4();
        let upload_cipher = client_e2ee
            .upload_context()
            .derive_upload_cipher(upload_id)
            .unwrap();
        let upload_bytes = b"e2ee remote file payload";
        let encrypted_meta = upload_cipher
            .seal_client_record(
                0,
                &serde_json::to_vec(&UploadMetaPlain {
                    name: "remote.txt".to_owned(),
                    size: upload_bytes.len() as u64,
                })
                .unwrap(),
            )
            .unwrap();

        let start_up = app_ref
            .clone()
            .oneshot(
                Request::post(format!("/api/hosts/{host_id}/upload/start"))
                    .header(header::ORIGIN, &origin_str)
                    .header(header::COOKIE, &cookie)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "sessionId": session_id,
                            "uploadId": upload_id,
                            "totalBytes": upload_bytes.len(),
                            "encryptedMeta": encrypted_meta,
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(start_up.status(), StatusCode::OK);

        let encrypted_chunk = upload_cipher.seal_client_record(1, upload_bytes).unwrap();
        let chunk_up = app_ref
            .clone()
            .oneshot(
                Request::post(format!(
                    "/api/hosts/{host_id}/upload/chunk?sessionId={session_id}&uploadId={upload_id}&seq=1"
                ))
                .header(header::ORIGIN, &origin_str)
                .header(header::COOKIE, &cookie)
                .body(Body::from(encrypted_chunk))
                .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(chunk_up.status(), StatusCode::OK);

        let finish_up = app_ref
            .clone()
            .oneshot(
                Request::post(format!("/api/hosts/{host_id}/upload/finish"))
                    .header(header::ORIGIN, &origin_str)
                    .header(header::COOKIE, &cookie)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "sessionId": session_id,
                            "uploadId": upload_id,
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(finish_up.status(), StatusCode::OK);
        let finish_json = response_json(finish_up).await;
        let enc_result: Vec<u8> = serde_json::from_value(finish_json["encryptedResult"].clone()).unwrap();
        let plain_res: UploadResultPlain =
            serde_json::from_slice(&upload_cipher.open_agent_result(&enc_result).unwrap()).unwrap();
        let uploaded_path = std::path::PathBuf::from(&plain_res.path);
        assert_eq!(std::fs::read(&uploaded_path).unwrap(), upload_bytes);

        // Stale session must fail preflight on require_fresh_auth host
        {
            let mut sessions = state.sessions.lock().await;
            for s in sessions.values_mut() {
                s.authenticated_at -= Duration::from_secs(10 * 60);
            }
        }
        let stale_preflight = app_ref
            .clone()
            .oneshot(
                Request::post(format!("/api/hosts/{host_id}/preflight"))
                    .header(header::ORIGIN, &origin_str)
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(stale_preflight.status(), StatusCode::UNAUTHORIZED);

        // Restore freshness and revoke host -> agent tunnel + browser WS must drop immediately!
        {
            let mut sessions = state.sessions.lock().await;
            for s in sessions.values_mut() {
                s.authenticated_at = Instant::now();
            }
        }
        let revoke = app_ref
            .clone()
            .oneshot(
                Request::delete(format!("/api/hosts/{host_id}"))
                    .header(header::ORIGIN, &origin_str)
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(revoke.status(), StatusCode::OK);

        // Agent task must finish immediately on revocation and uploaded file must be cleaned up
        timeout(Duration::from_secs(3), agent_task)
            .await
            .unwrap()
            .unwrap();
        assert!(!uploaded_path.exists());

        server_task.abort();
    }

    const ORIGIN: &str = "http://localhost:4173";

    fn new_state(dir: &Path, extra_args: &[&str]) -> SharedState {
        let path = dir.join("state.json");
        let args = ["--origin", ORIGIN, "--state", path.to_str().unwrap()];
        let config = Config::parse(args.iter().chain(extra_args).map(|arg| (*arg).to_owned()))
            .unwrap()
            .unwrap();
        let persistent = PersistentState::load_or_create(&path).unwrap();
        AppState::new(config, persistent).unwrap().0
    }

    fn new_passkey(state: &AppState) -> Passkey {
        let (options, registration) = state
            .webauthn
            .start_passkey_registration(Uuid::new_v4(), "operator", "operator", None)
            .unwrap();
        let credential = SoftPasskey::new(true)
            .do_registration(Url::parse(ORIGIN).unwrap(), options)
            .unwrap();
        state
            .webauthn
            .finish_passkey_registration(&credential, &registration)
            .unwrap()
    }

    /// Registers a passkey directly and signs in with it; returns its ID and cookie.
    async fn signed_in(state: &AppState, name: &str) -> (CredentialID, String) {
        let key = new_passkey(state);
        let id = key.cred_id().clone();
        state.persistent.lock().await.passkeys.push(StoredPasskey {
            key,
            name: Some(name.to_owned()),
            created_at: Some(1),
            last_used_at: None,
        });
        let token = issue_session(state, &HeaderMap::new(), id.clone()).await;
        (id, format!("{SESSION_COOKIE}={token}"))
    }

    fn with_cookie(mut request: Request<Body>, cookie: &str) -> Request<Body> {
        request
            .headers_mut()
            .insert(header::COOKIE, cookie.parse().unwrap());
        request
    }

    fn cookie_headers(cookie: &str) -> HeaderMap {
        HeaderMap::from_iter([(header::COOKIE, cookie.parse().unwrap())])
    }

    async fn send(state: &SharedState, request: Request<Body>) -> (StatusCode, serde_json::Value) {
        let response = build_router(state.clone()).oneshot(request).await.unwrap();
        (response.status(), response_json(response).await)
    }

    #[tokio::test]
    async fn removing_a_passkey_ends_its_sessions_but_keeps_the_last_one() {
        let dir = tempdir().unwrap();
        let state = new_state(dir.path(), &[]);
        let (laptop, laptop_cookie) = signed_in(&state, "laptop").await;
        let (phone, phone_cookie) = signed_in(&state, "phone").await;
        let list = || Request::get("/api/passkeys").body(Body::empty()).unwrap();
        let remove = |id: &CredentialID| post("/api/passkeys/remove", json!({ "id": id }));

        assert_eq!(send(&state, list()).await.0, StatusCode::UNAUTHORIZED);
        let (_, body) = send(&state, with_cookie(list(), &laptop_cookie)).await;
        assert_eq!(body["passkeys"].as_array().unwrap().len(), 2);
        assert_eq!(body["passkeys"][0]["name"], "laptop");
        assert_eq!(body["passkeys"][0]["current"], true);
        assert_eq!(body["passkeys"][1]["current"], false);

        assert_eq!(
            send(&state, remove(&phone)).await.0,
            StatusCode::UNAUTHORIZED
        );
        let (status, body) = send(&state, with_cookie(remove(&phone), &laptop_cookie)).await;
        assert_eq!(
            (status, &body["signedOut"]),
            (StatusCode::OK, &json!(false))
        );
        let phone_headers = cookie_headers(&phone_cookie);
        let phone_session = authenticated_session(&state, &phone_headers, false).await;
        assert!(phone_session.is_none());
        let saved = PersistentState::load_or_create(&state.config.state_file).unwrap();
        assert_eq!(saved.passkeys.len(), 1);
        assert_eq!(saved.passkeys[0].name.as_deref(), Some("laptop"));

        let (status, body) = send(&state, with_cookie(remove(&laptop), &laptop_cookie)).await;
        assert_eq!(
            (status, &body["error"]),
            (StatusCode::CONFLICT, &json!("last_passkey"))
        );
    }

    #[tokio::test]
    async fn removing_a_passkey_needs_a_recent_sign_in() {
        let dir = tempdir().unwrap();
        let state = new_state(dir.path(), &[]);
        let (_, cookie) = signed_in(&state, "laptop").await;
        let (phone, _) = signed_in(&state, "phone").await;
        for session in state.sessions.lock().await.values_mut() {
            session.authenticated_at -= FRESH_AUTH_WINDOW + Duration::from_secs(1);
        }
        let request = post("/api/passkeys/remove", json!({ "id": phone }));
        let (status, body) = send(&state, with_cookie(request, &cookie)).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(body["error"], "recent_passkey_sign_in_required");
        assert_eq!(state.persistent.lock().await.passkeys.len(), 2);
    }

    #[tokio::test]
    async fn signing_in_again_keeps_the_session_but_replaces_its_token() {
        let dir = tempdir().unwrap();
        let state = new_state(dir.path(), &[]);
        let (id, cookie) = signed_in(&state, "laptop").await;
        let old = cookie_headers(&cookie);
        let session = authenticated_session(&state, &old, false).await.unwrap();
        let token = issue_session(&state, &old, id).await;
        let new = cookie_headers(&format!("{SESSION_COOKIE}={token}"));
        assert_eq!(
            authenticated_session(&state, &new, true).await,
            Some(session)
        );
        assert_eq!(authenticated_session(&state, &old, false).await, None);
    }

    #[tokio::test]
    async fn https_uses_a_host_only_cookie() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("state.json");
        let args = [
            "--origin",
            "https://terminal.example.test",
            "--state",
            path.to_str().unwrap(),
        ];
        let config = Config::parse(args.map(str::to_owned)).unwrap().unwrap();
        let persistent = PersistentState::load_or_create(&path).unwrap();
        let state = AppState::new(config, persistent).unwrap().0;

        let id = CredentialID::from(vec![1, 2, 3]);
        let token = issue_session(&state, &HeaderMap::new(), id).await;
        let response = with_session_cookie(&state, json!({}), &token, SESSION_TTL);
        let cookie = response.headers()[header::SET_COOKIE].to_str().unwrap();
        assert!(cookie.starts_with("__Host-shellgate_session="));
        assert!(cookie.contains("; Path=/;") && cookie.ends_with("; Secure"));

        let accepted = cookie_headers(cookie.split(';').next().unwrap());
        assert!(
            authenticated_session(&state, &accepted, false)
                .await
                .is_some()
        );
        let unprefixed = cookie_headers(&format!("{SESSION_COOKIE}={token}"));
        assert!(
            authenticated_session(&state, &unprefixed, false)
                .await
                .is_none()
        );
    }

    #[tokio::test]
    async fn state_files_without_passkey_details_still_load() {
        let dir = tempdir().unwrap();
        let state = new_state(dir.path(), &[]);
        let key = new_passkey(&state);
        let path = dir.path().join("old.json");
        let old = json!({ "user_id": Uuid::new_v4(), "passkeys": [key] });
        std::fs::write(&path, old.to_string()).unwrap();
        let loaded = PersistentState::load_or_create(&path).unwrap();
        assert_eq!(loaded.passkeys[0].key, key);
        assert_eq!(loaded.passkeys[0].name, None);
        assert_eq!(serde_json::to_value(&loaded).unwrap()["passkeys"], old["passkeys"]);
    }

    #[test]
    fn passkey_names_are_cleaned_up() {
        assert_eq!(passkey_name("  Work\n laptop "), Some("Work laptop".into()));
        assert_eq!(passkey_name(" \t "), None);
        assert_eq!(passkey_name(&"é".repeat(100)).unwrap().chars().count(), 64);
    }

    #[tokio::test]
    async fn full_challenge_list_refuses_by_default_and_can_evict() {
        for (args, expected) in [
            (&[][..], StatusCode::TOO_MANY_REQUESTS),
            (&["--evict-oldest-challenge"][..], StatusCode::OK),
        ] {
            let dir = tempdir().unwrap();
            let state = new_state(dir.path(), args);
            signed_in(&state, "laptop").await;
            for _ in 0..MAX_PENDING_CHALLENGES {
                let (status, _) = send(&state, post("/api/auth/start", json!({}))).await;
                assert_eq!(status, StatusCode::OK);
            }
            let (status, _) = send(&state, post("/api/auth/start", json!({}))).await;
            assert_eq!(status, expected);
            let pending = state.pending_authentication.lock().await.len();
            assert_eq!(pending, MAX_PENDING_CHALLENGES);
        }
    }
}
