mod config;
mod crypto;
mod host_runtime;
mod opener;
mod protocol;
mod store;
mod terminal;

use std::{
    collections::HashMap,
    io::{self, Read, Write},
    sync::Arc,
    time::Duration,
};

use axum::{
    Json, Router,
    body::{Body, Bytes},
    extract::{
        Query, Request, State, WebSocketUpgrade,
        ws::{Message, WebSocket},
    },
    http::{HeaderMap, HeaderValue, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::{
    net::TcpListener,
    sync::{Mutex, mpsc},
    time::{Instant, interval},
};
use uuid::Uuid;
use webauthn_rs::{WebauthnBuilder, prelude::*};

use crate::{
    config::Config,
    store::{PersistentState, store},
};

const MAX_UPLOAD_BYTES: usize = 50 * 1024 * 1024;

const SESSION_COOKIE: &str = "shellgate_session";
const SESSION_TTL: Duration = Duration::from_secs(12 * 60 * 60);
const FRESH_AUTH_WINDOW: Duration = Duration::from_secs(5 * 60);
const CHALLENGE_TTL: Duration = Duration::from_secs(5 * 60);
const BOOTSTRAP_TTL: Duration = Duration::from_secs(15 * 60);
const MAX_PASSKEYS: usize = 8;
const MAX_PENDING_CHALLENGES: usize = 32;

type SharedState = Arc<AppState>;

struct AppState {
    uploads: Mutex<Vec<tempfile::TempDir>>,
    config: Config,
    webauthn: Webauthn,
    persistent: Mutex<PersistentState>,
    bootstrap: Mutex<Option<Bootstrap>>,
    pending_registration: Mutex<HashMap<String, PendingRegistration>>,
    pending_authentication: Mutex<HashMap<String, PendingAuthentication>>,
    sessions: Mutex<HashMap<[u8; 32], Session>>,
}

struct Bootstrap {
    token_hash: [u8; 32],
    expires_at: Instant,
}

struct Session {
    authenticated_at: Instant,
    expires_at: Instant,
}

#[derive(Clone, PartialEq)]
enum RegistrationOwner {
    Bootstrap,
    Session([u8; 32]),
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
                uploads: Mutex::new(Vec::new()),
                config,
                webauthn,
                persistent: Mutex::new(persistent),
                bootstrap: Mutex::new(bootstrap),
                pending_registration: Mutex::new(HashMap::new()),
                pending_authentication: Mutex::new(HashMap::new()),
                sessions: Mutex::new(HashMap::new()),
            }),
            setup_code,
        ))
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    if let Some(code) = opener::dispatch() {
        std::process::exit(code);
    }

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("shellgate=info")),
        )
        .init();

    let config = match Config::parse(std::env::args().skip(1))? {
        Some(config) => config,
        None => return Ok(()),
    };
    let persistent = PersistentState::load_or_create(&config.state_file)?;
    let (state, setup_code) = AppState::new(config, persistent)?;

    if let Some(code) = setup_code {
        eprintln!("\nFirst-run passkey setup code (valid for 15 minutes):\n\n  {code}\n");
    }
    let display_origin = state.config.origin.clone();
    let listen = state.config.listen;
    let app = build_router(state.clone());

    if let (Some(cert), Some(key)) = (&state.config.tls_cert, &state.config.tls_key) {
        let tls = axum_server::tls_rustls::RustlsConfig::from_pem_file(cert, key).await?;
        tracing::info!(address = %listen, origin = %display_origin, "Shellgate listening with HTTPS");
        axum_server::bind_rustls(listen, tls)
            .serve(app.into_make_service_with_connect_info::<std::net::SocketAddr>())
            .await?;
    } else {
        let listener = TcpListener::bind(listen).await?;
        tracing::info!(address = %listen, origin = %display_origin, "Shellgate listening on loopback");
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await?;
    }
    Ok(())
}

fn build_router(state: SharedState) -> Router {
    Router::new()
        .route("/", get(index))
        .route("/app.js", get(app_js))
        .route("/webauthn.js", get(webauthn_js))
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
        .route("/api/passkeys/register/start", post(extra_register_start))
        .route("/api/passkeys/register/finish", post(extra_register_finish))
        .route("/api/logout", post(logout))
        .route("/api/terminal", get(terminal_socket))
        .route("/api/upload", post(upload_file))
        .layer(axum::extract::DefaultBodyLimit::max(256 * 1024))
        .layer(middleware::from_fn(security_headers))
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
            "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; connect-src 'self' ws: wss:; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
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
        .map(|key| key.cred_id().clone())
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
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AuthenticationFinishRequest {
    challenge_id: String,
    credential: PublicKeyCredential,
}

async fn setup_register_finish(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Json(request): Json<RegistrationFinishRequest>,
) -> Response {
    finish_registration(&state, &headers, request, true).await
}

async fn extra_register_finish(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Json(request): Json<RegistrationFinishRequest>,
) -> Response {
    finish_registration(&state, &headers, request, false).await
}

async fn finish_registration(
    state: &SharedState,
    headers: &HeaderMap,
    request: RegistrationFinishRequest,
    is_setup: bool,
) -> Response {
    if !origin_is_valid(state, headers) {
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
    let current_session = authenticated_session(state, headers, false).await;
    match (&pending.owner, is_setup) {
        (RegistrationOwner::Bootstrap, true) => {
            let Some(token) = request.bootstrap_token.as_deref() else {
                return api_error(StatusCode::UNAUTHORIZED, "setup_code_required");
            };
            if !bootstrap_is_valid(state, token).await {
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
        Err(_) => return api_error(StatusCode::BAD_REQUEST, "passkey_registration_failed"),
    };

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
            .any(|existing| existing.cred_id() == passkey.cred_id())
        {
            return api_error(StatusCode::CONFLICT, "passkey_already_registered");
        }
        persistent.passkeys.push(passkey);
        if let Err(error) = store(&state.config.state_file, &persistent) {
            persistent.passkeys.pop();
            tracing::error!(%error, "failed to persist passkey");
            return api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "passkey_persistence_failed",
            );
        }
    }

    if matches!(pending.owner, RegistrationOwner::Bootstrap) {
        *state.bootstrap.lock().await = None;
        let token = issue_session(state).await;
        cookie_json(state, json!({ "ok": true }), &token)
    } else {
        Json(json!({ "ok": true })).into_response()
    }
}

async fn auth_start(State(state): State<SharedState>, headers: HeaderMap) -> Response {
    if !origin_is_valid(&state, &headers) {
        return api_error(StatusCode::FORBIDDEN, "origin_rejected");
    }
    let persistent = state.persistent.lock().await;
    if persistent.passkeys.is_empty() {
        return api_error(StatusCode::CONFLICT, "passkey_setup_required");
    }
    let (options, auth_state) = match state
        .webauthn
        .start_passkey_authentication(&persistent.passkeys)
    {
        Ok(result) => result,
        Err(_) => {
            return api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "authentication_unavailable",
            );
        }
    };
    drop(persistent);

    let mut pending = state.pending_authentication.lock().await;
    let now = Instant::now();
    pending.retain(|_, value| value.expires_at > now);
    if pending.len() >= MAX_PENDING_CHALLENGES {
        return api_error(StatusCode::TOO_MANY_REQUESTS, "too_many_pending_challenges");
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
    headers: HeaderMap,
    Json(request): Json<AuthenticationFinishRequest>,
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
        Err(_) => return api_error(StatusCode::UNAUTHORIZED, "passkey_authentication_failed"),
    };
    let Some(passkey) = persistent
        .passkeys
        .iter_mut()
        .find(|passkey| passkey.cred_id() == result.cred_id())
    else {
        return api_error(StatusCode::UNAUTHORIZED, "passkey_not_registered");
    };
    if passkey.update_credential(&result) == Some(true)
        && let Err(error) = store(&state.config.state_file, &persistent)
    {
        tracing::error!(%error, "failed to persist updated passkey state");
        return api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "passkey_persistence_failed",
        );
    }
    drop(persistent);
    let token = issue_session(&state).await;
    cookie_json(&state, json!({ "ok": true }), &token)
}

#[derive(Deserialize)]
struct UploadQuery {
    name: String,
}

async fn upload_file(
    State(state): State<SharedState>,
    Query(query): Query<UploadQuery>,
    request: Request,
) -> Response {
    if !origin_is_valid(&state, request.headers()) {
        return api_error(StatusCode::FORBIDDEN, "origin_rejected");
    }
    if authenticated_session(&state, request.headers(), false)
        .await
        .is_none()
    {
        return api_error(StatusCode::UNAUTHORIZED, "session_expired");
    }
    // Accept only a single filename; never interpret client input as a path.
    if query.name.is_empty()
        || query.name == "."
        || query.name == ".."
        || query
            .name
            .chars()
            .any(|c| c == '/' || c == '\\' || c.is_control())
        || query.name.len() > 255
    {
        return api_error(StatusCode::BAD_REQUEST, "invalid_filename");
    }
    let bytes = match axum::body::to_bytes(request.into_body(), MAX_UPLOAD_BYTES).await {
        Ok(bytes) => bytes,
        Err(_) => {
            return api_error(
                StatusCode::PAYLOAD_TOO_LARGE,
                "upload_failed_or_exceeds_50_MiB",
            );
        }
    };
    let result = tokio::task::spawn_blocking(move || -> io::Result<_> {
        let directory = tempfile::Builder::new()
            .prefix("shellgate-upload-")
            .tempdir()?;
        let path = directory.path().join(query.name);
        std::fs::write(&path, bytes)?;
        Ok((directory, path))
    })
    .await;
    match result {
        Ok(Ok((directory, path))) => {
            state.uploads.lock().await.push(directory);
            Json(json!({ "path": path })).into_response()
        }
        _ => api_error(StatusCode::INTERNAL_SERVER_ERROR, "upload_write_failed"),
    }
}

async fn logout(State(state): State<SharedState>, headers: HeaderMap) -> Response {
    if !origin_is_valid(&state, &headers) {
        return api_error(StatusCode::FORBIDDEN, "origin_rejected");
    }
    if let Some(token) = cookie_value(&headers) {
        state.sessions.lock().await.remove(&token_hash(&token));
    }
    let mut response = Json(json!({ "ok": true })).into_response();
    let cookie = format!(
        "{SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0{}",
        if state.config.origin.scheme() == "https" {
            "; Secure"
        } else {
            ""
        },
    );
    if let Ok(value) = HeaderValue::from_str(&cookie) {
        response.headers_mut().insert(header::SET_COOKIE, value);
    }
    response
}

fn cookie_json(state: &AppState, body: serde_json::Value, token: &str) -> Response {
    let cookie = format!(
        "{SESSION_COOKIE}={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={}{}",
        SESSION_TTL.as_secs(),
        if state.config.origin.scheme() == "https" {
            "; Secure"
        } else {
            ""
        },
    );
    let mut response = Json(body).into_response();
    match HeaderValue::from_str(&cookie) {
        Ok(value) => {
            response.headers_mut().insert(header::SET_COOKIE, value);
            response
        }
        Err(_) => api_error(StatusCode::INTERNAL_SERVER_ERROR, "session_cookie_failed"),
    }
}

fn api_error(status: StatusCode, code: &'static str) -> Response {
    (status, Json(json!({ "error": code }))).into_response()
}

fn origin_is_valid(state: &AppState, headers: &HeaderMap) -> bool {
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

fn token_hash(token: &str) -> [u8; 32] {
    Sha256::digest(token.as_bytes()).into()
}

fn new_opaque_token() -> String {
    format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple())
}

fn cookie_value(headers: &HeaderMap) -> Option<String> {
    headers
        .get(header::COOKIE)?
        .to_str()
        .ok()?
        .split(';')
        .map(str::trim)
        .find_map(|cookie| cookie.strip_prefix(&format!("{SESSION_COOKIE}=")))
        .filter(|token| token.len() == 64 && token.bytes().all(|byte| byte.is_ascii_hexdigit()))
        .map(ToOwned::to_owned)
}

async fn authenticated_session(
    state: &AppState,
    headers: &HeaderMap,
    require_fresh: bool,
) -> Option<[u8; 32]> {
    let token = cookie_value(headers)?;
    let digest = token_hash(&token);
    let now = Instant::now();
    let mut sessions = state.sessions.lock().await;
    sessions.retain(|_, session| session.expires_at > now);
    let session = sessions.get(&digest)?;
    if require_fresh && now.duration_since(session.authenticated_at) > FRESH_AUTH_WINDOW {
        return None;
    }
    Some(digest)
}

async fn session_is_active(state: &AppState, digest: &[u8; 32]) -> bool {
    let now = Instant::now();
    let mut sessions = state.sessions.lock().await;
    sessions.retain(|_, session| session.expires_at > now);
    sessions.contains_key(digest)
}

async fn issue_session(state: &AppState) -> String {
    let token = new_opaque_token();
    let now = Instant::now();
    let mut sessions = state.sessions.lock().await;
    sessions.retain(|_, session| session.expires_at > now);
    if sessions.len() >= 32
        && let Some(oldest) = sessions
            .iter()
            .min_by_key(|(_, session)| session.authenticated_at)
            .map(|(digest, _)| *digest)
    {
        sessions.remove(&oldest);
    }
    sessions.insert(
        token_hash(&token),
        Session {
            authenticated_at: now,
            expires_at: now + SESSION_TTL,
        },
    );
    token
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
enum TerminalControl {
    Input { data: String },
    Resize { cols: u16, rows: u16 },
}

async fn terminal_socket(
    State(state): State<SharedState>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Result<Response, StatusCode> {
    if !origin_is_valid(&state, &headers) {
        return Err(StatusCode::FORBIDDEN);
    }
    let session = authenticated_session(&state, &headers, false)
        .await
        .ok_or(StatusCode::UNAUTHORIZED)?;
    let pty = terminal::spawn_shell().map_err(|error| {
        tracing::error!(%error, "could not start shell PTY");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;
    Ok(ws
        .max_message_size(256 * 1024)
        .max_frame_size(256 * 1024)
        .on_upgrade(move |socket| async move {
            handle_terminal(socket, state, session, pty).await;
        })
        .into_response())
}

async fn handle_terminal(
    socket: WebSocket,
    state: SharedState,
    session: [u8; 32],
    mut pty: terminal::PtyProcess,
) {
    let mut browser_requests = pty.browser_requests.take();
    let reader = std::mem::replace(&mut pty.reader, Box::new(io::empty()));
    let writer = std::mem::replace(&mut pty.writer, Box::new(io::sink()));
    let (input_tx, mut input_rx) = mpsc::channel::<Vec<u8>>(64);
    let writer_task = tokio::task::spawn_blocking(move || {
        let mut writer = writer;
        while let Some(bytes) = input_rx.blocking_recv() {
            if writer.write_all(&bytes).is_err() || writer.flush().is_err() {
                break;
            }
        }
    });
    let (output_tx, mut output_rx) = mpsc::channel::<Vec<u8>>(64);
    let reader_task = tokio::task::spawn_blocking(move || {
        let mut reader = reader;
        let mut buffer = [0u8; 8192];
        loop {
            match reader.read(&mut buffer) {
                Ok(0) | Err(_) => break,
                Ok(length) => {
                    if output_tx.blocking_send(buffer[..length].to_vec()).is_err() {
                        break;
                    }
                }
            }
        }
    });

    let (mut sender, mut receiver) = socket.split();
    let mut heartbeat = interval(Duration::from_secs(15));
    heartbeat.reset();
    let mut last_pong = Instant::now();
    let mut should_close = false;
    while !should_close {
        tokio::select! {
            request = next_browser_request(&mut browser_requests) => {
                let control = json!({"type": "open-url", "url": request}).to_string();
                if sender.send(Message::Text(control.into())).await.is_err() {
                    break;
                }
            }
            output = output_rx.recv() => {
                match output {
                    Some(bytes) => {
                        if sender.send(Message::Binary(Bytes::from(bytes))).await.is_err() {
                            break;
                        }
                    }
                    None => break,
                }
            }
            incoming = async {
                let permit = input_tx.reserve().await.ok();
                receiver.next().await.map(|message| (permit, message))
            } => {
                match incoming {
                    Some((permit, Ok(Message::Text(text)))) => {
                        last_pong = Instant::now();
                        let Ok(control) = serde_json::from_str::<TerminalControl>(text.as_str()) else {
                            should_close = true;
                            continue;
                        };
                        match control {
                            TerminalControl::Input { data } if data.len() <= 64 * 1024 => {
                                if let Some(permit) = permit {
                                    permit.send(data.into_bytes());
                                } else {
                                    should_close = true;
                                }
                            }
                            TerminalControl::Resize { cols, rows }
                                if (1..=500).contains(&cols) && (1..=250).contains(&rows) =>
                            {
                                if pty.master.resize(portable_pty::PtySize {
                                    rows,
                                    cols,
                                    pixel_width: 0,
                                    pixel_height: 0,
                                }).is_err() {
                                    should_close = true;
                                }
                            }
                            _ => should_close = true,
                        }
                    }
                    Some((_, Ok(Message::Ping(payload)))) => {
                        last_pong = Instant::now();
                        if sender.send(Message::Pong(payload)).await.is_err() {
                            break;
                        }
                    }
                    Some((_, Ok(Message::Close(_)))) | None | Some((_, Err(_))) => break,
                    Some((_, Ok(Message::Pong(_)))) => last_pong = Instant::now(),
                    Some((_, Ok(Message::Binary(_)))) => should_close = true,
                }
            }
            _ = heartbeat.tick() => {
                if !session_is_active(&state, &session).await {
                    break;
                }
                if Instant::now().duration_since(last_pong) > Duration::from_secs(30)
                    || sender.send(Message::Ping(Bytes::new())).await.is_err()
                {
                    break;
                }
            }
        }
    }

    let _ = tokio::time::timeout(Duration::from_secs(1), sender.send(Message::Close(None))).await;
    drop(input_tx);
    let _ = tokio::time::timeout(Duration::from_secs(1), writer_task).await;
    let _ = tokio::task::spawn_blocking(move || pty.stop()).await;
    let _ = tokio::time::timeout(Duration::from_secs(1), reader_task).await;
}

async fn next_browser_request(
    requests: &mut Option<tokio::sync::mpsc::Receiver<String>>,
) -> String {
    if let Some(receiver) = requests {
        if let Some(url) = receiver.recv().await {
            return url;
        }
        *requests = None;
    }
    std::future::pending().await
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{body::Body, http::Request};
    use http_body_util::BodyExt;
    use std::path::Path;
    use tempfile::tempdir;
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

        let start_response = app
            .clone()
            .oneshot(post(
                "/api/setup/register/start",
                json!({ "bootstrapToken": setup_code }),
            ))
            .await
            .unwrap();
        assert_eq!(start_response.status(), StatusCode::OK);
        let start: serde_json::Value = response_json(start_response).await;
        let challenge_id = start["challengeId"].as_str().unwrap().to_owned();
        let registration_options: CreationChallengeResponse =
            serde_json::from_value(start["options"].clone()).unwrap();
        let browser_credential = authenticator
            .do_registration(origin.clone(), registration_options)
            .unwrap();

        let finish_request = post(
            "/api/setup/register/finish",
            json!({
                "challengeId": challenge_id,
                "bootstrapToken": setup_code,
                "credential": browser_credential,
            }),
        );
        let finish_response = app.clone().oneshot(finish_request).await.unwrap();
        assert_eq!(finish_response.status(), StatusCode::OK);
        let cookie = finish_response
            .headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned();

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
        assert!(
            page.headers()[header::CONTENT_SECURITY_POLICY]
                .to_str()
                .unwrap()
                .contains("style-src 'self' 'unsafe-inline'")
        );
        let license = app
            .clone()
            .oneshot(
                Request::get("/vendor/LICENSE-xterm.txt")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(license.status(), StatusCode::OK);
        assert!(
            String::from_utf8_lossy(&license.into_body().collect().await.unwrap().to_bytes())
                .contains("Permission is hereby granted")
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
        let status = app
            .oneshot(Request::get("/api/status").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response_json(status).await["initialized"], false);
    }

    #[tokio::test]
    async fn uploads_require_auth_and_origin_and_preserve_files_until_shutdown() {
        let dir = tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        let persistent = PersistentState::load_or_create(&state_path).unwrap();
        let (state, _) = AppState::new(test_config(&state_path), persistent).unwrap();
        let app = build_router(state.clone());
        let token = issue_session(&state).await;
        let request = |name: &str, origin: &str, authenticated: bool, data: Vec<u8>| {
            let mut builder =
                Request::post(format!("/api/upload?name={name}")).header(header::ORIGIN, origin);
            if authenticated {
                builder = builder.header(header::COOKIE, format!("{SESSION_COOKIE}={token}"));
            }
            builder.body(Body::from(data)).unwrap()
        };
        for (origin, auth, expected) in [
            ("http://localhost:4173", false, StatusCode::UNAUTHORIZED),
            ("https://other.example", true, StatusCode::FORBIDDEN),
        ] {
            let response = app
                .clone()
                .oneshot(request("test.txt", origin, auth, vec![1]))
                .await
                .unwrap();
            assert_eq!(response.status(), expected);
        }
        for name in ["..", "..%2Fescape", "..%5Cescape", "bad%0Aname"] {
            let response = app
                .clone()
                .oneshot(request(name, "http://localhost:4173", true, vec![]))
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        }
        let response = app
            .clone()
            .oneshot(request(
                "large",
                "http://localhost:4173",
                true,
                vec![0; MAX_UPLOAD_BYTES + 1],
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
        let mut paths = Vec::new();
        for _ in 0..2 {
            // Exceeds the default JSON body limit; binary content stays intact.
            let content = vec![0xa5; 300 * 1024];
            let response = app
                .clone()
                .oneshot(request(
                    "test%20file.txt",
                    "http://localhost:4173",
                    true,
                    content.clone(),
                ))
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let data = response_json(response).await;
            let path = std::path::PathBuf::from(data["path"].as_str().unwrap());
            assert_eq!(std::fs::read(&path).unwrap(), content);
            assert_eq!(path.file_name().unwrap(), "test file.txt");
            paths.push(path);
        }
        assert_ne!(paths[0], paths[1]);
        drop(app);
        drop(state);
        assert!(paths.iter().all(|path| !path.exists()));
    }

    #[tokio::test]
    async fn session_status_requires_an_active_session() {
        let dir = tempdir().unwrap();
        let state_path = dir.path().join("state.json");
        let persistent = PersistentState::load_or_create(&state_path).unwrap();
        let (state, _) = AppState::new(test_config(&state_path), persistent).unwrap();
        let app = build_router(state.clone());

        let unauthenticated = app
            .clone()
            .oneshot(Request::get("/api/session").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(unauthenticated.status(), StatusCode::UNAUTHORIZED);

        let token = issue_session(&state).await;
        let authenticated = app
            .oneshot(
                Request::get("/api/session")
                    .header(header::COOKIE, format!("{SESSION_COOKIE}={token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(authenticated.status(), StatusCode::NO_CONTENT);
    }
}
