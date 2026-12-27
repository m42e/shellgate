use std::{
    collections::HashMap,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use axum::{
    Json, Router,
    body::Bytes,
    extract::{
        Path as AxumPath, Query, Request, State, WebSocketUpgrade,
        ws::{Message, WebSocket},
    },
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{delete, get, post},
};
use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use serde_json::json;
use subtle::ConstantTimeEq;
use tokio::sync::{Mutex, Notify, mpsc, oneshot};
use tokio::time::{Instant, interval, timeout};
use uuid::Uuid;
use webauthn_rs::prelude::{PublicKeyCredential, RequestChallengeResponse};

use crate::{
    Peer, SharedState, api_error, authenticated_session,
    config::validate_host_name,
    crypto::{
        decode_b64, encode_b64, public_key_fingerprint, random_bytes,
        tunnel_auth_transcript, verify_p256_public_key_bytes, verify_p256_signature,
    },
    host_runtime::MAX_UPLOAD_BYTES,
    new_opaque_token, origin_is_valid, persist,
    protocol::{
        AgentAuth, AgentHello, AgentToHubControl, BrowserE2eeHello, BrowserSessionChallenge,
        FrameKind, HubAuthOk, HubChallenge, HubToAgentControl, JoinRequest, JoinResponse,
        MAX_UPLOAD_CHUNK_PLAIN_BYTES, MAX_WIRE_FRAME_BYTES, WIRE_VERSION, WireFrame,
    },
    session_is_active,
    store::EnrolledHost,
    to_completion, token_hash, touch_session,
};

const ENROLLMENT_TTL: Duration = Duration::from_secs(15 * 60);
const MAX_PENDING_ENROLLMENTS: usize = 16;
const AGENT_RPC_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_ENCRYPTED_CHUNK_WIRE: usize = MAX_UPLOAD_CHUNK_PLAIN_BYTES + 64;

pub struct HubRegistry {
    pending_enrollments: Mutex<HashMap<String, PendingEnrollment>>,
    online_hosts: Mutex<HashMap<Uuid, Arc<ConnectedHost>>>,
}

impl HubRegistry {
    pub fn new() -> Self {
        Self {
            pending_enrollments: Mutex::new(HashMap::new()),
            online_hosts: Mutex::new(HashMap::new()),
        }
    }

    pub async fn register_local_host(&self, host: Arc<ConnectedHost>) {
        self.online_hosts.lock().await.insert(host.host_id, host);
    }

    pub async fn disconnect_host(&self, host_id: Uuid) {
        if let Some(host) = self.online_hosts.lock().await.remove(&host_id) {
            host.shutdown_all().await;
        }
    }

    pub async fn close_browser_sessions_for_cookie(&self, session_hash: &[u8; 32]) {
        let hosts: Vec<Arc<ConnectedHost>> =
            self.online_hosts.lock().await.values().cloned().collect();
        for host in hosts {
            host.close_sessions_for_cookie(session_hash).await;
        }
    }

    pub async fn close_all_browser_sessions(&self) {
        let hosts: Vec<Arc<ConnectedHost>> =
            self.online_hosts.lock().await.values().cloned().collect();
        for host in hosts {
            host.shutdown_all().await;
        }
    }
}

struct PendingEnrollment {
    id: String,
    token_hash: [u8; 32],
    name: String,
    require_passkey: bool,
    require_fresh_auth: bool,
    expires_at: Instant,
}

pub struct ConnectedHost {
    pub host_id: Uuid,
    pub name: String,
    pub agent_public_key: String,
    pub agent_fingerprint: String,
    pub require_passkey: bool,
    pub require_fresh_auth: bool,
    pub os: String,
    pub arch: String,
    to_agent_tx: mpsc::Sender<WireFrame>,
    shutdown_notify: Arc<Notify>,
    control_task: Mutex<Option<tokio::task::JoinHandle<()>>>,
    sessions: Mutex<HashMap<Uuid, ActiveSessionSlot>>,
    pending_uploads: Mutex<HashMap<(Uuid, Uuid), oneshot::Sender<UploadSignal>>>,
    pending_passkey_syncs: Mutex<HashMap<Uuid, oneshot::Sender<PasskeySyncSignal>>>,
}

enum UploadSignal {
    Ack {
        ok: bool,
        error: Option<String>,
    },
    Result {
        ok: bool,
        encrypted_result: Option<Vec<u8>>,
    },
}

enum PasskeySyncSignal {
    Challenge { options: RequestChallengeResponse },
    Result { ok: bool, error: Option<String> },
}

enum SessionEvent {
    Challenge(Box<AgentToHubControl>),
    Ciphertext(Vec<u8>),
    Closed,
}

struct ActiveSessionSlot {
    browser_session_hash: [u8; 32],
    event_tx: mpsc::Sender<SessionEvent>,
}

impl ConnectedHost {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        host_id: Uuid,
        name: String,
        agent_public_key: String,
        agent_fingerprint: String,
        require_passkey: bool,
        require_fresh_auth: bool,
        os: String,
        arch: String,
        to_agent_tx: mpsc::Sender<WireFrame>,
    ) -> Arc<Self> {
        Arc::new(Self {
            host_id,
            name,
            agent_public_key,
            agent_fingerprint,
            require_passkey,
            require_fresh_auth,
            os,
            arch,
            to_agent_tx,
            shutdown_notify: Arc::new(Notify::new()),
            control_task: Mutex::new(None),
            sessions: Mutex::new(HashMap::new()),
            pending_uploads: Mutex::new(HashMap::new()),
            pending_passkey_syncs: Mutex::new(HashMap::new()),
        })
    }

    pub async fn set_task(&self, handle: tokio::task::JoinHandle<()>) {
        *self.control_task.lock().await = Some(handle);
    }

    pub async fn handle_from_agent(&self, frame: WireFrame) {
        match frame.kind {
            FrameKind::ControlJson => {
                let Ok(ctrl) = serde_json::from_slice::<AgentToHubControl>(&frame.payload) else {
                    return;
                };
                match ctrl {
                    AgentToHubControl::SessionChallenge { .. } => {
                        let tx = {
                            let sessions = self.sessions.lock().await;
                            sessions.get(&frame.session_id).map(|s| s.event_tx.clone())
                        };
                        if let Some(tx) = tx {
                            let _ = tx.send(SessionEvent::Challenge(Box::new(ctrl))).await;
                        }
                    }
                    AgentToHubControl::SessionClosed { .. } => {
                        let removed = self.sessions.lock().await.remove(&frame.session_id);
                        if let Some(slot) = removed {
                            let _ = slot.event_tx.send(SessionEvent::Closed).await;
                        }
                    }
                    AgentToHubControl::UploadAck {
                        upload_id,
                        seq: _,
                        ok,
                        error,
                    } => {
                        if let Some(waiter) = self
                            .pending_uploads
                            .lock()
                            .await
                            .remove(&(frame.session_id, upload_id))
                        {
                            let _ = waiter.send(UploadSignal::Ack { ok, error });
                        }
                    }
                    AgentToHubControl::UploadResult {
                        upload_id,
                        ok,
                        encrypted_result,
                        error: _,
                    } => {
                        if let Some(waiter) = self
                            .pending_uploads
                            .lock()
                            .await
                            .remove(&(frame.session_id, upload_id))
                        {
                            let _ = waiter.send(UploadSignal::Result {
                                ok,
                                encrypted_result,
                            });
                        }
                    }
                    AgentToHubControl::PasskeyUpdateChallenge {
                        request_id,
                        options,
                    } if frame.session_id.is_nil() => {
                        if let Some(waiter) =
                            self.pending_passkey_syncs.lock().await.remove(&request_id)
                        {
                            let _ = waiter.send(PasskeySyncSignal::Challenge { options });
                        }
                    }
                    AgentToHubControl::PasskeyUpdateResult {
                        request_id,
                        ok,
                        error,
                    } if frame.session_id.is_nil() => {
                        if let Some(waiter) =
                            self.pending_passkey_syncs.lock().await.remove(&request_id)
                        {
                            let _ = waiter.send(PasskeySyncSignal::Result { ok, error });
                        }
                    }
                    AgentToHubControl::Pong { .. } | AgentToHubControl::PasskeyUpdateChallenge { .. } | AgentToHubControl::PasskeyUpdateResult { .. } => {}
                }
            }
            FrameKind::AgentCiphertext => {
                // Strictly scope ciphertext delivery to sessions owned by THIS ConnectedHost!
                let tx = {
                    let sessions = self.sessions.lock().await;
                    sessions.get(&frame.session_id).map(|s| s.event_tx.clone())
                };
                if let Some(tx) = tx {
                    let _ = tx.send(SessionEvent::Ciphertext(frame.payload)).await;
                }
            }
            FrameKind::ClientCiphertext
            | FrameKind::SessionCredit
            | FrameKind::UploadChunk => {
                // Hub never accepts client-to-agent frames from an agent.
            }
        }
    }

    async fn close_sessions_for_cookie(&self, cookie_hash: &[u8; 32]) {
        let matching: Vec<Uuid> = {
            let sessions = self.sessions.lock().await;
            sessions
                .iter()
                .filter(|(_, slot)| &slot.browser_session_hash == cookie_hash)
                .map(|(sid, _)| *sid)
                .collect()
        };
        for sid in matching {
            if let Some(slot) = self.sessions.lock().await.remove(&sid) {
                let _ = slot.event_tx.send(SessionEvent::Closed).await;
            }
            let _ = self
                .send_control(sid, &HubToAgentControl::CloseSession)
                .await;
        }
    }

    async fn shutdown_all(&self) {
        self.shutdown_notify.notify_waiters();
        if let Some(handle) = self.control_task.lock().await.take() {
            handle.abort();
        }
        let drained: Vec<(Uuid, ActiveSessionSlot)> =
            self.sessions.lock().await.drain().collect();
        for (_sid, slot) in drained {
            let _ = slot.event_tx.send(SessionEvent::Closed).await;
        }
        self.pending_uploads.lock().await.clear();
        self.pending_passkey_syncs.lock().await.clear();
    }

    async fn send_control(&self, session_id: Uuid, msg: &HubToAgentControl) -> Result<(), ()> {
        let payload = serde_json::to_vec(msg).map_err(|_| ())?;
        self.to_agent_tx
            .send(WireFrame {
                kind: FrameKind::ControlJson,
                session_id,
                payload,
            })
            .await
            .map_err(|_| ())
    }
}

pub fn routes() -> Router<SharedState> {
    Router::new()
        .route("/api/hosts", get(list_hosts))
        .route("/api/hosts/enrollment", post(create_enrollment))
        .route("/api/hosts/{id}/policy", post(update_host_policy))
        .route("/api/hosts/{id}", delete(revoke_host))
        .route("/api/hosts/{id}/sync-passkeys/start", post(sync_passkeys_start))
        .route("/api/hosts/{id}/sync-passkeys/finish", post(sync_passkeys_finish))
        .route("/api/hosts/{id}/preflight", post(host_preflight))
        .route("/api/hosts/{id}/terminal", get(host_terminal_socket))
        .route("/api/hosts/{id}/upload/start", post(host_upload_start))
        .route("/api/hosts/{id}/upload/chunk", post(host_upload_chunk))
        .route("/api/hosts/{id}/upload/finish", post(host_upload_finish))
        .route("/api/agent/join", get(agent_join_socket))
        .route("/api/agent/ws", get(agent_tunnel_socket))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct HostView {
    id: Uuid,
    name: String,
    is_local: bool,
    online: bool,
    fingerprint: String,
    require_passkey: bool,
    require_fresh_auth: bool,
    os: Option<String>,
    arch: Option<String>,
}

async fn list_hosts(State(state): State<SharedState>, headers: HeaderMap) -> Response {
    if authenticated_session(&state, &headers, false).await.is_none() {
        return api_error(StatusCode::UNAUTHORIZED, "session_expired");
    }
    let persistent = state.persistent.lock().await;
    let online = state.hub.online_hosts.lock().await;

    let mut hosts = Vec::new();
    if let Some(local_id) = persistent.local_host_id
        && state.config.enable_local
        && let Some(conn) = online.get(&local_id)
    {
        hosts.push(HostView {
            id: conn.host_id,
            name: conn.name.clone(),
            is_local: true,
            online: true,
            fingerprint: conn.agent_fingerprint.clone(),
            require_passkey: conn.require_passkey,
            require_fresh_auth: conn.require_fresh_auth,
            os: Some(conn.os.clone()),
            arch: Some(conn.arch.clone()),
        });
    }

    for enrolled in &persistent.hosts {
        let conn = online.get(&enrolled.id);
        hosts.push(HostView {
            id: enrolled.id,
            name: enrolled.name.clone(),
            is_local: false,
            online: conn.is_some(),
            fingerprint: enrolled.agent_fingerprint.clone(),
            require_passkey: enrolled.require_passkey || conn.is_some_and(|c| c.require_passkey),
            require_fresh_auth: enrolled.require_fresh_auth,
            os: conn.map(|c| c.os.clone()),
            arch: conn.map(|c| c.arch.clone()),
        });
    }

    Json(json!({ "hosts": hosts })).into_response()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct EnrollmentRequest {
    name: String,
    #[serde(default)]
    require_passkey: bool,
    #[serde(default)]
    require_fresh_auth: bool,
}

async fn create_enrollment(
    State(state): State<SharedState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if !origin_is_valid(&state, &headers) {
        return api_error(StatusCode::FORBIDDEN, "origin_rejected");
    }
    if authenticated_session(&state, &headers, true).await.is_none() {
        return api_error(StatusCode::UNAUTHORIZED, "recent_passkey_sign_in_required");
    }
    let Ok(req) = serde_json::from_slice::<EnrollmentRequest>(&body) else {
        return api_error(StatusCode::BAD_REQUEST, "invalid_request_body");
    };
    if let Err(_err) = validate_host_name(&req.name) {
        return api_error(StatusCode::BAD_REQUEST, "invalid_host_name");
    }

    let (hub_pubkey_b64, hub_fingerprint) = {
        let persistent = state.persistent.lock().await;
        if persistent.hosts.iter().any(|h| h.name == req.name)
            || (state.config.enable_local && state.config.host_name == req.name)
        {
            return api_error(StatusCode::CONFLICT, "host_name_already_exists");
        }
        let Ok(hub_key) = persistent.hub_identity() else {
            return api_error(StatusCode::INTERNAL_SERVER_ERROR, "hub_key_unavailable");
        };
        (hub_key.public_key_b64(), hub_key.fingerprint())
    };

    let token = new_opaque_token();
    let enrollment_id = new_opaque_token();
    let now = Instant::now();
    let mut pending = state.hub.pending_enrollments.lock().await;
    pending.retain(|_, item| item.expires_at > now);
    if pending.len() >= MAX_PENDING_ENROLLMENTS {
        return api_error(StatusCode::TOO_MANY_REQUESTS, "too_many_pending_enrollments");
    }
    if pending.values().any(|item| item.name == req.name) {
        return api_error(StatusCode::CONFLICT, "enrollment_already_pending_for_name");
    }

    pending.insert(
        enrollment_id,
        PendingEnrollment {
            id: token[..8].to_owned(),
            token_hash: token_hash(&token),
            name: req.name.clone(),
            require_passkey: req.require_passkey,
            require_fresh_auth: req.require_fresh_auth,
            expires_at: now + ENROLLMENT_TTL,
        },
    );

    Json(json!({
        "token": token,
        "name": req.name,
        "expiresInSeconds": ENROLLMENT_TTL.as_secs(),
        "hubOrigin": state.config.origin_header,
        "hubPublicKey": hub_pubkey_b64,
        "hubKeyFingerprint": hub_fingerprint,
    }))
    .into_response()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PolicyUpdateRequest {
    require_fresh_auth: Option<bool>,
    require_passkey: Option<bool>,
}

async fn update_host_policy(
    State(state): State<SharedState>,
    AxumPath(host_id): AxumPath<Uuid>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    to_completion(update_host_policy_now(state, host_id, headers, body)).await
}

async fn update_host_policy_now(
    state: SharedState,
    host_id: Uuid,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if !origin_is_valid(&state, &headers) {
        return api_error(StatusCode::FORBIDDEN, "origin_rejected");
    }
    if authenticated_session(&state, &headers, true).await.is_none() {
        return api_error(StatusCode::UNAUTHORIZED, "recent_passkey_sign_in_required");
    }
    let Ok(req) = serde_json::from_slice::<PolicyUpdateRequest>(&body) else {
        return api_error(StatusCode::BAD_REQUEST, "invalid_request_body");
    };

    let mut persistent = state.persistent.lock().await;
    let Some(host) = persistent.hosts.iter_mut().find(|h| h.id == host_id) else {
        return api_error(StatusCode::NOT_FOUND, "host_not_found");
    };
    let old = host.clone();
    if let Some(fresh) = req.require_fresh_auth {
        host.require_fresh_auth = fresh;
    }
    if let Some(passkey) = req.require_passkey {
        host.require_passkey = passkey;
    }
    if persist(&state, &persistent).await.is_err() {
        if let Some(h) = persistent.hosts.iter_mut().find(|h| h.id == host_id) {
            *h = old;
        }
        return api_error(StatusCode::INTERNAL_SERVER_ERROR, "state_persistence_failed");
    }
    drop(persistent);

    // If online, update policy in live connection (or require reconnect to reflect passkey enforcement).
    if req.require_passkey.is_some() {
        state.hub.disconnect_host(host_id).await;
    }
    Json(json!({ "ok": true })).into_response()
}

async fn revoke_host(
    State(state): State<SharedState>,
    AxumPath(host_id): AxumPath<Uuid>,
    headers: HeaderMap,
) -> Response {
    to_completion(revoke_host_now(state, host_id, headers)).await
}

async fn revoke_host_now(state: SharedState, host_id: Uuid, headers: HeaderMap) -> Response {
    if !origin_is_valid(&state, &headers) {
        return api_error(StatusCode::FORBIDDEN, "origin_rejected");
    }
    if authenticated_session(&state, &headers, true).await.is_none() {
        return api_error(StatusCode::UNAUTHORIZED, "recent_passkey_sign_in_required");
    }

    let mut persistent = state.persistent.lock().await;
    let Some(pos) = persistent.hosts.iter().position(|h| h.id == host_id) else {
        return api_error(StatusCode::NOT_FOUND, "host_not_found");
    };
    let removed = persistent.hosts.remove(pos);
    if persist(&state, &persistent).await.is_err() {
        persistent.hosts.insert(pos, removed);
        return api_error(StatusCode::INTERNAL_SERVER_ERROR, "state_persistence_failed");
    }
    drop(persistent);

    state.hub.disconnect_host(host_id).await;
    Json(json!({ "ok": true })).into_response()
}

async fn sync_passkeys_start(
    State(state): State<SharedState>,
    AxumPath(host_id): AxumPath<Uuid>,
    headers: HeaderMap,
) -> Response {
    if !origin_is_valid(&state, &headers) {
        return api_error(StatusCode::FORBIDDEN, "origin_rejected");
    }
    if authenticated_session(&state, &headers, true).await.is_none() {
        return api_error(StatusCode::UNAUTHORIZED, "recent_passkey_sign_in_required");
    }

    let Some(host) = state.hub.online_hosts.lock().await.get(&host_id).cloned() else {
        return api_error(StatusCode::SERVICE_UNAVAILABLE, "host_offline");
    };
    let (user_id, passkeys) = {
        let p = state.persistent.lock().await;
        (p.user_id, p.passkey_keys())
    };
    let request_id = Uuid::new_v4();
    let (tx, rx) = oneshot::channel();
    host.pending_passkey_syncs.lock().await.insert(request_id, tx);

    if host
        .send_control(
            Uuid::nil(),
            &HubToAgentControl::ProposePasskeyUpdate {
                request_id,
                user_id,
                passkeys,
            },
        )
        .await
        .is_err()
    {
        host.pending_passkey_syncs.lock().await.remove(&request_id);
        return api_error(StatusCode::BAD_GATEWAY, "host_send_failed");
    }

    match timeout(AGENT_RPC_TIMEOUT, rx).await {
        Ok(Ok(PasskeySyncSignal::Challenge { options })) => {
            Json(json!({ "requestId": request_id, "options": options })).into_response()
        }
        Ok(Ok(PasskeySyncSignal::Result { error, .. })) => api_error(
            StatusCode::BAD_REQUEST,
            if error.as_deref() == Some("no_existing_pinned_passkey_rejoin_required") {
                "no_existing_pinned_passkey_rejoin_required"
            } else {
                "passkey_sync_rejected"
            },
        ),
        _ => {
            host.pending_passkey_syncs.lock().await.remove(&request_id);
            api_error(StatusCode::GATEWAY_TIMEOUT, "passkey_sync_timeout")
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SyncPasskeysFinishRequest {
    request_id: Uuid,
    credential: PublicKeyCredential,
}

async fn sync_passkeys_finish(
    State(state): State<SharedState>,
    AxumPath(host_id): AxumPath<Uuid>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if !origin_is_valid(&state, &headers) {
        return api_error(StatusCode::FORBIDDEN, "origin_rejected");
    }
    if authenticated_session(&state, &headers, true).await.is_none() {
        return api_error(StatusCode::UNAUTHORIZED, "recent_passkey_sign_in_required");
    }
    let Ok(req) = serde_json::from_slice::<SyncPasskeysFinishRequest>(&body) else {
        return api_error(StatusCode::BAD_REQUEST, "invalid_request_body");
    };
    let Some(host) = state.hub.online_hosts.lock().await.get(&host_id).cloned() else {
        return api_error(StatusCode::SERVICE_UNAVAILABLE, "host_offline");
    };
    let (tx, rx) = oneshot::channel();
    host.pending_passkey_syncs
        .lock()
        .await
        .insert(req.request_id, tx);

    if host
        .send_control(
            Uuid::nil(),
            &HubToAgentControl::CompletePasskeyUpdate {
                request_id: req.request_id,
                credential: req.credential,
            },
        )
        .await
        .is_err()
    {
        host.pending_passkey_syncs
            .lock()
            .await
            .remove(&req.request_id);
        return api_error(StatusCode::BAD_GATEWAY, "host_send_failed");
    }

    match timeout(AGENT_RPC_TIMEOUT, rx).await {
        Ok(Ok(PasskeySyncSignal::Result { ok: true, .. })) => {
            Json(json!({ "ok": true })).into_response()
        }
        Ok(Ok(PasskeySyncSignal::Result { ok: false, .. })) => {
            api_error(StatusCode::UNAUTHORIZED, "pinned_passkey_verification_failed")
        }
        _ => {
            host.pending_passkey_syncs
                .lock()
                .await
                .remove(&req.request_id);
            api_error(StatusCode::GATEWAY_TIMEOUT, "passkey_sync_timeout")
        }
    }
}

async fn host_preflight(
    State(state): State<SharedState>,
    AxumPath(host_id): AxumPath<Uuid>,
    headers: HeaderMap,
) -> Response {
    if !origin_is_valid(&state, &headers) {
        return api_error(StatusCode::FORBIDDEN, "origin_rejected");
    }
    let Some(host) = state.hub.online_hosts.lock().await.get(&host_id).cloned() else {
        return api_error(StatusCode::SERVICE_UNAVAILABLE, "host_offline");
    };
    if authenticated_session(&state, &headers, host.require_fresh_auth)
        .await
        .is_none()
    {
        return api_error(
            StatusCode::UNAUTHORIZED,
            if host.require_fresh_auth {
                "recent_passkey_sign_in_required"
            } else {
                "session_expired"
            },
        );
    }
    Json(json!({
        "ok": true,
        "id": host.host_id,
        "name": host.name,
        "fingerprint": host.agent_fingerprint,
        "requirePasskey": host.require_passkey,
    }))
    .into_response()
}

async fn host_terminal_socket(
    State(state): State<SharedState>,
    peer: Peer,
    AxumPath(host_id): AxumPath<Uuid>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Result<Response, StatusCode> {
    if !origin_is_valid(&state, &headers) {
        return Err(StatusCode::FORBIDDEN);
    }
    let host = state
        .hub
        .online_hosts
        .lock()
        .await
        .get(&host_id)
        .cloned()
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    let session_hash = authenticated_session(&state, &headers, host.require_fresh_auth)
        .await
        .ok_or(StatusCode::UNAUTHORIZED)?;

    Ok(ws
        .max_message_size(MAX_WIRE_FRAME_BYTES)
        .max_frame_size(MAX_WIRE_FRAME_BYTES)
        .on_upgrade(move |socket| async move {
            handle_browser_host_ws(socket, state, peer, host, session_hash).await;
        })
        .into_response())
}

async fn handle_browser_host_ws(
    mut socket: WebSocket,
    state: SharedState,
    peer: Peer,
    host: Arc<ConnectedHost>,
    browser_session_hash: [u8; 32],
) {
    // Expect initial E2EE hello from browser.
    let hello_msg = match timeout(Duration::from_secs(10), socket.recv()).await {
        Ok(Some(Ok(Message::Text(text)))) => text,
        _ => {
            let _ = socket.close().await;
            return;
        }
    };
    let Ok(hello) = serde_json::from_str::<BrowserE2eeHello>(hello_msg.as_str()) else {
        let _ = socket.close().await;
        return;
    };
    if !(1..=500).contains(&hello.cols) || !(1..=250).contains(&hello.rows) {
        let _ = socket.close().await;
        return;
    }

    let session_id = Uuid::new_v4();
    let (event_tx, mut event_rx) = mpsc::channel(64);
    host.sessions.lock().await.insert(
        session_id,
        ActiveSessionSlot {
            browser_session_hash,
            event_tx,
        },
    );

    if host
        .send_control(
            session_id,
            &HubToAgentControl::OpenSession {
                client_ephemeral_pubkey: hello.client_ephemeral_pubkey,
                cols: hello.cols,
                rows: hello.rows,
            },
        )
        .await
        .is_err()
    {
        host.sessions.lock().await.remove(&session_id);
        let _ = socket.close().await;
        return;
    }

    // Wait for Agent SessionChallenge before entering steady-state relay.
    let control = match timeout(AGENT_RPC_TIMEOUT, event_rx.recv()).await {
        Ok(Some(SessionEvent::Challenge(control))) => Some(*control),
        _ => None,
    };
    let challenge = match control {
        Some(AgentToHubControl::SessionChallenge {
            agent_ephemeral_pubkey,
            signature,
            require_passkey,
            webauthn_options,
        }) => BrowserSessionChallenge {
            kind: "e2ee-challenge".to_owned(),
            session_id,
            host_id: host.host_id,
            host_name: host.name.clone(),
            agent_public_key: host.agent_public_key.clone(),
            agent_fingerprint: host.agent_fingerprint.clone(),
            agent_ephemeral_pubkey,
            signature,
            require_passkey: host.require_passkey || require_passkey,
            webauthn_options,
        },
        _ => {
            host.sessions.lock().await.remove(&session_id);
            let _ = host
                .send_control(session_id, &HubToAgentControl::CloseSession)
                .await;
            let _ = socket.close().await;
            return;
        }
    };

    let Ok(challenge_json) = serde_json::to_string(&challenge) else {
        host.sessions.lock().await.remove(&session_id);
        let _ = host
            .send_control(session_id, &HubToAgentControl::CloseSession)
            .await;
        return;
    };

    let (mut sender, mut receiver) = socket.split();
    if sender
        .send(Message::Text(challenge_json.into()))
        .await
        .is_err()
    {
        host.sessions.lock().await.remove(&session_id);
        let _ = host
            .send_control(session_id, &HubToAgentControl::CloseSession)
            .await;
        return;
    }

    tracing::info!(%peer, host = %host.name, "terminal opened");
    let mut heartbeat = interval(Duration::from_secs(15));
    heartbeat.reset();
    let mut last_pong = Instant::now();

    loop {
        tokio::select! {
            ev = event_rx.recv() => {
                match ev {
                    Some(SessionEvent::Ciphertext(bytes)) => {
                        let len = bytes.len() as u32;
                        if sender.send(Message::Binary(Bytes::from(bytes))).await.is_err() {
                            break;
                        }
                        if let Ok(credit_bytes) = WireFrame::credit(session_id, len)
                            && let Ok(credit_frame) = WireFrame::decode(&credit_bytes)
                        {
                            let _ = host.to_agent_tx.send(credit_frame).await;
                        }
                    }
                    Some(SessionEvent::Closed) | None => {
                        break;
                    }
                    Some(SessionEvent::Challenge(_)) => {
                        break;
                    }
                }
            }
            incoming = receiver.next() => {
                match incoming {
                    Some(Ok(Message::Binary(bytes))) => {
                        last_pong = Instant::now();
                        touch_session(&state, &browser_session_hash).await;
                        if host.to_agent_tx.send(WireFrame {
                            kind: FrameKind::ClientCiphertext,
                            session_id,
                            payload: bytes.to_vec(),
                        }).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(Message::Ping(payload))) => {
                        last_pong = Instant::now();
                        if sender.send(Message::Pong(payload)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(Message::Pong(_))) => {
                        last_pong = Instant::now();
                    }
                    Some(Ok(Message::Close(_))) | None | Some(Err(_)) | Some(Ok(Message::Text(_))) => {
                        break;
                    }
                }
            }
            _ = heartbeat.tick() => {
                if !session_is_active(&state, &browser_session_hash).await {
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

    tracing::info!(%peer, host = %host.name, "terminal closed");
    let _ = timeout(Duration::from_secs(1), sender.send(Message::Close(None))).await;
    host.sessions.lock().await.remove(&session_id);
    let _ = host
        .send_control(session_id, &HubToAgentControl::CloseSession)
        .await;
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UploadStartRequest {
    session_id: Uuid,
    upload_id: Uuid,
    total_bytes: u64,
    encrypted_meta: Vec<u8>,
}

async fn host_upload_start(
    State(state): State<SharedState>,
    AxumPath(host_id): AxumPath<Uuid>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if !origin_is_valid(&state, &headers) {
        return api_error(StatusCode::FORBIDDEN, "origin_rejected");
    }
    let Some(session_hash) = authenticated_session(&state, &headers, false).await else {
        return api_error(StatusCode::UNAUTHORIZED, "session_expired");
    };
    let Ok(req) = serde_json::from_slice::<UploadStartRequest>(&body) else {
        return api_error(StatusCode::BAD_REQUEST, "invalid_request_body");
    };
    if req.total_bytes > MAX_UPLOAD_BYTES {
        return api_error(StatusCode::PAYLOAD_TOO_LARGE, "upload_exceeds_50_MiB");
    }
    if req.encrypted_meta.len() > 4096 {
        return api_error(StatusCode::BAD_REQUEST, "invalid_upload_metadata");
    }
    let Some(host) = state.hub.online_hosts.lock().await.get(&host_id).cloned() else {
        return api_error(StatusCode::SERVICE_UNAVAILABLE, "host_offline");
    };
    if !session_belongs_to_cookie(&host, req.session_id, &session_hash).await {
        return api_error(StatusCode::FORBIDDEN, "session_mismatch");
    }

    let (tx, rx) = oneshot::channel();
    {
        let mut pending = host.pending_uploads.lock().await;
        if pending.len() >= 64 || pending.contains_key(&(req.session_id, req.upload_id)) {
            return api_error(StatusCode::TOO_MANY_REQUESTS, "too_many_pending_uploads");
        }
        pending.insert((req.session_id, req.upload_id), tx);
    }

    if host
        .send_control(
            req.session_id,
            &HubToAgentControl::UploadStart {
                upload_id: req.upload_id,
                total_bytes: req.total_bytes,
                encrypted_meta: req.encrypted_meta,
            },
        )
        .await
        .is_err()
    {
        host.pending_uploads
            .lock()
            .await
            .remove(&(req.session_id, req.upload_id));
        return api_error(StatusCode::BAD_GATEWAY, "host_send_failed");
    }

    match timeout(AGENT_RPC_TIMEOUT, rx).await {
        Ok(Ok(UploadSignal::Ack { ok: true, .. })) => Json(json!({ "ok": true })).into_response(),
        Ok(Ok(UploadSignal::Ack {
            ok: false, error, ..
        })) => {
            let code = match error.as_deref() {
                Some("invalid_filename") => "invalid_filename",
                Some("exceeds_50_MiB") => "upload_exceeds_50_MiB",
                _ => "upload_start_rejected",
            };
            api_error(StatusCode::BAD_REQUEST, code)
        }
        _ => {
            host.pending_uploads
                .lock()
                .await
                .remove(&(req.session_id, req.upload_id));
            let _ = host
                .send_control(
                    req.session_id,
                    &HubToAgentControl::UploadAbort {
                        upload_id: req.upload_id,
                    },
                )
                .await;
            api_error(StatusCode::GATEWAY_TIMEOUT, "upload_start_timeout")
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UploadChunkQuery {
    session_id: Uuid,
    upload_id: Uuid,
    seq: u64,
}

async fn host_upload_chunk(
    State(state): State<SharedState>,
    AxumPath(host_id): AxumPath<Uuid>,
    Query(query): Query<UploadChunkQuery>,
    request: Request,
) -> Response {
    if !origin_is_valid(&state, request.headers()) {
        return api_error(StatusCode::FORBIDDEN, "origin_rejected");
    }
    let Some(session_hash) = authenticated_session(&state, request.headers(), false).await else {
        return api_error(StatusCode::UNAUTHORIZED, "session_expired");
    };
    if query.seq == 0 {
        return api_error(StatusCode::BAD_REQUEST, "invalid_chunk_seq");
    }
    let Some(host) = state.hub.online_hosts.lock().await.get(&host_id).cloned() else {
        return api_error(StatusCode::SERVICE_UNAVAILABLE, "host_offline");
    };
    if !session_belongs_to_cookie(&host, query.session_id, &session_hash).await {
        return api_error(StatusCode::FORBIDDEN, "session_mismatch");
    }

    let Ok(bytes) = axum::body::to_bytes(request.into_body(), MAX_ENCRYPTED_CHUNK_WIRE).await else {
        return api_error(StatusCode::PAYLOAD_TOO_LARGE, "upload_chunk_too_large");
    };
    let Ok(encoded) = WireFrame::upload_chunk(query.session_id, query.upload_id, query.seq, &bytes) else {
        return api_error(StatusCode::BAD_REQUEST, "invalid_upload_chunk");
    };
    let Ok(frame) = WireFrame::decode(&encoded) else {
        return api_error(StatusCode::INTERNAL_SERVER_ERROR, "frame_encode_failed");
    };

    let (tx, rx) = oneshot::channel();
    {
        let mut pending = host.pending_uploads.lock().await;
        if pending.contains_key(&(query.session_id, query.upload_id)) {
            return api_error(StatusCode::CONFLICT, "upload_operation_in_flight");
        }
        pending.insert((query.session_id, query.upload_id), tx);
    }

    if host.to_agent_tx.send(frame).await.is_err() {
        host.pending_uploads
            .lock()
            .await
            .remove(&(query.session_id, query.upload_id));
        return api_error(StatusCode::BAD_GATEWAY, "host_send_failed");
    }

    match timeout(AGENT_RPC_TIMEOUT, rx).await {
        Ok(Ok(UploadSignal::Ack { ok: true, .. })) => Json(json!({ "ok": true })).into_response(),
        Ok(Ok(UploadSignal::Ack { ok: false, .. })) => {
            api_error(StatusCode::BAD_REQUEST, "upload_chunk_rejected")
        }
        _ => {
            host.pending_uploads
                .lock()
                .await
                .remove(&(query.session_id, query.upload_id));
            let _ = host
                .send_control(
                    query.session_id,
                    &HubToAgentControl::UploadAbort {
                        upload_id: query.upload_id,
                    },
                )
                .await;
            api_error(StatusCode::GATEWAY_TIMEOUT, "upload_chunk_timeout")
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UploadFinishRequest {
    session_id: Uuid,
    upload_id: Uuid,
}

async fn host_upload_finish(
    State(state): State<SharedState>,
    AxumPath(host_id): AxumPath<Uuid>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if !origin_is_valid(&state, &headers) {
        return api_error(StatusCode::FORBIDDEN, "origin_rejected");
    }
    let Some(session_hash) = authenticated_session(&state, &headers, false).await else {
        return api_error(StatusCode::UNAUTHORIZED, "session_expired");
    };
    let Ok(req) = serde_json::from_slice::<UploadFinishRequest>(&body) else {
        return api_error(StatusCode::BAD_REQUEST, "invalid_request_body");
    };
    let Some(host) = state.hub.online_hosts.lock().await.get(&host_id).cloned() else {
        return api_error(StatusCode::SERVICE_UNAVAILABLE, "host_offline");
    };
    if !session_belongs_to_cookie(&host, req.session_id, &session_hash).await {
        return api_error(StatusCode::FORBIDDEN, "session_mismatch");
    }

    let (tx, rx) = oneshot::channel();
    {
        let mut pending = host.pending_uploads.lock().await;
        if pending.contains_key(&(req.session_id, req.upload_id)) {
            return api_error(StatusCode::CONFLICT, "upload_operation_in_flight");
        }
        pending.insert((req.session_id, req.upload_id), tx);
    }

    if host
        .send_control(
            req.session_id,
            &HubToAgentControl::UploadFinish {
                upload_id: req.upload_id,
            },
        )
        .await
        .is_err()
    {
        host.pending_uploads
            .lock()
            .await
            .remove(&(req.session_id, req.upload_id));
        return api_error(StatusCode::BAD_GATEWAY, "host_send_failed");
    }

    match timeout(AGENT_RPC_TIMEOUT, rx).await {
        Ok(Ok(UploadSignal::Result {
            ok: true,
            encrypted_result: Some(encrypted_result),
            ..
        })) => Json(json!({ "encryptedResult": encrypted_result })).into_response(),
        Ok(Ok(UploadSignal::Result { ok: false, .. })) => {
            api_error(StatusCode::BAD_REQUEST, "upload_finish_rejected")
        }
        _ => {
            host.pending_uploads
                .lock()
                .await
                .remove(&(req.session_id, req.upload_id));
            api_error(StatusCode::GATEWAY_TIMEOUT, "upload_finish_timeout")
        }
    }
}

async fn session_belongs_to_cookie(
    host: &ConnectedHost,
    session_id: Uuid,
    cookie_hash: &[u8; 32],
) -> bool {
    let sessions = host.sessions.lock().await;
    sessions
        .get(&session_id)
        .is_some_and(|slot| &slot.browser_session_hash == cookie_hash)
}

async fn agent_join_socket(
    State(state): State<SharedState>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Result<Response, StatusCode> {
    // Reject browser-initiated WebSockets to agent endpoints.
    if headers.contains_key(header::ORIGIN) {
        return Err(StatusCode::FORBIDDEN);
    }
    Ok(ws
        .max_message_size(64 * 1024)
        .max_frame_size(64 * 1024)
        .on_upgrade(move |socket| async move {
            handle_agent_join(socket, state).await;
        })
        .into_response())
}

async fn handle_agent_join(mut socket: WebSocket, state: SharedState) {
    let msg = match timeout(Duration::from_secs(10), socket.recv()).await {
        Ok(Some(Ok(Message::Text(text)))) => text,
        _ => {
            let _ = socket.close().await;
            return;
        }
    };
    let Ok(req) = serde_json::from_str::<JoinRequest>(msg.as_str()) else {
        let _ = socket
            .send(Message::Text(
                json!({ "error": "invalid_join_request" })
                    .to_string()
                    .into(),
            ))
            .await;
        return;
    };

    let Ok(agent_pub_bytes) = decode_b64(&req.agent_public_key) else {
        let _ = socket
            .send(Message::Text(
                json!({ "error": "invalid_agent_public_key" })
                    .to_string()
                    .into(),
            ))
            .await;
        return;
    };
    if verify_p256_public_key_bytes(&agent_pub_bytes).is_err() {
        let _ = socket
            .send(Message::Text(
                json!({ "error": "invalid_agent_public_key" })
                    .to_string()
                    .into(),
            ))
            .await;
        return;
    }

    let candidate_hash = token_hash(&req.token);
    let now = Instant::now();
    let matched = {
        let mut pending = state.hub.pending_enrollments.lock().await;
        pending.retain(|_, item| item.expires_at > now);
        let key = pending
            .iter()
            .find(|(_, item)| bool::from(candidate_hash.ct_eq(&item.token_hash)))
            .map(|(k, _)| k.clone());
        key.and_then(|k| pending.remove(&k))
    };

    let Some(enrollment) = matched else {
        let _ = socket
            .send(Message::Text(
                json!({ "error": "enrollment_token_invalid_or_expired" })
                    .to_string()
                    .into(),
            ))
            .await;
        return;
    };
    let _ = &enrollment.id;

    let agent_fingerprint = public_key_fingerprint(&agent_pub_bytes);
    let host_id = Uuid::new_v4();
    let created_at_epoch_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let enrolled_host = EnrolledHost {
        id: host_id,
        name: enrollment.name.clone(),
        agent_public_key: req.agent_public_key.clone(),
        agent_fingerprint,
        require_passkey: enrollment.require_passkey || req.require_passkey,
        require_fresh_auth: enrollment.require_fresh_auth,
        created_at_epoch_secs,
    };

    let (hub_public_key, operator_user_id, operator_passkeys) = {
        let mut persistent = state.persistent.lock().await;
        if persistent.hosts.iter().any(|h| h.name == enrolled_host.name) {
            let _ = socket
                .send(Message::Text(
                    json!({ "error": "host_name_already_exists" })
                        .to_string()
                        .into(),
                ))
                .await;
            return;
        }
        let Ok(hub_key) = persistent.hub_identity() else {
            let _ = socket
                .send(Message::Text(
                    json!({ "error": "hub_key_unavailable" }).to_string().into(),
                ))
                .await;
            return;
        };
        persistent.hosts.push(enrolled_host.clone());
        if persist(&state, &persistent).await.is_err() {
            persistent.hosts.pop();
            let _ = socket
                .send(Message::Text(
                    json!({ "error": "state_persistence_failed" })
                        .to_string()
                        .into(),
                ))
                .await;
            return;
        }
        (
            hub_key.public_key_b64(),
            persistent.user_id,
            persistent.passkey_keys(),
        )
    };

    let resp = JoinResponse {
        host_id,
        name: enrolled_host.name,
        hub_public_key,
        origin: state.config.origin_header.clone(),
        rp_id: state.config.rp_id.clone(),
        operator_user_id,
        operator_passkeys,
        require_passkey: enrolled_host.require_passkey,
    };
    if let Ok(json) = serde_json::to_string(&resp) {
        let _ = socket.send(Message::Text(json.into())).await;
    }
    let _ = socket.close().await;
}

async fn agent_tunnel_socket(
    State(state): State<SharedState>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Result<Response, StatusCode> {
    // Reject browser-initiated WebSockets to agent endpoints.
    if headers.contains_key(header::ORIGIN) {
        return Err(StatusCode::FORBIDDEN);
    }
    Ok(ws
        .max_message_size(MAX_WIRE_FRAME_BYTES)
        .max_frame_size(MAX_WIRE_FRAME_BYTES)
        .on_upgrade(move |socket| async move {
            handle_agent_tunnel(socket, state).await;
        })
        .into_response())
}

async fn handle_agent_tunnel(mut socket: WebSocket, state: SharedState) {
    let hello_msg = match timeout(Duration::from_secs(10), socket.recv()).await {
        Ok(Some(Ok(Message::Text(text)))) => text,
        _ => {
            let _ = socket.close().await;
            return;
        }
    };
    let Ok(hello) = serde_json::from_str::<AgentHello>(hello_msg.as_str()) else {
        let _ = socket.close().await;
        return;
    };
    if hello.protocol_version != WIRE_VERSION as u16 {
        let _ = socket.close().await;
        return;
    }
    let Ok(agent_nonce_vec) = decode_b64(&hello.agent_nonce) else {
        let _ = socket.close().await;
        return;
    };
    let Ok(agent_nonce): Result<[u8; 32], _> = agent_nonce_vec.try_into() else {
        let _ = socket.close().await;
        return;
    };

    let (enrolled, hub_key) = {
        let persistent = state.persistent.lock().await;
        let Some(host) = persistent.hosts.iter().find(|h| h.id == hello.host_id).cloned() else {
            let _ = socket.close().await;
            return;
        };
        let Ok(hub_key) = persistent.hub_identity() else {
            let _ = socket.close().await;
            return;
        };
        (host, hub_key)
    };

    let Ok(hub_nonce) = random_bytes::<32>() else {
        let _ = socket.close().await;
        return;
    };
    let hub_transcript =
        tunnel_auth_transcript(b"shellgate-hub-v1", enrolled.id, &hub_nonce, &agent_nonce);
    let Ok(hub_sig) = hub_key.sign(&hub_transcript) else {
        let _ = socket.close().await;
        return;
    };
    let challenge = HubChallenge {
        hub_nonce: encode_b64(&hub_nonce),
        hub_public_key: hub_key.public_key_b64(),
        signature: encode_b64(&hub_sig),
    };
    let Ok(challenge_json) = serde_json::to_string(&challenge) else {
        return;
    };
    if socket
        .send(Message::Text(challenge_json.into()))
        .await
        .is_err()
    {
        return;
    }

    let auth_msg = match timeout(Duration::from_secs(10), socket.recv()).await {
        Ok(Some(Ok(Message::Text(text)))) => text,
        _ => {
            let _ = socket.close().await;
            return;
        }
    };
    let Ok(auth) = serde_json::from_str::<AgentAuth>(auth_msg.as_str()) else {
        let _ = socket.close().await;
        return;
    };
    let Ok(agent_pub) = decode_b64(&enrolled.agent_public_key) else {
        return;
    };
    let Ok(agent_sig) = decode_b64(&auth.signature) else {
        let _ = socket.close().await;
        return;
    };
    let agent_transcript =
        tunnel_auth_transcript(b"shellgate-agent-v1", enrolled.id, &hub_nonce, &agent_nonce);
    if verify_p256_signature(&agent_pub, &agent_transcript, &agent_sig).is_err() {
        let _ = socket.close().await;
        return;
    }

    // Re-verify host wasn't revoked during handshake.
    let current_enrolled = {
        let persistent = state.persistent.lock().await;
        persistent.hosts.iter().find(|h| h.id == enrolled.id).cloned()
    };
    let Some(current_enrolled) = current_enrolled else {
        let _ = socket.close().await;
        return;
    };

    let auth_ok = HubAuthOk {
        host_name: current_enrolled.name.clone(),
        require_passkey: current_enrolled.require_passkey,
    };
    let Ok(ok_json) = serde_json::to_string(&auth_ok) else {
        return;
    };
    if socket.send(Message::Text(ok_json.into())).await.is_err() {
        return;
    }

    let (to_agent_tx, mut to_agent_rx) = mpsc::channel::<WireFrame>(256);
    let connected = ConnectedHost::new(
        current_enrolled.id,
        current_enrolled.name,
        current_enrolled.agent_public_key,
        current_enrolled.agent_fingerprint,
        current_enrolled.require_passkey,
        current_enrolled.require_fresh_auth,
        auth.os,
        auth.arch,
        to_agent_tx,
    );

    let previous = {
        let mut online = state.hub.online_hosts.lock().await;
        online.insert(connected.host_id, connected.clone())
    };
    if let Some(prev) = previous {
        prev.shutdown_all().await;
    }

    let (mut sender, mut receiver) = socket.split();
    let mut heartbeat = interval(Duration::from_secs(15));
    heartbeat.reset();
    let mut last_pong = Instant::now();
    let shutdown = connected.shutdown_notify.notified();
    tokio::pin!(shutdown);

    loop {
        tokio::select! {
            _ = &mut shutdown => {
                break;
            }
            out = to_agent_rx.recv() => {
                let Some(frame) = out else {
                    break;
                };
                let Ok(encoded) = frame.encode() else {
                    continue;
                };
                if sender.send(Message::Binary(encoded.into())).await.is_err() {
                    break;
                }
            }
            incoming = receiver.next() => {
                match incoming {
                    Some(Ok(Message::Binary(bytes))) => {
                        last_pong = Instant::now();
                        let Ok(frame) = WireFrame::decode(&bytes) else {
                            break;
                        };
                        connected.handle_from_agent(frame).await;
                    }
                    Some(Ok(Message::Ping(payload))) => {
                        last_pong = Instant::now();
                        if sender.send(Message::Pong(payload)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(Message::Pong(_))) => {
                        last_pong = Instant::now();
                    }
                    Some(Ok(Message::Close(_))) | None | Some(Err(_)) | Some(Ok(Message::Text(_))) => {
                        break;
                    }
                }
            }
            _ = heartbeat.tick() => {
                if Instant::now().duration_since(last_pong) > Duration::from_secs(30)
                    || sender.send(Message::Ping(Bytes::new())).await.is_err()
                {
                    break;
                }
            }
        }
    }

    // Only remove ourselves if we are still the registered connection for host_id.
    let mut online = state.hub.online_hosts.lock().await;
    if online
        .get(&connected.host_id)
        .is_some_and(|current| Arc::ptr_eq(current, &connected))
    {
        online.remove(&connected.host_id);
    }
    drop(online);
    connected.shutdown_all().await;
    let _ = timeout(Duration::from_secs(1), sender.send(Message::Close(None))).await;
}
