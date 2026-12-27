use std::{
    collections::HashMap,
    fs::{self, File, OpenOptions},
    io::{self, Write},
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use tokio::{
    sync::{Mutex, Notify, mpsc},
    time::{Instant, timeout},
};
use uuid::Uuid;
use webauthn_rs::{Webauthn, WebauthnBuilder, prelude::*};

use crate::{
    crypto::{
        E2eeReceiver, E2eeSender, EphemeralP256, P256IdentityKey, UploadCipher,
        UploadCryptoContext, decode_b64, e2ee_handshake_transcript, encode_b64, sha256_bytes,
    },
    opener::private_temp_base,
    protocol::{
        AgentToHubControl, EncryptedWebAuthnAssertion, FrameKind, HubToAgentControl,
        INITIAL_PTY_WINDOW_BYTES, MAX_UPLOAD_CHUNK_PLAIN_BYTES, PTY_PLAIN_ERROR,
        PTY_PLAIN_INPUT, PTY_PLAIN_OPEN_URL, PTY_PLAIN_OUTPUT, PTY_PLAIN_READY, PTY_PLAIN_RESIZE,
        PTY_PLAIN_WEBAUTHN_ASSERTION, UploadMetaPlain, UploadResultPlain, WireFrame,
    },
    terminal::{self, PtyProcess},
};

pub const MAX_UPLOAD_BYTES: u64 = 50 * 1024 * 1024;
pub const MAX_RUNTIME_UPLOAD_BYTES: u64 = 200 * 1024 * 1024;
pub const MAX_UPLOADS_PER_SESSION: usize = 32;
pub const MAX_PENDING_PASSKEY_UPDATES: usize = 8;
const PASSKEY_UPDATE_TTL: Duration = Duration::from_secs(5 * 60);
const MAX_PASSKEYS: usize = 8;

#[derive(Clone)]
pub struct PinnedPasskeys {
    pub user_id: Uuid,
    pub passkeys: Vec<Passkey>,
}

pub type PasskeyPersistFn =
    Arc<dyn Fn(&PinnedPasskeys) -> Result<(), String> + Send + Sync>;

pub struct HostRuntimeConfig {
    pub host_id: Uuid,
    pub identity_key: Arc<P256IdentityKey>,
    pub webauthn: Option<Webauthn>,
    pub require_passkey: bool,
    pub max_sessions: usize,
    pub max_upload_total_bytes: u64,
    pub pinned_passkeys: PinnedPasskeys,
    pub persist_passkeys: Option<PasskeyPersistFn>,
}

impl HostRuntimeConfig {
    pub fn build_webauthn(rp_id: &str, origin: &url::Url) -> Result<Webauthn, String> {
        WebauthnBuilder::new(rp_id, origin)
            .map_err(|e| format!("configure host WebAuthn: {e}"))?
            .rp_name("Shellgate")
            .build()
            .map_err(|e| format!("build host WebAuthn: {e}"))
    }
}

/// Executes PTY sessions, browser-opener forwarding, E2EE handshakes/ciphers,
/// optional agent-side WebAuthn gating, and E2EE chunked uploads for one host.
pub struct HostRuntime {
    host_id: Uuid,
    identity_key: Arc<P256IdentityKey>,
    webauthn: Option<Webauthn>,
    require_passkey: bool,
    max_sessions: usize,
    max_upload_total_bytes: u64,
    uploads_root: PathBuf,
    pinned: Arc<Mutex<PinnedPasskeys>>,
    persist_passkeys: Option<PasskeyPersistFn>,
    sessions: Mutex<HashMap<Uuid, SessionRuntime>>,
    pending_passkey_updates: Mutex<HashMap<Uuid, PendingPasskeyUpdate>>,
    outbound_tx: mpsc::Sender<WireFrame>,
    outbound_rx: Mutex<Option<mpsc::Receiver<WireFrame>>>,
}

struct PendingPasskeyUpdate {
    user_id: Uuid,
    new_passkeys: Vec<Passkey>,
    auth_state: PasskeyAuthentication,
    expires_at: Instant,
}

struct SessionRuntime {
    sender_task: tokio::task::JoinHandle<()>,
    client_frame_tx: mpsc::Sender<Vec<u8>>,
    credit: Arc<SessionCredit>,
    authenticated: Arc<AtomicBool>,
    upload_ctx: UploadCryptoContext,
    pending_uploads: HashMap<Uuid, PendingUpload>,
    completed_uploads: Vec<tempfile::TempDir>,
    total_upload_bytes: u64,
}

struct PendingUpload {
    cipher: UploadCipher,
    file: File,
    dir: tempfile::TempDir,
    path: PathBuf,
    expected_seq: u64,
    bytes_written: u64,
    total_bytes: u64,
}

struct SessionCredit {
    available: std::sync::Mutex<u32>,
    notify: Notify,
}

impl SessionCredit {
    fn new(initial: u32) -> Self {
        Self {
            available: std::sync::Mutex::new(initial),
            notify: Notify::new(),
        }
    }

    async fn wait_available(&self) {
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if *self.available.lock().expect("credit lock") > 0 {
                return;
            }
            notified.await;
        }
    }

    fn consume(&self, amount: u32) {
        let mut avail = self.available.lock().expect("credit lock");
        *avail = avail.saturating_sub(amount.max(1));
    }

    fn grant(&self, amount: u32) {
        let mut avail = self.available.lock().expect("credit lock");
        *avail = avail.saturating_add(amount).min(INITIAL_PTY_WINDOW_BYTES * 2);
        drop(avail);
        self.notify.notify_one();
    }
}

impl HostRuntime {
    pub fn new(config: HostRuntimeConfig) -> Result<Arc<Self>, String> {
        let uploads_root = prepare_uploads_root(config.host_id)?;
        let (outbound_tx, outbound_rx) = mpsc::channel(256);
        Ok(Arc::new(Self {
            host_id: config.host_id,
            identity_key: config.identity_key,
            webauthn: config.webauthn,
            require_passkey: config.require_passkey,
            max_sessions: config.max_sessions.max(1),
            max_upload_total_bytes: config.max_upload_total_bytes.max(MAX_UPLOAD_BYTES),
            uploads_root,
            pinned: Arc::new(Mutex::new(config.pinned_passkeys)),
            persist_passkeys: config.persist_passkeys,
            sessions: Mutex::new(HashMap::new()),
            pending_passkey_updates: Mutex::new(HashMap::new()),
            outbound_tx,
            outbound_rx: Mutex::new(Some(outbound_rx)),
        }))
    }

    pub async fn take_outbound_rx(&self) -> Option<mpsc::Receiver<WireFrame>> {
        self.outbound_rx.lock().await.take()
    }

    pub async fn restore_outbound_rx(&self, rx: mpsc::Receiver<WireFrame>) {
        *self.outbound_rx.lock().await = Some(rx);
    }

    pub async fn handle_frame(self: &Arc<Self>, frame: WireFrame) {
        match frame.kind {
            FrameKind::ControlJson => {
                let Ok(control) = serde_json::from_slice::<HubToAgentControl>(&frame.payload) else {
                    self.send_session_closed(frame.session_id, "invalid_control_message")
                        .await;
                    return;
                };
                self.handle_control(frame.session_id, control).await;
            }
            FrameKind::ClientCiphertext => {
                let tx = {
                    let sessions = self.sessions.lock().await;
                    sessions
                        .get(&frame.session_id)
                        .map(|s| s.client_frame_tx.clone())
                };
                if let Some(tx) = tx {
                    if tx.send(frame.payload).await.is_err() {
                        self.close_session(frame.session_id, Some("session_terminated"))
                            .await;
                    }
                } else {
                    self.send_session_closed(frame.session_id, "unknown_session")
                        .await;
                }
            }
            FrameKind::SessionCredit => {
                if let Ok(bytes) = frame.decode_credit()
                    && bytes > 0
                {
                    let credit = {
                        let sessions = self.sessions.lock().await;
                        sessions.get(&frame.session_id).map(|s| s.credit.clone())
                    };
                    if let Some(credit) = credit {
                        credit.grant(bytes);
                    }
                }
            }
            FrameKind::UploadChunk => {
                let Ok((upload_id, seq, encrypted_chunk)) = frame.decode_upload_chunk() else {
                    return;
                };
                self.handle_upload_chunk(frame.session_id, upload_id, seq, encrypted_chunk)
                    .await;
            }
            FrameKind::AgentCiphertext => {
                // Agents never receive AgentCiphertext from the hub.
                self.send_session_closed(frame.session_id, "invalid_frame_direction")
                    .await;
            }
        }
    }

    async fn handle_control(self: &Arc<Self>, session_id: Uuid, control: HubToAgentControl) {
        match control {
            HubToAgentControl::OpenSession {
                client_ephemeral_pubkey,
                cols,
                rows,
            } => {
                self.open_session(session_id, &client_ephemeral_pubkey, cols, rows)
                    .await;
            }
            HubToAgentControl::CloseSession => {
                self.close_session(session_id, None).await;
            }
            HubToAgentControl::UploadStart {
                upload_id,
                total_bytes,
                encrypted_meta,
            } => {
                self.handle_upload_start(session_id, upload_id, total_bytes, &encrypted_meta)
                    .await;
            }
            HubToAgentControl::UploadFinish { upload_id } => {
                self.handle_upload_finish(session_id, upload_id).await;
            }
            HubToAgentControl::UploadAbort { upload_id } => {
                self.handle_upload_abort(session_id, upload_id).await;
            }
            HubToAgentControl::ProposePasskeyUpdate {
                request_id,
                user_id,
                passkeys,
            } => {
                self.handle_propose_passkey_update(request_id, user_id, passkeys)
                    .await;
            }
            HubToAgentControl::CompletePasskeyUpdate {
                request_id,
                credential,
            } => {
                self.handle_complete_passkey_update(request_id, credential)
                    .await;
            }
            HubToAgentControl::Ping { ts } => {
                self.send_control(Uuid::nil(), &AgentToHubControl::Pong { ts })
                    .await;
            }
        }
    }

    async fn open_session(
        self: &Arc<Self>,
        session_id: Uuid,
        client_ephemeral_pubkey_b64: &str,
        cols: u16,
        rows: u16,
    ) {
        if session_id.is_nil() || !(1..=500).contains(&cols) || !(1..=250).contains(&rows) {
            self.send_session_closed(session_id, "invalid_session_params")
                .await;
            return;
        }
        let Ok(client_pub) = decode_b64(client_ephemeral_pubkey_b64) else {
            self.send_session_closed(session_id, "invalid_client_pubkey")
                .await;
            return;
        };

        let mut sessions = self.sessions.lock().await;
        if sessions.contains_key(&session_id) {
            self.send_session_closed(session_id, "duplicate_session")
                .await;
            return;
        }
        if sessions.len() >= self.max_sessions {
            self.send_session_closed(session_id, "too_many_sessions")
                .await;
            return;
        }

        let agent_eph = match EphemeralP256::generate() {
            Ok(eph) => eph,
            Err(_) => {
                self.send_session_closed(session_id, "crypto_error").await;
                return;
            }
        };
        let agent_pub_bytes = agent_eph.public_key_bytes().to_vec();
        let agent_pub_b64 = encode_b64(&agent_pub_bytes);

        let e2ee = match agent_eph.derive_agent_session(self.host_id, session_id, &client_pub) {
            Ok(session) => session,
            Err(_) => {
                self.send_session_closed(session_id, "invalid_client_pubkey")
                    .await;
                return;
            }
        };

        let (pending_auth, webauthn_options, challenge_hash) = if self.require_passkey {
            let Some(webauthn) = &self.webauthn else {
                self.send_session_closed(session_id, "webauthn_unconfigured")
                    .await;
                return;
            };
            let pinned = self.pinned.lock().await;
            if pinned.passkeys.is_empty() {
                self.send_session_closed(session_id, "no_pinned_passkeys")
                    .await;
                return;
            }
            let Ok((options, auth_state)) = webauthn.start_passkey_authentication(&pinned.passkeys)
            else {
                self.send_session_closed(session_id, "webauthn_challenge_failed")
                    .await;
                return;
            };
            let challenge_hash = sha256_bytes(options.public_key.challenge.as_ref());
            (Some(auth_state), Some(options), challenge_hash)
        } else {
            (None, None, [0u8; 32])
        };

        let transcript = e2ee_handshake_transcript(
            self.host_id,
            session_id,
            &client_pub,
            &agent_pub_bytes,
            &challenge_hash,
        );
        let Ok(signature) = self.identity_key.sign(&transcript) else {
            self.send_session_closed(session_id, "signing_failed").await;
            return;
        };

        let (e2ee_sender, e2ee_receiver, upload_ctx) = e2ee.split();
        let credit = Arc::new(SessionCredit::new(INITIAL_PTY_WINDOW_BYTES));
        let authenticated = Arc::new(AtomicBool::new(!self.require_passkey));
        let (client_frame_tx, client_frame_rx) = mpsc::channel(64);

        let runtime_clone = self.clone();
        let credit_clone = credit.clone();
        let authenticated_clone = authenticated.clone();
        let sender_task = tokio::spawn(async move {
            runtime_clone
                .run_session_loop(
                    session_id,
                    cols,
                    rows,
                    e2ee_sender,
                    e2ee_receiver,
                    pending_auth,
                    authenticated_clone,
                    credit_clone,
                    client_frame_rx,
                )
                .await;
        });

        sessions.insert(
            session_id,
            SessionRuntime {
                sender_task,
                client_frame_tx,
                credit,
                authenticated,
                upload_ctx,
                pending_uploads: HashMap::new(),
                completed_uploads: Vec::new(),
                total_upload_bytes: 0,
            },
        );
        drop(sessions);

        self.send_control(
            session_id,
            &AgentToHubControl::SessionChallenge {
                agent_ephemeral_pubkey: agent_pub_b64,
                signature: encode_b64(&signature),
                require_passkey: self.require_passkey,
                webauthn_options,
            },
        )
        .await;
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_session_loop(
        self: Arc<Self>,
        session_id: Uuid,
        cols: u16,
        rows: u16,
        mut e2ee_sender: E2eeSender,
        mut e2ee_receiver: E2eeReceiver,
        mut pending_auth: Option<PasskeyAuthentication>,
        authenticated: Arc<AtomicBool>,
        credit: Arc<SessionCredit>,
        mut client_frame_rx: mpsc::Receiver<Vec<u8>>,
    ) {
        if let Some(auth_state) = pending_auth.take() {
            // Wait for E2EE-wrapped WebAuthn assertion before spawning any PTY.
            let authed = match timeout(Duration::from_secs(120), client_frame_rx.recv()).await {
                Ok(Some(encrypted)) => {
                    match self
                        .verify_session_webauthn(&mut e2ee_receiver, &auth_state, &encrypted)
                        .await
                    {
                        Ok(()) => true,
                        Err(reason) => {
                            let _ = self
                                .send_encrypted_error(session_id, &mut e2ee_sender, &reason)
                                .await;
                            false
                        }
                    }
                }
                _ => false,
            };
            if !authed {
                self.remove_session_only(session_id).await;
                self.send_session_closed(session_id, "passkey_verification_failed")
                    .await;
                return;
            }
            authenticated.store(true, Ordering::Release);
        }

        let mut pty = match terminal::spawn_shell_sized(cols, rows) {
            Ok(pty) => pty,
            Err(error) => {
                tracing::error!(%error, "could not start shell PTY");
                let _ = self
                    .send_encrypted_error(session_id, &mut e2ee_sender, "pty_spawn_failed")
                    .await;
                self.remove_session_only(session_id).await;
                self.send_session_closed(session_id, "pty_spawn_failed").await;
                return;
            }
        };

        if self
            .send_encrypted_plain(session_id, &mut e2ee_sender, PTY_PLAIN_READY, b"{}")
            .await
            .is_err()
        {
            self.cleanup_pty_and_close(session_id, pty, None).await;
            return;
        }

        let mut browser_requests = pty.browser_requests.take();
        let Some(mut output_rx) = pty.take_output() else {
            self.cleanup_pty_and_close(session_id, pty, Some("pty_output_unavailable"))
                .await;
            return;
        };

        let mut close_reason = None;
        loop {
            tokio::select! {
                url = next_browser_request(&mut browser_requests) => {
                    if self
                        .send_encrypted_plain(
                            session_id,
                            &mut e2ee_sender,
                            PTY_PLAIN_OPEN_URL,
                            url.as_bytes(),
                        )
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
                output = async {
                    // Wait for flow-control credit *before* pulling from output_rx so
                    // tokio::select! cancellation never drops an already-received chunk.
                    credit.wait_available().await;
                    let chunk = output_rx.recv().await?;
                    credit.consume(chunk.len() as u32);
                    Some(chunk)
                } => {
                    match output {
                        Some(bytes) => {
                            if self
                                .send_encrypted_plain(
                                    session_id,
                                    &mut e2ee_sender,
                                    PTY_PLAIN_OUTPUT,
                                    &bytes,
                                )
                                .await
                                .is_err()
                            {
                                break;
                            }
                        }
                        None => {
                            close_reason = Some("pty_exited");
                            break;
                        }
                    }
                }
                incoming = client_frame_rx.recv() => {
                    let Some(encrypted) = incoming else {
                        break;
                    };
                    let Ok(plain) = e2ee_receiver.decrypt(&encrypted) else {
                        close_reason = Some("e2ee_auth_failed");
                        break;
                    };
                    if plain.is_empty() {
                        close_reason = Some("invalid_plain_frame");
                        break;
                    }
                    match plain[0] {
                        PTY_PLAIN_INPUT if plain.len() - 1 <= 64 * 1024 => {
                            // Never waits for the program: a blocked session would
                            // hold up every other session on this host.
                            if pty.send_input(&plain[1..]).is_err() {
                                close_reason = Some("terminal_input_failed");
                                break;
                            }
                        }
                        PTY_PLAIN_RESIZE if plain.len() == 5 => {
                            let cols = u16::from_be_bytes([plain[1], plain[2]]);
                            let rows = u16::from_be_bytes([plain[3], plain[4]]);
                            if !(1..=500).contains(&cols) || !(1..=250).contains(&rows) {
                                close_reason = Some("invalid_resize");
                                break;
                            }
                            if pty.resize(cols, rows).is_err() {
                                break;
                            }
                        }
                        _ => {
                            close_reason = Some("invalid_plain_frame");
                            break;
                        }
                    }
                }
            }
        }

        drop(output_rx);
        self.cleanup_pty_and_close(session_id, pty, close_reason)
            .await;
    }

    async fn cleanup_pty_and_close(
        &self,
        session_id: Uuid,
        mut pty: PtyProcess,
        reason: Option<&'static str>,
    ) {
        let _ = tokio::task::spawn_blocking(move || pty.stop()).await;
        let removed = self.sessions.lock().await.remove(&session_id);
        if let Some(session) = removed {
            drop(session.pending_uploads);
            drop(session.completed_uploads);
        }
        if let Some(reason) = reason {
            self.send_session_closed(session_id, reason).await;
        }
    }

    async fn verify_session_webauthn(
        &self,
        e2ee_receiver: &mut E2eeReceiver,
        auth_state: &PasskeyAuthentication,
        encrypted: &[u8],
    ) -> Result<(), String> {
        let Some(webauthn) = &self.webauthn else {
            return Err("webauthn_unconfigured".to_owned());
        };
        let plain = e2ee_receiver
            .decrypt(encrypted)
            .map_err(|_| "e2ee_auth_failed".to_owned())?;
        if plain.first().copied() != Some(PTY_PLAIN_WEBAUTHN_ASSERTION) {
            return Err("passkey_assertion_required".to_owned());
        }
        let assertion: EncryptedWebAuthnAssertion =
            serde_json::from_slice(&plain[1..]).map_err(|_| "invalid_passkey_payload".to_owned())?;
        let result = webauthn
            .finish_passkey_authentication(&assertion.credential, auth_state)
            .map_err(|_| "passkey_authentication_failed".to_owned())?;

        let mut pinned = self.pinned.lock().await;
        let Some(passkey) = pinned
            .passkeys
            .iter_mut()
            .find(|pk| pk.cred_id() == result.cred_id())
        else {
            return Err("passkey_not_pinned_on_host".to_owned());
        };
        if passkey.update_credential(&result) == Some(true)
            && let Some(persist) = &self.persist_passkeys
            && let Err(error) = persist(&pinned)
        {
            tracing::warn!(%error, "failed to persist updated host passkey counter");
        }
        Ok(())
    }

    async fn remove_session_only(&self, session_id: Uuid) {
        if let Some(session) = self.sessions.lock().await.remove(&session_id) {
            drop(session.pending_uploads);
            drop(session.completed_uploads);
        }
    }

    pub async fn close_session(&self, session_id: Uuid, reason: Option<&str>) {
        let removed = self.sessions.lock().await.remove(&session_id);
        if let Some(session) = removed {
            Self::shutdown_session_runtime(session).await;
        }
        if let Some(reason) = reason {
            self.send_session_closed(session_id, reason).await;
        }
    }

    pub async fn close_all_sessions(&self) {
        let removed: Vec<(Uuid, SessionRuntime)> =
            self.sessions.lock().await.drain().collect();
        for (_id, session) in removed {
            Self::shutdown_session_runtime(session).await;
        }
    }

    async fn shutdown_session_runtime(mut session: SessionRuntime) {
        drop(session.client_frame_tx);
        drop(session.pending_uploads);
        drop(session.completed_uploads);
        if timeout(Duration::from_secs(2), &mut session.sender_task)
            .await
            .is_err()
        {
            session.sender_task.abort();
        }
    }

    async fn handle_upload_start(
        &self,
        session_id: Uuid,
        upload_id: Uuid,
        total_bytes: u64,
        encrypted_meta: &[u8],
    ) {
        if total_bytes > MAX_UPLOAD_BYTES {
            self.send_upload_ack(session_id, upload_id, None, false, Some("exceeds_50_MiB"))
                .await;
            return;
        }

        let cipher = {
            let sessions = self.sessions.lock().await;
            let Some(session) = sessions.get(&session_id) else {
                drop(sessions);
                self.send_upload_ack(session_id, upload_id, None, false, Some("unknown_session"))
                    .await;
                return;
            };
            if !session.authenticated.load(Ordering::Acquire) {
                drop(sessions);
                self.send_upload_ack(
                    session_id,
                    upload_id,
                    None,
                    false,
                    Some("session_not_authenticated"),
                )
                .await;
                return;
            }
            if session.pending_uploads.len() + session.completed_uploads.len()
                >= MAX_UPLOADS_PER_SESSION
                || session.pending_uploads.contains_key(&upload_id)
            {
                drop(sessions);
                self.send_upload_ack(
                    session_id,
                    upload_id,
                    None,
                    false,
                    Some("too_many_uploads"),
                )
                .await;
                return;
            }
            let runtime_total: u64 = sessions
                .values()
                .map(|s| s.total_upload_bytes)
                .fold(0u64, u64::saturating_add);
            if runtime_total.saturating_add(total_bytes) > self.max_upload_total_bytes {
                drop(sessions);
                self.send_upload_ack(
                    session_id,
                    upload_id,
                    None,
                    false,
                    Some("upload_quota_exceeded"),
                )
                .await;
                return;
            }
            let Ok(cipher) = session.upload_ctx.derive_upload_cipher(upload_id) else {
                drop(sessions);
                self.send_upload_ack(session_id, upload_id, None, false, Some("crypto_error"))
                    .await;
                return;
            };
            cipher
        };

        let Ok(meta_plain) = cipher.open_client_record(0, encrypted_meta) else {
            self.send_upload_ack(session_id, upload_id, None, false, Some("e2ee_auth_failed"))
                .await;
            return;
        };
        let Ok(meta) = serde_json::from_slice::<UploadMetaPlain>(&meta_plain) else {
            self.send_upload_ack(session_id, upload_id, None, false, Some("invalid_metadata"))
                .await;
            return;
        };
        if meta.size != total_bytes || !is_safe_upload_filename(&meta.name) {
            self.send_upload_ack(session_id, upload_id, None, false, Some("invalid_filename"))
                .await;
            return;
        }

        let uploads_root = self.uploads_root.clone();
        let filename = meta.name;
        let created = tokio::task::spawn_blocking(move || -> io::Result<_> {
            let dir = tempfile::Builder::new()
                .prefix("upload-")
                .tempdir_in(&uploads_root)?;
            let path = dir.path().join(&filename);
            let mut options = OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let file = options.open(&path)?;
            Ok((dir, path, file))
        })
        .await;

        let Ok(Ok((dir, path, file))) = created else {
            self.send_upload_ack(session_id, upload_id, None, false, Some("upload_create_failed"))
                .await;
            return;
        };

        let mut sessions = self.sessions.lock().await;
        if let Some(session) = sessions.get_mut(&session_id) {
            session.total_upload_bytes = session.total_upload_bytes.saturating_add(total_bytes);
            session.pending_uploads.insert(
                upload_id,
                PendingUpload {
                    cipher,
                    file,
                    dir,
                    path,
                    expected_seq: 1,
                    bytes_written: 0,
                    total_bytes,
                },
            );
            drop(sessions);
            self.send_upload_ack(session_id, upload_id, Some(0), true, None)
                .await;
        } else {
            drop(sessions);
            drop(file);
            drop(dir);
            self.send_upload_ack(session_id, upload_id, None, false, Some("unknown_session"))
                .await;
        }
    }

    async fn handle_upload_chunk(
        &self,
        session_id: Uuid,
        upload_id: Uuid,
        seq: u64,
        encrypted_chunk: &[u8],
    ) {
        if seq == 0 {
            self.send_upload_ack(session_id, upload_id, Some(seq), false, Some("invalid_seq"))
                .await;
            return;
        }

        let mut sessions = self.sessions.lock().await;
        let Some(session) = sessions.get_mut(&session_id) else {
            drop(sessions);
            self.send_upload_ack(
                session_id,
                upload_id,
                Some(seq),
                false,
                Some("unknown_session"),
            )
            .await;
            return;
        };
        let Some(mut pending) = session.pending_uploads.remove(&upload_id) else {
            drop(sessions);
            self.send_upload_ack(
                session_id,
                upload_id,
                Some(seq),
                false,
                Some("unknown_upload"),
            )
            .await;
            return;
        };
        drop(sessions);

        if seq != pending.expected_seq {
            self.abort_pending_upload(session_id, pending, upload_id, Some(seq), "unexpected_seq")
                .await;
            return;
        }
        let Ok(plain) = pending.cipher.open_client_record(seq, encrypted_chunk) else {
            self.abort_pending_upload(
                session_id,
                pending,
                upload_id,
                Some(seq),
                "e2ee_auth_failed",
            )
            .await;
            return;
        };
        if plain.len() > MAX_UPLOAD_CHUNK_PLAIN_BYTES
            || pending.bytes_written.saturating_add(plain.len() as u64) > pending.total_bytes
        {
            self.abort_pending_upload(
                session_id,
                pending,
                upload_id,
                Some(seq),
                "upload_size_mismatch",
            )
            .await;
            return;
        }

        let write_len = plain.len() as u64;
        let write_res = tokio::task::spawn_blocking(move || -> io::Result<File> {
            pending.file.write_all(&plain)?;
            Ok(pending.file)
        })
        .await;

        let Ok(Ok(file)) = write_res else {
            // `pending.dir` was moved into closure via `pending.file`? No, only `pending.file` moved!
            self.decrement_upload_quota(session_id, pending.total_bytes)
                .await;
            drop(pending.dir);
            self.send_upload_ack(
                session_id,
                upload_id,
                Some(seq),
                false,
                Some("upload_write_failed"),
            )
            .await;
            return;
        };
        pending.file = file;
        pending.bytes_written += write_len;
        pending.expected_seq += 1;

        let mut sessions = self.sessions.lock().await;
        if let Some(session) = sessions.get_mut(&session_id) {
            session.pending_uploads.insert(upload_id, pending);
            drop(sessions);
            self.send_upload_ack(session_id, upload_id, Some(seq), true, None)
                .await;
        } else {
            drop(sessions);
            drop(pending);
            self.send_upload_ack(
                session_id,
                upload_id,
                Some(seq),
                false,
                Some("session_closed"),
            )
            .await;
        }
    }

    async fn abort_pending_upload(
        &self,
        session_id: Uuid,
        pending: PendingUpload,
        upload_id: Uuid,
        seq: Option<u64>,
        error: &str,
    ) {
        self.decrement_upload_quota(session_id, pending.total_bytes)
            .await;
        drop(pending);
        self.send_upload_ack(session_id, upload_id, seq, false, Some(error))
            .await;
    }

    async fn decrement_upload_quota(&self, session_id: Uuid, total_bytes: u64) {
        let mut sessions = self.sessions.lock().await;
        if let Some(session) = sessions.get_mut(&session_id) {
            session.total_upload_bytes = session.total_upload_bytes.saturating_sub(total_bytes);
        }
    }

    async fn handle_upload_finish(&self, session_id: Uuid, upload_id: Uuid) {
        let mut sessions = self.sessions.lock().await;
        let Some(session) = sessions.get_mut(&session_id) else {
            drop(sessions);
            self.send_upload_result(session_id, upload_id, false, None, Some("unknown_session"))
                .await;
            return;
        };
        let Some(pending) = session.pending_uploads.remove(&upload_id) else {
            drop(sessions);
            self.send_upload_result(session_id, upload_id, false, None, Some("unknown_upload"))
                .await;
            return;
        };
        drop(sessions);

        if pending.bytes_written != pending.total_bytes {
            self.decrement_upload_quota(session_id, pending.total_bytes)
                .await;
            drop(pending);
            self.send_upload_result(
                session_id,
                upload_id,
                false,
                None,
                Some("incomplete_upload"),
            )
            .await;
            return;
        }

        let file = pending.file;
        let sync_res = tokio::task::spawn_blocking(move || file.sync_all()).await;
        if !matches!(sync_res, Ok(Ok(()))) {
            self.decrement_upload_quota(session_id, pending.total_bytes)
                .await;
            drop(pending.dir);
            self.send_upload_result(session_id, upload_id, false, None, Some("sync_failed"))
                .await;
            return;
        }

        let path_str = pending.path.to_string_lossy().into_owned();
        let Ok(plain_json) = serde_json::to_vec(&UploadResultPlain { path: path_str }) else {
            self.decrement_upload_quota(session_id, pending.total_bytes)
                .await;
            drop(pending.dir);
            self.send_upload_result(session_id, upload_id, false, None, Some("serialize_failed"))
                .await;
            return;
        };
        let Ok(encrypted_result) = pending.cipher.seal_agent_result(&plain_json) else {
            self.decrement_upload_quota(session_id, pending.total_bytes)
                .await;
            drop(pending.dir);
            self.send_upload_result(session_id, upload_id, false, None, Some("encrypt_failed"))
                .await;
            return;
        };

        let mut sessions = self.sessions.lock().await;
        if let Some(session) = sessions.get_mut(&session_id) {
            session.completed_uploads.push(pending.dir);
            drop(sessions);
            self.send_upload_result(session_id, upload_id, true, Some(encrypted_result), None)
                .await;
        } else {
            drop(sessions);
            drop(pending.dir);
            self.send_upload_result(session_id, upload_id, false, None, Some("session_closed"))
                .await;
        }
    }

    async fn handle_upload_abort(&self, session_id: Uuid, upload_id: Uuid) {
        let mut sessions = self.sessions.lock().await;
        if let Some(session) = sessions.get_mut(&session_id)
            && let Some(pending) = session.pending_uploads.remove(&upload_id)
        {
            session.total_upload_bytes = session
                .total_upload_bytes
                .saturating_sub(pending.total_bytes);
            drop(sessions);
            drop(pending);
        }
    }

    async fn handle_propose_passkey_update(
        &self,
        request_id: Uuid,
        user_id: Uuid,
        passkeys: Vec<Passkey>,
    ) {
        if passkeys.is_empty() || passkeys.len() > MAX_PASSKEYS {
            self.send_control(
                Uuid::nil(),
                &AgentToHubControl::PasskeyUpdateResult {
                    request_id,
                    ok: false,
                    error: Some("invalid_passkey_roster".to_owned()),
                },
            )
            .await;
            return;
        }
        let Some(webauthn) = &self.webauthn else {
            self.send_control(
                Uuid::nil(),
                &AgentToHubControl::PasskeyUpdateResult {
                    request_id,
                    ok: false,
                    error: Some("webauthn_unconfigured".to_owned()),
                },
            )
            .await;
            return;
        };

        let pinned = self.pinned.lock().await;
        if pinned.passkeys.is_empty() {
            self.send_control(
                Uuid::nil(),
                &AgentToHubControl::PasskeyUpdateResult {
                    request_id,
                    ok: false,
                    error: Some("no_existing_pinned_passkey_rejoin_required".to_owned()),
                },
            )
            .await;
            return;
        }
        let Ok((options, auth_state)) = webauthn.start_passkey_authentication(&pinned.passkeys)
        else {
            self.send_control(
                Uuid::nil(),
                &AgentToHubControl::PasskeyUpdateResult {
                    request_id,
                    ok: false,
                    error: Some("webauthn_challenge_failed".to_owned()),
                },
            )
            .await;
            return;
        };
        drop(pinned);

        let now = Instant::now();
        let mut updates = self.pending_passkey_updates.lock().await;
        updates.retain(|_, v| v.expires_at > now);
        if updates.len() >= MAX_PENDING_PASSKEY_UPDATES {
            self.send_control(
                Uuid::nil(),
                &AgentToHubControl::PasskeyUpdateResult {
                    request_id,
                    ok: false,
                    error: Some("too_many_pending_updates".to_owned()),
                },
            )
            .await;
            return;
        }
        updates.insert(
            request_id,
            PendingPasskeyUpdate {
                user_id,
                new_passkeys: passkeys,
                auth_state,
                expires_at: now + PASSKEY_UPDATE_TTL,
            },
        );
        drop(updates);

        self.send_control(
            Uuid::nil(),
            &AgentToHubControl::PasskeyUpdateChallenge {
                request_id,
                options,
            },
        )
        .await;
    }

    async fn handle_complete_passkey_update(
        &self,
        request_id: Uuid,
        credential: PublicKeyCredential,
    ) {
        let Some(pending) = self.pending_passkey_updates.lock().await.remove(&request_id) else {
            self.send_control(
                Uuid::nil(),
                &AgentToHubControl::PasskeyUpdateResult {
                    request_id,
                    ok: false,
                    error: Some("update_request_missing_or_used".to_owned()),
                },
            )
            .await;
            return;
        };
        if pending.expires_at <= Instant::now() {
            self.send_control(
                Uuid::nil(),
                &AgentToHubControl::PasskeyUpdateResult {
                    request_id,
                    ok: false,
                    error: Some("update_request_expired".to_owned()),
                },
            )
            .await;
            return;
        }
        let Some(webauthn) = &self.webauthn else {
            return;
        };
        if webauthn
            .finish_passkey_authentication(&credential, &pending.auth_state)
            .is_err()
        {
            self.send_control(
                Uuid::nil(),
                &AgentToHubControl::PasskeyUpdateResult {
                    request_id,
                    ok: false,
                    error: Some("pinned_passkey_verification_failed".to_owned()),
                },
            )
            .await;
            return;
        }

        let mut pinned = self.pinned.lock().await;
        let old = PinnedPasskeys {
            user_id: pinned.user_id,
            passkeys: pinned.passkeys.clone(),
        };
        pinned.user_id = pending.user_id;
        pinned.passkeys = pending.new_passkeys;
        if let Some(persist) = &self.persist_passkeys
            && let Err(error) = persist(&pinned)
        {
            *pinned = old;
            drop(pinned);
            self.send_control(
                Uuid::nil(),
                &AgentToHubControl::PasskeyUpdateResult {
                    request_id,
                    ok: false,
                    error: Some(format!("persist_failed: {error}")),
                },
            )
            .await;
            return;
        }
        drop(pinned);

        self.send_control(
            Uuid::nil(),
            &AgentToHubControl::PasskeyUpdateResult {
                request_id,
                ok: true,
                error: None,
            },
        )
        .await;
    }

    async fn send_encrypted_plain(
        &self,
        session_id: Uuid,
        sender: &mut E2eeSender,
        kind: u8,
        body: &[u8],
    ) -> Result<(), ()> {
        let mut plain = Vec::with_capacity(1 + body.len());
        plain.push(kind);
        plain.extend_from_slice(body);
        let encrypted = sender.encrypt(&plain).map_err(|_| ())?;
        let frame = WireFrame {
            kind: FrameKind::AgentCiphertext,
            session_id,
            payload: encrypted,
        };
        self.outbound_tx.send(frame).await.map_err(|_| ())
    }

    async fn send_encrypted_error(
        &self,
        session_id: Uuid,
        sender: &mut E2eeSender,
        error: &str,
    ) -> Result<(), ()> {
        let json = serde_json::json!({ "error": error }).to_string();
        self.send_encrypted_plain(session_id, sender, PTY_PLAIN_ERROR, json.as_bytes())
            .await
    }

    async fn send_control(&self, session_id: Uuid, control: &AgentToHubControl) {
        if let Ok(payload) = serde_json::to_vec(control) {
            let _ = self
                .outbound_tx
                .send(WireFrame {
                    kind: FrameKind::ControlJson,
                    session_id,
                    payload,
                })
                .await;
        }
    }

    async fn send_session_closed(&self, session_id: Uuid, reason: &str) {
        self.send_control(
            session_id,
            &AgentToHubControl::SessionClosed {
                reason: Some(reason.to_owned()),
            },
        )
        .await;
    }

    async fn send_upload_ack(
        &self,
        session_id: Uuid,
        upload_id: Uuid,
        seq: Option<u64>,
        ok: bool,
        error: Option<&str>,
    ) {
        self.send_control(
            session_id,
            &AgentToHubControl::UploadAck {
                upload_id,
                seq,
                ok,
                error: error.map(ToOwned::to_owned),
            },
        )
        .await;
    }

    async fn send_upload_result(
        &self,
        session_id: Uuid,
        upload_id: Uuid,
        ok: bool,
        encrypted_result: Option<Vec<u8>>,
        error: Option<&str>,
    ) {
        self.send_control(
            session_id,
            &AgentToHubControl::UploadResult {
                upload_id,
                ok,
                encrypted_result,
                error: error.map(ToOwned::to_owned),
            },
        )
        .await;
    }
}

impl Drop for HostRuntime {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.uploads_root);
    }
}

pub fn is_safe_upload_filename(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && name.len() <= 255
        && !name
            .chars()
            .any(|c| c == '/' || c == '\\' || c.is_control())
}

fn prepare_uploads_root(host_id: Uuid) -> Result<PathBuf, String> {
    let base = private_temp_base();
    let dir = base.join(format!("shellgate-uploads-{host_id}"));
    if let Ok(meta) = fs::symlink_metadata(&dir) {
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err("upload base path is not a regular directory".to_owned());
        }
        // Sweep orphaned uploads left behind by an unclean exit of this host_id.
        if let Ok(entries) = fs::read_dir(&dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    let _ = fs::remove_dir_all(&path);
                } else {
                    let _ = fs::remove_file(&path);
                }
            }
        }
    } else {
        fs::create_dir(&dir).map_err(|e| format!("create uploads directory: {e}"))?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("restrict uploads directory: {e}"))?;
    }
    Ok(dir)
}

async fn next_browser_request(requests: &mut Option<mpsc::Receiver<String>>) -> String {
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
    use crate::crypto::verify_p256_signature;
    use url::Url;
    use webauthn_authenticator_rs::{prelude::WebauthnAuthenticator, softpasskey::SoftPasskey};

    fn test_webauthn_with_softpasskey() -> (Webauthn, Uuid, Passkey, SoftPasskey) {
        let origin = Url::parse("http://localhost:4173").unwrap();
        let webauthn = HostRuntimeConfig::build_webauthn("localhost", &origin).unwrap();
        let user_id = Uuid::new_v4();
        let (ccr, reg) = webauthn
            .start_passkey_registration(user_id, "operator", "Shellgate operator", None)
            .unwrap();
        let mut auth = SoftPasskey::new(true);
        let cred = auth.do_registration(origin, ccr).unwrap();
        let passkey = webauthn.finish_passkey_registration(&cred, &reg).unwrap();
        (webauthn, user_id, passkey, auth)
    }

    async fn next_control(rx: &mut mpsc::Receiver<WireFrame>) -> (Uuid, AgentToHubControl) {
        let frame = timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("timed out waiting for frame")
            .expect("channel closed");
        assert_eq!(frame.kind, FrameKind::ControlJson);
        let ctrl: AgentToHubControl = serde_json::from_slice(&frame.payload).unwrap();
        (frame.session_id, ctrl)
    }

    #[tokio::test]
    async fn e2ee_session_with_passkey_gate_and_upload_cleans_up_on_close() {
        let (webauthn, user_id, passkey, mut soft_auth) = test_webauthn_with_softpasskey();
        let host_id = Uuid::new_v4();
        let identity = Arc::new(P256IdentityKey::generate().unwrap());
        let runtime = HostRuntime::new(HostRuntimeConfig {
            host_id,
            identity_key: identity.clone(),
            webauthn: Some(webauthn),
            require_passkey: true,
            max_sessions: 4,
            max_upload_total_bytes: MAX_UPLOAD_BYTES * 2,
            pinned_passkeys: PinnedPasskeys {
                user_id,
                passkeys: vec![passkey],
            },
            persist_passkeys: None,
        })
        .unwrap();
        let mut out_rx = runtime.take_outbound_rx().await.unwrap();

        let session_id = Uuid::new_v4();
        let client_eph = EphemeralP256::generate().unwrap();
        runtime
            .handle_frame(WireFrame {
                kind: FrameKind::ControlJson,
                session_id,
                payload: serde_json::to_vec(&HubToAgentControl::OpenSession {
                    client_ephemeral_pubkey: client_eph.public_key_b64(),
                    cols: 80,
                    rows: 24,
                })
                .unwrap(),
            })
            .await;

        let (sid, ctrl) = next_control(&mut out_rx).await;
        assert_eq!(sid, session_id);
        let AgentToHubControl::SessionChallenge {
            agent_ephemeral_pubkey,
            signature,
            require_passkey,
            webauthn_options,
        } = ctrl
        else {
            panic!("expected SessionChallenge");
        };
        assert!(require_passkey);
        let options = webauthn_options.unwrap();
        let agent_eph_bytes = decode_b64(&agent_ephemeral_pubkey).unwrap();
        let challenge_hash = sha256_bytes(options.public_key.challenge.as_ref());
        let transcript = e2ee_handshake_transcript(
            host_id,
            session_id,
            client_eph.public_key_bytes(),
            &agent_eph_bytes,
            &challenge_hash,
        );
        verify_p256_signature(
            identity.public_key_bytes(),
            &transcript,
            &decode_b64(&signature).unwrap(),
        )
        .unwrap();

        let mut client_e2ee = client_eph
            .derive_client_session(host_id, session_id, &agent_eph_bytes)
            .unwrap();

        // Trying to send raw input before passkey assertion must be rejected!
        let assertion = soft_auth
            .do_authentication(Url::parse("http://localhost:4173").unwrap(), options)
            .unwrap();
        let assertion_json = serde_json::to_vec(&EncryptedWebAuthnAssertion {
            credential: assertion,
        })
        .unwrap();
        let mut assertion_plain = vec![PTY_PLAIN_WEBAUTHN_ASSERTION];
        assertion_plain.extend_from_slice(&assertion_json);
        let encrypted_assertion = client_e2ee.encrypt(&assertion_plain).unwrap();
        runtime
            .handle_frame(WireFrame {
                kind: FrameKind::ClientCiphertext,
                session_id,
                payload: encrypted_assertion,
            })
            .await;

        // Expect encrypted PTY_PLAIN_READY
        let frame = timeout(Duration::from_secs(5), out_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(frame.kind, FrameKind::AgentCiphertext);
        let ready = client_e2ee.decrypt(&frame.payload).unwrap();
        assert_eq!(ready[0], PTY_PLAIN_READY);

        // Perform an E2EE chunked upload inside this session
        let upload_id = Uuid::new_v4();
        let upload_cipher = client_e2ee
            .upload_context()
            .derive_upload_cipher(upload_id)
            .unwrap();
        let payload = b"hello encrypted multi-host shell";
        let meta = upload_cipher
            .seal_client_record(
                0,
                &serde_json::to_vec(&UploadMetaPlain {
                    name: "hello.txt".to_owned(),
                    size: payload.len() as u64,
                })
                .unwrap(),
            )
            .unwrap();
        runtime
            .handle_frame(WireFrame {
                kind: FrameKind::ControlJson,
                session_id,
                payload: serde_json::to_vec(&HubToAgentControl::UploadStart {
                    upload_id,
                    total_bytes: payload.len() as u64,
                    encrypted_meta: meta,
                })
                .unwrap(),
            })
            .await;
        // Drain until UploadAck(seq=0)
        loop {
            let f = timeout(Duration::from_secs(5), out_rx.recv())
                .await
                .unwrap()
                .unwrap();
            if f.kind == FrameKind::ControlJson {
                let c: AgentToHubControl = serde_json::from_slice(&f.payload).unwrap();
                if let AgentToHubControl::UploadAck { ok, .. } = c {
                    assert!(ok);
                    break;
                }
            }
        }

        let chunk = upload_cipher.seal_client_record(1, payload).unwrap();
        let chunk_frame = WireFrame::decode(
            &WireFrame::upload_chunk(session_id, upload_id, 1, &chunk).unwrap(),
        )
        .unwrap();
        runtime.handle_frame(chunk_frame).await;
        loop {
            let f = timeout(Duration::from_secs(5), out_rx.recv())
                .await
                .unwrap()
                .unwrap();
            if f.kind == FrameKind::ControlJson {
                let c: AgentToHubControl = serde_json::from_slice(&f.payload).unwrap();
                if let AgentToHubControl::UploadAck { ok, seq, .. } = c {
                    assert!(ok);
                    assert_eq!(seq, Some(1));
                    break;
                }
            }
        }

        runtime
            .handle_frame(WireFrame {
                kind: FrameKind::ControlJson,
                session_id,
                payload: serde_json::to_vec(&HubToAgentControl::UploadFinish { upload_id }).unwrap(),
            })
            .await;
        let encrypted_res = loop {
            let f = timeout(Duration::from_secs(5), out_rx.recv())
                .await
                .unwrap()
                .unwrap();
            if f.kind == FrameKind::ControlJson {
                let c: AgentToHubControl = serde_json::from_slice(&f.payload).unwrap();
                if let AgentToHubControl::UploadResult {
                    ok,
                    encrypted_result,
                    ..
                } = c
                {
                    assert!(ok);
                    break encrypted_result.unwrap();
                }
            }
        };
        let plain_res: UploadResultPlain =
            serde_json::from_slice(&upload_cipher.open_agent_result(&encrypted_res).unwrap())
                .unwrap();
        let uploaded_path = PathBuf::from(&plain_res.path);
        assert_eq!(fs::read(&uploaded_path).unwrap(), payload);

        // Closing the session must delete uploaded temp files on the agent!
        runtime.close_session(session_id, None).await;
        assert!(!uploaded_path.exists());
    }

    #[cfg(unix)]
    struct TestClient {
        id: Uuid,
        e2ee: crate::crypto::E2eeSession,
        output: String,
    }

    #[cfg(unix)]
    impl TestClient {
        async fn open(runtime: &Arc<HostRuntime>, frames: &mut mpsc::Receiver<WireFrame>) -> Self {
            let id = Uuid::new_v4();
            let ephemeral = EphemeralP256::generate().unwrap();
            let open = HubToAgentControl::OpenSession {
                client_ephemeral_pubkey: ephemeral.public_key_b64(),
                cols: 80,
                rows: 24,
            };
            let frame = WireFrame {
                kind: FrameKind::ControlJson,
                session_id: id,
                payload: serde_json::to_vec(&open).unwrap(),
            };
            runtime.handle_frame(frame).await;
            let (_, AgentToHubControl::SessionChallenge { agent_ephemeral_pubkey, .. }) =
                next_control(frames).await
            else {
                panic!("expected SessionChallenge");
            };
            let agent_key = decode_b64(&agent_ephemeral_pubkey).unwrap();
            let mut e2ee = ephemeral
                .derive_client_session(runtime.host_id, id, &agent_key)
                .unwrap();
            let ready = timeout(Duration::from_secs(5), frames.recv()).await.unwrap().unwrap();
            assert_eq!(e2ee.decrypt(&ready.payload).unwrap()[0], PTY_PLAIN_READY);
            Self { id, e2ee, output: String::new() }
        }

        async fn type_text(&mut self, runtime: &Arc<HostRuntime>, text: &str) {
            let mut plain = vec![PTY_PLAIN_INPUT];
            plain.extend_from_slice(text.as_bytes());
            let frame = WireFrame {
                kind: FrameKind::ClientCiphertext,
                session_id: self.id,
                payload: self.e2ee.encrypt(&plain).unwrap(),
            };
            timeout(Duration::from_secs(5), runtime.handle_frame(frame))
                .await
                .expect("input held up the host connection");
        }

        async fn wait_for(
            &mut self,
            runtime: &Arc<HostRuntime>,
            frames: &mut mpsc::Receiver<WireFrame>,
            needle: &str,
        ) {
            let deadline = Instant::now() + Duration::from_secs(10);
            while !self.output.contains(needle) {
                let frame = tokio::time::timeout_at(deadline, frames.recv())
                    .await
                    .unwrap_or_else(|_| panic!("no {needle:?} in terminal output"))
                    .unwrap();
                let credit = WireFrame::credit(frame.session_id, frame.payload.len() as u32);
                let credit = WireFrame::decode(&credit.unwrap()).unwrap();
                runtime.handle_frame(credit).await;
                if frame.session_id == self.id && frame.kind == FrameKind::AgentCiphertext {
                    let plain = self.e2ee.decrypt(&frame.payload).unwrap();
                    self.output.push_str(&String::from_utf8_lossy(&plain[1..]));
                }
            }
        }
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread")]
    async fn blocked_input_does_not_hold_up_its_own_or_other_sessions() {
        let runtime = HostRuntime::new(HostRuntimeConfig {
            host_id: Uuid::new_v4(),
            identity_key: Arc::new(P256IdentityKey::generate().unwrap()),
            webauthn: None,
            require_passkey: false,
            max_sessions: 4,
            max_upload_total_bytes: MAX_UPLOAD_BYTES,
            pinned_passkeys: PinnedPasskeys {
                user_id: Uuid::new_v4(),
                passkeys: Vec::new(),
            },
            persist_passkeys: None,
        })
        .unwrap();
        let mut frames = runtime.take_outbound_rx().await.unwrap();
        // The other session opens first, because `open` expects no other output.
        let mut other = TestClient::open(&runtime, &mut frames).await;
        other.type_text(&runtime, "echo RE''ADY\r").await;
        other.wait_for(&runtime, &mut frames, "READY").await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        while frames.try_recv().is_ok() {}
        let mut blocked = TestClient::open(&runtime, &mut frames).await;
        blocked.type_text(&runtime, "stty -echo; echo RE''ADY; sleep 60\r").await;
        blocked.wait_for(&runtime, &mut frames, "READY").await;
        // More messages than any queue on the way holds.
        for _ in 0..300 {
            blocked.type_text(&runtime, &"x\n".repeat(500)).await;
        }
        blocked.type_text(&runtime, "\u{3}").await;
        blocked.type_text(&runtime, "echo AL''IVE\r").await;
        blocked.wait_for(&runtime, &mut frames, "ALIVE").await;

        blocked.type_text(&runtime, "sleep 60\r").await;
        blocked.type_text(&runtime, &"x\n".repeat(5000)).await;
        runtime.close_session(blocked.id, None).await;
        assert_eq!(runtime.sessions.lock().await.len(), 1);
    }

    #[tokio::test]
    async fn passkey_sync_requires_existing_pinned_passkey_approval() {
        let (webauthn, user_id, passkey1, mut auth1) = test_webauthn_with_softpasskey();
        let origin = Url::parse("http://localhost:4173").unwrap();
        let (ccr2, reg2) = webauthn
            .start_passkey_registration(user_id, "operator", "Shellgate operator", None)
            .unwrap();
        let mut auth2 = SoftPasskey::new(true);
        let cred2 = auth2.do_registration(origin.clone(), ccr2).unwrap();
        let passkey2 = webauthn.finish_passkey_registration(&cred2, &reg2).unwrap();

        let runtime = HostRuntime::new(HostRuntimeConfig {
            host_id: Uuid::new_v4(),
            identity_key: Arc::new(P256IdentityKey::generate().unwrap()),
            webauthn: Some(webauthn.clone()),
            require_passkey: true,
            max_sessions: 4,
            max_upload_total_bytes: MAX_UPLOAD_BYTES,
            pinned_passkeys: PinnedPasskeys {
                user_id,
                passkeys: vec![passkey1],
            },
            persist_passkeys: None,
        })
        .unwrap();
        let mut out_rx = runtime.take_outbound_rx().await.unwrap();

        let req_id = Uuid::new_v4();
        runtime
            .handle_frame(WireFrame {
                kind: FrameKind::ControlJson,
                session_id: Uuid::nil(),
                payload: serde_json::to_vec(&HubToAgentControl::ProposePasskeyUpdate {
                    request_id: req_id,
                    user_id,
                    passkeys: vec![passkey2.clone()],
                })
                .unwrap(),
            })
            .await;

        let (_, ctrl) = next_control(&mut out_rx).await;
        let AgentToHubControl::PasskeyUpdateChallenge {
            request_id: got_id,
            options,
        } = ctrl
        else {
            panic!("expected PasskeyUpdateChallenge");
        };
        assert_eq!(got_id, req_id);

        // Signing the challenge with unpinned passkey2 must be rejected!
        let (pk2_opts, _) = webauthn
            .start_passkey_authentication(std::slice::from_ref(&passkey2))
            .unwrap();
        let mut forged_options = options.clone();
        forged_options.public_key.allow_credentials = pk2_opts.public_key.allow_credentials;
        let bad_assertion = auth2.do_authentication(origin.clone(), forged_options).unwrap();
        runtime
            .handle_frame(WireFrame {
                kind: FrameKind::ControlJson,
                session_id: Uuid::nil(),
                payload: serde_json::to_vec(&HubToAgentControl::CompletePasskeyUpdate {
                    request_id: req_id,
                    credential: bad_assertion,
                })
                .unwrap(),
            })
            .await;
        let (_, res) = next_control(&mut out_rx).await;
        assert!(matches!(
            res,
            AgentToHubControl::PasskeyUpdateResult { ok: false, .. }
        ));
        // Pinned key must remain passkey1!
        assert_eq!(runtime.pinned.lock().await.passkeys.len(), 1);

        // Now sign properly with pinned passkey1
        let req_id2 = Uuid::new_v4();
        runtime
            .handle_frame(WireFrame {
                kind: FrameKind::ControlJson,
                session_id: Uuid::nil(),
                payload: serde_json::to_vec(&HubToAgentControl::ProposePasskeyUpdate {
                    request_id: req_id2,
                    user_id,
                    passkeys: vec![passkey2.clone()],
                })
                .unwrap(),
            })
            .await;
        let (_, ctrl2) = next_control(&mut out_rx).await;
        let AgentToHubControl::PasskeyUpdateChallenge { options: opt2, .. } = ctrl2 else {
            panic!("expected challenge");
        };
        let good_assertion = auth1.do_authentication(origin, opt2).unwrap();
        runtime
            .handle_frame(WireFrame {
                kind: FrameKind::ControlJson,
                session_id: Uuid::nil(),
                payload: serde_json::to_vec(&HubToAgentControl::CompletePasskeyUpdate {
                    request_id: req_id2,
                    credential: good_assertion,
                })
                .unwrap(),
            })
            .await;
        let (_, res2) = next_control(&mut out_rx).await;
        assert!(matches!(
            res2,
            AgentToHubControl::PasskeyUpdateResult { ok: true, .. }
        ));
        assert_eq!(
            runtime.pinned.lock().await.passkeys[0].cred_id(),
            passkey2.cred_id()
        );
    }

    #[tokio::test]
    async fn rejects_unapproved_sessions_when_passkey_missing_and_caps_concurrent_sessions() {
        let host_id = Uuid::new_v4();
        let identity = Arc::new(P256IdentityKey::generate().unwrap());
        let runtime = HostRuntime::new(HostRuntimeConfig {
            host_id,
            identity_key: identity,
            webauthn: None,
            require_passkey: true, // fail closed!
            max_sessions: 1,
            max_upload_total_bytes: MAX_UPLOAD_BYTES,
            pinned_passkeys: PinnedPasskeys {
                user_id: Uuid::new_v4(),
                passkeys: Vec::new(),
            },
            persist_passkeys: None,
        })
        .unwrap();
        let mut out_rx = runtime.take_outbound_rx().await.unwrap();
        let sid = Uuid::new_v4();
        let client_eph = EphemeralP256::generate().unwrap();
        runtime
            .handle_frame(WireFrame {
                kind: FrameKind::ControlJson,
                session_id: sid,
                payload: serde_json::to_vec(&HubToAgentControl::OpenSession {
                    client_ephemeral_pubkey: client_eph.public_key_b64(),
                    cols: 80,
                    rows: 24,
                })
                .unwrap(),
            })
            .await;
        let (_, ctrl) = next_control(&mut out_rx).await;
        assert!(matches!(ctrl, AgentToHubControl::SessionClosed { .. }));
    }
}
