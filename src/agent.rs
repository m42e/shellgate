use std::{
    fs,
    io::{self, BufRead, Write},
    path::Path,
    sync::Arc,
    time::Duration,
};

use futures_util::{SinkExt, StreamExt};
use rustls::{
    ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme,
    client::{
        WebPkiServerVerifier,
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    },
    crypto::{WebPkiSupportedAlgorithms, aws_lc_rs, verify_tls12_signature, verify_tls13_signature},
};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime, pem::PemObject};
use subtle::ConstantTimeEq;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpStream,
    time::{Instant, interval, sleep, timeout},
};
use tokio_rustls::TlsConnector;
use tokio_tungstenite::{
    WebSocketStream, client_async_with_config,
    tungstenite::{
        Message,
        client::IntoClientRequest,
        protocol::WebSocketConfig,
    },
};
use url::Url;

use crate::{
    config::{AgentJoinConfig, AgentRunConfig, TokenSource, parse_hub_url, parse_sha256_fingerprint},
    crypto::{
        P256IdentityKey, decode_b64, encode_b64, random_bytes, sha256_bytes,
        tunnel_auth_transcript, verify_p256_signature,
    },
    host_runtime::{HostRuntime, HostRuntimeConfig, PinnedPasskeys},
    protocol::{
        AgentAuth, AgentHello, HubAuthOk, HubChallenge, JoinRequest, JoinResponse,
        MAX_WIRE_FRAME_BYTES, WIRE_VERSION, WireFrame,
    },
    store::AgentState,
};

const SYSTEM_CA_PATHS: &[&str] = &[
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
    "/etc/ssl/cert.pem",
];

pub enum MaybeTlsStream {
    Plain(TcpStream),
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}

impl AsyncRead for MaybeTlsStream {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => std::pin::Pin::new(s).poll_read(cx, buf),
            Self::Tls(s) => std::pin::Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for MaybeTlsStream {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(s) => std::pin::Pin::new(s).poll_write(cx, buf),
            Self::Tls(s) => std::pin::Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => std::pin::Pin::new(s).poll_flush(cx),
            Self::Tls(s) => std::pin::Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => std::pin::Pin::new(s).poll_shutdown(cx),
            Self::Tls(s) => std::pin::Pin::new(s).poll_shutdown(cx),
        }
    }
}

#[derive(Debug)]
struct PinnedCertVerifier {
    expected_sha256: [u8; 32],
    algs: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for PinnedCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let digest = sha256_bytes(end_entity.as_ref());
        if bool::from(digest.ct_eq(&self.expected_sha256)) {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General(
                "hub TLS certificate fingerprint does not match --hub-fingerprint".into(),
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(message, cert, dss, &self.algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
    }
}

pub fn build_tls_connector(
    hub_fingerprint: Option<&str>,
    hub_ca: Option<&Path>,
) -> Result<TlsConnector, String> {
    let provider = Arc::new(aws_lc_rs::default_provider());
    let config = if let Some(fp_raw) = hub_fingerprint {
        let expected_sha256 = parse_sha256_fingerprint(fp_raw)?;
        let verifier = Arc::new(PinnedCertVerifier {
            expected_sha256,
            algs: provider.signature_verification_algorithms,
        });
        ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| format!("configure TLS versions: {e}"))?
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth()
    } else {
        let mut roots = RootCertStore::empty();
        if let Some(ca_path) = hub_ca {
            let pem = fs::read(ca_path)
                .map_err(|e| format!("read --hub-ca {}: {e}", ca_path.display()))?;
            let certs = CertificateDer::pem_slice_iter(&pem)
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| format!("parse --hub-ca PEM: {e}"))?;
            if certs.is_empty() {
                return Err("--hub-ca PEM file contained no certificates".to_owned());
            }
            roots.add_parsable_certificates(certs);
        } else {
            for path in SYSTEM_CA_PATHS {
                if let Ok(pem) = fs::read(path) {
                    let certs: Vec<_> = CertificateDer::pem_slice_iter(&pem)
                        .filter_map(Result::ok)
                        .collect();
                    if !certs.is_empty() {
                        roots.add_parsable_certificates(certs);
                    }
                }
            }
            if roots.is_empty() {
                return Err(
                    "no system CA certificates found; provide --hub-ca or --hub-fingerprint"
                        .to_owned(),
                );
            }
        }
        let verifier = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone())
            .build()
            .map_err(|e| format!("build TLS certificate verifier: {e}"))?;
        ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| format!("configure TLS versions: {e}"))?
            .with_webpki_verifier(verifier)
            .with_no_client_auth()
    };
    Ok(TlsConnector::from(Arc::new(config)))
}

pub async fn connect_ws(
    url: &Url,
    tls: Option<&TlsConnector>,
) -> Result<WebSocketStream<MaybeTlsStream>, String> {
    let host = url
        .host_str()
        .ok_or_else(|| "hub URL missing host".to_owned())?
        .to_owned();
    let port = url
        .port_or_known_default()
        .ok_or_else(|| "hub URL missing port".to_owned())?;
    let tcp = timeout(Duration::from_secs(15), TcpStream::connect((host.as_str(), port)))
        .await
        .map_err(|_| "TCP connect to hub timed out".to_owned())?
        .map_err(|e| format!("connect to hub {host}:{port}: {e}"))?;

    let stream = match url.scheme() {
        "wss" => {
            let connector = tls.ok_or_else(|| "TLS connector required for wss://".to_owned())?;
            let clean_host = host.trim_start_matches('[').trim_end_matches(']').to_owned();
            let server_name = ServerName::try_from(clean_host)
                .map_err(|e| format!("invalid TLS server name: {e}"))?;
            let tls_stream = timeout(Duration::from_secs(15), connector.connect(server_name, tcp))
                .await
                .map_err(|_| "TLS handshake with hub timed out".to_owned())?
                .map_err(|e| format!("TLS handshake failed: {e}"))?;
            MaybeTlsStream::Tls(Box::new(tls_stream))
        }
        "ws" => MaybeTlsStream::Plain(tcp),
        other => return Err(format!("unsupported scheme {other}")),
    };

    let req = url
        .as_str()
        .into_client_request()
        .map_err(|e| format!("build WebSocket request: {e}"))?;
    let mut ws_cfg = WebSocketConfig::default();
    ws_cfg.max_message_size = Some(MAX_WIRE_FRAME_BYTES);
    ws_cfg.max_frame_size = Some(MAX_WIRE_FRAME_BYTES);

    let (ws, _) = timeout(
        Duration::from_secs(15),
        client_async_with_config(req, stream, Some(ws_cfg)),
    )
    .await
    .map_err(|_| "WebSocket upgrade with hub timed out".to_owned())?
    .map_err(|e| format!("WebSocket upgrade failed: {e}"))?;
    Ok(ws)
}

pub async fn run_join(config: AgentJoinConfig) -> Result<(), String> {
    let token = read_join_token(&config.token_source)?;
    let identity = P256IdentityKey::generate()?;
    let mut join_url = config.hub_url.clone();
    join_url.set_path("/api/agent/join");
    join_url.set_query(None);

    let tls = if join_url.scheme() == "wss" {
        Some(build_tls_connector(
            config.hub_fingerprint.as_deref(),
            config.hub_ca.as_deref(),
        )?)
    } else {
        None
    };

    let mut ws = connect_ws(&join_url, tls.as_ref()).await?;
    let req = JoinRequest {
        token,
        agent_public_key: identity.public_key_b64(),
        require_passkey: config.require_passkey,
        hub_public_key_pin: config.hub_pubkey.clone(),
    };
    let req_json = serde_json::to_string(&req).map_err(|e| e.to_string())?;
    ws.send(Message::Text(req_json.into()))
        .await
        .map_err(|e| format!("send join request: {e}"))?;

    let msg = timeout(Duration::from_secs(15), ws.next())
        .await
        .map_err(|_| "timed out waiting for hub join response".to_owned())?
        .ok_or_else(|| "hub closed connection during join".to_owned())?
        .map_err(|e| format!("read join response: {e}"))?;
    let Message::Text(text) = msg else {
        return Err("unexpected non-text join response".to_owned());
    };
    let val: serde_json::Value =
        serde_json::from_str(text.as_str()).map_err(|e| format!("parse join response: {e}"))?;
    if let Some(err) = val.get("error").and_then(|e| e.as_str()) {
        return Err(format!("hub rejected enrollment: {err}"));
    }
    let resp: JoinResponse =
        serde_json::from_value(val).map_err(|e| format!("decode join response: {e}"))?;

    if let Some(expected_name) = &config.expected_name
        && &resp.name != expected_name
    {
        return Err(format!(
            "enrolled host name mismatch: expected `{expected_name}`, hub issued `{}`",
            resp.name
        ));
    }
    if let Some(pin) = &config.hub_pubkey {
        let hub_pub_bytes = decode_b64(&resp.hub_public_key)?;
        let fp = crate::crypto::public_key_fingerprint(&hub_pub_bytes);
        if pin != &resp.hub_public_key && !pin.eq_ignore_ascii_case(&fp) {
            return Err("hub identity key does not match --hub-pubkey pin".to_owned());
        }
    }

    let state = AgentState {
        host_id: resp.host_id,
        host_name: resp.name.clone(),
        hub_url: config.hub_url.to_string(),
        hub_fingerprint: config.hub_fingerprint,
        hub_ca_pem_path: config
            .hub_ca
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned()),
        hub_public_key: resp.hub_public_key,
        agent_pkcs8: identity.pkcs8_b64(),
        origin: resp.origin,
        rp_id: resp.rp_id,
        require_passkey: config.require_passkey || resp.require_passkey,
        operator_user_id: resp.operator_user_id,
        operator_passkeys: resp.operator_passkeys,
    };
    state.save(&config.state_file)?;
    let _ = ws.close(None).await;

    println!(
        "Enrolled host `{}` (id: {}, key fingerprint: {}) in {}",
        state.host_name,
        state.host_id,
        identity.fingerprint(),
        config.state_file.display()
    );
    Ok(())
}

pub async fn run_agent(config: AgentRunConfig) -> Result<(), String> {
    let state = AgentState::load(&config.state_file)?;
    let hub_url = match &config.hub_url_override {
        Some(url) => url.clone(),
        None => parse_hub_url(&state.hub_url)?,
    };
    let fingerprint = config
        .hub_fingerprint_override
        .clone()
        .or_else(|| state.hub_fingerprint.clone());
    let ca_path = config
        .hub_ca_override
        .clone()
        .or_else(|| state.hub_ca_pem_path.as_ref().map(std::path::PathBuf::from));
    let tls = if hub_url.scheme() == "wss" {
        Some(build_tls_connector(
            fingerprint.as_deref(),
            ca_path.as_deref(),
        )?)
    } else {
        None
    };

    let identity_key = Arc::new(state.identity_key()?);
    let hub_pubkey_bytes = decode_b64(&state.hub_public_key)?;
    let origin_url = Url::parse(&state.origin).map_err(|e| format!("invalid origin in agent state: {e}"))?;
    let webauthn = HostRuntimeConfig::build_webauthn(&state.rp_id, &origin_url)?;

    let state_path = config.state_file.clone();
    let persist_state = state.clone();
    let persist_fn = Arc::new(move |pinned: &PinnedPasskeys| -> Result<(), String> {
        let mut updated = persist_state.clone();
        updated.operator_user_id = pinned.user_id;
        updated.operator_passkeys = pinned.passkeys.clone();
        updated.save(&state_path)
    });

    let require_passkey = state.require_passkey || config.require_passkey;
    let runtime = HostRuntime::new(HostRuntimeConfig {
        host_id: state.host_id,
        identity_key: identity_key.clone(),
        webauthn: Some(webauthn),
        require_passkey,
        max_sessions: config.max_sessions,
        max_upload_total_bytes: config.max_upload_total_mb * 1024 * 1024,
        pinned_passkeys: PinnedPasskeys {
            user_id: state.operator_user_id,
            passkeys: state.operator_passkeys.clone(),
        },
        persist_passkeys: Some(persist_fn),
    })?;

    let mut ws_url = hub_url.clone();
    ws_url.set_path("/api/agent/ws");
    ws_url.set_query(None);

    let mut backoff = Duration::from_secs(1);
    loop {
        match run_agent_connection(
            &ws_url,
            tls.as_ref(),
            state.host_id,
            &identity_key,
            &hub_pubkey_bytes,
            &runtime,
        )
        .await
        {
            Ok(()) => {
                backoff = Duration::from_secs(1);
                tracing::info!("agent disconnected from hub; reconnecting");
            }
            Err(error) => {
                tracing::warn!(%error, delay_secs = backoff.as_secs(), "agent connection failed");
            }
        }
        runtime.close_all_sessions().await;
        sleep(backoff).await;
        backoff = (backoff * 2).min(Duration::from_secs(30));
    }
}

pub async fn run_agent_connection(
    ws_url: &Url,
    tls: Option<&TlsConnector>,
    host_id: uuid::Uuid,
    identity_key: &P256IdentityKey,
    pinned_hub_pubkey: &[u8],
    runtime: &Arc<HostRuntime>,
) -> Result<(), String> {
    let mut ws = connect_ws(ws_url, tls).await?;
    let agent_nonce = random_bytes::<32>()?;
    let hello = AgentHello {
        protocol_version: WIRE_VERSION as u16,
        host_id,
        agent_nonce: encode_b64(&agent_nonce),
    };
    ws.send(Message::Text(
        serde_json::to_string(&hello)
            .map_err(|e| e.to_string())?
            .into(),
    ))
    .await
    .map_err(|e| format!("send hello: {e}"))?;

    let challenge_msg = timeout(Duration::from_secs(15), ws.next())
        .await
        .map_err(|_| "hub challenge timed out".to_owned())?
        .ok_or_else(|| "hub closed during challenge".to_owned())?
        .map_err(|e| format!("read hub challenge: {e}"))?;
    let Message::Text(challenge_text) = challenge_msg else {
        return Err("expected text hub challenge".to_owned());
    };
    let challenge: HubChallenge = serde_json::from_str(challenge_text.as_str())
        .map_err(|e| format!("parse hub challenge: {e}"))?;

    let offered_hub_pub = decode_b64(&challenge.hub_public_key)?;
    if offered_hub_pub.len() != pinned_hub_pubkey.len()
        || !bool::from(offered_hub_pub.ct_eq(pinned_hub_pubkey))
    {
        return Err("hub public key mismatch against pinned identity".to_owned());
    }
    let hub_nonce_vec = decode_b64(&challenge.hub_nonce)?;
    let hub_nonce: [u8; 32] = hub_nonce_vec
        .try_into()
        .map_err(|_| "invalid hub nonce length".to_owned())?;
    let hub_sig = decode_b64(&challenge.signature)?;
    let hub_transcript =
        tunnel_auth_transcript(b"shellgate-hub-v1", host_id, &hub_nonce, &agent_nonce);
    verify_p256_signature(pinned_hub_pubkey, &hub_transcript, &hub_sig)
        .map_err(|_| "hub challenge signature verification failed".to_owned())?;

    let agent_transcript =
        tunnel_auth_transcript(b"shellgate-agent-v1", host_id, &hub_nonce, &agent_nonce);
    let agent_sig = identity_key.sign(&agent_transcript)?;
    let auth = AgentAuth {
        signature: encode_b64(&agent_sig),
        os: std::env::consts::OS.to_owned(),
        arch: std::env::consts::ARCH.to_owned(),
    };
    ws.send(Message::Text(
        serde_json::to_string(&auth)
            .map_err(|e| e.to_string())?
            .into(),
    ))
    .await
    .map_err(|e| format!("send agent auth: {e}"))?;

    let ok_msg = timeout(Duration::from_secs(15), ws.next())
        .await
        .map_err(|_| "hub auth confirmation timed out".to_owned())?
        .ok_or_else(|| "hub rejected agent auth".to_owned())?
        .map_err(|e| format!("read hub auth ok: {e}"))?;
    let Message::Text(ok_text) = ok_msg else {
        return Err("expected hub auth confirmation".to_owned());
    };
    let auth_ok: HubAuthOk = serde_json::from_str(ok_text.as_str())
        .map_err(|e| format!("parse hub auth confirmation: {e}"))?;
    tracing::info!(host_name = %auth_ok.host_name, "agent connected to hub");

    let mut outbound_rx = runtime
        .take_outbound_rx()
        .await
        .ok_or_else(|| "agent runtime outbound channel unavailable".to_owned())?;

    // Pump runtime <-> WebSocket until closed; restore outbound_rx on exit if needed?
    // Actually run_agent creates one HostRuntime; Wait: if reconnect happens, we need a new
    // outbound channel OR return outbound_rx back! Let's restore outbound_rx before returning!
    let result = pump_agent_tunnel(&mut ws, runtime, &mut outbound_rx).await;
    runtime.close_all_sessions().await;
    runtime_restore_rx(runtime, outbound_rx).await;
    result
}

async fn pump_agent_tunnel(
    ws: &mut WebSocketStream<MaybeTlsStream>,
    runtime: &Arc<HostRuntime>,
    outbound_rx: &mut tokio::sync::mpsc::Receiver<WireFrame>,
) -> Result<(), String> {
    let mut heartbeat = interval(Duration::from_secs(15));
    heartbeat.reset();
    let mut last_pong = Instant::now();

    loop {
        tokio::select! {
            frame = outbound_rx.recv() => {
                let Some(frame) = frame else {
                    break;
                };
                let encoded = frame.encode()?;
                ws.send(Message::Binary(encoded.into()))
                    .await
                    .map_err(|e| format!("send frame to hub: {e}"))?;
            }
            incoming = ws.next() => {
                match incoming {
                    Some(Ok(Message::Binary(bytes))) => {
                        last_pong = Instant::now();
                        let frame = WireFrame::decode(&bytes)?;
                        runtime.handle_frame(frame).await;
                    }
                    Some(Ok(Message::Ping(payload))) => {
                        last_pong = Instant::now();
                        ws.send(Message::Pong(payload))
                            .await
                            .map_err(|e| format!("send pong: {e}"))?;
                    }
                    Some(Ok(Message::Pong(_))) => {
                        last_pong = Instant::now();
                    }
                    Some(Ok(Message::Close(_))) | None => break,
                    Some(Ok(Message::Text(_))) => {
                        return Err("unexpected text frame on authenticated tunnel".to_owned());
                    }
                    Some(Ok(Message::Frame(_))) => {}
                    Some(Err(e)) => return Err(format!("tunnel error: {e}")),
                }
            }
            _ = heartbeat.tick() => {
                if Instant::now().duration_since(last_pong) > Duration::from_secs(30) {
                    return Err("hub heartbeat timed out".to_owned());
                }
                ws.send(Message::Ping(Vec::new().into()))
                    .await
                    .map_err(|e| format!("send ping: {e}"))?;
            }
        }
    }
    Ok(())
}

async fn runtime_restore_rx(
    runtime: &Arc<HostRuntime>,
    outbound_rx: tokio::sync::mpsc::Receiver<WireFrame>,
) {
    runtime.restore_outbound_rx(outbound_rx).await;
}

fn read_join_token(source: &TokenSource) -> Result<String, String> {
    match source {
        TokenSource::Stdin => {
            let mut line = String::new();
            io::stdin()
                .lock()
                .read_line(&mut line)
                .map_err(|e| format!("read token from stdin: {e}"))?;
            let token = line.trim().to_owned();
            if token.is_empty() {
                return Err("enrollment token from stdin was empty".to_owned());
            }
            Ok(token)
        }
        TokenSource::File(path) => {
            let meta = fs::symlink_metadata(path)
                .map_err(|e| format!("inspect token file {}: {e}", path.display()))?;
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err("token file must be a regular file, not a symlink".to_owned());
            }
            let content = fs::read_to_string(path)
                .map_err(|e| format!("read token file {}: {e}", path.display()))?;
            let token = content.trim().to_owned();
            if token.is_empty() {
                return Err("token file was empty".to_owned());
            }
            Ok(token)
        }
        TokenSource::EnvOrPrompt => {
            if let Ok(token) = std::env::var("SHELLGATE_JOIN_TOKEN") {
                let token = token.trim().to_owned();
                if !token.is_empty() {
                    return Ok(token);
                }
            }
            eprint!("Enter enrollment token: ");
            let _ = io::stderr().flush();
            let mut line = String::new();
            io::stdin()
                .lock()
                .read_line(&mut line)
                .map_err(|e| format!("read enrollment token: {e}"))?;
            let token = line.trim().to_owned();
            if token.is_empty() {
                return Err("enrollment token was empty; pass --token-stdin, --token-file, or SHELLGATE_JOIN_TOKEN".to_owned());
            }
            Ok(token)
        }
    }
}
