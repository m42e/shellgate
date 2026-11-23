use serde::{Deserialize, Serialize};
use uuid::Uuid;
use webauthn_rs::prelude::{CreationChallengeResponse, Passkey, PublicKeyCredential, RequestChallengeResponse};

pub const WIRE_VERSION: u8 = 1;
pub const MAX_WIRE_FRAME_BYTES: usize = 512 * 1024;
pub const MAX_UPLOAD_CHUNK_PLAIN_BYTES: usize = 256 * 1024;
pub const INITIAL_PTY_WINDOW_BYTES: u32 = 512 * 1024;

pub const PTY_PLAIN_INPUT: u8 = 1;
pub const PTY_PLAIN_RESIZE: u8 = 2;
pub const PTY_PLAIN_WEBAUTHN_ASSERTION: u8 = 3;

pub const PTY_PLAIN_OUTPUT: u8 = 1;
pub const PTY_PLAIN_OPEN_URL: u8 = 2;
pub const PTY_PLAIN_READY: u8 = 3;
pub const PTY_PLAIN_ERROR: u8 = 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum FrameKind {
    ControlJson = 1,
    ClientCiphertext = 2,
    AgentCiphertext = 3,
    SessionCredit = 4,
    UploadChunk = 5,
}

impl FrameKind {
    fn from_byte(byte: u8) -> Result<Self, String> {
        match byte {
            1 => Ok(Self::ControlJson),
            2 => Ok(Self::ClientCiphertext),
            3 => Ok(Self::AgentCiphertext),
            4 => Ok(Self::SessionCredit),
            5 => Ok(Self::UploadChunk),
            _ => Err(format!("unknown wire frame kind: {byte}")),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WireFrame {
    pub kind: FrameKind,
    pub session_id: Uuid,
    pub payload: Vec<u8>,
}

impl WireFrame {
    pub fn encode(&self) -> Result<Vec<u8>, String> {
        let total = 18 + self.payload.len();
        if total > MAX_WIRE_FRAME_BYTES {
            return Err("wire frame exceeds MAX_WIRE_FRAME_BYTES".to_owned());
        }
        let mut out = Vec::with_capacity(total);
        out.push(WIRE_VERSION);
        out.push(self.kind as u8);
        out.extend_from_slice(self.session_id.as_bytes());
        out.extend_from_slice(&self.payload);
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() < 18 {
            return Err("wire frame shorter than 18-byte header".to_owned());
        }
        if bytes.len() > MAX_WIRE_FRAME_BYTES {
            return Err("wire frame exceeds MAX_WIRE_FRAME_BYTES".to_owned());
        }
        if bytes[0] != WIRE_VERSION {
            return Err(format!("unsupported wire version {}", bytes[0]));
        }
        let kind = FrameKind::from_byte(bytes[1])?;
        let session_id = Uuid::from_slice(&bytes[2..18]).map_err(|e| e.to_string())?;
        Ok(Self {
            kind,
            session_id,
            payload: bytes[18..].to_vec(),
        })
    }

    pub fn control(session_id: Uuid, message: &impl Serialize) -> Result<Vec<u8>, String> {
        let payload = serde_json::to_vec(message).map_err(|e| e.to_string())?;
        Self {
            kind: FrameKind::ControlJson,
            session_id,
            payload,
        }
        .encode()
    }

    pub fn credit(session_id: Uuid, bytes: u32) -> Result<Vec<u8>, String> {
        Self {
            kind: FrameKind::SessionCredit,
            session_id,
            payload: bytes.to_be_bytes().to_vec(),
        }
        .encode()
    }

    pub fn decode_credit(&self) -> Result<u32, String> {
        if self.kind != FrameKind::SessionCredit || self.payload.len() != 4 {
            return Err("invalid session credit payload".to_owned());
        }
        Ok(u32::from_be_bytes(self.payload[0..4].try_into().unwrap()))
    }

    pub fn upload_chunk(
        session_id: Uuid,
        upload_id: Uuid,
        seq: u64,
        encrypted_chunk: &[u8],
    ) -> Result<Vec<u8>, String> {
        let mut payload = Vec::with_capacity(24 + encrypted_chunk.len());
        payload.extend_from_slice(upload_id.as_bytes());
        payload.extend_from_slice(&seq.to_be_bytes());
        payload.extend_from_slice(encrypted_chunk);
        Self {
            kind: FrameKind::UploadChunk,
            session_id,
            payload,
        }
        .encode()
    }

    pub fn decode_upload_chunk(&self) -> Result<(Uuid, u64, &[u8]), String> {
        if self.kind != FrameKind::UploadChunk || self.payload.len() < 24 {
            return Err("invalid upload chunk frame".to_owned());
        }
        let upload_id = Uuid::from_slice(&self.payload[0..16]).map_err(|e| e.to_string())?;
        let seq = u64::from_be_bytes(self.payload[16..24].try_into().unwrap());
        Ok((upload_id, seq, &self.payload[24..]))
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JoinRequest {
    pub token: String,
    pub agent_public_key: String,
    pub require_passkey: bool,
    pub hub_public_key_pin: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JoinResponse {
    pub host_id: Uuid,
    pub name: String,
    pub hub_public_key: String,
    pub origin: String,
    pub rp_id: String,
    pub operator_user_id: Uuid,
    pub operator_passkeys: Vec<Passkey>,
    pub require_passkey: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentHello {
    pub protocol_version: u16,
    pub host_id: Uuid,
    pub agent_nonce: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HubChallenge {
    pub hub_nonce: String,
    pub hub_public_key: String,
    pub signature: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentAuth {
    pub signature: String,
    pub os: String,
    pub arch: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HubAuthOk {
    pub host_name: String,
    pub require_passkey: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum HubToAgentControl {
    OpenSession {
        #[serde(rename = "clientEphemeralPubkey")]
        client_ephemeral_pubkey: String,
        cols: u16,
        rows: u16,
    },
    CloseSession,
    UploadStart {
        #[serde(rename = "uploadId")]
        upload_id: Uuid,
        #[serde(rename = "totalBytes")]
        total_bytes: u64,
        #[serde(rename = "encryptedMeta")]
        encrypted_meta: Vec<u8>,
    },
    UploadFinish {
        #[serde(rename = "uploadId")]
        upload_id: Uuid,
    },
    UploadAbort {
        #[serde(rename = "uploadId")]
        upload_id: Uuid,
    },
    ProposePasskeyUpdate {
        #[serde(rename = "requestId")]
        request_id: Uuid,
        #[serde(rename = "userId")]
        user_id: Uuid,
        passkeys: Vec<Passkey>,
    },
    CompletePasskeyUpdate {
        #[serde(rename = "requestId")]
        request_id: Uuid,
        credential: PublicKeyCredential,
    },
    Ping {
        ts: u64,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum AgentToHubControl {
    SessionChallenge {
        #[serde(rename = "agentEphemeralPubkey")]
        agent_ephemeral_pubkey: String,
        signature: String,
        #[serde(rename = "requirePasskey")]
        require_passkey: bool,
        #[serde(rename = "webauthnOptions")]
        webauthn_options: Option<RequestChallengeResponse>,
    },
    SessionClosed {
        reason: Option<String>,
    },
    UploadAck {
        #[serde(rename = "uploadId")]
        upload_id: Uuid,
        seq: Option<u64>,
        ok: bool,
        error: Option<String>,
    },
    UploadResult {
        #[serde(rename = "uploadId")]
        upload_id: Uuid,
        ok: bool,
        #[serde(rename = "encryptedResult")]
        encrypted_result: Option<Vec<u8>>,
        error: Option<String>,
    },
    PasskeyUpdateChallenge {
        #[serde(rename = "requestId")]
        request_id: Uuid,
        options: RequestChallengeResponse,
    },
    PasskeyUpdateResult {
        #[serde(rename = "requestId")]
        request_id: Uuid,
        ok: bool,
        error: Option<String>,
    },
    Pong {
        ts: u64,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EncryptedWebAuthnAssertion {
    pub credential: PublicKeyCredential,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UploadMetaPlain {
    pub name: String,
    pub size: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UploadResultPlain {
    pub path: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BrowserE2eeHello {
    pub client_ephemeral_pubkey: String,
    pub cols: u16,
    pub rows: u16,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BrowserSessionChallenge {
    #[serde(rename = "type")]
    pub kind: String,
    pub session_id: Uuid,
    pub host_id: Uuid,
    pub host_name: String,
    pub agent_public_key: String,
    pub agent_fingerprint: String,
    pub agent_ephemeral_pubkey: String,
    pub signature: String,
    pub require_passkey: bool,
    pub webauthn_options: Option<RequestChallengeResponse>,
}

#[allow(dead_code)]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BrowserChallengeEnvelope {
    pub challenge_id: String,
    pub options: CreationChallengeResponse,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_frame_roundtrip_and_bounds_check() {
        let session_id = Uuid::new_v4();
        let upload_id = Uuid::new_v4();
        let encoded = WireFrame::upload_chunk(session_id, upload_id, 42, b"cipher").unwrap();
        let decoded = WireFrame::decode(&encoded).unwrap();
        assert_eq!(decoded.kind, FrameKind::UploadChunk);
        assert_eq!(decoded.session_id, session_id);
        let (u, seq, data) = decoded.decode_upload_chunk().unwrap();
        assert_eq!(u, upload_id);
        assert_eq!(seq, 42);
        assert_eq!(data, b"cipher");

        // Reject truncated frames and wrong version
        assert!(WireFrame::decode(&encoded[..10]).is_err());
        let mut bad_ver = encoded.clone();
        bad_ver[0] = 99;
        assert!(WireFrame::decode(&bad_ver).is_err());

        // Reject oversized payloads
        let oversized = WireFrame {
            kind: FrameKind::ClientCiphertext,
            session_id,
            payload: vec![0u8; MAX_WIRE_FRAME_BYTES],
        };
        assert!(oversized.encode().is_err());
    }
}
