use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use ring::{
    aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey},
    agreement::{ECDH_P256, EphemeralPrivateKey, UnparsedPublicKey, agree_ephemeral},
    digest::{SHA256, digest},
    hkdf::{HKDF_SHA256, KeyType, Salt},
    rand::{SecureRandom, SystemRandom},
    signature::{
        ECDSA_P256_SHA256_FIXED, ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair,
        UnparsedPublicKey as SigUnparsedPublicKey,
    },
};
use uuid::Uuid;

pub const P256_UNCOMPRESSED_LEN: usize = 65;
pub const P256_SIGNATURE_LEN: usize = 64;
pub const AEAD_TAG_LEN: usize = 16;
pub const FRAME_SEQ_LEN: usize = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Direction {
    ClientToAgent = 1,
    AgentToClient = 2,
    UploadClientToAgent = 3,
    UploadAgentToClient = 4,
}

impl Direction {
    fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            1 => Some(Self::ClientToAgent),
            2 => Some(Self::AgentToClient),
            3 => Some(Self::UploadClientToAgent),
            4 => Some(Self::UploadAgentToClient),
            _ => None,
        }
    }
}

/// Persistent ECDSA P-256 identity keypair used by both the Hub and Host Agents.
/// Uses IEEE P1363 fixed signatures and uncompressed SEC1 public keys so browsers
/// can verify signatures natively via Web Crypto (`ECDSA` P-256 / SHA-256).
pub struct P256IdentityKey {
    pkcs8: Vec<u8>,
    key_pair: EcdsaKeyPair,
}

impl P256IdentityKey {
    pub fn generate() -> Result<Self, String> {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
            .map_err(|_| "generate P-256 keypair".to_owned())?;
        Self::from_pkcs8(pkcs8.as_ref().to_vec())
    }

    pub fn from_pkcs8(pkcs8: Vec<u8>) -> Result<Self, String> {
        let rng = SystemRandom::new();
        let key_pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &pkcs8, &rng)
            .map_err(|_| "parse P-256 PKCS#8 keypair".to_owned())?;
        Ok(Self { pkcs8, key_pair })
    }

    pub fn from_pkcs8_b64(encoded: &str) -> Result<Self, String> {
        let bytes = decode_b64(encoded)?;
        Self::from_pkcs8(bytes)
    }

    pub fn pkcs8_b64(&self) -> String {
        encode_b64(&self.pkcs8)
    }

    pub fn public_key_bytes(&self) -> &[u8] {
        self.key_pair.public_key().as_ref()
    }

    pub fn public_key_b64(&self) -> String {
        encode_b64(self.public_key_bytes())
    }

    pub fn fingerprint(&self) -> String {
        public_key_fingerprint(self.public_key_bytes())
    }

    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, String> {
        let rng = SystemRandom::new();
        let sig = self
            .key_pair
            .sign(&rng, message)
            .map_err(|_| "sign message with P-256 key".to_owned())?;
        Ok(sig.as_ref().to_vec())
    }
}

pub fn encode_b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

pub fn decode_b64(encoded: &str) -> Result<Vec<u8>, String> {
    URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|e| format!("invalid base64url: {e}"))
}

pub fn random_bytes<const N: usize>() -> Result<[u8; N], String> {
    let rng = SystemRandom::new();
    let mut out = [0u8; N];
    rng.fill(&mut out)
        .map_err(|_| "generate cryptographic random bytes".to_owned())?;
    Ok(out)
}

pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let digest = digest(&SHA256, data);
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_ref());
    out
}

pub fn public_key_fingerprint(public_key: &[u8]) -> String {
    let hash = sha256_bytes(public_key);
    format!(
        "{}:{}:{}:{}",
        hex::encode(&hash[0..2]),
        hex::encode(&hash[2..4]),
        hex::encode(&hash[4..6]),
        hex::encode(&hash[6..8]),
    )
}

pub fn verify_p256_public_key_bytes(public_key: &[u8]) -> Result<(), String> {
    if public_key.len() != P256_UNCOMPRESSED_LEN || public_key[0] != 0x04 {
        return Err("expected 65-byte uncompressed P-256 public key".to_owned());
    }
    Ok(())
}

pub fn verify_p256_signature(
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), String> {
    verify_p256_public_key_bytes(public_key)?;
    if signature.len() != P256_SIGNATURE_LEN {
        return Err("invalid P-256 signature length".to_owned());
    }
    SigUnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, public_key)
        .verify(message, signature)
        .map_err(|_| "signature verification failed".to_owned())
}

pub fn tunnel_auth_transcript(
    domain: &[u8],
    host_id: Uuid,
    hub_nonce: &[u8; 32],
    agent_nonce: &[u8; 32],
) -> Vec<u8> {
    let mut transcript = Vec::with_capacity(domain.len() + 1 + 16 + 32 + 32);
    transcript.extend_from_slice(domain);
    transcript.push(0);
    transcript.extend_from_slice(host_id.as_bytes());
    transcript.extend_from_slice(hub_nonce);
    transcript.extend_from_slice(agent_nonce);
    transcript
}

pub fn e2ee_handshake_transcript(
    host_id: Uuid,
    session_id: Uuid,
    client_ephemeral_pub: &[u8],
    agent_ephemeral_pub: &[u8],
    webauthn_challenge_hash: &[u8; 32],
) -> Vec<u8> {
    let mut transcript = Vec::with_capacity(18 + 16 + 16 + 65 + 65 + 32);
    transcript.extend_from_slice(b"shellgate-e2ee-v1");
    transcript.push(0);
    transcript.extend_from_slice(host_id.as_bytes());
    transcript.extend_from_slice(session_id.as_bytes());
    transcript.extend_from_slice(client_ephemeral_pub);
    transcript.extend_from_slice(agent_ephemeral_pub);
    transcript.extend_from_slice(webauthn_challenge_hash);
    transcript
}

pub fn e2ee_session_salt(
    host_id: Uuid,
    session_id: Uuid,
    client_ephemeral_pub: &[u8],
    agent_ephemeral_pub: &[u8],
) -> [u8; 32] {
    let mut buf = Vec::with_capacity(18 + 16 + 16 + 65 + 65);
    buf.extend_from_slice(b"shellgate-salt-v1");
    buf.push(0);
    buf.extend_from_slice(host_id.as_bytes());
    buf.extend_from_slice(session_id.as_bytes());
    buf.extend_from_slice(client_ephemeral_pub);
    buf.extend_from_slice(agent_ephemeral_pub);
    sha256_bytes(&buf)
}

/// Ephemeral ECDH P-256 keypair used to establish a forward-secret E2EE session.
pub struct EphemeralP256 {
    private_key: EphemeralPrivateKey,
    public_key: Vec<u8>,
}

impl EphemeralP256 {
    pub fn generate() -> Result<Self, String> {
        let rng = SystemRandom::new();
        let private_key = EphemeralPrivateKey::generate(&ECDH_P256, &rng)
            .map_err(|_| "generate ephemeral P-256 key".to_owned())?;
        let public_key = private_key
            .compute_public_key()
            .map_err(|_| "compute ephemeral P-256 public key".to_owned())?
            .as_ref()
            .to_vec();
        Ok(Self {
            private_key,
            public_key,
        })
    }

    pub fn public_key_bytes(&self) -> &[u8] {
        &self.public_key
    }

    pub fn public_key_b64(&self) -> String {
        encode_b64(&self.public_key)
    }

    pub fn derive_agent_session(
        self,
        host_id: Uuid,
        session_id: Uuid,
        client_ephemeral_pub: &[u8],
    ) -> Result<E2eeSession, String> {
        verify_p256_public_key_bytes(client_ephemeral_pub)?;
        let salt = e2ee_session_salt(host_id, session_id, client_ephemeral_pub, &self.public_key);
        derive_e2ee_session(self.private_key, client_ephemeral_pub, session_id, salt, true)
    }

    pub fn derive_client_session(
        self,
        host_id: Uuid,
        session_id: Uuid,
        agent_ephemeral_pub: &[u8],
    ) -> Result<E2eeSession, String> {
        verify_p256_public_key_bytes(agent_ephemeral_pub)?;
        let salt = e2ee_session_salt(host_id, session_id, &self.public_key, agent_ephemeral_pub);
        derive_e2ee_session(self.private_key, agent_ephemeral_pub, session_id, salt, false)
    }
}

struct KeyBytes32([u8; 32]);

struct Raw32Len;
impl KeyType for Raw32Len {
    fn len(&self) -> usize {
        32
    }
}

fn expand_32(prk: &ring::hkdf::Prk, info: &[u8]) -> Result<[u8; 32], String> {
    let infos = [info];
    let okm = prk
        .expand(&infos, Raw32Len)
        .map_err(|_| "HKDF expand failed".to_owned())?;
    let mut out = [0u8; 32];
    okm.fill(&mut out)
        .map_err(|_| "HKDF fill failed".to_owned())?;
    Ok(out)
}

fn derive_e2ee_session(
    private_key: EphemeralPrivateKey,
    peer_ephemeral_pub: &[u8],
    session_id: Uuid,
    session_salt: [u8; 32],
    is_agent: bool,
) -> Result<E2eeSession, String> {
    let shared_secret: KeyBytes32 = agree_ephemeral(
        private_key,
        &UnparsedPublicKey::new(&ECDH_P256, peer_ephemeral_pub),
        |bytes| {
            let mut arr = [0u8; 32];
            if bytes.len() == 32 {
                arr.copy_from_slice(bytes);
            }
            KeyBytes32(arr)
        },
    )
    .map_err(|_| "ECDH P-256 key agreement failed".to_owned())?;

    let prk = Salt::new(HKDF_SHA256, &session_salt).extract(&shared_secret.0);
    let c2a_raw = expand_32(&prk, b"shellgate-c2a-key")?;
    let a2c_raw = expand_32(&prk, b"shellgate-a2c-key")?;

    let c2a_key = LessSafeKey::new(
        UnboundKey::new(&AES_256_GCM, &c2a_raw).map_err(|_| "build AES-GCM c2a key".to_owned())?,
    );
    let a2c_key = LessSafeKey::new(
        UnboundKey::new(&AES_256_GCM, &a2c_raw).map_err(|_| "build AES-GCM a2c key".to_owned())?,
    );

    let (send_key, send_dir, recv_key, recv_dir) = if is_agent {
        (
            a2c_key,
            Direction::AgentToClient,
            c2a_key,
            Direction::ClientToAgent,
        )
    } else {
        (
            c2a_key,
            Direction::ClientToAgent,
            a2c_key,
            Direction::AgentToClient,
        )
    };

    Ok(E2eeSession {
        session_id,
        session_salt,
        shared_secret: shared_secret.0,
        send_key,
        send_dir,
        send_seq: 0,
        recv_key,
        recv_dir,
        recv_seq: 0,
    })
}

/// Stateful directional AES-256-GCM cipher for one Browser <-> Agent session.
/// Enforces strict sequential frame numbering to prevent replay, reordering,
/// reflection, and cross-session frame injection.
pub struct E2eeSession {
    session_id: Uuid,
    session_salt: [u8; 32],
    shared_secret: [u8; 32],
    send_key: LessSafeKey,
    send_dir: Direction,
    send_seq: u64,
    recv_key: LessSafeKey,
    recv_dir: Direction,
    recv_seq: u64,
}

impl E2eeSession {
    pub fn split(self) -> (E2eeSender, E2eeReceiver, UploadCryptoContext) {
        let upload = UploadCryptoContext {
            session_id: self.session_id,
            session_salt: self.session_salt,
            shared_secret: self.shared_secret,
        };
        let sender = E2eeSender {
            session_id: self.session_id,
            key: self.send_key,
            dir: self.send_dir,
            next_seq: self.send_seq,
        };
        let receiver = E2eeReceiver {
            session_id: self.session_id,
            key: self.recv_key,
            dir: self.recv_dir,
            expected_seq: self.recv_seq,
        };
        (sender, receiver, upload)
    }

    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, String> {
        seal_seq(
            &self.send_key,
            self.session_id,
            self.send_dir,
            &mut self.send_seq,
            plaintext,
        )
    }

    pub fn decrypt(&mut self, frame: &[u8]) -> Result<Vec<u8>, String> {
        open_seq(
            &self.recv_key,
            self.session_id,
            self.recv_dir,
            &mut self.recv_seq,
            frame,
        )
    }

    pub fn upload_context(&self) -> UploadCryptoContext {
        UploadCryptoContext {
            session_id: self.session_id,
            session_salt: self.session_salt,
            shared_secret: self.shared_secret,
        }
    }
}

pub struct E2eeSender {
    session_id: Uuid,
    key: LessSafeKey,
    dir: Direction,
    next_seq: u64,
}

impl E2eeSender {
    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, String> {
        seal_seq(
            &self.key,
            self.session_id,
            self.dir,
            &mut self.next_seq,
            plaintext,
        )
    }
}

pub struct E2eeReceiver {
    session_id: Uuid,
    key: LessSafeKey,
    dir: Direction,
    expected_seq: u64,
}

impl E2eeReceiver {
    pub fn decrypt(&mut self, frame: &[u8]) -> Result<Vec<u8>, String> {
        open_seq(
            &self.key,
            self.session_id,
            self.dir,
            &mut self.expected_seq,
            frame,
        )
    }
}

#[derive(Clone)]
pub struct UploadCryptoContext {
    session_id: Uuid,
    session_salt: [u8; 32],
    shared_secret: [u8; 32],
}

impl UploadCryptoContext {
    pub fn derive_upload_cipher(&self, upload_id: Uuid) -> Result<UploadCipher, String> {
        let mut salt_input = Vec::with_capacity(32 + 16);
        salt_input.extend_from_slice(&self.session_salt);
        salt_input.extend_from_slice(upload_id.as_bytes());
        let upload_salt = sha256_bytes(&salt_input);
        let prk = Salt::new(HKDF_SHA256, &upload_salt).extract(&self.shared_secret);
        let key_raw = expand_32(&prk, b"shellgate-upload-key")?;
        let key = LessSafeKey::new(
            UnboundKey::new(&AES_256_GCM, &key_raw)
                .map_err(|_| "build AES-GCM upload key".to_owned())?,
        );
        Ok(UploadCipher {
            session_id: self.session_id,
            upload_id,
            key,
        })
    }
}

pub struct UploadCipher {
    session_id: Uuid,
    upload_id: Uuid,
    key: LessSafeKey,
}

impl UploadCipher {
    pub fn seal_client_record(&self, seq: u64, plaintext: &[u8]) -> Result<Vec<u8>, String> {
        seal_upload_record(
            &self.key,
            self.session_id,
            self.upload_id,
            Direction::UploadClientToAgent,
            seq,
            plaintext,
        )
    }

    pub fn open_client_record(&self, expected_seq: u64, frame: &[u8]) -> Result<Vec<u8>, String> {
        open_upload_record(
            &self.key,
            self.session_id,
            self.upload_id,
            Direction::UploadClientToAgent,
            expected_seq,
            frame,
        )
    }

    pub fn seal_agent_result(&self, plaintext: &[u8]) -> Result<Vec<u8>, String> {
        seal_upload_record(
            &self.key,
            self.session_id,
            self.upload_id,
            Direction::UploadAgentToClient,
            0,
            plaintext,
        )
    }

    pub fn open_agent_result(&self, frame: &[u8]) -> Result<Vec<u8>, String> {
        open_upload_record(
            &self.key,
            self.session_id,
            self.upload_id,
            Direction::UploadAgentToClient,
            0,
            frame,
        )
    }
}

fn build_session_nonce(dir: Direction, seq: u64) -> Nonce {
    let mut bytes = [0u8; 12];
    bytes[0] = dir as u8;
    bytes[4..12].copy_from_slice(&seq.to_be_bytes());
    Nonce::assume_unique_for_key(bytes)
}

fn build_session_aad(session_id: Uuid, dir: Direction, seq: u64) -> [u8; 25] {
    let mut aad = [0u8; 25];
    aad[0..16].copy_from_slice(session_id.as_bytes());
    aad[16] = dir as u8;
    aad[17..25].copy_from_slice(&seq.to_be_bytes());
    aad
}

fn build_upload_aad(session_id: Uuid, upload_id: Uuid, dir: Direction, seq: u64) -> [u8; 41] {
    let mut aad = [0u8; 41];
    aad[0..16].copy_from_slice(session_id.as_bytes());
    aad[16..32].copy_from_slice(upload_id.as_bytes());
    aad[32] = dir as u8;
    aad[33..41].copy_from_slice(&seq.to_be_bytes());
    aad
}

fn seal_seq(
    key: &LessSafeKey,
    session_id: Uuid,
    dir: Direction,
    next_seq: &mut u64,
    plaintext: &[u8],
) -> Result<Vec<u8>, String> {
    let seq = *next_seq;
    *next_seq = seq
        .checked_add(1)
        .ok_or_else(|| "E2EE sequence space exhausted".to_owned())?;
    let nonce = build_session_nonce(dir, seq);
    let aad = build_session_aad(session_id, dir, seq);
    let mut out = Vec::with_capacity(FRAME_SEQ_LEN + plaintext.len() + AEAD_TAG_LEN);
    out.extend_from_slice(&seq.to_be_bytes());
    out.extend_from_slice(plaintext);
    key.seal_in_place_separate_tag(nonce, Aad::from(&aad), &mut out[FRAME_SEQ_LEN..])
        .map(|tag| out.extend_from_slice(tag.as_ref()))
        .map_err(|_| "AES-GCM encrypt failed".to_owned())?;
    Ok(out)
}

fn open_seq(
    key: &LessSafeKey,
    session_id: Uuid,
    dir: Direction,
    expected_seq: &mut u64,
    frame: &[u8],
) -> Result<Vec<u8>, String> {
    if frame.len() < FRAME_SEQ_LEN + AEAD_TAG_LEN {
        return Err("encrypted frame too short".to_owned());
    }
    let seq = u64::from_be_bytes(frame[..FRAME_SEQ_LEN].try_into().unwrap());
    if seq != *expected_seq {
        return Err(format!(
            "unexpected E2EE frame sequence {seq} (expected {})",
            *expected_seq
        ));
    }
    *expected_seq = seq
        .checked_add(1)
        .ok_or_else(|| "E2EE sequence space exhausted".to_owned())?;
    let nonce = build_session_nonce(dir, seq);
    let aad = build_session_aad(session_id, dir, seq);
    let mut buf = frame[FRAME_SEQ_LEN..].to_vec();
    let plain_len = key
        .open_in_place(nonce, Aad::from(&aad), &mut buf)
        .map_err(|_| "E2EE authentication failed".to_owned())?
        .len();
    buf.truncate(plain_len);
    Ok(buf)
}

fn seal_upload_record(
    key: &LessSafeKey,
    session_id: Uuid,
    upload_id: Uuid,
    dir: Direction,
    seq: u64,
    plaintext: &[u8],
) -> Result<Vec<u8>, String> {
    let nonce = build_session_nonce(dir, seq);
    let aad = build_upload_aad(session_id, upload_id, dir, seq);
    let mut out = Vec::with_capacity(FRAME_SEQ_LEN + plaintext.len() + AEAD_TAG_LEN);
    out.extend_from_slice(&seq.to_be_bytes());
    out.extend_from_slice(plaintext);
    key.seal_in_place_separate_tag(nonce, Aad::from(&aad), &mut out[FRAME_SEQ_LEN..])
        .map(|tag| out.extend_from_slice(tag.as_ref()))
        .map_err(|_| "upload AES-GCM encrypt failed".to_owned())?;
    Ok(out)
}

fn open_upload_record(
    key: &LessSafeKey,
    session_id: Uuid,
    upload_id: Uuid,
    dir: Direction,
    expected_seq: u64,
    frame: &[u8],
) -> Result<Vec<u8>, String> {
    if frame.len() < FRAME_SEQ_LEN + AEAD_TAG_LEN {
        return Err("encrypted upload record too short".to_owned());
    }
    let seq = u64::from_be_bytes(frame[..FRAME_SEQ_LEN].try_into().unwrap());
    if seq != expected_seq {
        return Err("unexpected upload sequence number".to_owned());
    }
    let nonce = build_session_nonce(dir, seq);
    let aad = build_upload_aad(session_id, upload_id, dir, seq);
    let mut buf = frame[FRAME_SEQ_LEN..].to_vec();
    let plain_len = key
        .open_in_place(nonce, Aad::from(&aad), &mut buf)
        .map_err(|_| "upload E2EE authentication failed".to_owned())?
        .len();
    buf.truncate(plain_len);
    Ok(buf)
}

pub fn direction_from_byte(byte: u8) -> Option<Direction> {
    Direction::from_byte(byte)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn p256_identity_sign_verify_and_tamper_rejection() {
        let key = P256IdentityKey::generate().unwrap();
        let reloaded = P256IdentityKey::from_pkcs8_b64(&key.pkcs8_b64()).unwrap();
        assert_eq!(key.public_key_bytes(), reloaded.public_key_bytes());
        assert_eq!(key.fingerprint(), reloaded.fingerprint());

        let msg = b"shellgate-test-message";
        let mut sig = key.sign(msg).unwrap();
        verify_p256_signature(reloaded.public_key_bytes(), msg, &sig).unwrap();

        sig[0] ^= 0xff;
        assert!(verify_p256_signature(reloaded.public_key_bytes(), msg, &sig).is_err());
        assert!(verify_p256_signature(reloaded.public_key_bytes(), b"other", &key.sign(msg).unwrap()).is_err());
    }

    #[test]
    fn e2ee_session_roundtrip_replay_reorder_and_cross_session_rejection() {
        let host_id = Uuid::new_v4();
        let session_id = Uuid::new_v4();
        let client_eph = EphemeralP256::generate().unwrap();
        let agent_eph = EphemeralP256::generate().unwrap();
        let client_pub = client_eph.public_key_bytes().to_vec();
        let agent_pub = agent_eph.public_key_bytes().to_vec();

        let mut client = client_eph
            .derive_client_session(host_id, session_id, &agent_pub)
            .unwrap();
        let mut agent = agent_eph
            .derive_agent_session(host_id, session_id, &client_pub)
            .unwrap();

        let c1 = client.encrypt(b"ls -la\n").unwrap();
        let c2 = client.encrypt(b"pwd\n").unwrap();
        assert_eq!(agent.decrypt(&c1).unwrap(), b"ls -la\n");
        // Replay must be rejected
        assert!(agent.decrypt(&c1).is_err());
        assert_eq!(agent.decrypt(&c2).unwrap(), b"pwd\n");

        // Reflection across directions must fail
        let reflected = agent.encrypt(b"out").unwrap();
        assert!(agent.decrypt(&reflected).is_err());
        assert_eq!(client.decrypt(&reflected).unwrap(), b"out");

        // Tampering fails authentication
        let mut tampered = client.encrypt(b"secret").unwrap();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert!(agent.decrypt(&tampered).is_err());
    }

    #[test]
    fn e2ee_upload_cipher_binds_session_and_upload_ids() {
        let host_id = Uuid::new_v4();
        let session_id = Uuid::new_v4();
        let upload_id = Uuid::new_v4();
        let client_eph = EphemeralP256::generate().unwrap();
        let agent_eph = EphemeralP256::generate().unwrap();
        let client_pub = client_eph.public_key_bytes().to_vec();
        let agent_pub = agent_eph.public_key_bytes().to_vec();

        let client = client_eph
            .derive_client_session(host_id, session_id, &agent_pub)
            .unwrap();
        let agent = agent_eph
            .derive_agent_session(host_id, session_id, &client_pub)
            .unwrap();

        let c_up = client.upload_context().derive_upload_cipher(upload_id).unwrap();
        let a_up = agent.upload_context().derive_upload_cipher(upload_id).unwrap();
        let other_up = agent
            .upload_context()
            .derive_upload_cipher(Uuid::new_v4())
            .unwrap();

        let meta = c_up.seal_client_record(0, b"{\"name\":\"notes.txt\"}").unwrap();
        assert_eq!(
            a_up.open_client_record(0, &meta).unwrap(),
            b"{\"name\":\"notes.txt\"}"
        );
        // Sequence mismatch or wrong upload_id fails
        assert!(a_up.open_client_record(1, &meta).is_err());
        assert!(other_up.open_client_record(0, &meta).is_err());

        let result = a_up.seal_agent_result(b"{\"path\":\"/tmp/x/notes.txt\"}").unwrap();
        assert_eq!(
            c_up.open_agent_result(&result).unwrap(),
            b"{\"path\":\"/tmp/x/notes.txt\"}"
        );
        // Client cannot replay agent result as client record
        assert!(a_up.open_client_record(0, &result).is_err());
    }
}
