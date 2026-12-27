import { decodeBase64Url, encodeBase64Url, utf8Bytes } from './webauthn.js';

const encoder = new TextEncoder();
const decoder = new TextDecoder();

export const DIR_CLIENT_TO_AGENT = 1;
export const DIR_AGENT_TO_CLIENT = 2;
export const DIR_UPLOAD_CLIENT_TO_AGENT = 3;
export const DIR_UPLOAD_AGENT_TO_CLIENT = 4;

export const PTY_PLAIN_INPUT = 1;
export const PTY_PLAIN_RESIZE = 2;
export const PTY_PLAIN_WEBAUTHN_ASSERTION = 3;

export const PTY_PLAIN_OUTPUT = 1;
export const PTY_PLAIN_OPEN_URL = 2;
export const PTY_PLAIN_READY = 3;
export const PTY_PLAIN_ERROR = 4;

export const UPLOAD_CHUNK_PLAIN_BYTES = 256 * 1024;

// Hosts refuse input frames over 64 KiB. A UTF-16 unit takes at most three bytes
// in UTF-8, so this stays below that.
const MAX_INPUT_LENGTH = 16 * 1024;

/** Splits terminal input into sendable pieces without breaking characters. */
export function splitInput(data, limit = MAX_INPUT_LENGTH) {
  const pieces = [];
  let start = 0;
  while (start < data.length) {
    let end = Math.min(start + limit, data.length);
    const endsInsidePair = end < data.length
      && isHighSurrogate(data.charCodeAt(end - 1))
      && isLowSurrogate(data.charCodeAt(end));
    if (endsInsidePair && end - 1 > start) end -= 1;
    pieces.push(data.slice(start, end));
    start = end;
  }
  return pieces;
}

function isHighSurrogate(unit) {
  return unit >= 0xd800 && unit <= 0xdbff;
}

function isLowSurrogate(unit) {
  return unit >= 0xdc00 && unit <= 0xdfff;
}

export function uuidToBytes(uuid) {
  if (typeof uuid !== 'string' || !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(uuid)) {
    throw new TypeError(`Invalid UUID: ${uuid}`);
  }
  const hex = uuid.replaceAll('-', '');
  const out = new Uint8Array(16);
  for (let i = 0; i < 16; i += 1) {
    out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function concatBytes(...arrays) {
  let total = 0;
  for (const arr of arrays) total += arr.byteLength;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const arr of arrays) {
    out.set(arr instanceof Uint8Array ? arr : new Uint8Array(arr), offset);
    offset += arr.byteLength;
  }
  return out;
}

function u64BeBytes(value) {
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, BigInt(value), false);
  return out;
}

function readU64Be(bytes, offset = 0) {
  return new DataView(bytes.buffer, bytes.byteOffset + offset, 8).getBigUint64(0, false);
}

async function sha256(bytes) {
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return new Uint8Array(digest);
}

export async function publicKeyFingerprint(publicKeyBytes) {
  const hash = await sha256(publicKeyBytes);
  const parts = [];
  for (let i = 0; i < 8; i += 2) {
    parts.push(
      hash[i].toString(16).padStart(2, '0')
      + hash[i + 1].toString(16).padStart(2, '0'),
    );
  }
  return parts.join(':');
}

export async function verifyAgentChallengeSignature(challenge, clientEphPub) {
  const agentIdentityBytes = decodeBase64Url(challenge.agentPublicKey);
  if (agentIdentityBytes.byteLength !== 65 || agentIdentityBytes[0] !== 0x04) {
    throw new Error('Invalid agent identity public key.');
  }
  const agentEphPub = decodeBase64Url(challenge.agentEphemeralPubkey);
  if (agentEphPub.byteLength !== 65 || agentEphPub[0] !== 0x04) {
    throw new Error('Invalid agent ephemeral public key.');
  }
  const sigBytes = decodeBase64Url(challenge.signature);
  if (sigBytes.byteLength !== 64) {
    throw new Error('Invalid agent signature length.');
  }

  let challengeHash;
  if (challenge.requirePasskey) {
    const rawChallenge = challenge.webauthnOptions?.publicKey?.challenge;
    if (typeof rawChallenge !== 'string' || !rawChallenge) {
      throw new Error('Missing agent WebAuthn challenge.');
    }
    challengeHash = await sha256(decodeBase64Url(rawChallenge));
  } else {
    challengeHash = new Uint8Array(32);
  }

  const transcript = concatBytes(
    utf8Bytes('shellgate-e2ee-v1'),
    new Uint8Array([0]),
    uuidToBytes(challenge.hostId),
    uuidToBytes(challenge.sessionId),
    clientEphPub,
    agentEphPub,
    challengeHash,
  );

  const verifyKey = await crypto.subtle.importKey(
    'raw',
    agentIdentityBytes,
    { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    ['verify'],
  );
  const ok = await crypto.subtle.verify(
    { name: 'ECDSA', hash: 'SHA-256' },
    verifyKey,
    sigBytes,
    transcript,
  );
  if (!ok) {
    throw new Error('Agent E2EE signature verification failed.');
  }
  return { agentIdentityBytes, agentEphPub };
}

export async function createEphemeralClientKey() {
  const keyPair = await crypto.subtle.generateKey(
    { name: 'ECDH', namedCurve: 'P-256' },
    true,
    ['deriveBits'],
  );
  const publicKeyBytes = new Uint8Array(await crypto.subtle.exportKey('raw', keyPair.publicKey));
  return {
    privateKey: keyPair.privateKey,
    publicKeyBytes,
    publicKeyB64: encodeBase64Url(publicKeyBytes),
  };
}

export async function establishClientE2eeSession(clientEphemeral, challenge) {
  const { agentEphPub, agentIdentityBytes } = await verifyAgentChallengeSignature(
    challenge,
    clientEphemeral.publicKeyBytes,
  );
  const peerKey = await crypto.subtle.importKey(
    'raw',
    agentEphPub,
    { name: 'ECDH', namedCurve: 'P-256' },
    false,
    [],
  );
  const sharedBits = new Uint8Array(
    await crypto.subtle.deriveBits(
      { name: 'ECDH', public: peerKey },
      clientEphemeral.privateKey,
      256,
    ),
  );
  const sessionSalt = await sha256(
    concatBytes(
      utf8Bytes('shellgate-salt-v1'),
      new Uint8Array([0]),
      uuidToBytes(challenge.hostId),
      uuidToBytes(challenge.sessionId),
      clientEphemeral.publicKeyBytes,
      agentEphPub,
    ),
  );
  const hkdfBase = await crypto.subtle.importKey(
    'raw',
    sharedBits,
    'HKDF',
    false,
    ['deriveKey'],
  );
  const c2aKey = await crypto.subtle.deriveKey(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: sessionSalt,
      info: utf8Bytes('shellgate-c2a-key'),
    },
    hkdfBase,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt'],
  );
  const a2cKey = await crypto.subtle.deriveKey(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: sessionSalt,
      info: utf8Bytes('shellgate-a2c-key'),
    },
    hkdfBase,
    { name: 'AES-GCM', length: 256 },
    false,
    ['decrypt'],
  );

  const sessionIdBytes = uuidToBytes(challenge.sessionId);
  let sendSeq = 0n;
  let recvSeq = 0n;

  function buildNonce(dir, seq) {
    const nonce = new Uint8Array(12);
    nonce[0] = dir;
    nonce.set(u64BeBytes(seq), 4);
    return nonce;
  }

  function buildSessionAad(dir, seq) {
    return concatBytes(sessionIdBytes, new Uint8Array([dir]), u64BeBytes(seq));
  }

  return {
    sessionId: challenge.sessionId,
    hostId: challenge.hostId,
    agentIdentityBytes,
    fingerprint: await publicKeyFingerprint(agentIdentityBytes),

    async encryptFrame(plainBytes) {
      const seq = sendSeq;
      sendSeq += 1n;
      const nonce = buildNonce(DIR_CLIENT_TO_AGENT, seq);
      const aad = buildSessionAad(DIR_CLIENT_TO_AGENT, seq);
      const cipher = new Uint8Array(
        await crypto.subtle.encrypt(
          { name: 'AES-GCM', iv: nonce, additionalData: aad, tagLength: 128 },
          c2aKey,
          plainBytes,
        ),
      );
      return concatBytes(u64BeBytes(seq), cipher);
    },

    async decryptFrame(frameBytes) {
      const view = frameBytes instanceof Uint8Array ? frameBytes : new Uint8Array(frameBytes);
      if (view.byteLength < 24) {
        throw new Error('Encrypted frame too short.');
      }
      const seq = readU64Be(view, 0);
      if (seq !== recvSeq) {
        throw new Error(`Unexpected E2EE frame sequence ${seq} (expected ${recvSeq}).`);
      }
      recvSeq += 1n;
      const nonce = buildNonce(DIR_AGENT_TO_CLIENT, seq);
      const aad = buildSessionAad(DIR_AGENT_TO_CLIENT, seq);
      const plain = await crypto.subtle.decrypt(
        { name: 'AES-GCM', iv: nonce, additionalData: aad, tagLength: 128 },
        a2cKey,
        view.subarray(8),
      );
      return new Uint8Array(plain);
    },

    async encryptInput(text) {
      const body = encoder.encode(text);
      const plain = new Uint8Array(1 + body.byteLength);
      plain[0] = PTY_PLAIN_INPUT;
      plain.set(body, 1);
      return this.encryptFrame(plain);
    },

    async encryptResize(cols, rows) {
      const plain = new Uint8Array(5);
      plain[0] = PTY_PLAIN_RESIZE;
      plain[1] = (cols >> 8) & 0xff;
      plain[2] = cols & 0xff;
      plain[3] = (rows >> 8) & 0xff;
      plain[4] = rows & 0xff;
      return this.encryptFrame(plain);
    },

    async encryptWebAuthnAssertion(credential) {
      const body = encoder.encode(JSON.stringify({ credential }));
      const plain = new Uint8Array(1 + body.byteLength);
      plain[0] = PTY_PLAIN_WEBAUTHN_ASSERTION;
      plain.set(body, 1);
      return this.encryptFrame(plain);
    },

    async createUploadCipher(uploadId) {
      const uploadIdBytes = uuidToBytes(uploadId);
      const uploadSalt = await sha256(concatBytes(sessionSalt, uploadIdBytes));
      const uploadKey = await crypto.subtle.deriveKey(
        {
          name: 'HKDF',
          hash: 'SHA-256',
          salt: uploadSalt,
          info: utf8Bytes('shellgate-upload-key'),
        },
        hkdfBase,
        { name: 'AES-GCM', length: 256 },
        false,
        ['encrypt', 'decrypt'],
      );

      function buildUploadAad(dir, seq) {
        return concatBytes(sessionIdBytes, uploadIdBytes, new Uint8Array([dir]), u64BeBytes(seq));
      }

      return {
        async sealClientRecord(seq, plainBytes) {
          const s = BigInt(seq);
          const nonce = buildNonce(DIR_UPLOAD_CLIENT_TO_AGENT, s);
          const aad = buildUploadAad(DIR_UPLOAD_CLIENT_TO_AGENT, s);
          const cipher = new Uint8Array(
            await crypto.subtle.encrypt(
              { name: 'AES-GCM', iv: nonce, additionalData: aad, tagLength: 128 },
              uploadKey,
              plainBytes,
            ),
          );
          return concatBytes(u64BeBytes(s), cipher);
        },

        async openAgentResult(frameBytes) {
          const view = frameBytes instanceof Uint8Array ? frameBytes : new Uint8Array(frameBytes);
          if (view.byteLength < 24) {
            throw new Error('Encrypted upload result too short.');
          }
          const seq = readU64Be(view, 0);
          if (seq !== 0n) {
            throw new Error('Unexpected upload result sequence number.');
          }
          const nonce = buildNonce(DIR_UPLOAD_AGENT_TO_CLIENT, 0n);
          const aad = buildUploadAad(DIR_UPLOAD_AGENT_TO_CLIENT, 0n);
          const plain = await crypto.subtle.decrypt(
            { name: 'AES-GCM', iv: nonce, additionalData: aad, tagLength: 128 },
            uploadKey,
            view.subarray(8),
          );
          return JSON.parse(decoder.decode(plain));
        },
      };
    },
  };
}

export function validateAndQuoteUploadPath(path) {
  if (typeof path !== 'string' || path.length === 0 || path.length > 4096) {
    throw new Error('Host returned an invalid upload path.');
  }
  // Reject C0/C1 control characters and escape sequences before pasting into terminal.
  if (/[\u0000-\u001f\u007f-\u009f]/.test(path)) {
    throw new Error('Host returned an unsafe upload path containing control characters.');
  }
  if (!path.startsWith('/') && !/^[A-Za-z]:\\/.test(path)) {
    throw new Error('Host returned a non-absolute upload path.');
  }
  return "'" + path.replaceAll("'", "'\\''") + "'";
}
