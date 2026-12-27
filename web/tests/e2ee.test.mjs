import test from 'node:test';
import assert from 'node:assert/strict';
import { webcrypto } from 'node:crypto';
import {
  createEphemeralClientKey,
  establishClientE2eeSession,
  splitInput,
  validateAndQuoteUploadPath,
} from '../src/e2ee.js';
import { encodeBase64Url, utf8Bytes } from '../src/webauthn.js';

if (!globalThis.crypto) {
  globalThis.crypto = webcrypto;
}

async function sha256(bytes) {
  return new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
}

function concat(...parts) {
  const total = parts.reduce((acc, p) => acc + p.byteLength, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const p of parts) {
    out.set(p, offset);
    offset += p.byteLength;
  }
  return out;
}

function u64Be(n) {
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, BigInt(n), false);
  return b;
}

function uuidBytes(uuid) {
  const hex = uuid.replaceAll('-', '');
  const out = new Uint8Array(16);
  for (let i = 0; i < 16; i += 1) {
    out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

test('client E2EE verifies agent P-256 signature, rejects tampering, and encrypts/decrypts sequentially', async () => {
  const agentIdentity = await crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['sign', 'verify'],
  );
  const agentIdentityPub = new Uint8Array(
    await crypto.subtle.exportKey('raw', agentIdentity.publicKey),
  );
  const agentEph = await crypto.subtle.generateKey(
    { name: 'ECDH', namedCurve: 'P-256' },
    true,
    ['deriveBits'],
  );
  const agentEphPub = new Uint8Array(await crypto.subtle.exportKey('raw', agentEph.publicKey));

  const clientEph = await createEphemeralClientKey();
  const hostId = '11111111-2222-4333-8444-555555555555';
  const sessionId = 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee';
  const webauthnChallenge = new Uint8Array([1, 2, 3, 4, 5, 6]);
  const challengeHash = await sha256(webauthnChallenge);

  const transcript = concat(
    utf8Bytes('shellgate-e2ee-v1'),
    new Uint8Array([0]),
    uuidBytes(hostId),
    uuidBytes(sessionId),
    clientEph.publicKeyBytes,
    agentEphPub,
    challengeHash,
  );
  const sig = new Uint8Array(
    await crypto.subtle.sign(
      { name: 'ECDSA', hash: 'SHA-256' },
      agentIdentity.privateKey,
      transcript,
    ),
  );

  const challenge = {
    type: 'e2ee-challenge',
    sessionId,
    hostId,
    hostName: 'worker-1',
    agentPublicKey: encodeBase64Url(agentIdentityPub),
    agentEphemeralPubkey: encodeBase64Url(agentEphPub),
    signature: encodeBase64Url(sig),
    requirePasskey: true,
    webauthnOptions: {
      publicKey: {
        challenge: encodeBase64Url(webauthnChallenge),
      },
    },
  };

  const session = await establishClientE2eeSession(clientEph, challenge);
  assert.equal(session.sessionId, sessionId);
  assert.match(session.fingerprint, /^[0-9a-f]{4}(:[0-9a-f]{4}){3}$/);

  // Derive agent side keys to verify full bidirectional AES-GCM framing & anti-replay
  const clientKeyImported = await crypto.subtle.importKey(
    'raw',
    clientEph.publicKeyBytes,
    { name: 'ECDH', namedCurve: 'P-256' },
    false,
    [],
  );
  const shared = new Uint8Array(
    await crypto.subtle.deriveBits(
      { name: 'ECDH', public: clientKeyImported },
      agentEph.privateKey,
      256,
    ),
  );
  const salt = await sha256(
    concat(
      utf8Bytes('shellgate-salt-v1'),
      new Uint8Array([0]),
      uuidBytes(hostId),
      uuidBytes(sessionId),
      clientEph.publicKeyBytes,
      agentEphPub,
    ),
  );
  const hkdf = await crypto.subtle.importKey('raw', shared, 'HKDF', false, ['deriveKey']);
  const c2a = await crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt, info: utf8Bytes('shellgate-c2a-key') },
    hkdf,
    { name: 'AES-GCM', length: 256 },
    false,
    ['decrypt'],
  );
  const a2c = await crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt, info: utf8Bytes('shellgate-a2c-key') },
    hkdf,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt'],
  );

  const encInput = await session.encryptInput('echo hi\n');
  const nonceC2a = concat(new Uint8Array([1, 0, 0, 0]), u64Be(0n));
  const aadC2a = concat(uuidBytes(sessionId), new Uint8Array([1]), u64Be(0n));
  const decInput = new Uint8Array(
    await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: nonceC2a, additionalData: aadC2a, tagLength: 128 },
      c2a,
      encInput.subarray(8),
    ),
  );
  assert.equal(decInput[0], 1);
  assert.equal(new TextDecoder().decode(decInput.subarray(1)), 'echo hi\n');

  const nonceA2c = concat(new Uint8Array([2, 0, 0, 0]), u64Be(0n));
  const aadA2c = concat(uuidBytes(sessionId), new Uint8Array([2]), u64Be(0n));
  const encOut = concat(
    u64Be(0n),
    new Uint8Array(
      await crypto.subtle.encrypt(
        { name: 'AES-GCM', iv: nonceA2c, additionalData: aadA2c, tagLength: 128 },
        a2c,
        concat(new Uint8Array([1]), utf8Bytes('hi\n')),
      ),
    ),
  );
  const decOut = await session.decryptFrame(encOut);
  assert.equal(new TextDecoder().decode(decOut.subarray(1)), 'hi\n');
  // Replaying sequence 0 must be rejected!
  await assert.rejects(() => session.decryptFrame(encOut), /sequence/);

  // Tampered WebAuthn challenge must fail agent signature verification
  const tampered = {
    ...challenge,
    webauthnOptions: {
      publicKey: {
        challenge: encodeBase64Url(new Uint8Array([9, 9, 9])),
      },
    },
  };
  await assert.rejects(() => establishClientE2eeSession(clientEph, tampered), /signature/);
});

test('validateAndQuoteUploadPath rejects control characters and safely quotes spaces/quotes', () => {
  assert.equal(
    validateAndQuoteUploadPath("/tmp/dir/it's a file.txt"),
    "'/tmp/dir/it'\\''s a file.txt'",
  );
  assert.throws(() => validateAndQuoteUploadPath('/tmp/bad\nrm -rf /'), /control/);
  assert.throws(() => validateAndQuoteUploadPath('/tmp/bad\x1b[201~'), /control/);
  assert.throws(() => validateAndQuoteUploadPath('relative/path.txt'), /non-absolute/);
});

test('short input is sent as one piece and empty input not at all', () => {
  assert.deepEqual(splitInput('ls\r'), ['ls\r']);
  assert.deepEqual(splitInput(''), []);
});

test('large input is split without losing or reordering anything', () => {
  const data = Array.from({ length: 30_000 }, (_, index) => `line ${index}\n`).join('');
  const pieces = splitInput(data);
  assert.ok(pieces.length > 1);
  assert.equal(pieces.join(''), data);
  for (const piece of pieces) {
    assert.ok(new TextEncoder().encode(piece).length <= 64 * 1024);
  }
});

test('characters outside the basic plane are never cut in half', () => {
  const data = `a${'😀'.repeat(50)}`;
  const pieces = splitInput(data, 4);
  assert.equal(pieces.join(''), data);
  for (const piece of pieces) assert.ok(piece.isWellFormed());
});
