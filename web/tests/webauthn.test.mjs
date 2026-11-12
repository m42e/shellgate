import test from 'node:test';
import assert from 'node:assert/strict';
import {
  credentialToJSON,
  decodeBase64Url,
  decodeCreationOptions,
  decodeRequestOptions,
  encodeBase64Url,
} from '../src/webauthn.js';

test('base64url codecs preserve arbitrary binary data without padding', () => {
  const original = new Uint8Array([0, 1, 2, 250, 251, 252, 253, 254, 255]);
  const encoded = encodeBase64Url(original);
  assert.equal(encoded.includes('='), false);
  assert.deepEqual([...decodeBase64Url(encoded)], [...original]);
});

test('creation options decode challenge, user id, and credential descriptors', () => {
  const options = decodeCreationOptions({
    publicKey: {
      challenge: 'AQID',
      user: { id: 'BAUG', name: 'operator' },
      excludeCredentials: [{ id: 'BwgJ', type: 'public-key' }],
    },
  });
  assert.deepEqual([...options.challenge], [1, 2, 3]);
  assert.deepEqual([...options.user.id], [4, 5, 6]);
  assert.deepEqual([...options.excludeCredentials[0].id], [7, 8, 9]);
});

test('request options decode challenge and allow-list credential IDs', () => {
  const options = decodeRequestOptions({
    publicKey: {
      challenge: 'AQID',
      allowCredentials: [{ id: 'BAUG', type: 'public-key' }],
    },
  });
  assert.deepEqual([...options.challenge], [1, 2, 3]);
  assert.deepEqual([...options.allowCredentials[0].id], [4, 5, 6]);
});

test('credential serialization encodes registration data in WebAuthn JSON format', () => {
  const credential = {
    id: 'credential-id',
    rawId: new Uint8Array([1, 2, 3]).buffer,
    type: 'public-key',
    authenticatorAttachment: 'platform',
    getClientExtensionResults: () => ({}),
    response: {
      clientDataJSON: new Uint8Array([4, 5]).buffer,
      attestationObject: new Uint8Array([6, 7]).buffer,
      getTransports: () => ['internal'],
    },
  };
  const json = credentialToJSON(credential);
  assert.equal(json.rawId, 'AQID');
  assert.equal(json.response.clientDataJSON, 'BAU');
  assert.equal(json.response.attestationObject, 'Bgc');
  assert.deepEqual(json.response.transports, ['internal']);
});

test('native credential toJSON takes precedence', () => {
  const expected = { id: 'browser-native' };
  assert.equal(credentialToJSON({ toJSON: () => expected }), expected);
});
