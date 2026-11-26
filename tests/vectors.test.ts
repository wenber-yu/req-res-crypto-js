import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import sodium from 'libsodium-wrappers';
import { buildHandshakePayload } from '../src/payload';
import {
  KEY_DERIVATION_REQUEST_DOMAIN,
  KEY_DERIVATION_RESPONSE_DOMAIN,
} from '../src/types';

function u64le(value: number): Uint8Array {
  const buf = new Uint8Array(8);
  new DataView(buf.buffer).setBigUint64(0, BigInt(value), true);
  return buf;
}

describe('cross-language vectors', () => {
  it('should build the same handshake payload as PHP', async () => {
    await sodium.ready;

    const payload = buildHandshakePayload({
      session_id: '0b'.repeat(16),
      key_id: '00112233',
      server_ephemeral_public_key: '0c'.repeat(32),
      issued_at: 1700000000,
      expires_at: 1700000600,
      sig_version: 3,
      signature: '',
    }, 3);

    assert.strictEqual(
      sodium.to_hex(payload),
      '7265712d7265732d63727970746f3a68616e647368616b650003100b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b'
      + '083030313132323333'
      + '0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c'
      + '00f153650000000058f3536500000000',
    );
  });

  it('should derive the same v3 request/response keys as PHP', async () => {
    await sodium.ready;

    const shared = sodium.from_hex('01'.repeat(32));
    const header = new Uint8Array([3, ...new Array(16).fill(2), ...u64le(1700000000)]);

    const derive = (domain: string) => sodium.to_hex(
      sodium.crypto_generichash(
        32,
        new Uint8Array([...shared, ...sodium.from_string(domain), ...header]),
      ),
    );

    assert.strictEqual(
      derive(KEY_DERIVATION_REQUEST_DOMAIN),
      '77d566bf70a7d8b12953b7322306bc4160720397292e992fc1ef8c346ae93ee8',
    );
    assert.strictEqual(
      derive(KEY_DERIVATION_RESPONSE_DOMAIN),
      '9ea8fa0105601d4fad4757b8374bff52aff41f6a7bc07e952ef86d5e4c0aa12c',
    );
  });
});
