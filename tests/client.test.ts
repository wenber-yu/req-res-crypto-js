import { describe, it, beforeEach, afterEach, before } from 'node:test';
import assert from 'node:assert/strict';
import sodium from 'libsodium-wrappers';
import { ReqResCryptoClient } from '../src/client';
import {
  WIRE_VERSION,
  WIRE_VERSION_V3,
  HEADER_LEN,
  NONCE_LEN,
  EXCHANGE_PUBKEY_LEN,
  SESSION_ID_LEN,
  V3_REQUEST_HEADER_LEN,
  V3_RESPONSE_HEADER_LEN,
  KEY_DERIVATION_REQUEST_DOMAIN,
  KEY_DERIVATION_RESPONSE_DOMAIN,
  RES_CRYPTO_KEY_VERIFY_FAILED,
  RES_CRYPTO_KEY_EXPIRED,
} from '../src/types';
import { buildServerKeysPayload, buildHandshakePayload } from '../src/payload';

// ---- 辅助函数 ----

async function generateServerKeys() {
  await sodium.ready;
  const kp = sodium.crypto_kx_keypair();
  return {
    signPublicKey: '',
    exchangePublicKey: sodium.to_hex(kp.publicKey),
    _privateKey: sodium.to_hex(kp.privateKey),
  };
}

function readClientPubkey(wireBase64: string): Uint8Array {
  const wire = sodium.from_base64(wireBase64);
  return wire.slice(1, 1 + EXCHANGE_PUBKEY_LEN);
}

function serverDecrypt(wireBase64: string, serverPrivateKeyHex: string): unknown {
  const wire = sodium.from_base64(wireBase64);
  if (wire[0] !== WIRE_VERSION) throw new Error('bad version');
  const header = wire.slice(0, HEADER_LEN);
  const clientPubkeyBin = wire.slice(1, 1 + EXCHANGE_PUBKEY_LEN);
  const body = wire.slice(HEADER_LEN);
  const sharedKey = sodium.crypto_scalarmult(sodium.from_hex(serverPrivateKeyHex), clientPubkeyBin);
  const nonce = body.slice(0, NONCE_LEN);
  const ciphertext = body.slice(NONCE_LEN);
  const plaintext = sodium.crypto_aead_xchacha20poly1305_ietf_decrypt(null, ciphertext, header, nonce, sharedKey);
  return JSON.parse(sodium.to_string(plaintext));
}

function serverEncrypt(
  plaintext: unknown,
  serverPrivateKeyHex: string,
  serverPublicKeyHex: string,
  clientPublicKeyBin: Uint8Array,
  timestamp = Math.floor(Date.now() / 1000),
): string {
  const sharedKey = sodium.crypto_scalarmult(sodium.from_hex(serverPrivateKeyHex), clientPublicKeyBin);
  const payload = sodium.from_string(JSON.stringify(plaintext));
  const nonce = sodium.randombytes_buf(NONCE_LEN);

  // 响应 wire 中嵌入的"己方公钥"是服务端公钥
  const header = new Uint8Array(HEADER_LEN);
  header[0] = WIRE_VERSION;
  header.set(sodium.from_hex(serverPublicKeyHex), 1);
  new DataView(header.buffer).setBigUint64(1 + EXCHANGE_PUBKEY_LEN, BigInt(timestamp), true);

  const ciphertext = sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(payload, header, null, nonce, sharedKey);

  const wire = new Uint8Array(HEADER_LEN + nonce.length + ciphertext.length);
  wire.set(header, 0);
  wire.set(nonce, HEADER_LEN);
  wire.set(ciphertext, HEADER_LEN + nonce.length);
  return sodium.to_base64(wire);
}

// ---- 签名公钥响应辅助 ----

interface SignedIdentity {
  key_id: string;
  sign_public_key: string;
  exchange_public_key: string;
  _signSecretKey: string;
}

function makeIdentity(): SignedIdentity {
  const sign = sodium.crypto_sign_keypair();
  const kx = sodium.crypto_kx_keypair();
  return {
    key_id: sodium.to_hex(sign.publicKey).slice(0, 8),
    sign_public_key: sodium.to_hex(sign.publicKey),
    exchange_public_key: sodium.to_hex(kx.publicKey),
    _signSecretKey: sodium.to_hex(sign.privateKey),
  };
}

function asPreIssued(id: SignedIdentity) {
  return {
    key_id: id.key_id,
    sign_public_key: id.sign_public_key,
    exchange_public_key: id.exchange_public_key,
  };
}

function signedResponse(
  current: SignedIdentity,
  pre: SignedIdentity | null = null,
  overrides: Record<string, unknown> = {},
) {
  const now = Math.floor(Date.now() / 1000);
  const data: any = {
    key_id: current.key_id,
    sign_public_key: current.sign_public_key,
    exchange_public_key: current.exchange_public_key,
    pre_issued: pre ? asPreIssued(pre) : null,
    issued_at: now,
    expires_at: now + 3600,
    sig_version: 1,
    ...overrides,
  };

  const payload = buildServerKeysPayload(data, data.sig_version ?? 1);
  data.signature = sodium.to_hex(
    sodium.crypto_sign_detached(payload, sodium.from_hex(current._signSecretKey)),
  );
  return data;
}

// mock localStorage
const lsStore: Record<string, string> = {};
(globalThis as any).localStorage = {
  getItem: (k: string) => lsStore[k] ?? null,
  setItem: (k: string, v: string) => { lsStore[k] = v; },
  removeItem: (k: string) => { delete lsStore[k]; },
  clear: () => { Object.keys(lsStore).forEach(k => delete lsStore[k]); },
  get length() { return Object.keys(lsStore).length; },
  key: (i: number) => Object.keys(lsStore)[i] ?? null,
};

// ---- 测试 ----

describe('ReqResCryptoClient', () => {
  let serverKeys: Awaited<ReturnType<typeof generateServerKeys>>;

  before(async () => {
    serverKeys = await generateServerKeys();
  });

  beforeEach(() => {
    localStorage.clear();
    Object.keys(lsStore).forEach(k => delete lsStore[k]);
  });

  describe('constructor', () => {
    it('should init with static serverPublicKey', async () => {
      const client = new ReqResCryptoClient({ serverPublicKey: serverKeys.exchangePublicKey });
      await client.ensureReady();
    });

    it('should init with static serverKeys', async () => {
      const client = new ReqResCryptoClient({ serverKeys });
      await client.ensureReady();
    });

    it('should use custom storagePrefix', async () => {
      const client = new ReqResCryptoClient({
        serverPublicKey: serverKeys.exchangePublicKey,
        storagePrefix: 'custom_prefix',
      });
      await client.ensureReady();
      const raw = localStorage.getItem('custom_prefix_server_keys');
      assert.ok(raw);
      const parsed = JSON.parse(raw!);
      assert.strictEqual(parsed.current.exchangePublicKey, serverKeys.exchangePublicKey);
    });
  });

  describe('seal → unseal roundtrip', () => {
    it('should encrypt and decrypt successfully', async () => {
      const client = new ReqResCryptoClient({ serverPublicKey: serverKeys.exchangePublicKey });
      const payload = { hello: 'world', num: 42 };
      const sealed = await client.seal(payload);

      assert.strictEqual(typeof sealed.wire, 'string');
      assert.ok(sealed.wire.length > 0);
      assert.strictEqual(typeof sealed.secretKey, 'string');

      // 服务端解密验证
      const decrypted = serverDecrypt(sealed.wire, serverKeys._privateKey);
      assert.deepStrictEqual(decrypted, payload);

      // 客户端解密服务端响应
      const serverWire = serverEncrypt(
        { response: 'ok' },
        serverKeys._privateKey,
        serverKeys.exchangePublicKey,
        readClientPubkey(sealed.wire),
      );
      const result = await client.unseal(serverWire, sealed.secretKey);
      assert.deepStrictEqual(result, { response: 'ok' });
    });

    it('should produce different ciphertexts for same plaintext', async () => {
      const client = new ReqResCryptoClient({ serverPublicKey: serverKeys.exchangePublicKey });
      const s1 = await client.seal({ data: 1 });
      const s2 = await client.seal({ data: 1 });
      assert.notStrictEqual(s1.wire, s2.wire);
      assert.notStrictEqual(s1.secretKey, s2.secretKey);
    });

    it('should encrypt complex nested objects', async () => {
      const client = new ReqResCryptoClient({ serverPublicKey: serverKeys.exchangePublicKey });
      const payload = { arr: [1, 'two', { three: 3 }], nested: { deep: { value: null } } };
      const sealed = await client.seal(payload);
      const decrypted = serverDecrypt(sealed.wire, serverKeys._privateKey);
      assert.deepStrictEqual(decrypted, payload);
    });

    it('should decrypt concurrent responses with their own keys', async () => {
      const client = new ReqResCryptoClient({ serverPublicKey: serverKeys.exchangePublicKey });

      const [a, b] = await Promise.all([
        client.seal({ request: 'A' }),
        client.seal({ request: 'B' }),
      ]);

      const [resA, resB] = await Promise.all([
        Promise.resolve(serverEncrypt({ response: 'A' }, serverKeys._privateKey, serverKeys.exchangePublicKey, readClientPubkey(a.wire))),
        Promise.resolve(serverEncrypt({ response: 'B' }, serverKeys._privateKey, serverKeys.exchangePublicKey, readClientPubkey(b.wire))),
      ]);

      const [dataA, dataB] = await Promise.all([
        client.unseal(resA, a.secretKey),
        client.unseal(resB, b.secretKey),
      ]);

      assert.deepStrictEqual(dataA, { response: 'A' });
      assert.deepStrictEqual(dataB, { response: 'B' });
    });

    it('should reject tampered header (AAD)', async () => {
      const client = new ReqResCryptoClient({ serverPublicKey: serverKeys.exchangePublicKey });
      const sealed = await client.seal({ data: 1 });

      const wire = sodium.from_base64(serverEncrypt(
        { data: 1 },
        serverKeys._privateKey,
        serverKeys.exchangePublicKey,
        readClientPubkey(sealed.wire),
      ));

      // 篡改 timestamp 字段（位于 header 内，作为 AAD 被认证）
      wire[1 + EXCHANGE_PUBKEY_LEN] = wire[1 + EXCHANGE_PUBKEY_LEN] ^ 0xFF;

      await assert.rejects(
        () => client.unseal(sodium.to_base64(wire), sealed.secretKey),
      );
    });
  });

  describe('error handling', () => {
    it('should throw when seal without server keys', async () => {
      const client = new ReqResCryptoClient();
      await assert.rejects(() => client.seal({ data: 1 }), /no server keys configured/);
    });

    it('should throw when unseal without secret key', async () => {
      const client = new ReqResCryptoClient({ serverPublicKey: serverKeys.exchangePublicKey });
      // AQ = byte 0x01，长度通过最低检查
      const validWire = 'AQ' + 'A'.repeat(86);
      await assert.rejects(() => client.unseal(validWire, ''), /secretKey is required/);
    });

    it('should throw on wire too short', async () => {
      const client = new ReqResCryptoClient({ serverPublicKey: serverKeys.exchangePublicKey });
      const sealed = await client.seal({ data: 1 });
      await assert.rejects(() => client.unseal('YWJj', sealed.secretKey), /wire too short/);
    });

    it('should throw on unsupported version', async () => {
      const client = new ReqResCryptoClient({ serverPublicKey: serverKeys.exchangePublicKey });
      const sealed = await client.seal({ data: 1 });
      const validWire = serverEncrypt(
        { data: 1 }, serverKeys._privateKey, serverKeys.exchangePublicKey, readClientPubkey(sealed.wire),
      );
      const wire = sodium.from_base64(validWire);
      wire[0] = 0x99;
      const badWire = sodium.to_base64(wire);
      await assert.rejects(() => client.unseal(badWire, sealed.secretKey), /unsupported version/);
    });
  });

  describe('key rotation', () => {
    it('should handle key rotation', async () => {
      const client = new ReqResCryptoClient({ serverPublicKey: serverKeys.exchangePublicKey });
      const newKp = sodium.crypto_kx_keypair();
      client.handleKeyRotation({
        key_id: 'key-v2',
        sign_public_key: '',
        exchange_public_key: sodium.to_hex(newKp.publicKey),
      });
      const stored = JSON.parse(localStorage.getItem('req_res_crypto_server_keys')!);
      assert.ok(stored.upcoming['key-v2']);
      assert.strictEqual(stored.upcoming['key-v2'].exchangePublicKey, sodium.to_hex(newKp.publicKey));
    });

    it('should ignore malformed rotation data', async () => {
      const client = new ReqResCryptoClient({ serverPublicKey: serverKeys.exchangePublicKey });
      await client.ensureReady();
      client.handleKeyRotation({} as any);
      const stored = JSON.parse(localStorage.getItem('req_res_crypto_server_keys')!);
      assert.strictEqual(Object.keys(stored.upcoming).length, 0);
    });
  });

  describe('server keys signature verification', () => {
    it('should pin a self-signed key on first fetch', async () => {
      const id = makeIdentity();
      const client = new ReqResCryptoClient({ serverPublicKeyUrl: '/api/crypto/public-key' });
      await client.ensureReady();

      await (client as any).ingestServerKeysResponse(signedResponse(id));

      const stored = JSON.parse(localStorage.getItem('req_res_crypto_server_keys')!);
      assert.strictEqual(stored.current.keyId, id.key_id);
      assert.strictEqual(stored.current.signPublicKey, id.sign_public_key);
    });

    it('should reject tampered exchange_public_key', async () => {
      const id = makeIdentity();
      const client = new ReqResCryptoClient({ serverPublicKeyUrl: '/api/crypto/public-key' });
      await client.ensureReady();

      const data = signedResponse(id);
      data.exchange_public_key = sodium.to_hex(sodium.crypto_kx_keypair().publicKey);

      await assert.rejects(
        () => (client as any).ingestServerKeysResponse(data),
        (e: any) => e.code === RES_CRYPTO_KEY_VERIFY_FAILED,
      );
    });

    it('should reject expired key response even if signature is valid', async () => {
      const id = makeIdentity();
      const client = new ReqResCryptoClient({ serverPublicKeyUrl: '/api/crypto/public-key' });
      await client.ensureReady();

      const data = signedResponse(id, null, {
        expires_at: Math.floor(Date.now() / 1000) - 10,
      });

      await assert.rejects(
        () => (client as any).ingestServerKeysResponse(data),
        (e: any) => e.code === RES_CRYPTO_KEY_EXPIRED,
      );
    });

    it('should promote pre_issued key that was verified earlier', async () => {
      const k1 = makeIdentity();
      const k2 = makeIdentity();
      const client = new ReqResCryptoClient({ serverPublicKeyUrl: '/api/crypto/public-key' });
      await client.ensureReady();

      // 第一次：K1 签名，携带 K2 作为 pre_issued
      await (client as any).ingestServerKeysResponse(signedResponse(k1, k2));

      let stored = JSON.parse(localStorage.getItem('req_res_crypto_server_keys')!);
      assert.strictEqual(stored.current.keyId, k1.key_id);
      assert.strictEqual(stored.upcoming[k2.key_id].verified, true);

      // 轮换后：K2 自签，客户端凭之前的证明提升
      await (client as any).ingestServerKeysResponse(signedResponse(k2, null));

      stored = JSON.parse(localStorage.getItem('req_res_crypto_server_keys')!);
      assert.strictEqual(stored.current.keyId, k2.key_id);
    });

    it('should reject a self-signed rotation without prior proof', async () => {
      const k1 = makeIdentity();
      const k2 = makeIdentity();
      const client = new ReqResCryptoClient({ serverPublicKeyUrl: '/api/crypto/public-key' });
      await client.ensureReady();

      await (client as any).ingestServerKeysResponse(signedResponse(k1, null));

      await assert.rejects(
        () => (client as any).ingestServerKeysResponse(signedResponse(k2, null)),
        (e: any) => e.code === RES_CRYPTO_KEY_VERIFY_FAILED,
      );
    });

    it('should accept rotation signed by the pinned key', async () => {
      const k1 = makeIdentity();
      const k2 = makeIdentity();
      const client = new ReqResCryptoClient({ serverPublicKeyUrl: '/api/crypto/public-key' });
      await client.ensureReady();

      await (client as any).ingestServerKeysResponse(signedResponse(k1, null));

      // 用旧 key K1 直接签新 key K2 的响应
      const data = signedResponse(k2, null);
      const payload = buildServerKeysPayload(data, 1);
      data.signature = sodium.to_hex(
        sodium.crypto_sign_detached(payload, sodium.from_hex(k1._signSecretKey)),
      );

      await (client as any).ingestServerKeysResponse(data);

      const stored = JSON.parse(localStorage.getItem('req_res_crypto_server_keys')!);
      assert.strictEqual(stored.current.keyId, k2.key_id);
    });

    it('should accept rotation signed by configured root key', async () => {
      const k1 = makeIdentity();
      const root = makeIdentity();
      const k2 = makeIdentity();
      const client = new ReqResCryptoClient({
        serverPublicKeyUrl: '/api/crypto/public-key',
        rootSignPublicKey: root.sign_public_key,
      });
      await client.ensureReady();

      await (client as any).ingestServerKeysResponse(signedResponse(k1, null));

      const data = signedResponse(k2, null);
      const payload = buildServerKeysPayload(data, 1);
      data.signature = sodium.to_hex(
        sodium.crypto_sign_detached(payload, sodium.from_hex(root._signSecretKey)),
      );

      await (client as any).ingestServerKeysResponse(data);

      const stored = JSON.parse(localStorage.getItem('req_res_crypto_server_keys')!);
      assert.strictEqual(stored.current.keyId, k2.key_id);
    });

    it('should accept unsigned legacy response but reject unsigned key change', async () => {
      const k1 = makeIdentity();
      const k2 = makeIdentity();
      const client = new ReqResCryptoClient({ serverPublicKeyUrl: '/api/crypto/public-key' });
      await client.ensureReady();

      const unsigned = (id: SignedIdentity) => ({
        key_id: id.key_id,
        sign_public_key: id.sign_public_key,
        exchange_public_key: id.exchange_public_key,
      });

      // 首次 TOFU 允许无签名
      await (client as any).ingestServerKeysResponse(unsigned(k1));

      // 同一 key 无签名仍允许
      await (client as any).ingestServerKeysResponse(unsigned(k1));

      // 换 key 且无签名 -> 拒绝
      await assert.rejects(
        () => (client as any).ingestServerKeysResponse(unsigned(k2)),
        (e: any) => e.code === RES_CRYPTO_KEY_VERIFY_FAILED,
      );
    });
  });

  describe('keyStorage memory', () => {
    it('should not write server keys to localStorage', async () => {
      const id = makeIdentity();
      const client = new ReqResCryptoClient({
        serverPublicKeyUrl: '/api/crypto/public-key',
        keyStorage: 'memory',
      });
      await client.ensureReady();

      await (client as any).ingestServerKeysResponse(signedResponse(id));

      assert.strictEqual(localStorage.getItem('req_res_crypto_server_keys'), null);
      assert.strictEqual((client as any).serverKeys.current.keyId, id.key_id);

      // 内存中仍有密钥，可以正常加密
      const sealed = await client.seal({ hello: 'world' });
      assert.ok(sealed.wire);
    });

    it('should ignore previously persisted keys', async () => {
      const persisted = makeIdentity();
      localStorage.setItem('req_res_crypto_server_keys', JSON.stringify({
        current: {
          keyId: persisted.key_id,
          signPublicKey: persisted.sign_public_key,
          exchangePublicKey: persisted.exchange_public_key,
        },
        upcoming: {},
      }));

      const client = new ReqResCryptoClient({
        serverPublicKeyUrl: '/api/crypto/public-key',
        keyStorage: 'memory',
      });
      await client.ensureReady();

      assert.strictEqual((client as any).serverKeys.current, null);
    });
  });
});

// ---- v3 会话握手 ----

function concat(parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((sum, p) => sum + p.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

function makeHandshake(identity: SignedIdentity) {
  const kp = sodium.crypto_kx_keypair();
  const now = Math.floor(Date.now() / 1000);

  const data: any = {
    session_id: sodium.to_hex(sodium.randombytes_buf(SESSION_ID_LEN)),
    key_id: identity.key_id,
    server_ephemeral_public_key: sodium.to_hex(kp.publicKey),
    issued_at: now,
    expires_at: now + 600,
    sig_version: 3,
    signature: '',
  };

  data.signature = sodium.to_hex(
    sodium.crypto_sign_detached(
      buildHandshakePayload(data, data.sig_version),
      sodium.from_hex(identity._signSecretKey),
    ),
  );

  return { data, privateKey: kp.privateKey };
}

describe('v3 session handshake', () => {
  let originalFetch: typeof fetch;

  beforeEach(() => {
    originalFetch = globalThis.fetch;
    localStorage.clear();
    Object.keys(lsStore).forEach(k => delete lsStore[k]);
  });

  afterEach(() => {
    globalThis.fetch = originalFetch;
  });

  async function pinnedClient(identity: SignedIdentity) {
    const client = new ReqResCryptoClient({
      serverPublicKeyUrl: '/api/crypto/public-key',
      handshakeUrl: '/api/crypto/handshake',
    });
    await client.ensureReady();
    await (client as any).ingestServerKeysResponse(signedResponse(identity));
    return client;
  }

  it('should use v3 and round-trip requests/responses', async () => {
    const id = makeIdentity();
    const client = await pinnedClient(id);
    const hs = makeHandshake(id);

    globalThis.fetch = (async () => new Response(JSON.stringify(hs.data), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    })) as typeof fetch;

    const sealed = await client.seal({ hello: 'v3' });
    const wire = sodium.from_base64(sealed.wire);

    assert.strictEqual(wire[0], WIRE_VERSION_V3);
    assert.strictEqual(sodium.to_hex(wire.slice(1, 1 + SESSION_ID_LEN)), hs.data.session_id);

    // 服务端解密
    const header = wire.slice(0, V3_REQUEST_HEADER_LEN);
    const clientPub = wire.slice(1 + SESSION_ID_LEN, 1 + SESSION_ID_LEN + EXCHANGE_PUBKEY_LEN);
    const shared = sodium.crypto_scalarmult(hs.privateKey, clientPub);
    const key = sodium.crypto_generichash(
      32,
      concat([shared, sodium.from_string(KEY_DERIVATION_REQUEST_DOMAIN), header]),
    );
    const body = wire.slice(V3_REQUEST_HEADER_LEN);
    const plaintext = sodium.crypto_aead_xchacha20poly1305_ietf_decrypt(
      null, body.slice(NONCE_LEN), header, body.slice(0, NONCE_LEN), key,
    );
    assert.deepStrictEqual(JSON.parse(sodium.to_string(plaintext)), { hello: 'v3' });

    // 服务端响应
    const respHeader = new Uint8Array(V3_RESPONSE_HEADER_LEN);
    respHeader[0] = WIRE_VERSION_V3;
    respHeader.set(sodium.from_hex(hs.data.session_id), 1);
    new DataView(respHeader.buffer).setBigUint64(
      1 + SESSION_ID_LEN,
      BigInt(Math.floor(Date.now() / 1000)),
      true,
    );
    const respKey = sodium.crypto_generichash(
      32,
      concat([shared, sodium.from_string(KEY_DERIVATION_RESPONSE_DOMAIN), respHeader]),
    );
    const respNonce = sodium.randombytes_buf(NONCE_LEN);
    const respCt = sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(
      sodium.from_string(JSON.stringify({ ok: true })),
      respHeader,
      null,
      respNonce,
      respKey,
    );
    const respWire = concat([respHeader, respNonce, respCt]);

    const data = await client.unseal(sodium.to_base64(respWire), sealed.secretKey);
    assert.deepStrictEqual(data, { ok: true });
  });

  it('should fail closed when handshake signature is invalid', async () => {
    const id = makeIdentity();
    const client = await pinnedClient(id);
    const hs = makeHandshake(id);

    // 篡改临时公钥而不重新签名
    hs.data.server_ephemeral_public_key = sodium.to_hex(sodium.crypto_kx_keypair().publicKey);

    globalThis.fetch = (async () => new Response(JSON.stringify(hs.data), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    })) as typeof fetch;

    await assert.rejects(
      () => client.seal({ data: 1 }),
      (e: any) => e.code === RES_CRYPTO_KEY_VERIFY_FAILED,
    );
  });

  it('should fall back to v2 when the handshake endpoint is unavailable', async () => {
    const id = makeIdentity();
    const client = await pinnedClient(id);

    globalThis.fetch = (async () => new Response('{"error":"Not Found"}', {
      status: 404,
    })) as typeof fetch;

    const sealed = await client.seal({ data: 1 });
    const wire = sodium.from_base64(sealed.wire);

    assert.strictEqual(wire[0], WIRE_VERSION);
  });

  it('should reject unseal when the local session was invalidated', async () => {
    const id = makeIdentity();
    const client = await pinnedClient(id);
    const hs = makeHandshake(id);

    globalThis.fetch = (async () => new Response(JSON.stringify(hs.data), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    })) as typeof fetch;

    const sealed = await client.seal({ data: 1 });
    client.invalidateSession();

    // 构造一个 v3 响应（内容无所谓，应该在会话查找阶段失败）
    const respHeader = new Uint8Array(V3_RESPONSE_HEADER_LEN);
    respHeader[0] = WIRE_VERSION_V3;
    respHeader.set(sodium.from_hex(hs.data.session_id), 1);

    await assert.rejects(
      () => client.unseal(sodium.to_base64(new Uint8Array([...respHeader, ...new Uint8Array(25)])), sealed.secretKey),
      /session not found/,
    );
  });
});
