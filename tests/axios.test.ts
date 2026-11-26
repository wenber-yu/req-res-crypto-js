import { describe, it, before } from 'node:test';
import assert from 'node:assert/strict';
import axios, { type AxiosInstance } from 'axios';
import sodium from 'libsodium-wrappers';
import { createCryptoAxios } from '../src/axios';
import {
  SKIP_CRYPTO_HEADER,
  SKIP_CRYPTO_HEADER_VALUE,
  WIRE_VERSION,
  HEADER_LEN,
  NONCE_LEN,
  EXCHANGE_PUBKEY_LEN,
} from '../src/types';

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

function serverEncrypt(
  plaintext: unknown,
  serverPrivateKeyHex: string,
  serverPublicKeyHex: string,
  clientPublicKeyBin: Uint8Array,
): string {
  const sharedKey = sodium.crypto_scalarmult(sodium.from_hex(serverPrivateKeyHex), clientPublicKeyBin);
  const payload = sodium.from_string(JSON.stringify(plaintext));
  const nonce = sodium.randombytes_buf(NONCE_LEN);

  const header = new Uint8Array(HEADER_LEN);
  header[0] = WIRE_VERSION;
  header.set(sodium.from_hex(serverPublicKeyHex), 1);
  new DataView(header.buffer).setBigUint64(1 + EXCHANGE_PUBKEY_LEN, BigInt(Math.floor(Date.now() / 1000)), true);

  const ciphertext = sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(payload, header, null, nonce, sharedKey);

  const wire = new Uint8Array(HEADER_LEN + nonce.length + ciphertext.length);
  wire.set(header, 0);
  wire.set(nonce, HEADER_LEN);
  wire.set(ciphertext, HEADER_LEN + nonce.length);
  return sodium.to_base64(wire);
}

describe('createCryptoAxios', () => {
  let serverKeys: Awaited<ReturnType<typeof generateServerKeys>>;
  let instance: AxiosInstance;

  before(async () => {
    serverKeys = await generateServerKeys();
    instance = createCryptoAxios({
      axiosInstance: axios.create(),
      serverPublicKey: serverKeys.exchangePublicKey,
    });
    // 等待 sodium 和 client 初始化
    await new Promise(r => setTimeout(r, 100));
  });

  describe('request interceptor', () => {
    it('should add skip header when skipCrypto is true', async () => {
      const handler = (instance as any).interceptors.request.handlers[0];
      const config = {
        url: '/api/public',
        method: 'post' as const,
        data: { public: true },
        skipCrypto: true,
        headers: {} as any,
      };
      const result = await handler.fulfilled(config);
      assert.strictEqual(result.headers[SKIP_CRYPTO_HEADER], SKIP_CRYPTO_HEADER_VALUE);
      assert.deepStrictEqual(result.data, { public: true }); // body 未加密
    });

    it('should skip encryption when data is undefined', async () => {
      const handler = (instance as any).interceptors.request.handlers[0];
      const config = {
        url: '/api/test',
        method: 'get' as const,
        data: undefined,
        headers: {} as any,
      };
      const result = await handler.fulfilled(config);
      assert.strictEqual(result.data, undefined);
    });

    it('should encrypt request body', async () => {
      const handler = (instance as any).interceptors.request.handlers[0];
      const config = {
        url: '/api/test',
        method: 'post' as const,
        data: { amount: 100 },
        headers: {} as any,
      };
      const result = await handler.fulfilled(config);
      // 加密后的 body 应该是 base64 字符串
      assert.strictEqual(typeof result.data, 'string');
      assert.ok(result.data.length > 0);
      // Content-Type 改为 octet-stream
      assert.strictEqual(result.headers['Content-Type'], 'application/octet-stream');
    });
  });

  describe('response interceptor', () => {
    it('should return response as-is for skipCrypto requests', async () => {
      const handler = (instance as any).interceptors.response.handlers[0];
      const response = {
        data: JSON.stringify({ ok: true }),
        status: 200,
        headers: { 'content-type': 'application/json' },
        config: { __skipCrypto: true },
      };
      const result = await handler.fulfilled(response);
      assert.deepStrictEqual(result.data, JSON.stringify({ ok: true }));
    });

    it('should handle key rotation header', async () => {
      const handler = (instance as any).interceptors.response.handlers[0];
      const response = {
        data: JSON.stringify({ ok: true }),
        status: 200,
        headers: {
          'content-type': 'application/json',
          'x-req-res-crypto-key-rotate': JSON.stringify({
            key_id: 'ax-rotated',
            sign_public_key: '',
            exchange_public_key: serverKeys.exchangePublicKey,
          }),
        },
        config: {},
      };
      await handler.fulfilled(response);
      const stored = JSON.parse(localStorage.getItem('req_res_crypto_server_keys')!);
      assert.ok(stored.upcoming['ax-rotated']);
    });

    it('should decrypt two concurrent responses with their own keys', async () => {
      const reqHandler = (instance as any).interceptors.request.handlers[0];
      const respHandler = (instance as any).interceptors.response.handlers[0];

      const cfgA = { url: '/api/a', method: 'post' as const, data: { req: 'A' }, headers: {} as any };
      const cfgB = { url: '/api/b', method: 'post' as const, data: { req: 'B' }, headers: {} as any };

      const [sealedA, sealedB] = await Promise.all([
        reqHandler.fulfilled(cfgA),
        reqHandler.fulfilled(cfgB),
      ]);

      const respA = {
        data: serverEncrypt({ res: 'A' }, serverKeys._privateKey, serverKeys.exchangePublicKey, readClientPubkey(sealedA.data)),
        status: 200,
        headers: { 'content-type': 'application/octet-stream' },
        config: sealedA,
      };
      const respB = {
        data: serverEncrypt({ res: 'B' }, serverKeys._privateKey, serverKeys.exchangePublicKey, readClientPubkey(sealedB.data)),
        status: 200,
        headers: { 'content-type': 'application/octet-stream' },
        config: sealedB,
      };

      const [resultA, resultB] = await Promise.all([
        respHandler.fulfilled(respA),
        respHandler.fulfilled(respB),
      ]);

      assert.deepStrictEqual(resultA.data, { res: 'A' });
      assert.deepStrictEqual(resultB.data, { res: 'B' });
    });
  });
});
