import { describe, it, before } from 'node:test';
import assert from 'node:assert/strict';
import sodium from 'libsodium-wrappers';
import { createCryptoFetch } from '../src/fetch';
import { SKIP_CRYPTO_HEADER, SKIP_CRYPTO_HEADER_VALUE } from '../src/types';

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

describe('createCryptoFetch', () => {
  let serverKeys: Awaited<ReturnType<typeof generateServerKeys>>;

  before(async () => {
    serverKeys = await generateServerKeys();
  });

  describe('body encryption', () => {
    it('should encrypt request body and set Content-Type', async () => {
      const mockFetch = async (_url: string, init?: RequestInit) => {
        assert.ok(init);
        assert.ok(init.headers instanceof Headers);
        assert.strictEqual((init.headers as Headers).get('Content-Type'), 'application/octet-stream');
        // body 应该是 base64 加密字符串
        assert.strictEqual(typeof init.body, 'string');
        assert.ok((init.body as string).length > 0);
        return new Response('{"ok":true}', {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      };

      const cfetch = createCryptoFetch({
        serverPublicKey: serverKeys.exchangePublicKey,
        customFetch: mockFetch as typeof fetch,
      });

      const result = await cfetch('/api/test', {
        method: 'POST',
        body: { hello: 'world' },
      });

      assert.deepStrictEqual(result.data, { ok: true });
      assert.strictEqual(result.status, 200);
    });
  });

  describe('skipCrypto', () => {
    it('should send plain JSON body with skip header', async () => {
      const mockFetch = async (_url: string, init?: RequestInit) => {
        assert.ok(init);
        assert.ok(init.headers instanceof Headers);
        assert.strictEqual((init.headers as Headers).get(SKIP_CRYPTO_HEADER), SKIP_CRYPTO_HEADER_VALUE);
        assert.strictEqual(init.body, '{"public":true}');
        return new Response('{"public":true}', {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      };

      const cfetch = createCryptoFetch({
        serverPublicKey: serverKeys.exchangePublicKey,
        customFetch: mockFetch as typeof fetch,
      });

      const result = await cfetch('/api/public', {
        method: 'POST',
        body: { public: true },
        skipCrypto: true,
      });

      assert.deepStrictEqual(result.data, { public: true });
    });
  });

  describe('response handling', () => {
    it('should return JSON response as-is', async () => {
      const mockFetch = async () => {
        return new Response('{"msg":"hello"}', {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      };

      const cfetch = createCryptoFetch({
        serverPublicKey: serverKeys.exchangePublicKey,
        customFetch: mockFetch as typeof fetch,
      });

      const result = await cfetch('/api/msg', { method: 'GET' });
      assert.deepStrictEqual(result.data, { msg: 'hello' });
    });

    it('should detect key rotation header', async () => {
      const mockFetch = async () => {
        return new Response('{"ok":true}', {
          status: 200,
          headers: {
            'Content-Type': 'application/json',
            'X-Req-Res-Crypto-Key-Rotate': JSON.stringify({
              key_id: 'fetch-rotated',
              sign_public_key: '',
              exchange_public_key: serverKeys.exchangePublicKey,
            }),
          },
        });
      };

      const cfetch = createCryptoFetch({
        serverPublicKey: serverKeys.exchangePublicKey,
        customFetch: mockFetch as typeof fetch,
      });

      await cfetch('/api/test', { method: 'POST', body: { data: 1 } });

      const stored = JSON.parse(localStorage.getItem('req_res_crypto_server_keys')!);
      assert.ok(stored.upcoming['fetch-rotated']);
    });
  });
});
