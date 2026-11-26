import { ReqResCryptoClient } from './client';
import type { ClientConfig } from './types';
import {
  RES_CRYPTO_DECRYPT_FAILED,
  RES_CRYPTO_SESSION_EXPIRED,
  ReqResCryptoError,
  SKIP_CRYPTO_HEADER,
  SKIP_CRYPTO_HEADER_VALUE,
} from './types';

const SESSION_EXPIRED_HEADER = 'X-Req-Res-Crypto-Session-Expired';

export interface CryptoFetchConfig extends ClientConfig {
  /** 可选：自定义 fetch 实现（如 node-fetch） */
  customFetch?: typeof fetch;
}

export interface CryptoFetchResult<T = unknown> {
  data: T;
  status: number;
  headers: Headers;
}

/** fetch 自定义选项 */
export interface CryptoFetchInit extends Omit<RequestInit, 'body'> {
  body?: unknown;
  /** 设置为 true 时跳过本次请求/响应的加解密 */
  skipCrypto?: boolean;
}

/** 统一处理 body：对象走 JSON.stringify，字符串与二进制原样发送。 */
function serializeBody(body: unknown): BodyInit | null | undefined {
  if (body === undefined || body === null) return undefined;
  if (typeof body === 'string') return body;
  if (
    body instanceof ArrayBuffer
    || ArrayBuffer.isView(body)
    || (typeof Blob !== 'undefined' && body instanceof Blob)
    || (typeof FormData !== 'undefined' && body instanceof FormData)
    || (typeof URLSearchParams !== 'undefined' && body instanceof URLSearchParams)
  ) {
    return body as BodyInit;
  }

  return JSON.stringify(body);
}

/**
 * 创建带 ReqResCrypto 加密的 fetch 包装函数。
 *
 * 与 axios 版功能一致：
 * - 请求 body 自动加密
 * - 响应 body 自动解密（使用本次请求自己的私钥，支持并发请求）
 * - 密钥轮换自动处理
 *
 * 跳过加密（单次请求）：
 *   cfetch('/api/public', { method: 'POST', body: data, skipCrypto: true });
 * 前端会发 X-Skip-Req-Res-Crypto: 1 头，后端根据策略决定是否接受明文。
 *
 * @example
 * import { createCryptoFetch } from '@wenbo/req-res-crypto-js/fetch';
 *
 * const cfetch = createCryptoFetch({
 *   serverPublicKeyUrl: '/api/crypto/public-key',
 * });
 *
 * const { data } = await cfetch('/api/transfer', {
 *   method: 'POST',
 *   body: { amount: 100 },
 * });
 */
export function createCryptoFetch(config: CryptoFetchConfig = {}) {
  const client = new ReqResCryptoClient(config);
  const _fetch = config.customFetch || fetch.bind(globalThis);

  return async function cryptoFetch<T = unknown>(
    url: string,
    init: CryptoFetchInit = {},
  ): Promise<CryptoFetchResult<T>> {
    await client.ensureReady();

    const { skipCrypto: _skip, body, headers: initHeaders, ...rest } = init;
    const skipCrypto = init.skipCrypto === true;

    // 会话过期时最多重试一次：清空会话 → 重新握手 → 重新加密
    for (let attempt = 0; ; attempt++) {
      let sealedBody: string | undefined;
      let secretKey: string | undefined;

      if (!skipCrypto && body !== undefined && body !== null) {
        const plaintext =
          typeof body === 'string'
            ? JSON.parse(body)
            : body;

        const sealed = await client.seal(plaintext);
        sealedBody = sealed.wire;
        secretKey = sealed.secretKey;
      }

      const headers = new Headers(initHeaders || {});

      if (skipCrypto) {
        headers.set(SKIP_CRYPTO_HEADER, SKIP_CRYPTO_HEADER_VALUE);
      } else if (sealedBody !== undefined) {
        headers.set('Content-Type', 'application/octet-stream');
      }

      const response = await _fetch(url, {
        ...rest,
        headers,
        body: skipCrypto ? serializeBody(body) : (sealedBody ?? serializeBody(body)),
      });

      // 服务端判定会话过期：重新握手后重试一次
      if (
        attempt === 0
        && !skipCrypto
        && response.status === 409
        && response.headers.get(SESSION_EXPIRED_HEADER) === '1'
      ) {
        client.invalidateSession();
        continue;
      }

      // 密钥轮换
      const rotateRaw = response.headers.get('X-Req-Res-Crypto-Key-Rotate');
      if (rotateRaw) {
        try {
          client.handleKeyRotation(JSON.parse(rotateRaw));
        } catch { /* malformed */ }
      }

      // 跳过加密的请求直接解析 JSON 响应
      if (skipCrypto) {
        const text = await response.text();
        let data: T;
        try {
          data = JSON.parse(text) as T;
        } catch {
          data = text as unknown as T;
        }
        return { data, status: response.status, headers: response.headers };
      }

      // 解密
      const contentType = (response.headers.get('Content-Type') || '').toLowerCase();
      let data: T;

      if (contentType.includes('application/octet-stream')) {
        if (!secretKey) {
          throw new ReqResCryptoError(
            'ResCrypto: missing request secret key for response decryption',
            RES_CRYPTO_DECRYPT_FAILED,
          );
        }

        const raw = await response.text();
        try {
          data = (await client.unseal(raw, secretKey)) as T;
        } catch (e) {
          if (
            attempt === 0
            && e instanceof ReqResCryptoError
            && e.code === RES_CRYPTO_SESSION_EXPIRED
          ) {
            client.invalidateSession();
            continue;
          }

          throw new ReqResCryptoError(
            `ResCrypto: failed to decrypt response: ${(e as Error).message}`,
            RES_CRYPTO_DECRYPT_FAILED,
          );
        }
      } else {
        const text = await response.text();
        try {
          data = JSON.parse(text) as T;
        } catch {
          data = text as unknown as T;
        }
      }

      return { data, status: response.status, headers: response.headers };
    }
  };
}
