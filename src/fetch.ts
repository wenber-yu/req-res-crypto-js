import { ReqResCryptoClient } from './client';
import type { ClientConfig } from './types';
import { SKIP_CRYPTO_HEADER, SKIP_CRYPTO_HEADER_VALUE } from './types';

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
export interface CryptoFetchInit extends RequestInit {
  body?: unknown;
  /** 设置为 true 时跳过本次请求/响应的加解密 */
  skipCrypto?: boolean;
}

/**
 * 创建带 ReqResCrypto 加密的 fetch 包装函数。
 *
 * 与 axios 版功能一致：
 * - 请求 body 自动加密
 * - 响应 body 自动解密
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
 *
 * // 也支持 JSON 字符串 body
 * const { data } = await cfetch('/api/transfer', {
 *   method: 'POST',
 *   body: JSON.stringify({ amount: 100 }),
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

    const skipCrypto = init.skipCrypto === true;

    let sealedBody: string | undefined;

    if (!skipCrypto && init.body !== undefined && init.body !== null) {
      const plaintext =
        typeof init.body === 'string'
          ? JSON.parse(init.body)
          : init.body;

      sealedBody = await client.seal(plaintext);
    }

    const headers = new Headers(init.headers || {});

    if (skipCrypto) {
      headers.set(SKIP_CRYPTO_HEADER, SKIP_CRYPTO_HEADER_VALUE);
    } else if (sealedBody !== undefined) {
      headers.set('Content-Type', 'application/octet-stream');
    }

    const response = await _fetch(url, {
      ...init,
      headers,
      body: skipCrypto
        ? (typeof init.body === 'string' ? init.body : JSON.stringify(init.body))
        : (sealedBody ?? init.body as BodyInit | null | undefined),
    });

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
      const raw = await response.text();
      try {
        data = (await client.unseal(raw)) as T;
      } catch {
        // 解密失败，返回原始 text
        data = raw as unknown as T;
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
  };
}
