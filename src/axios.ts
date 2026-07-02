import type { AxiosInstance, AxiosResponse, InternalAxiosRequestConfig } from 'axios';
import { ReqResCryptoClient } from './client';
import type { ClientConfig } from './types';
import { SKIP_CRYPTO_HEADER, SKIP_CRYPTO_HEADER_VALUE } from './types';

export interface CryptoAxiosConfig extends ClientConfig {
  /** 已有的 axios 实例（必填） */
  axiosInstance: AxiosInstance;
}

/** 扩展 axios 请求配置，支持单次请求跳过加密 */
declare module 'axios' {
  interface InternalAxiosRequestConfig {
    /** 设置为 true 时跳过本次请求/响应的加解密 */
    skipCrypto?: boolean;
  }
}

/**
 * 创建带 ReqResCrypto 加密能力的 axios 实例。
 *
 * 自动处理：
 * - 请求 body 加密（每次请求生成新的 X25519 密钥对，公钥嵌入 wire）
 * - 响应 body 解密
 * - 密钥轮换（自动检测 X-Req-Res-Crypto-Key-Rotate 头）
 *
 * 跳过加密（单次请求）：
 *   http.post('/api/public', data, { skipCrypto: true });
 * 前端会发 X-Skip-Req-Res-Crypto: 1 头，后端根据策略决定是否接受明文。
 *
 * @example
 * import axios from 'axios';
 * import { createCryptoAxios } from '@wenbo/req-res-crypto-js/axios';
 *
 * const http = createCryptoAxios({
 *   axiosInstance: axios.create(),
 *   serverPublicKeyUrl: '/api/crypto/public-key',
 * });
 *
 * const { data } = await http.post('/api/transfer', { amount: 100 });
 */
export function createCryptoAxios(config: CryptoAxiosConfig): AxiosInstance {
  const client = new ReqResCryptoClient(config);

  const instance: AxiosInstance = config.axiosInstance;

  // ---- 请求拦截器 ----
  instance.interceptors.request.use(
    async (reqConfig: InternalAxiosRequestConfig) => {
      // 单次请求跳过加密：加上协商 header，body 原样发送
      if (reqConfig.skipCrypto) {
        reqConfig.headers = reqConfig.headers || {};
        reqConfig.headers[SKIP_CRYPTO_HEADER] = SKIP_CRYPTO_HEADER_VALUE;
        // 标记到内部属性，响应拦截器用
        (reqConfig as any).__skipCrypto = true;
        return reqConfig;
      }

      if (reqConfig.data === undefined || reqConfig.data === null) return reqConfig;

      await client.ensureReady();

      const sealed = await client.seal(reqConfig.data);

      reqConfig.data = sealed;
      reqConfig.headers = reqConfig.headers || {};
      reqConfig.headers['Content-Type'] = 'application/octet-stream';

      return reqConfig;
    },
    (error: unknown) => Promise.reject(error),
  );

  // ---- 响应拦截器 ----
  instance.interceptors.response.use(
    async (response: AxiosResponse) => {
      // 密钥轮换检测
      const rotateRaw: string | undefined =
        response.headers['x-req-res-crypto-key-rotate'];
      if (rotateRaw) {
        try {
          client.handleKeyRotation(JSON.parse(rotateRaw));
        } catch { /* malformed, ignore */ }
      }

      // 该请求跳过了加密，响应也不解密
      if ((response.config as any).__skipCrypto) {
        return response;
      }

      // 解密响应
      const contentType: string = String(
        response.headers['content-type'] || '',
      ).toLowerCase();

      if (
        contentType.includes('application/octet-stream') &&
        typeof response.data === 'string'
      ) {
        try {
          response.data = await client.unseal(response.data);
        } catch { /* decrypt failed, return as-is */ }
      }

      return response;
    },
    (error: unknown) => Promise.reject(error),
  );

  return instance;
}
