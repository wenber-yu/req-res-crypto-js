import type { AxiosInstance, AxiosResponse, InternalAxiosRequestConfig } from 'axios';
import { ReqResCryptoClient } from './client';
import type { ClientConfig } from './types';
import {
  RES_CRYPTO_DECRYPT_FAILED,
  RES_CRYPTO_SESSION_EXPIRED,
  ReqResCryptoError,
  SKIP_CRYPTO_HEADER,
  SKIP_CRYPTO_HEADER_VALUE,
} from './types';

const SESSION_EXPIRED_HEADER = 'x-req-res-crypto-session-expired';

export interface CryptoAxiosConfig extends ClientConfig {
  /** 已有的 axios 实例（必填） */
  axiosInstance: AxiosInstance;
}

/** 扩展 axios 请求配置，支持单次请求跳过加密 */
declare module 'axios' {
  interface InternalAxiosRequestConfig {
    /** 设置为 true 时跳过本次请求/响应的加解密 */
    skipCrypto?: boolean;
    /** 本次请求的临时私钥，由请求拦截器写入，响应拦截器读取（每请求独立） */
    __reqResCryptoSecretKey?: string;
    /** 加密前的原始请求体，用于会话过期后重新加密重试 */
    __reqResCryptoOriginalData?: unknown;
    /** 会话过期重试标记，避免无限重试 */
    __reqResCryptoSessionRetried?: boolean;
  }
}

/** 还原为未加密的原始请求，供会话过期后重试 */
function buildRetryConfig(
  config: InternalAxiosRequestConfig,
): InternalAxiosRequestConfig {
  return {
    ...config,
    data: config.__reqResCryptoOriginalData,
    __reqResCryptoSecretKey: undefined,
    __reqResCryptoSessionRetried: true,
  };
}

/**
 * 创建带 ReqResCrypto 加密能力的 axios 实例。
 *
 * 自动处理：
 * - 请求 body 加密（每次请求生成新的 X25519 密钥对，公钥嵌入 wire）
 * - 响应 body 解密（使用本次请求自己的私钥，支持并发请求）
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
        (reqConfig as any).__skipCrypto = true;
        return reqConfig;
      }

      if (reqConfig.data === undefined || reqConfig.data === null) return reqConfig;

      await client.ensureReady();

      // 记录加密前的原始数据，供会话过期重试时重新加密
      if (reqConfig.__reqResCryptoOriginalData === undefined) {
        reqConfig.__reqResCryptoOriginalData = reqConfig.data;
      }

      const sealed = await client.seal(reqConfig.data);

      reqConfig.data = sealed.wire;
      // 私钥挂到本次请求的 config 上，响应拦截器从 response.config 取回
      reqConfig.__reqResCryptoSecretKey = sealed.secretKey;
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
        const secretKey = response.config.__reqResCryptoSecretKey;
        if (!secretKey) {
          throw new ReqResCryptoError(
            'ResCrypto: missing request secret key for response decryption',
            RES_CRYPTO_DECRYPT_FAILED,
          );
        }

        try {
          response.data = await client.unseal(response.data, secretKey);
        } catch (e) {
          // 会话缺失/过期：清空会话并重新握手，重试一次
          if (
            e instanceof ReqResCryptoError
            && e.code === RES_CRYPTO_SESSION_EXPIRED
            && !response.config.__reqResCryptoSessionRetried
          ) {
            client.invalidateSession();
            return instance.request(buildRetryConfig(response.config));
          }

          throw new ReqResCryptoError(
            `ResCrypto: failed to decrypt response: ${(e as Error).message}`,
            RES_CRYPTO_DECRYPT_FAILED,
          );
        }
      }

      return response;
    },
    async (error: unknown) => {
      // 服务端判定会话过期：重新握手后重试一次
      const axiosError = error as {
        response?: { status?: number; headers?: Record<string, string> };
        config?: InternalAxiosRequestConfig;
      };

      if (
        axiosError.response?.status === 409
        && axiosError.response.headers?.[SESSION_EXPIRED_HEADER] === '1'
        && axiosError.config
        && !axiosError.config.__reqResCryptoSessionRetried
      ) {
        client.invalidateSession();
        return instance.request(buildRetryConfig(axiosError.config));
      }

      return Promise.reject(error);
    },
  );

  return instance;
}
