/** 服务端公钥信息 */
export interface ServerKeyInfo {
  signPublicKey: string; // Ed25519 签名公钥 (hex)
  exchangePublicKey: string; // X25519 交换公钥 (hex)
}

/** 服务端公钥接口返回格式 */
export interface ServerPublicKeysResponse {
  key_id: string;
  sign_public_key: string;
  exchange_public_key: string;
  pre_issued?: {
    key_id: string;
    sign_public_key: string;
    exchange_public_key: string;
  };
}

/** 本地持久化的服务端密钥集 */
export interface StoredServerKeys {
  // 当前密钥
  current: (ServerKeyInfo & { keyId: string }) | null;
  // 预备密钥（来自 Key-Rotate 头，多个以 keyId 为键）
  upcoming: Record<string, ServerKeyInfo>;
}

/** ReqResCryptoClient 构造函数参数 */
export interface ClientConfig {
  /** 服务端公钥接口 URL（推荐），返回 ServerPublicKeysResponse */
  serverPublicKeyUrl?: string;
  /** 或直接静态配置服务端公钥 (hex) */
  serverPublicKey?: string;
  /** 或直接静态配置完整密钥集 */
  serverKeys?: ServerKeyInfo;
  /** localStorage 前缀，默认 'req_res_crypto' */
  storagePrefix?: string;
  /** 非对称加密共享密钥的算法名称 */
  _internal?: never;
}

// ---------- Wire format 常量 ----------

/** 协议版本 */
export const WIRE_VERSION = 0x01;

/** X25519 交换公钥长度 */
export const EXCHANGE_PUBKEY_LEN = 32;

/** Wire Header = version(1) + exchange_pubkey(32) + timestamp(8) */
export const HEADER_LEN = 1 + EXCHANGE_PUBKEY_LEN + 8; // 41

/** XChaCha20-Poly1305 IETF nonce 长度 */
export const NONCE_LEN = 24;

/** localStorage key: 服务端密钥 */
export const LS_SERVER_KEYS = 'server_keys';

/**
 * 前后端协商的 skip crypto header。
 * 前端在请求中带上此头，后端根据自身策略决定是否跳过加解密。
 */
export const SKIP_CRYPTO_HEADER = 'X-Skip-Req-Res-Crypto';
export const SKIP_CRYPTO_HEADER_VALUE = '1';
