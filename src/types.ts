/** 服务端公钥信息 */
export interface ServerKeyInfo {
  signPublicKey: string; // Ed25519 签名公钥 (hex)
  exchangePublicKey: string; // X25519 交换公钥 (hex)
  /** 该预备密钥是否来自已验签的公钥响应（只有 true 才允许自动提升为 current） */
  verified?: boolean;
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
  } | null;
  /** 以下字段由 req-res-crypto 内置接口返回，用于签名校验 */
  issued_at?: number;
  expires_at?: number;
  sig_version?: number;
  signature?: string | null;
}

/** 本地持久化的服务端密钥集 */
export interface StoredServerKeys {
  // 当前密钥
  current: (ServerKeyInfo & { keyId: string }) | null;
  // 预备密钥（来自签名响应或 Key-Rotate 头，多个以 keyId 为键）
  upcoming: Record<string, ServerKeyInfo>;
}

/** ReqResCryptoClient 构造函数参数 */
export interface ClientConfig {
  /** 服务端公钥接口 URL（推荐），返回 ServerPublicKeysResponse */
  serverPublicKeyUrl?: string;
  /**
   * 会话握手接口 URL（可选）。默认由 serverPublicKeyUrl 派生：
   * `/req-res-crypto/public-key` → `/req-res-crypto/handshake`。
   * 显式传入空字符串可禁用 v3，仅使用 v2。
   */
  handshakeUrl?: string;
  /** 或直接静态配置服务端公钥 (hex) */
  serverPublicKey?: string;
  /** 或直接静态配置完整密钥集 */
  serverKeys?: ServerKeyInfo;
  /** localStorage 前缀，默认 'req_res_crypto' */
  storagePrefix?: string;
  /**
   * 服务端公钥/pin 记录的存储方式。
   * - `local`（默认）：写入 localStorage，刷新后复用
   * - `memory`：只放内存，不落盘；每次页面刷新后重新拉取公钥
   */
  keyStorage?: 'local' | 'memory';
  /**
   * 可选的根签名公钥（Ed25519, hex）。用于跨轮换的信任锚点；
   * 配置后，签名校验失败时会再尝试该 root 公钥。
   */
  rootSignPublicKey?: string;
  /** 非对称加密共享密钥的算法名称 */
  _internal?: never;
}

/** 服务端握手响应 */
export interface HandshakeResponse {
  session_id: string; // 16 字节 hex（32 字符）
  key_id: string;
  server_ephemeral_public_key: string; // 32 字节 hex（64 字符）
  issued_at: number;
  expires_at: number;
  sig_version: number;
  signature: string; // Ed25519 签名 hex
}

/** 内存中的会话信息（不落盘） */
export interface CryptoSession {
  sessionId: string; // hex
  serverEphemeralPublicKey: string; // hex
  expiresAt: number;
}

/** seal() 的返回值：加密后的 wire 与本次请求的临时私钥（hex） */
export interface SealedRequest {
  /** base64(wire_format) */
  wire: string;
  /** 本次请求生成的 X25519 临时私钥（hex），用于解密对应响应 */
  secretKey: string;
  /** v3 会话 ID（hex）；v2 请求为空 */
  sessionId?: string;
}

/** 客户端可识别的错误码 */
export const RES_CRYPTO_DECRYPT_FAILED = 'RES_CRYPTO_DECRYPT_FAILED';
export const RES_CRYPTO_KEY_VERIFY_FAILED = 'RES_CRYPTO_KEY_VERIFY_FAILED';
export const RES_CRYPTO_KEY_EXPIRED = 'RES_CRYPTO_KEY_EXPIRED';
/** 服务端不支持/无法完成握手，可安全回退 v2 */
export const RES_CRYPTO_SESSION_UNAVAILABLE = 'RES_CRYPTO_SESSION_UNAVAILABLE';
/** 本地会话缺失或服务端判定会话过期，需要重新握手 */
export const RES_CRYPTO_SESSION_EXPIRED = 'RES_CRYPTO_SESSION_EXPIRED';

/** 带错误码的客户端异常，便于调用方区分"空响应"与"解密失败" */
export class ReqResCryptoError extends Error {
  constructor(
    message: string,
    public readonly code: string,
  ) {
    super(message);
    this.name = 'ReqResCryptoError';
  }
}

// ---------- Wire format 常量 ----------

/** v2 协议版本（header 作为 AAD 参与认证） */
export const WIRE_VERSION = 0x02;

/** v3 会话协议版本（临时密钥 + 会话级前向保密） */
export const WIRE_VERSION_V3 = 0x03;

/** X25519 交换公钥长度 */
export const EXCHANGE_PUBKEY_LEN = 32;

/** Ed25519 签名公钥长度 */
export const SIG_PUBKEY_LEN = 32;

/** 会话 ID 长度 */
export const SESSION_ID_LEN = 16;

/** v2 Wire Header = version(1) + exchange_pubkey(32) + timestamp(8) */
export const HEADER_LEN = 1 + EXCHANGE_PUBKEY_LEN + 8; // 41

/** v3 请求 Header = version(1) + session_id(16) + client_eph_pub(32) + timestamp(8) */
export const V3_REQUEST_HEADER_LEN = 1 + SESSION_ID_LEN + EXCHANGE_PUBKEY_LEN + 8; // 57

/** v3 响应 Header = version(1) + session_id(16) + timestamp(8) */
export const V3_RESPONSE_HEADER_LEN = 1 + SESSION_ID_LEN + 8; // 25

/** 密钥派生域分隔符（与 PHP KeyDerivation 一致） */
export const KEY_DERIVATION_REQUEST_DOMAIN = 'req-res-crypto:v3:request';
export const KEY_DERIVATION_RESPONSE_DOMAIN = 'req-res-crypto:v3:response';

/** 握手签名版本 */
export const HANDSHAKE_SIG_VERSION = 3;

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
