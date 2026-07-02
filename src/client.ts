import * as sodium from 'libsodium-wrappers';
import type {
  ClientConfig,
  ServerKeyInfo,
  ServerPublicKeysResponse,
  StoredServerKeys,
} from './types';
import {
  WIRE_VERSION,
  HEADER_LEN,
  NONCE_LEN,
  LS_SERVER_KEYS,
  EXCHANGE_PUBKEY_LEN,
} from './types';

export class ReqResCryptoClient {
  // ---------- 生命周期 ----------

  private ready: Promise<void>;

  /** 当前请求的临时 X25519 密钥对（仅内存，请求周期后丢弃） */
  private tempSecretKey: string | null = null;
  private tempPublicKey: string | null = null;

  private serverKeys: StoredServerKeys = { current: null, upcoming: {} };

  private serverPublicKeyUrl: string | null;

  private storagePrefix: string;

  constructor(config: ClientConfig = {}) {
    this.storagePrefix = config.storagePrefix || 'req_res_crypto';
    this.serverPublicKeyUrl = config.serverPublicKeyUrl || null;

    this.ready = sodium.ready.then(() => {
      this.loadServerKeys();

      // 静态配置优先于缓存
      if (config.serverKeys) {
        this.upsertCurrentKey('__static__', config.serverKeys);
      } else if (config.serverPublicKey) {
        this.upsertCurrentKey('__static__', {
          signPublicKey: '',
          exchangePublicKey: config.serverPublicKey,
        });
      }
    });
  }

  /** 确保 sodium 初始化完成 */
  async ensureReady(): Promise<void> {
    await this.ready;
  }

  // ========== 公开 API ==========

  /**
   * 加密请求 body。
   * 每次请求生成新的 X25519 密钥对，公钥嵌入 wire，私钥临时存实例字段供响应解密。
   *
   * @returns base64 编码的 wire format
   */
  async seal(plaintext: unknown): Promise<string> {
    await this.ready;

    // 每次请求生成临时密钥对
    const kp = sodium.crypto_kx_keypair();
    this.tempPublicKey = sodium.to_hex(kp.publicKey);
    this.tempSecretKey = sodium.to_hex(kp.privateKey);

    const server = await this.requireServerKeys();

    // ECDH: 己方 X25519 私钥 + 服务端 X25519 公钥 = 共享密钥
    const sharedKey = sodium.crypto_scalarmult(
      sodium.from_hex(this.tempSecretKey),
      sodium.from_hex(server.exchangePublicKey),
    );

    // 序列化
    const payload = sodium.from_string(JSON.stringify(plaintext));

    // XChaCha20-Poly1305 AEAD 加密
    const nonce = sodium.randombytes_buf(NONCE_LEN);
    const ciphertext = sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(
      payload, null, null, nonce, sharedKey,
    );

    // 构建 wire: version(1) | exchange_pubkey(32) | timestamp(8, LE) | nonce(24) | ciphertext
    const pubkeyBin = sodium.from_hex(this.tempPublicKey);
    const timestamp = Math.floor(Date.now() / 1000);
    const tsBuf = new Uint8Array(8);
    new DataView(tsBuf.buffer).setBigUint64(0, BigInt(timestamp), true);

    const wire = new Uint8Array(1 + EXCHANGE_PUBKEY_LEN + 8 + nonce.length + ciphertext.length);
    wire[0] = WIRE_VERSION;
    wire.set(pubkeyBin, 1);
    wire.set(tsBuf, 1 + EXCHANGE_PUBKEY_LEN);
    wire.set(nonce, HEADER_LEN);
    wire.set(ciphertext, HEADER_LEN + nonce.length);

    return sodium.to_base64(wire);
  }

  /**
   * 解密响应 body。
   *
   * @param wireBase64 服务端返回的 base64 wire
   */
  async unseal(wireBase64: string): Promise<unknown> {
    await this.ready;

    const wire = sodium.from_base64(wireBase64);

    if (wire.length < HEADER_LEN + NONCE_LEN + 1) {
      throw new Error('ResCrypto: wire too short');
    }

    const version = wire[0];
    if (version !== WIRE_VERSION) {
      throw new Error('ResCrypto: unsupported version');
    }

    // 服务端公钥从 wire 读取（与请求格式相同）
    const serverPubkeyBin = wire.slice(1, 1 + EXCHANGE_PUBKEY_LEN);
    // 不需要单独处理，响应解密用的是 seal() 时生成的临时私钥

    const body = wire.slice(HEADER_LEN);

    // 用请求时生成的临时私钥解密（同一把私钥）
    if (!this.tempSecretKey || !this.tempPublicKey) {
      throw new Error('ResCrypto: no client key pair, call seal() first');
    }

    // 尝试当前服务端密钥
    const server = this.serverKeys.current;
    if (server) {
      try {
        return this.decryptBody(body, server);
      } catch { /* fall through */ }
    }

    // 尝试 upcoming 密钥
    for (const keyInfo of Object.values(this.serverKeys.upcoming)) {
      try {
        return this.decryptBody(body, keyInfo);
      } catch { /* continue */ }
    }

    throw new Error('ResCrypto: unable to decrypt response with any known server key');
  }

  /**
   * 处理密钥轮换响应头。
   * 传入服务端 X-Req-Res-Crypto-Key-Rotate 头的 JSON.parse 结果。
   */
  handleKeyRotation(data: {
    key_id: string;
    sign_public_key: string;
    exchange_public_key: string;
  }) {
    if (!data.key_id || !data.exchange_public_key) return;

    this.upsertUpcomingKey(data.key_id, {
      signPublicKey: data.sign_public_key || '',
      exchangePublicKey: data.exchange_public_key,
    });
  }

  /**
   * 强制刷新服务端密钥（重新从接口拉）。
   */
  async refreshServerKeys(): Promise<void> {
    if (!this.serverPublicKeyUrl) return;
    const data = await this.fetchServerKeys();
    this.ingestServerKeysResponse(data);
  }

  // ========== 内部 ==========

  /**
   * 解密 body（nonce + ciphertext），用客户端临时私钥 + 服务端公钥计算共享密钥。
   */
  private decryptBody(
    body: Uint8Array,
    serverKeys: ServerKeyInfo,
  ): unknown {
    const sharedKey = sodium.crypto_scalarmult(
      sodium.from_hex(this.tempSecretKey!),
      sodium.from_hex(serverKeys.exchangePublicKey),
    );

    const nonce = body.slice(0, NONCE_LEN);
    const ciphertext = body.slice(NONCE_LEN);

    const plaintext = sodium.crypto_aead_xchacha20poly1305_ietf_decrypt(
      null, ciphertext, null, nonce, sharedKey,
    );

    return JSON.parse(sodium.to_string(plaintext));
  }

  // ---- 服务端密钥管理 ----

  private loadServerKeys(): void {
    try {
      const raw = localStorage.getItem(this.lsKey(LS_SERVER_KEYS));
      if (raw) {
        this.serverKeys = JSON.parse(raw);
      }
    } catch { /* empty */ }
  }

  private persistServerKeys(): void {
    try {
      localStorage.setItem(
        this.lsKey(LS_SERVER_KEYS),
        JSON.stringify(this.serverKeys),
      );
    } catch { /* quota exceeded */ }
  }

  private upsertCurrentKey(
    keyId: string,
    keys: ServerKeyInfo,
  ): void {
    this.serverKeys.current = { keyId, ...keys };
    this.persistServerKeys();
  }

  private upsertUpcomingKey(
    keyId: string,
    keys: ServerKeyInfo,
  ): void {
    this.serverKeys.upcoming[keyId] = keys;
    this.persistServerKeys();
  }

  private async requireServerKeys(): Promise<ServerKeyInfo> {
    // 已有缓存
    if (this.serverKeys.current) return this.serverKeys.current;

    // 尝试从接口拉
    if (this.serverPublicKeyUrl) {
      const data = await this.fetchServerKeys();
      this.ingestServerKeysResponse(data);
      if (this.serverKeys.current) return this.serverKeys.current;
    }

    throw new Error(
      'ResCrypto: no server keys configured. Set serverPublicKeyUrl or serverPublicKey.',
    );
  }

  private async fetchServerKeys(): Promise<ServerPublicKeysResponse> {
    const res = await fetch(this.serverPublicKeyUrl!);
    if (!res.ok) {
      throw new Error(`ResCrypto: failed to fetch server keys: ${res.status}`);
    }
    return res.json();
  }

  private ingestServerKeysResponse(data: ServerPublicKeysResponse): void {
    this.upsertCurrentKey(data.key_id, {
      signPublicKey: data.sign_public_key || '',
      exchangePublicKey: data.exchange_public_key,
    });

    // 预发布密钥
    if (data.pre_issued?.key_id && data.pre_issued.exchange_public_key) {
      this.upsertUpcomingKey(data.pre_issued.key_id, {
        signPublicKey: data.pre_issued.sign_public_key || '',
        exchangePublicKey: data.pre_issued.exchange_public_key,
      });
    }
  }

  // ---- 工具 ----

  private lsKey(key: string): string {
    return `${this.storagePrefix}_${key}`;
  }
}
