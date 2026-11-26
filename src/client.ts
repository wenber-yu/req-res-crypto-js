import sodium from 'libsodium-wrappers';
import type {
  ClientConfig,
  CryptoSession,
  HandshakeResponse,
  SealedRequest,
  ServerKeyInfo,
  ServerPublicKeysResponse,
  StoredServerKeys,
} from './types';
import {
  WIRE_VERSION,
  WIRE_VERSION_V3,
  HEADER_LEN,
  NONCE_LEN,
  LS_SERVER_KEYS,
  EXCHANGE_PUBKEY_LEN,
  SESSION_ID_LEN,
  V3_REQUEST_HEADER_LEN,
  V3_RESPONSE_HEADER_LEN,
  KEY_DERIVATION_REQUEST_DOMAIN,
  KEY_DERIVATION_RESPONSE_DOMAIN,
  HANDSHAKE_SIG_VERSION,
  RES_CRYPTO_KEY_EXPIRED,
  RES_CRYPTO_KEY_VERIFY_FAILED,
  RES_CRYPTO_SESSION_UNAVAILABLE,
  RES_CRYPTO_SESSION_EXPIRED,
  ReqResCryptoError,
} from './types';
import {
  buildServerKeysPayload,
  buildHandshakePayload,
  SERVER_KEYS_SIG_VERSION,
} from './payload';

function concatBytes(parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((sum, p) => sum + p.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

export class ReqResCryptoClient {
  // ---------- 生命周期 ----------

  private ready: Promise<void>;

  private serverKeys: StoredServerKeys = { current: null, upcoming: {} };

  private serverPublicKeyUrl: string | null;

  private handshakeUrl: string | null;

  private storagePrefix: string;

  private rootSignPublicKey: string | null;

  private keyStorage: 'local' | 'memory';

  /** 当前会话（仅内存，不落盘） */
  private currentSession: CryptoSession | null = null;

  /** 会话 ID → 会话信息；允许多个请求跨会话并发 */
  private sessions = new Map<string, CryptoSession>();

  /** 握手去重：并发请求只发一次握手 */
  private sessionPromise: Promise<CryptoSession> | null = null;

  constructor(config: ClientConfig = {}) {
    this.storagePrefix = config.storagePrefix || 'req_res_crypto';
    this.serverPublicKeyUrl = config.serverPublicKeyUrl || null;
    this.rootSignPublicKey = config.rootSignPublicKey || null;
    this.keyStorage = config.keyStorage === 'memory' ? 'memory' : 'local';
    this.handshakeUrl = config.handshakeUrl !== undefined
      ? (config.handshakeUrl || null)
      : ReqResCryptoClient.deriveHandshakeUrl(this.serverPublicKeyUrl);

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
   *
   * 优先使用 v3 会话模式（临时 X25519 密钥，双向会话级前向保密）；
   * 服务端未提供握手接口时自动回退到 v2。
   *
   * 每次请求生成独立的 X25519 密钥对，私钥随返回值 {@link SealedRequest.secretKey}
   * 交给调用方保存（例如挂到本次请求的 config 上），客户端实例不保存任何请求态，
   * 因此可以安全地并发发送多个请求。
   *
   * @returns 加密后的 base64 wire 与本次请求的临时私钥（hex）
   */
  async seal(plaintext: unknown): Promise<SealedRequest> {
    await this.ready;

    const server = await this.requireServerKeys();

    if (this.canUseSession()) {
      try {
        return await this.sealV3(plaintext);
      } catch (e) {
        // 仅当服务端明确不支持握手（网络错误 / 404 / 503）时回退 v2；
        // 验签失败、会话过期等安全相关错误必须 fail-closed，避免降级攻击。
        if (e instanceof ReqResCryptoError && e.code === RES_CRYPTO_SESSION_UNAVAILABLE) {
          return this.sealV2(plaintext, server);
        }
        throw e;
      }
    }

    return this.sealV2(plaintext, server);
  }

  /**
   * 解密响应 body。
   *
   * v2：使用 wire 中内嵌的服务端公钥 + 本次请求私钥做 ECDH。
   * v3：使用响应内 session_id 对应的内存会话 + 本次请求私钥重算共享密钥。
   *
   * @param wireBase64 服务端返回的 base64 wire
   * @param secretKey  本次请求 seal() 返回的 secretKey
   */
  async unseal(wireBase64: string, secretKey: string): Promise<unknown> {
    await this.ready;

    if (!secretKey) {
      throw new Error('ResCrypto: secretKey is required to unseal response');
    }

    const wire = sodium.from_base64(wireBase64);

    if (wire.length === 0) {
      throw new Error('ResCrypto: wire too short');
    }

    const version = wire[0];

    // v3 响应最小长度比 v2 短，必须先按版本分发再校验长度
    if (version === WIRE_VERSION_V3) {
      return this.unsealV3(wire, secretKey);
    }

    if (wire.length < HEADER_LEN + NONCE_LEN + 1) {
      throw new Error('ResCrypto: wire too short');
    }

    if (version !== WIRE_VERSION) {
      throw new Error('ResCrypto: unsupported version');
    }

    // header 同时是 AAD
    const header = wire.slice(0, HEADER_LEN);
    // 服务端公钥直接取自 wire，无需本地缓存
    const serverPubkeyBin = wire.slice(1, 1 + EXCHANGE_PUBKEY_LEN);
    const body = wire.slice(HEADER_LEN);

    const sharedKey = sodium.crypto_scalarmult(
      sodium.from_hex(secretKey),
      serverPubkeyBin,
    );

    const nonce = body.slice(0, NONCE_LEN);
    const ciphertext = body.slice(NONCE_LEN);

    const plaintext = sodium.crypto_aead_xchacha20poly1305_ietf_decrypt(
      null, ciphertext, header, nonce, sharedKey,
    );

    return JSON.parse(sodium.to_string(plaintext));
  }

  /** 主动清空当前会话（收到会话过期响应后调用） */
  invalidateSession(): void {
    if (this.currentSession) {
      this.sessions.delete(this.currentSession.sessionId);
    }
    this.currentSession = null;
    this.sessionPromise = null;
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
    await this.ingestServerKeysResponse(data);
  }

  // ========== v3 会话 ==========

  private canUseSession(): boolean {
    return this.handshakeUrl !== null
      && (!!this.serverKeys.current?.signPublicKey || this.rootSignPublicKey !== null);
  }

  private async sealV3(plaintext: unknown): Promise<SealedRequest> {
    const session = await this.ensureSession();

    const kp = sodium.crypto_kx_keypair();
    const clientSecretKeyHex = sodium.to_hex(kp.privateKey);

    const shared = sodium.crypto_scalarmult(
      kp.privateKey,
      sodium.from_hex(session.serverEphemeralPublicKey),
    );

    const header = new Uint8Array(V3_REQUEST_HEADER_LEN);
    header[0] = WIRE_VERSION_V3;
    header.set(sodium.from_hex(session.sessionId), 1);
    header.set(kp.publicKey, 1 + SESSION_ID_LEN);
    new DataView(header.buffer).setBigUint64(
      1 + SESSION_ID_LEN + EXCHANGE_PUBKEY_LEN,
      BigInt(Math.floor(Date.now() / 1000)),
      true,
    );

    const key = sodium.crypto_generichash(
      32,
      concatBytes([shared, sodium.from_string(KEY_DERIVATION_REQUEST_DOMAIN), header]),
    );

    const payload = sodium.from_string(JSON.stringify(plaintext));
    const nonce = sodium.randombytes_buf(NONCE_LEN);
    const ciphertext = sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(
      payload, header, null, nonce, key,
    );

    const wire = new Uint8Array(V3_REQUEST_HEADER_LEN + nonce.length + ciphertext.length);
    wire.set(header, 0);
    wire.set(nonce, V3_REQUEST_HEADER_LEN);
    wire.set(ciphertext, V3_REQUEST_HEADER_LEN + nonce.length);

    return {
      wire: sodium.to_base64(wire),
      secretKey: clientSecretKeyHex,
      sessionId: session.sessionId,
    };
  }

  private unsealV3(wire: Uint8Array, secretKey: string): unknown {
    if (wire.length < V3_RESPONSE_HEADER_LEN + NONCE_LEN + 1) {
      throw new Error('ResCrypto: wire too short');
    }

    const header = wire.slice(0, V3_RESPONSE_HEADER_LEN);
    const sessionId = sodium.to_hex(wire.slice(1, 1 + SESSION_ID_LEN));
    const session = this.sessions.get(sessionId);

    if (!session) {
      throw new ReqResCryptoError(
        'ResCrypto: session not found or expired, re-handshake required',
        RES_CRYPTO_SESSION_EXPIRED,
      );
    }

    const body = wire.slice(V3_RESPONSE_HEADER_LEN);
    const nonce = body.slice(0, NONCE_LEN);
    const ciphertext = body.slice(NONCE_LEN);

    const shared = sodium.crypto_scalarmult(
      sodium.from_hex(secretKey),
      sodium.from_hex(session.serverEphemeralPublicKey),
    );

    const key = sodium.crypto_generichash(
      32,
      concatBytes([shared, sodium.from_string(KEY_DERIVATION_RESPONSE_DOMAIN), header]),
    );

    const plaintext = sodium.crypto_aead_xchacha20poly1305_ietf_decrypt(
      null, ciphertext, header, nonce, key,
    );

    return JSON.parse(sodium.to_string(plaintext));
  }

  private async ensureSession(): Promise<CryptoSession> {
    const now = Math.floor(Date.now() / 1000);

    if (this.currentSession && this.currentSession.expiresAt - 30 > now) {
      return this.currentSession;
    }

    if (this.sessionPromise) {
      return this.sessionPromise;
    }

    this.sessionPromise = this.fetchSession().finally(() => {
      this.sessionPromise = null;
    });

    return this.sessionPromise;
  }

  private async fetchSession(): Promise<CryptoSession> {
    if (!this.handshakeUrl) {
      throw new ReqResCryptoError(
        'ResCrypto: handshake url is not configured',
        RES_CRYPTO_SESSION_UNAVAILABLE,
      );
    }

    let res: Response;
    try {
      res = await fetch(this.handshakeUrl, {
        method: 'GET',
        headers: { Accept: 'application/json' },
      });
    } catch (e) {
      throw new ReqResCryptoError(
        `ResCrypto: handshake request failed: ${(e as Error).message}`,
        RES_CRYPTO_SESSION_UNAVAILABLE,
      );
    }

    if (!res.ok) {
      throw new ReqResCryptoError(
        `ResCrypto: handshake unavailable: ${res.status}`,
        RES_CRYPTO_SESSION_UNAVAILABLE,
      );
    }

    let data: HandshakeResponse;
    try {
      data = await res.json() as HandshakeResponse;
    } catch {
      throw new ReqResCryptoError(
        'ResCrypto: malformed handshake response',
        RES_CRYPTO_SESSION_UNAVAILABLE,
      );
    }

    // 服务端可能已轮换：先刷新一次公钥再验签
    if (
      this.serverPublicKeyUrl
      && this.serverKeys.current
      && this.serverKeys.current.keyId !== '__static__'
      && this.serverKeys.current.keyId !== data.key_id
    ) {
      try {
        await this.refreshServerKeys();
      } catch { /* 刷新失败时沿用已 pin 的密钥，由验签决定是否拒绝 */ }
    }

    this.verifyHandshake(data);

    const now = Math.floor(Date.now() / 1000);
    if (typeof data.expires_at === 'number' && data.expires_at > 0 && data.expires_at <= now) {
      throw new ReqResCryptoError(
        'ResCrypto: handshake response expired',
        RES_CRYPTO_KEY_EXPIRED,
      );
    }

    const session: CryptoSession = {
      sessionId: data.session_id,
      serverEphemeralPublicKey: data.server_ephemeral_public_key,
      expiresAt: data.expires_at,
    };

    this.currentSession = session;
    this.sessions.set(session.sessionId, session);

    return session;
  }

  /**
   * 握手响应必须由已 pin 的签名公钥或 root 公钥验签，且 key_id 与本地一致。
   */
  private verifyHandshake(data: HandshakeResponse): void {
    if (data.sig_version !== HANDSHAKE_SIG_VERSION) {
      throw new ReqResCryptoError(
        `ResCrypto: unsupported handshake sig_version: ${data.sig_version}`,
        RES_CRYPTO_KEY_VERIFY_FAILED,
      );
    }

    const current = this.serverKeys.current;
    if (current && current.keyId !== '__static__' && current.keyId !== data.key_id) {
      throw new ReqResCryptoError(
        'ResCrypto: handshake key_id does not match pinned server key',
        RES_CRYPTO_KEY_VERIFY_FAILED,
      );
    }

    const candidates: Uint8Array[] = [];
    if (current && current.signPublicKey) {
      candidates.push(sodium.from_hex(current.signPublicKey));
    }
    if (this.rootSignPublicKey) {
      candidates.push(sodium.from_hex(this.rootSignPublicKey));
    }

    if (candidates.length === 0) {
      throw new ReqResCryptoError(
        'ResCrypto: no trusted key available to verify handshake',
        RES_CRYPTO_KEY_VERIFY_FAILED,
      );
    }

    let payload: Uint8Array;
    let signature: Uint8Array;
    try {
      payload = buildHandshakePayload(data, data.sig_version);
      signature = sodium.from_hex(data.signature);
    } catch (e) {
      throw new ReqResCryptoError(
        `ResCrypto: malformed handshake signature payload: ${(e as Error).message}`,
        RES_CRYPTO_KEY_VERIFY_FAILED,
      );
    }

    for (const key of candidates) {
      try {
        if (sodium.crypto_sign_verify_detached(signature, payload, key)) {
          return;
        }
      } catch { /* 长度/格式异常，尝试下一个 */ }
    }

    throw new ReqResCryptoError(
      'ResCrypto: handshake signature verification failed',
      RES_CRYPTO_KEY_VERIFY_FAILED,
    );
  }

  // ========== v2 ==========

  private sealV2(plaintext: unknown, server: ServerKeyInfo): SealedRequest {
    // 每次请求生成临时密钥对
    const kp = sodium.crypto_kx_keypair();
    const tempPublicKey = sodium.to_hex(kp.publicKey);
    const tempSecretKey = sodium.to_hex(kp.privateKey);

    // ECDH: 己方 X25519 私钥 + 服务端 X25519 公钥 = 共享密钥
    const sharedKey = sodium.crypto_scalarmult(
      sodium.from_hex(tempSecretKey),
      sodium.from_hex(server.exchangePublicKey),
    );

    // 序列化
    const payload = sodium.from_string(JSON.stringify(plaintext));

    // Header: version(1) | exchange_pubkey(32) | timestamp(8)
    const pubkeyBin = sodium.from_hex(tempPublicKey);
    const timestamp = Math.floor(Date.now() / 1000);
    const tsBuf = new Uint8Array(8);
    new DataView(tsBuf.buffer).setBigUint64(0, BigInt(timestamp), true);

    const header = new Uint8Array(HEADER_LEN);
    header[0] = WIRE_VERSION;
    header.set(pubkeyBin, 1);
    header.set(tsBuf, 1 + EXCHANGE_PUBKEY_LEN);

    // XChaCha20-Poly1305 AEAD 加密，header 作为 AAD 参与认证
    const nonce = sodium.randombytes_buf(NONCE_LEN);
    const ciphertext = sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(
      payload, header, null, nonce, sharedKey,
    );

    // 构建 wire: header | nonce(24) | ciphertext
    const wire = new Uint8Array(HEADER_LEN + nonce.length + ciphertext.length);
    wire.set(header, 0);
    wire.set(nonce, HEADER_LEN);
    wire.set(ciphertext, HEADER_LEN + nonce.length);

    return {
      wire: sodium.to_base64(wire),
      secretKey: tempSecretKey,
    };
  }

  // ========== 内部 ==========

  // ---- 服务端密钥管理 ----

  private static deriveHandshakeUrl(publicKeyUrl: string | null): string | null {
    if (!publicKeyUrl) return null;

    const queryIndex = publicKeyUrl.indexOf('?');
    const base = queryIndex === -1 ? publicKeyUrl : publicKeyUrl.slice(0, queryIndex);
    const query = queryIndex === -1 ? '' : publicKeyUrl.slice(queryIndex);

    if (base.endsWith('/public-key')) {
      return `${base.slice(0, -'/public-key'.length)}/handshake${query}`;
    }

    return `${base.replace(/\/[^/]*$/, '/handshake')}${query}`;
  }

  private loadServerKeys(): void {
    if (this.keyStorage === 'memory') return;
    try {
      const raw = localStorage.getItem(this.lsKey(LS_SERVER_KEYS));
      if (raw) {
        this.serverKeys = JSON.parse(raw);
      }
    } catch { /* empty */ }
  }

  private persistServerKeys(): void {
    if (this.keyStorage === 'memory') return;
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
    verified = false,
  ): void {
    this.serverKeys.upcoming[keyId] = { ...keys, verified };
    this.persistServerKeys();
  }

  private async requireServerKeys(): Promise<ServerKeyInfo> {
    // 已有缓存
    if (this.serverKeys.current) return this.serverKeys.current;

    // 尝试从接口拉
    if (this.serverPublicKeyUrl) {
      const data = await this.fetchServerKeys();
      await this.ingestServerKeysResponse(data);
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

  private async ingestServerKeysResponse(data: ServerPublicKeysResponse): Promise<void> {
    const pinned = this.serverKeys.current;
    const isSameKey = pinned !== null && pinned.keyId === data.key_id;

    // 若响应中的 current 恰好是之前由旧 key 验签过的 pre_issued，则允许提升
    const upcoming = pinned !== null && !isSameKey
      ? this.serverKeys.upcoming[data.key_id]
      : undefined;
    const isPromotion = !!upcoming
      && upcoming.verified === true
      && upcoming.signPublicKey === (data.sign_public_key || '')
      && upcoming.exchangePublicKey === data.exchange_public_key;

    const sigVersion = data.sig_version ?? SERVER_KEYS_SIG_VERSION;

    if (data.signature) {
      if (sigVersion !== SERVER_KEYS_SIG_VERSION) {
        throw new ReqResCryptoError(
          `ResCrypto: unsupported server keys sig_version: ${sigVersion}`,
          RES_CRYPTO_KEY_VERIFY_FAILED,
        );
      }
      this.verifyServerKeysSignature(data, pinned, isSameKey, isPromotion);
    } else if (pinned && !isSameKey && !isPromotion) {
      // 旧版本服务端没签名，且密钥发生变更：不能盲目信任
      throw new ReqResCryptoError(
        'ResCrypto: server key changed without signature',
        RES_CRYPTO_KEY_VERIFY_FAILED,
      );
    }

    if (
      typeof data.expires_at === 'number'
      && data.expires_at > 0
      && data.expires_at < Math.floor(Date.now() / 1000)
    ) {
      throw new ReqResCryptoError(
        'ResCrypto: server keys response expired',
        RES_CRYPTO_KEY_EXPIRED,
      );
    }

    this.upsertCurrentKey(data.key_id, {
      signPublicKey: data.sign_public_key || '',
      exchangePublicKey: data.exchange_public_key,
    });

    // 只有整个响应验签通过，才把 pre_issued 记为可信
    if (data.pre_issued?.key_id && data.pre_issued.exchange_public_key) {
      this.upsertUpcomingKey(data.pre_issued.key_id, {
        signPublicKey: data.pre_issued.sign_public_key || '',
        exchangePublicKey: data.pre_issued.exchange_public_key,
      }, !!data.signature);
    }
  }

  /**
   * 验签规则：
   * - 首次（无 pinned）：用响应自带的 sign_public_key 自签验证（TOFU）
   * - key_id 未变：只接受 pinned 或 root 的签名
   * - key_id 变化且命中已验签的 upcoming：允许新 key 自签（身份由之前的证明背书）
   * - key_id 变化且未命中：只接受 pinned 或 root 的签名
   * - 始终可以用 rootSignPublicKey 兜底
   */
  private verifyServerKeysSignature(
    data: ServerPublicKeysResponse,
    pinned: StoredServerKeys['current'],
    isSameKey: boolean,
    isPromotion: boolean,
  ): void {
    let payload: Uint8Array;
    let signature: Uint8Array;
    try {
      payload = buildServerKeysPayload(data, data.sig_version ?? SERVER_KEYS_SIG_VERSION);
      signature = sodium.from_hex(data.signature as string);
    } catch (e) {
      throw new ReqResCryptoError(
        `ResCrypto: malformed server keys signature payload: ${(e as Error).message}`,
        RES_CRYPTO_KEY_VERIFY_FAILED,
      );
    }

    const candidates: Uint8Array[] = [];

    // 自签：首次 TOFU 或已由旧 key 背书的轮换
    if ((!pinned || isPromotion) && data.sign_public_key) {
      candidates.push(sodium.from_hex(data.sign_public_key));
    }

    // pinned 当前 key
    if (pinned && pinned.signPublicKey && (isSameKey || (!isPromotion && !isSameKey))) {
      candidates.push(sodium.from_hex(pinned.signPublicKey));
    }

    // 根公钥兜底
    if (this.rootSignPublicKey) {
      candidates.push(sodium.from_hex(this.rootSignPublicKey));
    }

    if (candidates.length === 0) {
      throw new ReqResCryptoError(
        'ResCrypto: no trusted key available to verify server keys',
        RES_CRYPTO_KEY_VERIFY_FAILED,
      );
    }

    for (const key of candidates) {
      try {
        if (sodium.crypto_sign_verify_detached(signature, payload, key)) {
          return;
        }
      } catch { /* 长度/格式异常，尝试下一个 */ }
    }

    throw new ReqResCryptoError(
      'ResCrypto: server keys signature verification failed',
      RES_CRYPTO_KEY_VERIFY_FAILED,
    );
  }

  // ---- 工具 ----

  private lsKey(key: string): string {
    return `${this.storagePrefix}_${key}`;
  }
}
