# @wenber-yu/req-res-crypto-js

req-res-crypto 协议的前端（浏览器）客户端，使用 X25519 ECDH + XChaCha20-Poly1305 AEAD 加密，与服务端 PHP 包配合使用。

> **服务端配套**：
> - [req-res-crypto-core](https://github.com/wenber-yu/req-res-crypto-core) — 核心加解密库（零框架依赖）
> - [req-res-crypto-hyperf](https://github.com/wenber-yu/req-res-crypto-hyperf) — Hyperf 适配包
> - [req-res-crypto-laravel](https://github.com/wenber-yu/req-res-crypto-laravel) — Laravel 适配包

## 特性

- **零签名开销**：仅 AEAD 加密，Poly1305 MAC 提供数据认证
- **双向会话级前向保密**：握手生成一次性 X25519 临时密钥，请求与响应都基于会话临时私钥，TTL 到期即失效
- **透明加解密**：与 axios / fetch 无缝集成
- **自动密钥轮换**：通过响应头 `X-Req-Res-Crypto-Key-Rotate` 自动更新服务端公钥
- **libsodium-wrappers**：基于 WebAssembly，兼容所有现代浏览器

## 安装

```bash
npm install @wenber-yu/req-res-crypto-js
```

`libsodium-wrappers` 为运行时依赖，安装后需确保调用 `await sodium.ready`（SDK 内部自动处理）。

## 用法

### axios 集成（推荐）

```ts
import axios from 'axios';
import { createCryptoAxios } from '@wenber-yu/req-res-crypto-js/axios';

const http = createCryptoAxios({
    axiosInstance: axios.create({ baseURL: 'https://api.example.com' }),
    serverPublicKeyUrl: '/api/crypto/public-key', // 服务端公钥接口
});

// 请求自动加密、响应自动解密
const { data } = await http.post('/api/orders', { amount: 100 });
console.log(data); // 明文 JSON
```

### fetch 集成

```ts
import { createCryptoFetch } from '@wenber-yu/req-res-crypto-js/fetch';

const http = createCryptoFetch({
    serverPublicKeyUrl: '/api/crypto/public-key',
});

const res = await http('https://api.example.com/api/orders', {
    method: 'POST',
    body: { amount: 100 },
});
console.log(res.data); // 明文 JSON
```

### 独立客户端（手动控制）

```ts
import { ReqResCryptoClient } from '@wenber-yu/req-res-crypto-js';

const client = new ReqResCryptoClient({
    serverPublicKey: 'a1b2c3...', // 64 hex 字符，X25519 公钥
});
await client.ensureReady();

// 加密：每次请求都会生成独立的临时密钥对
const { wire, secretKey } = await client.seal({ user_id: 42, action: 'transfer' });

// 发送请求（手动设置 Content-Type 和 body）
const response = await fetch('/api/transfer', {
    method: 'POST',
    headers: { 'Content-Type': 'application/octet-stream' },
    body: wire, // base64(wire_format)
});

// 解密响应：必须传入本次请求自己的 secretKey
const plaintext = await client.unseal(await response.text(), secretKey);
```

## API

### `new ReqResCryptoClient(options)`

| 参数 | 类型 | 必填 | 说明 |
| --- | --- | --- | --- |
| `serverPublicKey` | `string` | 否* | 服务端 X25519 公钥（64 hex 字符） |
| `serverPublicKeyUrl` | `string` | 否* | 服务端公钥接口 URL，返 `{ exchange_public_key, sign_public_key, key_id }` |
| `handshakeUrl` | `string` | 否 | 会话握手接口 URL；默认由 `serverPublicKeyUrl` 派生（`public-key` → `handshake`），传空字符串可禁用 v3 |
| `rootSignPublicKey` | `string` | 否 | **可选的公钥**（Ed25519, hex），用于跨轮换兜底验签；只是验签方，不参与解密 |
| `keyStorage` | `'local' \| 'memory'` | 否 | 服务端公钥/pin 的存储方式；默认 `local`，`memory` 不写 localStorage |

> *`serverPublicKey` 和 `serverPublicKeyUrl` 至少提供一个。

### v3 会话（自动启用）

配置了 `serverPublicKeyUrl`（或显式 `handshakeUrl`）且已 pin 服务端签名公钥时，客户端会：

1. 调用握手接口，校验 Ed25519 签名与 `key_id`；
2. 在**内存**保存 `session_id / server_ephemeral_public_key / expires_at`；
3. 请求与响应都使用 v3 会话密钥（双向会话级前向保密）；
4. 服务端返回 409（`X-Req-Res-Crypto-Session-Expired: 1`）时自动清空会话、重新握手并重试一次；
5. 握手接口不可用（网络错误 / 404 / 503）时回退 v2；验签失败等安全错误直接抛错，**不会静默降级**。

会话信息不写 localStorage/sessionStorage/cookie，只存在于当前页面内存。

### 公钥验签（开箱即用）

后端使用内置的 `GET /req-res-crypto/public-key` 后，客户端会自动：

1. 首次拿到响应时校验自签名并 pin 住 `sign_public_key`（TOFU）；
2. 后续每次响应都用已 pin 的公钥验签；
3. 轮换时，只有此前由旧 key 验签过的 `pre_issued` 才允许提升为当前 key；
4. 签名失败抛 `ReqResCryptoError`，`code = RES_CRYPTO_KEY_VERIFY_FAILED`；
5. 响应过期抛 `RES_CRYPTO_KEY_EXPIRED`。

如果服务端未启用签名（`public_key.sign=false`），客户端退化为 TOFU：首次接受，
同一 key 继续接受，但无签名的 key 变更会被拒绝。

### 不在前端持久化密钥

```ts
const client = new ReqResCryptoClient({
  serverPublicKeyUrl: '/req-res-crypto/public-key',
  keyStorage: 'memory',
});
```

`keyStorage: 'memory'` 时：

- 服务端公钥和 pin 记录只存在内存，不写 localStorage/sessionStorage/cookie；
- 页面刷新后重新从公钥接口拉取；
- 每次请求的临时 X25519 私钥本来就只存在于内存，响应解密后即丢弃。

注意：内存模式下的 TOFU pin 只覆盖当前页面生命周期；如果需要在“不落盘”的同时仍能抵抗首次投毒，建议配合 `rootSignPublicKey` 使用。

**边界与限制**

- **首次信任**：Ed25519 不能建立首次信任。首次要么依赖 HTTPS + TOFU，要么在 `ClientConfig` 中内置 `rootSignPublicKey`。
- **轮换窗口**：客户端必须在轮换前拉取过由旧 key 签名的 `pre_issued`，才能自动提升；若长期离线跨轮换且未配 root，会验签失败并拒绝（fail-closed），需要重新引导或配置 root。
- **无签名模式**：`public_key.sign=false` 时退化为 TOFU，换 key 且无签名会被拒绝。
- **签名范围**：只签“公钥下发响应”，不签业务报文（业务报文由 AEAD 认证）。
- **不覆盖**：服务端自身被攻破、XSS 篡改 localStorage、无 root 情况下的首次响应投毒。
- **过期**：响应 `expires_at` 过期会抛 `RES_CRYPTO_KEY_EXPIRED`，客户端时钟需准确。

### `ReqResCryptoClient`

```ts
interface SealedRequest {
    /** base64(wire_format) */
    wire: string;
    /** 本次请求的临时私钥（hex），用于解密对应响应 */
    secretKey: string;
}

interface ReqResCryptoClient {
    /** 加密明文数据，返回 wire 与本次请求私钥 */
    seal(plaintext: unknown): Promise<SealedRequest>;

    /** 用本次请求的 secretKey 解密响应 wire */
    unseal(sealed: string, secretKey: string): Promise<unknown>;
}
```

> 客户端实例不保存任何请求态。并发请求时必须把各自 `seal()` 返回的 `secretKey`
> 与对应响应配对使用（axios/fetch 封装已自动处理）。

### `createCryptoAxios(options): AxiosInstance`

```ts
interface CryptoAxiosOptions {
    axiosInstance: AxiosInstance;
    serverPublicKeyUrl?: string;
    serverPublicKey?: string;
}

// 返回包装后的 AxiosInstance，拦截器自动处理加解密
```

### `createCryptoFetch(options): CryptoFetch`

```ts
interface CryptoFetchOptions {
    serverPublicKeyUrl?: string;
    serverPublicKey?: string;
}

interface CryptoFetch {
    get<T>(url: string): Promise<T>;
    post<T>(url: string, data: unknown): Promise<T>;
    put<T>(url: string, data: unknown): Promise<T>;
    patch<T>(url: string, data: unknown): Promise<T>;
    delete<T>(url: string): Promise<T>;
}
```

## 密钥生命周期

### 客户端密钥

每次 `seal()` 调用生成临时 X25519 密钥对，公钥嵌入 wire format，私钥作为 `secretKey`
随返回值交给调用方，`unseal()` 需要显式传入。客户端实例不持有任何请求态，可安全并发。

v3 模式下 `seal()` 返回的 `sessionId` 用于调试；`unseal()` 会从响应 wire 读取 `session_id`，
再与本次 `secretKey` 及内存中的服务端临时公钥重算共享密钥。若本地会话已被清除（例如页面刷新），
`unseal()` 会抛 `RES_CRYPTO_SESSION_EXPIRED`，上层应重新握手。

### 会话与存储

| 数据 | 存储位置 | 生命周期 |
| --- | --- | --- |
| 请求临时私钥 `secretKey` | 调用方/请求 config | 单次请求 |
| 会话 `session_id / 服务端临时公钥 / expires_at` | 客户端内存 | 页面生命周期或 TTL |
| 服务端公钥 / pin | localStorage 或内存 | 由 `keyStorage` 决定 |

### 服务端公钥

- **首次启动**：通过 `serverPublicKeyUrl` 或 `serverPublicKey` 获取
- **自动轮换**：检测响应头 `X-Req-Res-Crypto-Key-Rotate`，自动更新到 localStorage 的 `upcoming` 列表
- **解密**：响应 wire 自带头部包含服务端公钥，`unseal()` 直接使用它，不依赖本地缓存

### 存储 key

| localStorage key | 内容 |
| --- | --- |
| `req_res_crypto_current` | `{ key_id, exchange_public_key }` |
| `req_res_crypto_upcoming` | `Array<{ key_id, exchange_public_key }>` |
| `req_res_crypto_key_rotate` | `{ key_id, sign_public_key, exchange_public_key }`（待激活） |

## 传输约定

| 约定 | 值 |
| --- | --- |
| 请求 `Content-Type` | `application/octet-stream` |
| 请求 body | `base64(wire_format)` |
| 响应 `Content-Type` | `application/octet-stream` |
| 响应 body | `base64(wire_format)` |
| 响应头 `X-Req-Res-Crypto-Key-Rotate`（可选） | JSON 密钥轮换通知 |

## 兼容性

- 依赖 `libsodium-wrappers`（WebAssembly），需要浏览器支持 WASM
- 测试通过：Chrome 90+、Firefox 90+、Safari 15+、Edge 90+
- Node.js 18+（服务端测试场景）

## License

MIT
