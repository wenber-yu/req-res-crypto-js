# @wenber-yu/req-res-crypto-js

req-res-crypto 协议的前端（浏览器）客户端，使用 X25519 ECDH + XChaCha20-Poly1305 AEAD 加密，与服务端 PHP 包配合使用。

> **服务端配套**：
> - [req-res-crypto-core](https://github.com/wenber-yu/req-res-crypto-core) — 核心加解密库（零框架依赖）
> - [req-res-crypto-hyperf](https://github.com/wenber-yu/req-res-crypto-hyperf) — Hyperf 适配包
> - [req-res-crypto-laravel](https://github.com/wenber-yu/req-res-crypto-laravel) — Laravel 适配包

## 特性

- **零签名开销**：仅 AEAD 加密，Poly1305 MAC 提供数据认证
- **前向安全**：每次请求动态生成临时 X25519 密钥对（~0.05ms）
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

const res = await http.post('https://api.example.com/api/orders', { amount: 100 });
console.log(res); // 明文 JSON
```

### 独立客户端（手动控制）

```ts
import { createClient } from '@wenber-yu/req-res-crypto-js';

const client = await createClient({
    serverPublicKey: 'a1b2c3...', // 64 hex 字符，X25519 公钥
});

// 加密
const sealed = client.seal({ user_id: 42, action: 'transfer' });

// 发送请求（手动设置 Content-Type 和 body）
const response = await fetch('/api/transfer', {
    method: 'POST',
    headers: { 'Content-Type': 'application/octet-stream' },
    body: sealed, // base64(wire_format)
});

// 解密响应
const setCookieHeader = response.headers.get('set-cookie');
const plaintext = client.unseal(await response.text(), setCookieHeader);
```

## API

### `createClient(options): CryptoClient`

| 参数 | 类型 | 必填 | 说明 |
| --- | --- | --- | --- |
| `serverPublicKey` | `string` | 否* | 服务端 X25519 公钥（64 hex 字符） |
| `serverPublicKeyUrl` | `string` | 否* | 服务端公钥接口 URL，返 `{ exchange_public_key, sign_public_key, key_id }` |

> *`serverPublicKey` 和 `serverPublicKeyUrl` 至少提供一个。

### `CryptoClient`

```ts
interface CryptoClient {
    /** 加密明文数据，返回 base64(wire_format) 字符串 */
    seal(plaintext: Record<string, unknown>): string;

    /** 解密 base64(wire_format) 密文，返回明文数据 */
    unseal(sealed: string, setCookieHeader?: string | null): Record<string, unknown>;

    /** 获取当前有效的服务端公钥（hex） */
    getServerPublicKey(): string | null;
}
```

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

每次 `seal()` 调用生成临时 X25519 密钥对，公钥嵌入 wire format，私钥保存在实例字段中供 `unseal()` 使用。请求周期结束后自动丢弃。

### 服务端公钥

- **首次启动**：通过 `serverPublicKeyUrl` 或 `serverPublicKey` 获取
- **自动轮换**：检测响应头 `X-Req-Res-Crypto-Key-Rotate`，自动更新到 localStorage 的 `upcoming` 列表
- **解密适配**：当前公钥解密失败时自动尝试 `upcoming` 列表中的公钥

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
