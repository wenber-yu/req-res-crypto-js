import sodium from 'libsodium-wrappers';
import type { HandshakeResponse, ServerPublicKeysResponse } from './types';
import {
  EXCHANGE_PUBKEY_LEN,
  SIG_PUBKEY_LEN,
  SESSION_ID_LEN,
  HANDSHAKE_SIG_VERSION,
} from './types';

/** 与 PHP ServerKeysPayload::MAGIC 保持一致 */
export const SERVER_KEYS_MAGIC = 'req-res-crypto:server-keys';

export const SERVER_KEYS_SIG_VERSION = 1;

/** 与 PHP HandshakePayload::MAGIC 保持一致 */
export const HANDSHAKE_MAGIC = 'req-res-crypto:handshake';

function u64le(value: number): Uint8Array {
  const buf = new Uint8Array(8);
  new DataView(buf.buffer).setBigUint64(0, BigInt(Math.max(0, Math.trunc(value))), true);
  return buf;
}

function lengthPrefixed(value: string): Uint8Array {
  const bytes = sodium.from_string(value);
  if (bytes.length > 255) throw new Error('ResCrypto: key_id too long');
  return concat([new Uint8Array([bytes.length]), bytes]);
}

function pubkey(hex: string, field: string): Uint8Array {
  const bytes = sodium.from_hex(hex);
  if (bytes.length !== SIG_PUBKEY_LEN && bytes.length !== EXCHANGE_PUBKEY_LEN) {
    throw new Error(`ResCrypto: invalid ${field} length`);
  }
  return bytes;
}

function concat(parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((sum, p) => sum + p.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const p of parts) {
    out.set(p, offset);
    offset += p.length;
  }
  return out;
}

/**
 * 构造服务端公钥响应的规范化待签字节（sig_version = 1）。
 *
 * 与 PHP `Wenbo\ReqResCrypto\Core\ServerKeysPayload::build()` 逐字节一致：
 *   MAGIC || 0x00 || sig_version
 *   || u8 key_id_len || key_id
 *   || sign_public_key(32) || exchange_public_key(32)
 *   || issued_at(8, LE) || expires_at(8, LE)
 *   || u8 pre_issued_present
 *   || [u8 pre_key_id_len || pre_key_id || pre_sign_pub(32) || pre_exchange_pub(32)]
 */
export function buildServerKeysPayload(
  data: ServerPublicKeysResponse,
  sigVersion: number = SERVER_KEYS_SIG_VERSION,
): Uint8Array {
  if (!Number.isInteger(sigVersion) || sigVersion < 0 || sigVersion > 255) {
    throw new Error('ResCrypto: invalid sig_version');
  }

  const parts: Uint8Array[] = [
    sodium.from_string(SERVER_KEYS_MAGIC),
    new Uint8Array([0x00, sigVersion]),
    lengthPrefixed(data.key_id),
    pubkey(data.sign_public_key, 'sign_public_key'),
    pubkey(data.exchange_public_key, 'exchange_public_key'),
    u64le(data.issued_at ?? 0),
    u64le(data.expires_at ?? 0),
  ];

  if (data.pre_issued) {
    parts.push(new Uint8Array([0x01]));
    parts.push(lengthPrefixed(data.pre_issued.key_id));
    parts.push(pubkey(data.pre_issued.sign_public_key, 'pre_issued.sign_public_key'));
    parts.push(pubkey(data.pre_issued.exchange_public_key, 'pre_issued.exchange_public_key'));
  } else {
    parts.push(new Uint8Array([0x00]));
  }

  return concat(parts);
}

/**
 * 构造握手响应的规范化待签字节（sig_version = 3）。
 *
 * 与 PHP `Wenbo\ReqResCrypto\Core\HandshakePayload::build()` 逐字节一致：
 *   MAGIC || 0x00 || sig_version
 *   || u8 session_id_len(16) || session_id(16, 原始字节)
 *   || u8 key_id_len || key_id(ASCII)
 *   || server_ephemeral_public_key(32)
 *   || issued_at(8, LE) || expires_at(8, LE)
 */
export function buildHandshakePayload(
  data: HandshakeResponse,
  sigVersion: number = HANDSHAKE_SIG_VERSION,
): Uint8Array {
  if (!Number.isInteger(sigVersion) || sigVersion < 0 || sigVersion > 255) {
    throw new Error('ResCrypto: invalid handshake sig_version');
  }

  const sessionId = sodium.from_hex(data.session_id);
  if (sessionId.length !== SESSION_ID_LEN) {
    throw new Error(`ResCrypto: invalid session_id length: ${sessionId.length}`);
  }

  return concat([
    sodium.from_string(HANDSHAKE_MAGIC),
    new Uint8Array([0x00, sigVersion]),
    new Uint8Array([sessionId.length]),
    sessionId,
    lengthPrefixed(data.key_id),
    pubkey(data.server_ephemeral_public_key, 'server_ephemeral_public_key'),
    u64le(data.issued_at ?? 0),
    u64le(data.expires_at ?? 0),
  ]);
}
