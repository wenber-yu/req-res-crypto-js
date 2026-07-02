declare module 'libsodium-wrappers' {
  export const ready: Promise<void>;

  export function from_hex(input: string): Uint8Array;
  export function to_hex(input: Uint8Array): string;
  export function from_string(input: string): Uint8Array;
  export function to_string(input: Uint8Array): string;
  export function from_base64(input: string, variant?: number): Uint8Array;
  export function to_base64(input: Uint8Array, variant?: number): string;
  export function randombytes_buf(length: number): Uint8Array;

  export interface KeyPair {
    keyType: string;
    privateKey: Uint8Array;
    publicKey: Uint8Array;
  }

  export function crypto_kx_keypair(): KeyPair;

  export function crypto_scalarmult(n: Uint8Array, p: Uint8Array): Uint8Array;

  export const crypto_aead_xchacha20poly1305_IETF_NPUBBYTES: number;
  export const crypto_sign_BYTES: number;
  export const crypto_sign_PUBLICKEYBYTES: number;

  export function crypto_aead_xchacha20poly1305_ietf_encrypt(
    message: Uint8Array | null,
    additionalData: Uint8Array | null,
    secretNonce: Uint8Array | null,
    publicNonce: Uint8Array,
    key: Uint8Array,
  ): Uint8Array;

  export function crypto_aead_xchacha20poly1305_ietf_decrypt(
    secretNonce: Uint8Array | null,
    ciphertext: Uint8Array,
    additionalData: Uint8Array | null,
    publicNonce: Uint8Array,
    key: Uint8Array,
  ): Uint8Array;

  export function crypto_sign_verify_detached(
    signature: Uint8Array,
    message: Uint8Array,
    publicKey: Uint8Array,
  ): boolean;
}
