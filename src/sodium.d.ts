declare module 'libsodium-wrappers' {
  export const ready: Promise<void>;

  function from_hex(input: string): Uint8Array;
  function to_hex(input: Uint8Array): string;
  function from_string(input: string): Uint8Array;
  function to_string(input: Uint8Array): string;
  function from_base64(input: string, variant?: number): Uint8Array;
  function to_base64(input: Uint8Array, variant?: number): string;
  function randombytes_buf(length: number): Uint8Array;

  interface KeyPair {
    keyType: string;
    privateKey: Uint8Array;
    publicKey: Uint8Array;
  }

  function crypto_kx_keypair(): KeyPair;
  function crypto_sign_keypair(): KeyPair;
  function crypto_sign_detached(message: Uint8Array, privateKey: Uint8Array): Uint8Array;
  function crypto_scalarmult(n: Uint8Array, p: Uint8Array): Uint8Array;
  function crypto_scalarmult_base(n: Uint8Array): Uint8Array;
  function crypto_generichash(
    hashLength: number,
    message: Uint8Array,
    key?: Uint8Array | null,
  ): Uint8Array;

  const crypto_aead_xchacha20poly1305_IETF_NPUBBYTES: number;
  const crypto_sign_BYTES: number;
  const crypto_sign_PUBLICKEYBYTES: number;

  function crypto_aead_xchacha20poly1305_ietf_encrypt(
    message: Uint8Array | null,
    additionalData: Uint8Array | null,
    secretNonce: Uint8Array | null,
    publicNonce: Uint8Array,
    key: Uint8Array,
  ): Uint8Array;

  function crypto_aead_xchacha20poly1305_ietf_decrypt(
    secretNonce: Uint8Array | null,
    ciphertext: Uint8Array,
    additionalData: Uint8Array | null,
    publicNonce: Uint8Array,
    key: Uint8Array,
  ): Uint8Array;

  function crypto_sign_verify_detached(
    signature: Uint8Array,
    message: Uint8Array,
    publicKey: Uint8Array,
  ): boolean;

  const _default: {
    ready: Promise<void>;
    from_hex: typeof from_hex;
    to_hex: typeof to_hex;
    from_string: typeof from_string;
    to_string: typeof to_string;
    from_base64: typeof from_base64;
    to_base64: typeof to_base64;
    randombytes_buf: typeof randombytes_buf;
    crypto_kx_keypair: typeof crypto_kx_keypair;
    crypto_sign_keypair: typeof crypto_sign_keypair;
    crypto_sign_detached: typeof crypto_sign_detached;
    crypto_scalarmult: typeof crypto_scalarmult;
    crypto_scalarmult_base: typeof crypto_scalarmult_base;
    crypto_generichash: typeof crypto_generichash;
    crypto_aead_xchacha20poly1305_IETF_NPUBBYTES: number;
    crypto_sign_BYTES: number;
    crypto_sign_PUBLICKEYBYTES: number;
    crypto_aead_xchacha20poly1305_ietf_encrypt: typeof crypto_aead_xchacha20poly1305_ietf_encrypt;
    crypto_aead_xchacha20poly1305_ietf_decrypt: typeof crypto_aead_xchacha20poly1305_ietf_decrypt;
    crypto_sign_verify_detached: typeof crypto_sign_verify_detached;
  };

  export default _default;
}
