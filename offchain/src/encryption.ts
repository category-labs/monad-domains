import { Aes128Gcm, CipherSuite, DhkemX25519HkdfSha256, HkdfSha256 } from "@hpke/core";
import { bytesToHex, encodeAbiParameters, hexToBytes, type Hex } from "viem";

/**
 * Encryption of domain transactions to a domain's encryption config. A ciphertext leads with the
 * config's key ID, `keyId[4]`, and the config's scheme defines the rest. Under
 * `HPKE_X25519_HKDF_SHA256_AES_128_GCM`, HPKE (RFC 9180, Base mode) with empty `info`, that is
 * `enc[32] || AEAD(plaintext)`. Domain -> domain messages are sealed on chain by the encryption
 * precompile, in the same format.
 */

const suite = new CipherSuite({
  kem: new DhkemX25519HkdfSha256(),
  kdf: new HkdfSha256(),
  aead: new Aes128Gcm(),
});

/** X25519 public key, which is also the size of the encapsulated key. */
const PUBLIC_KEY_SIZE = 32;
/** X25519 secret key. */
const SECRET_KEY_SIZE = 32;
/** AES-128-GCM authentication tag. */
const TAG_SIZE = 16;

/** Key ID that leads every ciphertext, big-endian. */
const KEY_ID_SIZE = 4;

/** Mirrors the contracts' `EncryptionScheme`. */
export const EncryptionScheme = {
  /** HPKE with DHKEM(X25519, HKDF-SHA256), HKDF-SHA256 and AES-128-GCM, to a 32-byte X25519 public key. */
  HPKE_X25519_HKDF_SHA256_AES_128_GCM: 0,
} as const;

/**
 * An encryption config of a domain and the key ID that names it, as the hub's
 * `activeEncryptionConfig` returns them.
 */
export interface EncryptionConfig {
  /** Leads every ciphertext sealed to this config. A domain's first config has key ID 1. */
  keyId: number;
  /** Number of an `EncryptionScheme`. */
  scheme: number;
  /** Public key, encoded as the scheme defines. Public — every sender needs it. */
  publicKey: Hex;
}

/**
 * Associated data of a sequenced transaction: `abi.encode("monad-transaction-encryption-v1",
 * uint64 domainChainId, uint32 keyId)`, so a ciphertext opens only as a transaction of the domain
 * it was sealed for, under the key ID it carries.
 */
function transactionAssociatedData(domainChainId: bigint, keyId: number): Uint8Array {
  return hexToBytes(
    encodeAbiParameters(
      [{ type: "string" }, { type: "uint64" }, { type: "uint32" }],
      ["monad-transaction-encryption-v1", domainChainId, keyId],
    ),
  );
}

/** Raised for every encryption and decryption failure. */
export class EncryptionError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "EncryptionError";
  }
}

/**
 * The domain encryption keypair. Distinct from any signing key: it grants the ability to read
 * sequenced transactions and encrypted messages.
 */
export interface EncryptionKeyPair {
  /** 32-byte X25519 public key. Public — every sender needs it. */
  publicKey: Hex;
  /** 32-byte X25519 secret key. Held by the domain execution client. */
  secretKey: Hex;
}

/** Generates a domain encryption keypair with the platform CSPRNG. */
export async function generateEncryptionKeyPair(): Promise<EncryptionKeyPair> {
  const keypair = await suite.kem.generateKeyPair();
  return {
    publicKey: bytesToHex(new Uint8Array(await suite.kem.serializePublicKey(keypair.publicKey))),
    secretKey: bytesToHex(new Uint8Array(await suite.kem.serializePrivateKey(keypair.privateKey))),
  };
}

/** Encrypts `plaintext` to the encryption config and returns `keyId[4] || enc[32] || aead_output`. */
async function encrypt(config: EncryptionConfig, plaintext: Uint8Array, aad: Uint8Array): Promise<Hex> {
  if (config.scheme !== EncryptionScheme.HPKE_X25519_HKDF_SHA256_AES_128_GCM) {
    throw new EncryptionError(`unsupported encryption scheme ${config.scheme}`);
  }
  const publicKeyBytes = hexToBytes(config.publicKey);
  if (publicKeyBytes.length !== PUBLIC_KEY_SIZE) {
    throw new EncryptionError("encryption public key must be a 32-byte X25519 public key");
  }
  const recipientPublicKey = await suite.kem.deserializePublicKey(publicKeyBytes);

  // A low-order point yields an all-zero shared secret, which X25519 rejects.
  const { enc, ct } = await suite.seal({ recipientPublicKey }, plaintext, aad).catch(() => {
    throw new EncryptionError("encryption public key is not a valid X25519 public key");
  });

  const ciphertext = new Uint8Array(KEY_ID_SIZE + enc.byteLength + ct.byteLength);
  new DataView(ciphertext.buffer).setUint32(0, config.keyId);
  ciphertext.set(new Uint8Array(enc), KEY_ID_SIZE);
  ciphertext.set(new Uint8Array(ct), KEY_ID_SIZE + enc.byteLength);
  return bytesToHex(ciphertext);
}

/**
 * Authenticates and decrypts one payload sealed under `keyId`, returning the plaintext. The
 * caller must wipe the returned buffer once done with it. Throws on any failure; the public
 * wrapper collapses every cause into one opaque error.
 */
async function decrypt(encryptionSecretKey: Hex, keyId: number, ciphertext: Hex, aad: Uint8Array): Promise<Uint8Array> {
  const secretKeyBytes = hexToBytes(encryptionSecretKey);
  const ciphertextBytes = hexToBytes(ciphertext);

  if (secretKeyBytes.length !== SECRET_KEY_SIZE || ciphertextBytes.length < KEY_ID_SIZE + PUBLIC_KEY_SIZE + TAG_SIZE) {
    throw new Error("invalid input");
  }
  if (new DataView(ciphertextBytes.buffer, ciphertextBytes.byteOffset).getUint32(0) !== keyId) {
    throw new Error("another key ID");
  }

  const recipientKey = await suite.kem.deserializePrivateKey(secretKeyBytes);
  return new Uint8Array(
    await suite.open(
      { recipientKey, enc: ciphertextBytes.subarray(KEY_ID_SIZE, KEY_ID_SIZE + PUBLIC_KEY_SIZE) },
      ciphertextBytes.subarray(KEY_ID_SIZE + PUBLIC_KEY_SIZE),
      aad,
    ),
  );
}

/**
 * Encrypts one signed domain transaction to an encryption config of the domain. The hub sequences
 * it only under the domain's active config.
 *
 * @param config         The domain's encryption config, as `readEncryptionConfig` returns it.
 * @param domainChainId  The domain the transaction will be sequenced to.
 * @param rawTransaction A signed transaction, as `signTransaction` returns it.
 * @returns The `rlpTx` argument to pass to `sequenceToDomain`: `keyId[4] || enc[32] || AEAD(rawTransaction)`.
 * @throws {EncryptionError} For a scheme other than `HPKE_X25519_HKDF_SHA256_AES_128_GCM` and for
 *   a key that is not one of it.
 */
export async function encryptTransaction(
  config: EncryptionConfig,
  domainChainId: bigint,
  rawTransaction: Hex,
): Promise<Hex> {
  const aad = transactionAssociatedData(domainChainId, config.keyId);
  return encrypt(config, hexToBytes(rawTransaction), aad);
}

/**
 * Authenticates and decrypts one ciphertext produced by {@link encryptTransaction} for the
 * `HPKE_X25519_HKDF_SHA256_AES_128_GCM` config that `keyId` names.
 *
 * Provided for tests and local tooling; in production this runs inside the domain
 * execution client, which is the only holder of the encryption secret key.
 *
 * @throws {EncryptionError} Always `decryption failed`, whatever went wrong.
 */
export async function decryptTransaction(
  encryptionSecretKey: Hex,
  keyId: number,
  domainChainId: bigint,
  ciphertext: Hex,
): Promise<Hex> {
  try {
    const aad = transactionAssociatedData(domainChainId, keyId);
    const plaintext = await decrypt(encryptionSecretKey, keyId, ciphertext, aad);
    const rawTransaction = bytesToHex(plaintext);
    plaintext.fill(0);
    return rawTransaction;
  } catch {
    // One opaque error keeps parsing, key and authentication failures indistinguishable, so a
    // caller cannot use this function as a decryption oracle.
    throw new EncryptionError("decryption failed");
  }
}
