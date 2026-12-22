import { Aes128Gcm, CipherSuite, DhkemX25519HkdfSha256, HkdfSha256 } from "@hpke/core";
import { MlKem768 } from "@hpke/ml-kem";
import { bytesToHex, encodeAbiParameters, hexToBytes, type Hex } from "viem";

/**
 * Encryption of domain transactions to a domain's encryption config. A ciphertext leads with the
 * config's key ID, `keyId[4]`, and the config's scheme defines the rest. Both schemes are HPKE
 * (RFC 9180, Base mode) with empty `info` and give `enc || AEAD(plaintext)`, where `enc` is 32
 * bytes under `HPKE_X25519_HKDF_SHA256_AES_128_GCM` and 1088 under
 * `HPKE_ML_KEM_768_HKDF_SHA256_AES_128_GCM`. Domain -> domain messages are sealed on chain by the
 * encryption precompile, in the same format.
 */

/** AES-128-GCM authentication tag. */
const TAG_SIZE = 16;

/** Key ID that leads every ciphertext, big-endian. */
const KEY_ID_SIZE = 4;

/** Mirrors the contracts' `EncryptionScheme`. */
export const EncryptionScheme = {
  /** HPKE with DHKEM(X25519, HKDF-SHA256), HKDF-SHA256 and AES-128-GCM, to a 32-byte X25519 public key. */
  HPKE_X25519_HKDF_SHA256_AES_128_GCM: 0,
  /** HPKE with ML-KEM-768, HKDF-SHA256 and AES-128-GCM, to a 1184-byte ML-KEM-768 public key. */
  HPKE_ML_KEM_768_HKDF_SHA256_AES_128_GCM: 1,
} as const;

const x25519Suite = new CipherSuite({
  kem: new DhkemX25519HkdfSha256(),
  kdf: new HkdfSha256(),
  aead: new Aes128Gcm(),
});

/** The HPKE suite of each scheme and the name of its keys. Its KEM gives the key and `enc` sizes. */
const SCHEMES = new Map<number, { suite: CipherSuite; keyName: string }>([
  [EncryptionScheme.HPKE_X25519_HKDF_SHA256_AES_128_GCM, { suite: x25519Suite, keyName: "X25519" }],
  [
    EncryptionScheme.HPKE_ML_KEM_768_HKDF_SHA256_AES_128_GCM,
    {
      suite: new CipherSuite({ kem: new MlKem768(), kdf: new HkdfSha256(), aead: new Aes128Gcm() }),
      keyName: "ML-KEM-768",
    },
  ],
]);

/** Size in bytes of a public key of `scheme`, or undefined for a scheme this module does not implement. */
export function encryptionPublicKeySize(scheme: number): number | undefined {
  return SCHEMES.get(scheme)?.suite.kem.publicKeySize;
}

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
 * A domain encryption keypair of the `HPKE_X25519_HKDF_SHA256_AES_128_GCM` scheme. Distinct from
 * any signing key: it grants the ability to read sequenced transactions and encrypted messages.
 */
export interface EncryptionKeyPair {
  /** 32-byte X25519 public key. Public — every sender needs it. */
  publicKey: Hex;
  /** 32-byte X25519 secret key. Held by the domain execution client. */
  secretKey: Hex;
}

/** Generates an `HPKE_X25519_HKDF_SHA256_AES_128_GCM` domain encryption keypair with the platform CSPRNG. */
export async function generateEncryptionKeyPair(): Promise<EncryptionKeyPair> {
  const { kem } = x25519Suite;
  const keypair = await kem.generateKeyPair();
  return {
    publicKey: bytesToHex(new Uint8Array(await kem.serializePublicKey(keypair.publicKey))),
    secretKey: bytesToHex(new Uint8Array(await kem.serializePrivateKey(keypair.privateKey))),
  };
}

/** Encrypts `plaintext` to the encryption config and returns `keyId[4] || enc || aead_output`. */
async function encrypt(config: EncryptionConfig, plaintext: Uint8Array, aad: Uint8Array): Promise<Hex> {
  const scheme = SCHEMES.get(config.scheme);
  if (!scheme) throw new EncryptionError(`unsupported encryption scheme ${config.scheme}`);
  const { suite, keyName } = scheme;
  const publicKeyBytes = hexToBytes(config.publicKey);
  if (publicKeyBytes.length !== suite.kem.publicKeySize) {
    throw new EncryptionError(`encryption public key must be a ${suite.kem.publicKeySize}-byte ${keyName} public key`);
  }

  // X25519 rejects a low-order point, whose shared secret is all zero, and ML-KEM a key with a
  // coefficient outside its modulus.
  const seal = async () =>
    suite.seal({ recipientPublicKey: await suite.kem.deserializePublicKey(publicKeyBytes) }, plaintext, aad);
  const { enc, ct } = await seal().catch(() => {
    throw new EncryptionError(`encryption public key is not a valid ${keyName} public key`);
  });

  const ciphertext = new Uint8Array(KEY_ID_SIZE + enc.byteLength + ct.byteLength);
  new DataView(ciphertext.buffer).setUint32(0, config.keyId);
  ciphertext.set(new Uint8Array(enc), KEY_ID_SIZE);
  ciphertext.set(new Uint8Array(ct), KEY_ID_SIZE + enc.byteLength);
  return bytesToHex(ciphertext);
}

/** The key ID and scheme of an encryption config: what opening a payload sealed to it takes besides the secret key. */
export type EncryptionConfigId = Pick<EncryptionConfig, "keyId" | "scheme">;

/**
 * Authenticates and decrypts one payload sealed to `config`, returning the plaintext. The
 * caller must wipe the returned buffer once done with it. Throws on any failure; the public
 * wrapper collapses every cause into one opaque error.
 */
async function decrypt(
  encryptionSecretKey: Hex,
  config: EncryptionConfigId,
  ciphertext: Hex,
  aad: Uint8Array,
): Promise<Uint8Array> {
  const suite = SCHEMES.get(config.scheme)?.suite;
  if (!suite) throw new Error("unsupported scheme");
  const secretKeyBytes = hexToBytes(encryptionSecretKey);
  const ciphertextBytes = hexToBytes(ciphertext);
  const encEnd = KEY_ID_SIZE + suite.kem.encSize;

  if (secretKeyBytes.length !== suite.kem.privateKeySize || ciphertextBytes.length < encEnd + TAG_SIZE) {
    throw new Error("invalid input");
  }
  if (new DataView(ciphertextBytes.buffer, ciphertextBytes.byteOffset).getUint32(0) !== config.keyId) {
    throw new Error("another key ID");
  }

  const recipientKey = await suite.kem.deserializePrivateKey(secretKeyBytes);
  return new Uint8Array(
    await suite.open(
      { recipientKey, enc: ciphertextBytes.subarray(KEY_ID_SIZE, encEnd) },
      ciphertextBytes.subarray(encEnd),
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
 * @returns The `rlpTx` argument to pass to `sequenceToDomain`: `keyId[4] || enc || AEAD(rawTransaction)`.
 * @throws {EncryptionError} For a scheme this module does not implement and for a key that is not one of its scheme.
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
 * Authenticates and decrypts one ciphertext produced by {@link encryptTransaction} for `config`,
 * with the secret key of its scheme: 32 bytes for `HPKE_X25519_HKDF_SHA256_AES_128_GCM`, the
 * 64-byte seed for `HPKE_ML_KEM_768_HKDF_SHA256_AES_128_GCM`.
 *
 * Provided for tests and local tooling; in production this runs inside the domain
 * execution client, which is the only holder of the encryption secret key.
 *
 * @throws {EncryptionError} Always `decryption failed`, whatever went wrong.
 */
export async function decryptTransaction(
  encryptionSecretKey: Hex,
  config: EncryptionConfigId,
  domainChainId: bigint,
  ciphertext: Hex,
): Promise<Hex> {
  try {
    const aad = transactionAssociatedData(domainChainId, config.keyId);
    const plaintext = await decrypt(encryptionSecretKey, config, ciphertext, aad);
    const rawTransaction = bytesToHex(plaintext);
    plaintext.fill(0);
    return rawTransaction;
  } catch {
    // One opaque error keeps parsing, key and authentication failures indistinguishable, so a
    // caller cannot use this function as a decryption oracle.
    throw new EncryptionError("decryption failed");
  }
}
