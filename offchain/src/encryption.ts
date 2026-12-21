import { Aes128Gcm, CipherSuite, DhkemX25519HkdfSha256, HkdfSha256 } from "@hpke/core";
import { bytesToHex, encodeAbiParameters, hexToBytes, type Hex } from "viem";

/**
 * HPKE (RFC 9180, Base mode) encryption of domain transactions to a domain's encryption public key, with
 * empty `info`. Ciphertext format: `keyId[4] || enc[32] || AEAD(plaintext)`. Domain -> domain
 * messages are sealed on chain by the encryption precompile, in the same format.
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

/** ID of the key a ciphertext is sealed to, which also names its encryption scheme. A domain's registered key is key 1. */
export const ENCRYPTION_KEY_ID = 1;

/**
 * Associated data of a sequenced transaction: `abi.encode("monad-transaction-encryption-v1",
 * uint64 domainChainId, uint32 keyId)`, so a ciphertext opens only as a transaction of the domain
 * it was sealed for, under the key ID it carries.
 */
function transactionAssociatedData(domainChainId: bigint): Uint8Array {
  return hexToBytes(
    encodeAbiParameters(
      [{ type: "string" }, { type: "uint64" }, { type: "uint32" }],
      ["monad-transaction-encryption-v1", domainChainId, ENCRYPTION_KEY_ID],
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

/** Encrypts `plaintext` to the encryption public key and returns `keyId[4] || enc[32] || aead_output`. */
async function encrypt(encryptionPubKey: Hex, plaintext: Uint8Array, aad: Uint8Array): Promise<Hex> {
  const publicKeyBytes = hexToBytes(encryptionPubKey);
  if (publicKeyBytes.length !== PUBLIC_KEY_SIZE) {
    throw new EncryptionError("encryption public key must be a 32-byte X25519 public key");
  }
  const recipientPublicKey = await suite.kem.deserializePublicKey(publicKeyBytes);

  // A low-order point yields an all-zero shared secret, which X25519 rejects.
  const { enc, ct } = await suite.seal({ recipientPublicKey }, plaintext, aad).catch(() => {
    throw new EncryptionError("encryption public key is not a valid X25519 public key");
  });

  const ciphertext = new Uint8Array(KEY_ID_SIZE + enc.byteLength + ct.byteLength);
  new DataView(ciphertext.buffer).setUint32(0, ENCRYPTION_KEY_ID);
  ciphertext.set(new Uint8Array(enc), KEY_ID_SIZE);
  ciphertext.set(new Uint8Array(ct), KEY_ID_SIZE + enc.byteLength);
  return bytesToHex(ciphertext);
}

/**
 * Authenticates and decrypts one encrypted payload, returning the plaintext. The caller must
 * wipe the returned buffer once done with it. Throws on any failure; the public wrapper
 * collapses every cause into one opaque error.
 */
async function decrypt(encryptionSecretKey: Hex, ciphertext: Hex, aad: Uint8Array): Promise<Uint8Array> {
  const secretKeyBytes = hexToBytes(encryptionSecretKey);
  const ciphertextBytes = hexToBytes(ciphertext);

  if (secretKeyBytes.length !== SECRET_KEY_SIZE || ciphertextBytes.length < KEY_ID_SIZE + PUBLIC_KEY_SIZE + TAG_SIZE) {
    throw new Error("invalid input");
  }
  if (new DataView(ciphertextBytes.buffer, ciphertextBytes.byteOffset).getUint32(0) !== ENCRYPTION_KEY_ID) {
    throw new Error("unknown key ID");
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
 * Encrypts one signed domain transaction to the domain encryption public key.
 *
 * @param encryptionPubKey The domain's 32-byte X25519 public key.
 * @param domainChainId    The domain the transaction will be sequenced to.
 * @param rawTransaction   A signed transaction, as `signTransaction` returns it.
 * @returns The `rlpTx` argument to pass to `sequenceToDomain`: `keyId[4] || enc[32] || AEAD(rawTransaction)`.
 */
export async function encryptTransaction(
  encryptionPubKey: Hex,
  domainChainId: bigint,
  rawTransaction: Hex,
): Promise<Hex> {
  return encrypt(encryptionPubKey, hexToBytes(rawTransaction), transactionAssociatedData(domainChainId));
}

/**
 * Authenticates and decrypts one ciphertext produced by {@link encryptTransaction}.
 *
 * Provided for tests and local tooling; in production this runs inside the domain
 * execution client, which is the only holder of the encryption secret key.
 *
 * @throws {EncryptionError} Always `decryption failed`, whatever went wrong.
 */
export async function decryptTransaction(
  encryptionSecretKey: Hex,
  domainChainId: bigint,
  ciphertext: Hex,
): Promise<Hex> {
  try {
    const plaintext = await decrypt(encryptionSecretKey, ciphertext, transactionAssociatedData(domainChainId));
    const rawTransaction = bytesToHex(plaintext);
    plaintext.fill(0);
    return rawTransaction;
  } catch {
    // One opaque error keeps parsing, key and authentication failures indistinguishable, so a
    // caller cannot use this function as a decryption oracle.
    throw new EncryptionError("decryption failed");
  }
}
