import { Aes128Gcm, CipherSuite, DhkemX25519HkdfSha256, HkdfSha256 } from "@hpke/core";
import { bytesToHex, encodeAbiParameters, hexToBytes, type Address, type Hex } from "viem";

/**
 * HPKE (RFC 9180, Base mode) encryption to a domain's encryption public key, with empty `info`:
 * of domain transactions, as `enc[32] || AEAD(0x01 || plaintext)`, and of sealed blobs, as
 * `enc[32] || AEAD(blob)`. Domain -> domain messages are sealed on chain by the encryption
 * precompile.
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

/**
 * Version byte sealed ahead of the message. OpenSSL rejects a zero-length HPKE plaintext, so
 * every implementation of this profile encrypts `0x01 || message`; the byte is checked and
 * stripped only after the AEAD tag has verified.
 */
const FRAME_VERSION = 0x01;

/**
 * Associated data of a sequenced transaction: `abi.encode("monad-transaction-encryption-v1",
 * uint64 domainChainId)`, so a ciphertext opens only as a transaction of the domain it was
 * sealed for.
 */
function transactionAssociatedData(domainChainId: bigint): Uint8Array {
  return hexToBytes(
    encodeAbiParameters([{ type: "string" }, { type: "uint64" }], ["monad-transaction-encryption-v1", domainChainId]),
  );
}

/**
 * Associated data of a sealed blob: `abi.encode("monad-sealed-blob-v1", uint64 destinationChainId,
 * address to, bytes appContext)`, as the encryption precompile's `unseal` rebuilds it, so a blob
 * opens only for contract `to` on the domain it was sealed for, with the same `appContext`.
 */
function blobAssociatedData(destinationChainId: bigint, to: Address, appContext: Hex): Uint8Array {
  return hexToBytes(
    encodeAbiParameters(
      [{ type: "string" }, { type: "uint64" }, { type: "address" }, { type: "bytes" }],
      ["monad-sealed-blob-v1", destinationChainId, to, appContext],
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

/**
 * Encrypts `plaintext`, behind the version byte when `frame` is set, to the encryption public key
 * and returns `enc[32] || aead_output`.
 */
async function encrypt(encryptionPubKey: Hex, plaintext: Uint8Array, aad: Uint8Array, frame = true): Promise<Hex> {
  const publicKeyBytes = hexToBytes(encryptionPubKey);
  if (publicKeyBytes.length !== PUBLIC_KEY_SIZE) {
    throw new EncryptionError("encryption public key must be a 32-byte X25519 public key");
  }
  const recipientPublicKey = await suite.kem.deserializePublicKey(publicKeyBytes);

  const input = new Uint8Array(plaintext.length + (frame ? 1 : 0));
  if (frame) input[0] = FRAME_VERSION;
  input.set(plaintext, frame ? 1 : 0);

  try {
    // A low-order point yields an all-zero shared secret, which X25519 rejects.
    const { enc, ct } = await suite.seal({ recipientPublicKey }, input, aad).catch(() => {
      throw new EncryptionError("encryption public key is not a valid X25519 public key");
    });

    const ciphertext = new Uint8Array(enc.byteLength + ct.byteLength);
    ciphertext.set(new Uint8Array(enc), 0);
    ciphertext.set(new Uint8Array(ct), enc.byteLength);
    return bytesToHex(ciphertext);
  } finally {
    input.fill(0);
  }
}

/**
 * Authenticates and decrypts one encrypted payload, returning the plaintext, stripped of its
 * version byte when `frame` is set.
 * The caller must wipe the returned buffer once done with it. Throws on any failure; the
 * public wrapper collapses every cause into one opaque error.
 */
async function decrypt(encryptionSecretKey: Hex, ciphertext: Hex, aad: Uint8Array, frame = true): Promise<Uint8Array> {
  const secretKeyBytes = hexToBytes(encryptionSecretKey);
  const ciphertextBytes = hexToBytes(ciphertext);

  if (secretKeyBytes.length !== SECRET_KEY_SIZE || ciphertextBytes.length < PUBLIC_KEY_SIZE + 1 + TAG_SIZE) {
    throw new Error("invalid input");
  }

  const recipientKey = await suite.kem.deserializePrivateKey(secretKeyBytes);
  const opened = new Uint8Array(
    await suite.open(
      { recipientKey, enc: ciphertextBytes.subarray(0, PUBLIC_KEY_SIZE) },
      ciphertextBytes.subarray(PUBLIC_KEY_SIZE),
      aad,
    ),
  );

  if (!frame) return opened;
  if (opened.length === 0 || opened[0] !== FRAME_VERSION) {
    opened.fill(0);
    throw new Error("invalid frame");
  }

  // `slice` copies the plaintext out before the framed buffer is wiped.
  const plaintext = opened.slice(1);
  opened.fill(0);
  return plaintext;
}

/**
 * Encrypts one signed domain transaction to the domain encryption public key.
 *
 * @param encryptionPubKey The domain's 32-byte X25519 public key.
 * @param domainChainId    The domain the transaction will be sequenced to.
 * @param rawTransaction   A signed transaction, as `signTransaction` returns it.
 * @returns The `rlpTx` argument to pass to `sequenceToDomain`: `enc[32] || AEAD(0x01 || rawTransaction)`.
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

/**
 * Seals `blob` for contract `to` on the domain `destinationChainId`, as the encryption
 * precompile's `seal` does: only `to`, calling the precompile's `unseal` on that domain with the
 * same `appContext`, can open it. A user seals data this way before sending it in a message.
 *
 * @param encryptionPubKey The 32-byte X25519 encryption public key of `destinationChainId`.
 * @returns `enc[32] || AEAD(blob)`, with no version byte.
 */
export async function sealBlob(
  encryptionPubKey: Hex,
  blob: Hex,
  destinationChainId: bigint,
  to: Address,
  appContext: Hex,
): Promise<Hex> {
  const plaintext = hexToBytes(blob);
  // Without a version byte in front, an empty blob would be an empty plaintext (see FRAME_VERSION).
  if (plaintext.length === 0) throw new EncryptionError("a sealed blob cannot be empty");
  return encrypt(encryptionPubKey, plaintext, blobAssociatedData(destinationChainId, to, appContext), false);
}

/**
 * Opens a blob produced by {@link sealBlob}. Provided for tests and local tooling; on a domain,
 * contract `to` opens it through the encryption precompile's `unseal`.
 *
 * @throws {EncryptionError} Always `decryption failed`, whatever went wrong.
 */
export async function openBlob(
  encryptionSecretKey: Hex,
  sealedBlob: Hex,
  destinationChainId: bigint,
  to: Address,
  appContext: Hex,
): Promise<Hex> {
  try {
    const aad = blobAssociatedData(destinationChainId, to, appContext);
    const plaintext = await decrypt(encryptionSecretKey, sealedBlob, aad, false);
    const blob = bytesToHex(plaintext);
    plaintext.fill(0);
    return blob;
  } catch {
    throw new EncryptionError("decryption failed");
  }
}
