import assert from "node:assert/strict";
import { test } from "node:test";
import { Aes128Gcm, CipherSuite, HkdfSha256 } from "@hpke/core";
import { MlKem768 } from "@hpke/ml-kem";
import {
  bytesToHex,
  encodeAbiParameters,
  hexToBytes,
  keccak256,
  parseAbiParameters,
  parseTransaction,
  type Hex,
} from "viem";
import { privateKeyToAccount } from "viem/accounts";
import {
  EncryptionError,
  EncryptionScheme,
  decryptTransaction,
  encryptTransaction,
  generateEncryptionKeyPair,
  type EncryptionConfig,
} from "../src/encryption.js";
import {
  encryptionPubKeyFromPem,
  encryptionSecretKeyFromPem,
  encryptionSecretKeyToPem,
} from "../src/encryption-key.js";

/**
 * Behavioural tests for domain-transaction encryption. The ciphertext built here is the
 * `rlpTx` argument of `sequenceToDomain`; the domain execution client is the component
 * that decrypts it in production.
 */

const SENDER_KEY = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80" as Hex;
const DOMAIN_CHAIN_ID = 85679n;
const TO = "0x2B5AD5c4795c026514f8317c7a215E218DcCD6cF" as const;

// Fixtures of the execution client's HPKE tests: its key file (secret key 0x11 * 32), and the
// transaction `0x02c0` sealed to it for CLIENT_DOMAIN by an independent HPKE implementation,
// once as key 1 and once as key 2.
const CLIENT_KEY_PEM = `-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VuBCIEIBERERERERERERERERERERERERERERERERERERERERER
-----END PRIVATE KEY-----
`;
const CLIENT_DOMAIN = 0x510000004eafn;
const CLIENT_PAYLOAD =
  "0x00000001a04588b74683334f6e7670db45cca1288fc2c1499d78715d9456f5d99261a823a0048a1362fed51f6a6b0ccfe918d11aaa11" as Hex;
const CLIENT_PAYLOAD_KEY_2 =
  "0x00000002a04588b74683334f6e7670db45cca1288fc2c1499d78715d9456f5d99261a823a0044d9e0b33553c71d1e903c60a2f519eab" as Hex;

// The ML-KEM-768 / HKDF-SHA256 / AES-128-GCM base-mode vector of draft-ietf-hpke-pq, which the
// execution client's HPKE library is tested against: the recipient's seed, the encapsulation
// randomness, the hash of the 1088-byte `enc` and the first encryption.
const ML_KEM_768_VECTOR = {
  secretKey:
    "0x80008d036609972cf761d7e2d3b831e48d3e941cda94fbf9bae09bca87373f9bb7411f58fd3324ba1d0daa5a7b42768c5b53e1df29c28d4f5428a8233a905089",
  encapsulationRandomness: "0x9b933cd9c9421cd58db0c5f6cea53eedbd7fae056ff95d688d8ed9a58177e76b",
  encHash: "0x8a6e69acc2fb91bdb2692c0b166b67a521a44a3ccf00ec490c3a328a23300f69",
  info: "0x34663634363532303666366532303631323034373732363536333639363136653230353537323665",
  aad: "0x436f756e742d30",
  plaintext:
    "0x34323635363137353734373932303639373332303734373237353734363832633230373437323735373436383230363236353631373537343739",
  ciphertext:
    "0x4b7dd443eecc37d978fb2e41808d8b3025e0afdefb57b96be0b2ee1c1e437a6a676e379812eac544f55e463d07b20cbe88225ba97736c48ba39bdd96bcd783b43a67eedb77bcd612820b",
} as const;

const KEY_ID = 1;
const X25519 = { keyId: KEY_ID, scheme: EncryptionScheme.HPKE_X25519_HKDF_SHA256_AES_128_GCM };

/** The config a domain registers with `publicKey`, under `keyId`. */
function hpkeX25519(publicKey: Hex, keyId = KEY_ID): EncryptionConfig {
  return { keyId, scheme: EncryptionScheme.HPKE_X25519_HKDF_SHA256_AES_128_GCM, publicKey };
}

function hpkeMlKem768(publicKey: Hex): EncryptionConfig {
  return { keyId: KEY_ID, scheme: EncryptionScheme.HPKE_ML_KEM_768_HKDF_SHA256_AES_128_GCM, publicKey };
}

/** An ML-KEM-768 keypair: the raw public key and the 64-byte seed that is its secret key. */
async function generateMlKem768KeyPair(): Promise<{ publicKey: Hex; secretKey: Hex }> {
  const kem = new MlKem768();
  const keypair = await kem.generateKeyPair();
  return {
    publicKey: bytesToHex(new Uint8Array(await kem.serializePublicKey(keypair.publicKey))),
    secretKey: bytesToHex(new Uint8Array(await kem.serializePrivateKey(keypair.privateKey))),
  };
}

/** A realistic domain transaction: signed, EIP-1559, gasless (fees prepaid on the L1). */
async function signDomainTransaction(nonce = 42): Promise<Hex> {
  return privateKeyToAccount(SENDER_KEY).signTransaction({
    type: "eip1559",
    chainId: Number(DOMAIN_CHAIN_ID),
    nonce,
    to: TO,
    data: "0xa9059cbb",
    value: 0n,
    gas: 1_000_000n,
    maxFeePerGas: 2n * 10n ** 9n,
    maxPriorityFeePerGas: 0n,
  });
}

async function expectDecryptionFailure(operation: Promise<unknown>) {
  await assert.rejects(operation, (error) => {
    assert.ok(error instanceof EncryptionError);
    assert.equal(error.message, "decryption failed");
    return true;
  });
}

test("round trip preserves the signed transaction", async () => {
  const { publicKey, secretKey } = await generateEncryptionKeyPair();
  const rawTransaction = await signDomainTransaction();

  const ciphertext = await encryptTransaction(hpkeX25519(publicKey), DOMAIN_CHAIN_ID, rawTransaction);
  const recovered = await decryptTransaction(secretKey, X25519, DOMAIN_CHAIN_ID, ciphertext);
  assert.equal(recovered, rawTransaction);

  // The recovered bytes still parse as the same signed domain transaction.
  const parsed = parseTransaction(recovered);
  assert.equal(parsed.chainId, Number(DOMAIN_CHAIN_ID));
  assert.equal(parsed.nonce, 42);
  // RLP carries no checksum casing, so the parsed address comes back lowercase.
  assert.equal(parsed.to, TO.toLowerCase());
});

test("keys match the fixed profile", async () => {
  const { publicKey, secretKey } = await generateEncryptionKeyPair();
  assert.equal(hexToBytes(publicKey).length, 32);
  assert.equal(hexToBytes(secretKey).length, 32);
});

test("encryption key encodings match the execution client's key file", () => {
  const secretKey = `0x${"11".repeat(32)}` as const;
  assert.equal(encryptionSecretKeyFromPem(CLIENT_KEY_PEM), secretKey);
  assert.equal(encryptionSecretKeyToPem(secretKey), CLIENT_KEY_PEM);
  assert.equal(
    encryptionPubKeyFromPem(CLIENT_KEY_PEM),
    "0x7b4e909bbe7ffe44c465a220037d608ee35897d31ef972f07f74892cb0f73f13",
  );
});

test("encryption is randomized", async () => {
  const { publicKey } = await generateEncryptionKeyPair();
  const rawTransaction = await signDomainTransaction();

  // A fresh ephemeral key per call: the same transaction never yields the same ciphertext, so
  // nothing on the L1 can be deduplicated or correlated by ciphertext identity.
  assert.notEqual(
    await encryptTransaction(hpkeX25519(publicKey), DOMAIN_CHAIN_ID, rawTransaction),
    await encryptTransaction(hpkeX25519(publicKey), DOMAIN_CHAIN_ID, rawTransaction),
  );
});

test("a tampered ciphertext fails to authenticate", async () => {
  const { publicKey, secretKey } = await generateEncryptionKeyPair();
  const ciphertext = hexToBytes(
    await encryptTransaction(hpkeX25519(publicKey), DOMAIN_CHAIN_ID, await signDomainTransaction()),
  );

  const corrupted = Uint8Array.from(ciphertext);
  const lastByte = corrupted.length - 1;
  corrupted[lastByte] = (corrupted[lastByte] ?? 0) ^ 0x80;
  await expectDecryptionFailure(decryptTransaction(secretKey, X25519, DOMAIN_CHAIN_ID, bytesToHex(corrupted)));

  const truncated = ciphertext.subarray(0, ciphertext.length - 1);
  await expectDecryptionFailure(decryptTransaction(secretKey, X25519, DOMAIN_CHAIN_ID, bytesToHex(truncated)));
});

test("only the domain encryption secret key opens the ciphertext", async () => {
  const domain = await generateEncryptionKeyPair();
  const stranger = await generateEncryptionKeyPair();
  const ciphertext = await encryptTransaction(
    hpkeX25519(domain.publicKey),
    DOMAIN_CHAIN_ID,
    await signDomainTransaction(),
  );

  await expectDecryptionFailure(decryptTransaction(stranger.secretKey, X25519, DOMAIN_CHAIN_ID, ciphertext));
});

test("a transaction opens only in the domain it was sealed for", async () => {
  const { publicKey, secretKey } = await generateEncryptionKeyPair();
  const ciphertext = await encryptTransaction(hpkeX25519(publicKey), DOMAIN_CHAIN_ID, await signDomainTransaction());

  await expectDecryptionFailure(decryptTransaction(secretKey, X25519, DOMAIN_CHAIN_ID + 1n, ciphertext));
});

test("a ciphertext opens only under the key ID it was sealed to", async () => {
  const { publicKey, secretKey } = await generateEncryptionKeyPair();
  const rawTransaction = await signDomainTransaction();
  const ciphertext = hexToBytes(await encryptTransaction(hpkeX25519(publicKey, 2), DOMAIN_CHAIN_ID, rawTransaction));
  assert.equal(new DataView(ciphertext.buffer).getUint32(0), 2);
  assert.equal(
    await decryptTransaction(secretKey, { ...X25519, keyId: 2 }, DOMAIN_CHAIN_ID, bytesToHex(ciphertext)),
    rawTransaction,
  );

  // The same key under another ID opens neither the ciphertext nor a relabelled copy of it.
  await expectDecryptionFailure(decryptTransaction(secretKey, X25519, DOMAIN_CHAIN_ID, bytesToHex(ciphertext)));
  const relabelled = Uint8Array.from(ciphertext);
  new DataView(relabelled.buffer).setUint32(0, KEY_ID);
  await expectDecryptionFailure(decryptTransaction(secretKey, X25519, DOMAIN_CHAIN_ID, bytesToHex(relabelled)));

  await expectDecryptionFailure(
    decryptTransaction(secretKey, { ...X25519, keyId: 2 }, DOMAIN_CHAIN_ID, bytesToHex(ciphertext.subarray(4))),
  );
});

test("an unsupported encryption scheme is rejected before encryption", async () => {
  const { publicKey } = await generateEncryptionKeyPair();
  await assert.rejects(
    encryptTransaction({ keyId: KEY_ID, scheme: 2, publicKey }, DOMAIN_CHAIN_ID, await signDomainTransaction()),
    (error) => error instanceof EncryptionError && error.message === "unsupported encryption scheme 2",
  );
});

test("a plaintext transaction is rejected as a ciphertext", async () => {
  const { secretKey } = await generateEncryptionKeyPair();
  await expectDecryptionFailure(decryptTransaction(secretKey, X25519, DOMAIN_CHAIN_ID, await signDomainTransaction()));
});

test("an invalid encryption public key is rejected before encryption", async () => {
  const rawTransaction = await signDomainTransaction();
  // Wrong length, then a low-order point.
  for (const encryptionPubKey of ["0xdeadbeef", `0x${"00".repeat(32)}`] as const) {
    await assert.rejects(
      encryptTransaction(hpkeX25519(encryptionPubKey), DOMAIN_CHAIN_ID, rawTransaction),
      (error) => error instanceof EncryptionError,
    );
  }
  // An X25519 key, then coefficients above the ML-KEM modulus.
  for (const [encryptionPubKey, message] of [
    [`0x${"11".repeat(32)}`, "encryption public key must be a 1184-byte ML-KEM-768 public key"],
    [`0x${"ff".repeat(1184)}`, "encryption public key is not a valid ML-KEM-768 public key"],
  ] as const) {
    await assert.rejects(
      encryptTransaction(hpkeMlKem768(encryptionPubKey), DOMAIN_CHAIN_ID, rawTransaction),
      (error) => error instanceof EncryptionError && error.message === message,
    );
  }
});

test("the wire format matches the domain encryption profile", async () => {
  const { publicKey } = await generateEncryptionKeyPair();
  const rawTransaction = await signDomainTransaction();
  const ciphertext = hexToBytes(await encryptTransaction(hpkeX25519(publicKey), DOMAIN_CHAIN_ID, rawTransaction));

  // keyId[4] || enc[32] || AEAD(rawTransaction): the big-endian key ID, a 32-byte encapsulated
  // key, then the AEAD output (16-byte tag) over the transaction.
  assert.equal(ciphertext.length, 4 + 32 + hexToBytes(rawTransaction).length + 16);
  assert.equal(new DataView(ciphertext.buffer).getUint32(0), KEY_ID);

  // The same decrypt opens what the execution client opens, which pins the whole profile.
  const clientSecretKey = encryptionSecretKeyFromPem(CLIENT_KEY_PEM);
  assert.equal(await decryptTransaction(clientSecretKey, X25519, CLIENT_DOMAIN, CLIENT_PAYLOAD), "0x02c0");
  assert.equal(
    await decryptTransaction(clientSecretKey, { ...X25519, keyId: 2 }, CLIENT_DOMAIN, CLIENT_PAYLOAD_KEY_2),
    "0x02c0",
  );
});

test("an HPKE_ML_KEM_768_HKDF_SHA256_AES_128_GCM round trip preserves the signed transaction", async () => {
  const { publicKey, secretKey } = await generateMlKem768KeyPair();
  assert.equal(hexToBytes(publicKey).length, 1184);
  assert.equal(hexToBytes(secretKey).length, 64);
  const config = hpkeMlKem768(publicKey);
  const rawTransaction = await signDomainTransaction();

  // keyId[4] || enc[1088] || AEAD(rawTransaction): the encapsulated key is an ML-KEM-768 ciphertext.
  const ciphertext = await encryptTransaction(config, DOMAIN_CHAIN_ID, rawTransaction);
  assert.equal(hexToBytes(ciphertext).length, 4 + 1088 + hexToBytes(rawTransaction).length + 16);
  assert.equal(await decryptTransaction(secretKey, config, DOMAIN_CHAIN_ID, ciphertext), rawTransaction);

  const stranger = await generateMlKem768KeyPair();
  await expectDecryptionFailure(decryptTransaction(stranger.secretKey, config, DOMAIN_CHAIN_ID, ciphertext));
  await expectDecryptionFailure(decryptTransaction(secretKey, config, DOMAIN_CHAIN_ID + 1n, ciphertext));
});

test("decryption fails when the scheme does not match the key and the ciphertext", async () => {
  const x25519 = await generateEncryptionKeyPair();
  const mlKem768 = await generateMlKem768KeyPair();
  const rawTransaction = await signDomainTransaction();
  const underX25519 = await encryptTransaction(hpkeX25519(x25519.publicKey), DOMAIN_CHAIN_ID, rawTransaction);
  const underMlKem768 = await encryptTransaction(hpkeMlKem768(mlKem768.publicKey), DOMAIN_CHAIN_ID, rawTransaction);

  const mlKem768Id = { keyId: KEY_ID, scheme: EncryptionScheme.HPKE_ML_KEM_768_HKDF_SHA256_AES_128_GCM };
  await expectDecryptionFailure(decryptTransaction(x25519.secretKey, mlKem768Id, DOMAIN_CHAIN_ID, underX25519));
  await expectDecryptionFailure(decryptTransaction(mlKem768.secretKey, X25519, DOMAIN_CHAIN_ID, underMlKem768));
  await expectDecryptionFailure(decryptTransaction(x25519.secretKey, X25519, DOMAIN_CHAIN_ID, underMlKem768));
  await expectDecryptionFailure(
    decryptTransaction(x25519.secretKey, { keyId: KEY_ID, scheme: 2 }, DOMAIN_CHAIN_ID, underX25519),
  );
});

test("HPKE_ML_KEM_768_HKDF_SHA256_AES_128_GCM is the suite of the HPKE known-answer vector", async () => {
  const vector = ML_KEM_768_VECTOR;
  const suite = new CipherSuite({ kem: new MlKem768(), kdf: new HkdfSha256(), aead: new Aes128Gcm() });
  const recipientKey = await suite.kem.deserializePrivateKey(hexToBytes(vector.secretKey));
  const { publicKey: recipientPublicKey } = await suite.kem.deriveKeyPair(hexToBytes(vector.secretKey));
  const info = hexToBytes(vector.info);
  const aad = hexToBytes(vector.aad);

  // The public key the seed expands to, sealed to with the vector's randomness, gives its `enc`.
  const sender = await suite.createSenderContext({
    recipientPublicKey,
    info,
    ekm: hexToBytes(vector.encapsulationRandomness),
  });
  assert.equal(keccak256(new Uint8Array(sender.enc)), vector.encHash);
  assert.equal(bytesToHex(new Uint8Array(await sender.seal(hexToBytes(vector.plaintext), aad))), vector.ciphertext);

  const recipient = await suite.createRecipientContext({ recipientKey, enc: sender.enc, info });
  assert.equal(bytesToHex(new Uint8Array(await recipient.open(hexToBytes(vector.ciphertext), aad))), vector.plaintext);

  // That suite opens what `encryptTransaction` seals to the config, at the scheme's offsets.
  const publicKey = bytesToHex(new Uint8Array(await suite.kem.serializePublicKey(recipientPublicKey)));
  const rawTransaction = await signDomainTransaction();
  const sealed = hexToBytes(await encryptTransaction(hpkeMlKem768(publicKey), DOMAIN_CHAIN_ID, rawTransaction));
  const transactionAad = encodeAbiParameters(parseAbiParameters("string, uint64, uint32"), [
    "monad-transaction-encryption-v1",
    DOMAIN_CHAIN_ID,
    KEY_ID,
  ]);
  const opened = await suite.open(
    { recipientKey, enc: sealed.subarray(4, 4 + 1088) },
    sealed.subarray(4 + 1088),
    hexToBytes(transactionAad),
  );
  assert.equal(bytesToHex(new Uint8Array(opened)), rawTransaction);
});
