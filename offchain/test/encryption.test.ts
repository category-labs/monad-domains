import assert from "node:assert/strict";
import { test } from "node:test";
import { bytesToHex, hexToBytes, parseTransaction, type Hex } from "viem";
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

const KEY_ID = 1;

/** The config a domain registers with `publicKey`, under `keyId`. */
function hpkeX25519(publicKey: Hex, keyId = KEY_ID): EncryptionConfig {
  return { keyId, scheme: EncryptionScheme.HPKE_X25519_HKDF_SHA256_AES_128_GCM, publicKey };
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
  const recovered = await decryptTransaction(secretKey, KEY_ID, DOMAIN_CHAIN_ID, ciphertext);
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
  await expectDecryptionFailure(decryptTransaction(secretKey, KEY_ID, DOMAIN_CHAIN_ID, bytesToHex(corrupted)));

  const truncated = ciphertext.subarray(0, ciphertext.length - 1);
  await expectDecryptionFailure(decryptTransaction(secretKey, KEY_ID, DOMAIN_CHAIN_ID, bytesToHex(truncated)));
});

test("only the domain encryption secret key opens the ciphertext", async () => {
  const domain = await generateEncryptionKeyPair();
  const stranger = await generateEncryptionKeyPair();
  const ciphertext = await encryptTransaction(
    hpkeX25519(domain.publicKey),
    DOMAIN_CHAIN_ID,
    await signDomainTransaction(),
  );

  await expectDecryptionFailure(decryptTransaction(stranger.secretKey, KEY_ID, DOMAIN_CHAIN_ID, ciphertext));
});

test("a transaction opens only in the domain it was sealed for", async () => {
  const { publicKey, secretKey } = await generateEncryptionKeyPair();
  const ciphertext = await encryptTransaction(hpkeX25519(publicKey), DOMAIN_CHAIN_ID, await signDomainTransaction());

  await expectDecryptionFailure(decryptTransaction(secretKey, KEY_ID, DOMAIN_CHAIN_ID + 1n, ciphertext));
});

test("a ciphertext opens only under the key ID it was sealed to", async () => {
  const { publicKey, secretKey } = await generateEncryptionKeyPair();
  const rawTransaction = await signDomainTransaction();
  const ciphertext = hexToBytes(await encryptTransaction(hpkeX25519(publicKey, 2), DOMAIN_CHAIN_ID, rawTransaction));
  assert.equal(new DataView(ciphertext.buffer).getUint32(0), 2);
  assert.equal(await decryptTransaction(secretKey, 2, DOMAIN_CHAIN_ID, bytesToHex(ciphertext)), rawTransaction);

  // The same key under another ID opens neither the ciphertext nor a relabelled copy of it.
  await expectDecryptionFailure(decryptTransaction(secretKey, KEY_ID, DOMAIN_CHAIN_ID, bytesToHex(ciphertext)));
  const relabelled = Uint8Array.from(ciphertext);
  new DataView(relabelled.buffer).setUint32(0, KEY_ID);
  await expectDecryptionFailure(decryptTransaction(secretKey, KEY_ID, DOMAIN_CHAIN_ID, bytesToHex(relabelled)));

  await expectDecryptionFailure(decryptTransaction(secretKey, 2, DOMAIN_CHAIN_ID, bytesToHex(ciphertext.subarray(4))));
});

test("an unsupported encryption scheme is rejected before encryption", async () => {
  const { publicKey } = await generateEncryptionKeyPair();
  await assert.rejects(
    encryptTransaction({ keyId: KEY_ID, scheme: 1, publicKey }, DOMAIN_CHAIN_ID, await signDomainTransaction()),
    (error) => error instanceof EncryptionError && error.message === "unsupported encryption scheme 1",
  );
});

test("a plaintext transaction is rejected as a ciphertext", async () => {
  const { secretKey } = await generateEncryptionKeyPair();
  await expectDecryptionFailure(decryptTransaction(secretKey, KEY_ID, DOMAIN_CHAIN_ID, await signDomainTransaction()));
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
  assert.equal(await decryptTransaction(clientSecretKey, KEY_ID, CLIENT_DOMAIN, CLIENT_PAYLOAD), "0x02c0");
  assert.equal(await decryptTransaction(clientSecretKey, 2, CLIENT_DOMAIN, CLIENT_PAYLOAD_KEY_2), "0x02c0");
});
