import assert from "node:assert/strict";
import { test } from "node:test";
import type { Hex } from "viem";
import { EncryptionScheme } from "../src/encryption.js";
import { setupDomain, type SetupConfig } from "../src/setup.js";

const CONFIG: SetupConfig = {
  l1RpcUrl: "http://127.0.0.1:1",
  adminKey: `0x${"11".repeat(32)}`,
  salt: `0x${"22".repeat(32)}`,
  validators: ["0x1000000000000000000000000000000000000001"],
  quorum: 1n,
};

test("setup refuses an encryption public key that is not one of its scheme", async () => {
  const x25519Key = `0x${"33".repeat(32)}` as Hex;
  const mlKem768Key = `0x${"33".repeat(1184)}` as Hex;
  for (const [encryptionScheme, encryptionPubKey, error] of [
    [undefined, mlKem768Key, /must be a 32-byte public key/],
    [EncryptionScheme.HPKE_ML_KEM_768_HKDF_SHA256_AES_128_GCM, x25519Key, /must be a 1184-byte public key/],
    [
      EncryptionScheme.HPKE_ML_KEM_768_HKDF_SHA256_AES_128_GCM,
      `0x${"00".repeat(1184)}`,
      /must be a 1184-byte public key/,
    ],
    [2, x25519Key, /unsupported encryptionScheme 2/],
  ] as const) {
    await assert.rejects(setupDomain({ ...CONFIG, encryptionScheme, encryptionPubKey }), error);
  }
});
