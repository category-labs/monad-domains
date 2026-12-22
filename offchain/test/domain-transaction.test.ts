import assert from "node:assert/strict";
import { test } from "node:test";
import { MlKem768 } from "@hpke/ml-kem";
import {
  bytesToHex,
  createPublicClient,
  createWalletClient,
  custom,
  decodeFunctionData,
  encodeFunctionData,
  encodeFunctionResult,
  keccak256,
  numberToHex,
  parseAbi,
  parseTransaction,
  recoverTransactionAddress,
  recoverTypedDataAddress,
  serializeTransaction,
  size,
  type Address,
  type Hex,
  type PublicClient,
  type TransactionSerializedEIP1559,
  type WalletClient,
} from "viem";
import { privateKeyToAccount } from "viem/accounts";
import {
  DOMAIN_ACCESS_TOKEN_MAX_VALIDITY_SECONDS,
  domainAccessTokenSource,
  signDomainAccessToken,
} from "../src/chain.js";
import { decryptTransaction, EncryptionScheme, generateEncryptionKeyPair } from "../src/encryption.js";
import {
  estimateDomainGas,
  HUB_INPUT_GAS_HEADROOM,
  prepareDomainTransaction,
  sendDomainTransaction,
  sequenceToDomain,
  writeDomainContract,
} from "../src/sequence.js";

const HUB: Address = "0x00000000000000000000000000000000000000aa";
const TOKEN: Address = "0x00000000000000000000000000000000000000bb";
const RECIPIENT: Address = "0x00000000000000000000000000000000000000cc";
const L1_PAYER: Address = "0x00000000000000000000000000000000000000dd";
const DOMAIN = (1n << 51n) | 1n;
const L1_CHAIN_ID = 31337;
const GAS_PRICE = 50_000_000_000n;
const DOMAIN_NONCE = 7;
const DOMAIN_GAS_ESTIMATE = 60_000n;
const L1_GAS_ESTIMATE = 200_000n;
const L1_TX_HASH: Hex = `0x${"ab".repeat(32)}`;

const account = privateKeyToAccount("0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80");

const HUB_ABI = parseAbi([
  "function DOMAIN_GAS_PRICE() view returns (uint256)",
  "function minSequencingFee(uint256 payloadLength) pure returns (uint256)",
  "function activeEncryptionConfig(uint64 domainChainId) view returns (uint32 keyId, (uint8 scheme, bytes publicKey) config)",
  "function sequenceToDomain(uint64 domainChainId, bytes rlpTx) payable",
]);
const TOKEN_ABI = parseAbi(["function transfer(address to, uint256 amount) returns (bool)"]);

const minSequencingFee = (payloadLength: bigint) => (21_000n + 10n * payloadLength) * GAS_PRICE;

type Call = { method: string; params: unknown[] };

/** A client whose RPC answers only the listed methods and records every call. */
function client(handlers: Record<string, (params: unknown[]) => unknown>) {
  const calls: Call[] = [];
  const transport = custom({
    async request({ method, params }: { method: string; params?: unknown[] }) {
      calls.push({ method, params: params ?? [] });
      const handler = handlers[method];
      assert.ok(handler, `unexpected RPC call: ${method}`);
      return handler(params ?? []);
    },
  });
  return { calls, transport, client: createPublicClient({ transport }) as PublicClient };
}

/** Key ID of the domain's active encryption config on the hub. */
const ACTIVE_KEY_ID = 3;
const ACTIVE_CONFIG = { keyId: ACTIVE_KEY_ID, scheme: EncryptionScheme.HPKE_X25519_HKDF_SHA256_AES_128_GCM };

/** An L1 whose hub has `encryptionPubKey` as the domain's active config, or no config for it. */
function l1Rpc(encryptionPubKey: Hex = "0x", scheme: number = EncryptionScheme.HPKE_X25519_HKDF_SHA256_AES_128_GCM) {
  return client({
    eth_call: ([call]) => {
      const { to, data } = call as { to: Address; data: Hex };
      assert.equal(to.toLowerCase(), HUB);
      const { functionName, args } = decodeFunctionData({ abi: HUB_ABI, data });
      switch (functionName) {
        case "DOMAIN_GAS_PRICE":
          return encodeFunctionResult({ abi: HUB_ABI, functionName, result: GAS_PRICE });
        case "minSequencingFee":
          return encodeFunctionResult({ abi: HUB_ABI, functionName, result: minSequencingFee(args[0]) });
        case "activeEncryptionConfig":
          return encodeFunctionResult({
            abi: HUB_ABI,
            functionName,
            result: [encryptionPubKey === "0x" ? 0 : ACTIVE_KEY_ID, { scheme, publicKey: encryptionPubKey }],
          });
        default:
          throw new Error(`unexpected hub call: ${functionName}`);
      }
    },
    eth_chainId: () => numberToHex(L1_CHAIN_ID),
    eth_estimateGas: () => numberToHex(L1_GAS_ESTIMATE),
    eth_sendTransaction: () => L1_TX_HASH,
  });
}

function domainRpc() {
  return client({
    eth_getTransactionCount: () => numberToHex(DOMAIN_NONCE),
    eth_estimateGas: () => numberToHex(DOMAIN_GAS_ESTIMATE),
  });
}

const methods = (calls: Call[]) => calls.map((call) => call.method);

const DOMAIN_TRANSFER = {
  type: "eip1559",
  chainId: Number(DOMAIN),
  nonce: 0,
  to: TOKEN,
  gas: 500_000n,
  maxFeePerGas: GAS_PRICE,
  maxPriorityFeePerGas: 0n,
} as const;

/** The `sequenceToDomain` call the L1 wallet was asked to send. */
function sequencedCall(calls: Call[]) {
  const [sent, ...others] = calls.filter((call) => call.method === "eth_sendTransaction");
  assert.ok(sent && others.length === 0);
  const [request] = sent.params as [{ from: Address; to: Address; data: Hex; value: Hex; gas: Hex }];
  const { functionName, args } = decodeFunctionData({ abi: HUB_ABI, data: request.data });
  assert.equal(functionName, "sequenceToDomain");
  const [domainChainId, rlpTx] = args as [bigint, Hex];
  return { request, domainChainId, rlpTx };
}

test("an access token is the account's EIP-712 signature over the domain chain id and its validity", async () => {
  const issuedAt = 1_700_000_000n;
  const expiresAt = issuedAt + 86_400n;
  const token = await signDomainAccessToken({ account, domainChainId: DOMAIN, issuedAt, expiresAt });
  // The signature `cast wallet sign --data` makes of the same typed data.
  assert.equal(
    token,
    "2251799813685249.1700000000.1700086400.0x613b8e86698a6f9cd6e5fb1f2d9b2d3bacafcdd766bb00a3a1a7666c59b3012d20c095fc1572d8d5001e79647a298786dab1fff404df0a07e77fb2c8cd34776e1b",
  );
  const signer = await recoverTypedDataAddress({
    domain: { name: "Monad Domain RPC", version: "1", chainId: Number(DOMAIN) },
    types: {
      DomainAccessToken: [
        { name: "chainId", type: "uint64" },
        { name: "issuedAt", type: "uint64" },
        { name: "expiresAt", type: "uint64" },
      ],
    },
    primaryType: "DomainAccessToken",
    message: { chainId: DOMAIN, issuedAt, expiresAt },
    signature: token.slice(token.lastIndexOf(".") + 1) as Hex,
  });
  assert.equal(signer, account.address);
});

test("an access token is valid for 30 days from a minute ago unless told otherwise", async () => {
  const before = Math.floor(Date.now() / 1000);
  const [chainId, issuedAt, expiresAt] = (await signDomainAccessToken({ account, domainChainId: DOMAIN })).split(".");
  assert.equal(chainId, DOMAIN.toString());
  assert.ok(Number(issuedAt) >= before - 60 && Number(issuedAt) <= Math.floor(Date.now() / 1000) - 60);
  assert.equal(Number(expiresAt) - Number(issuedAt), 30 * 24 * 60 * 60);
});

test("a token source signs one token until it is about to expire", async (t) => {
  t.mock.timers.enable({ apis: ["Date"], now: 1_700_000_000_000 });
  const source = domainAccessTokenSource(account, DOMAIN);
  const first = await source();
  t.mock.timers.tick((DOMAIN_ACCESS_TOKEN_MAX_VALIDITY_SECONDS - 400) * 1000);
  assert.equal(await source(), first);
  t.mock.timers.tick(100_000);
  const second = await source();
  assert.notEqual(second, first);
  assert.equal(second.split(".")[1], String(1_700_000_000 + DOMAIN_ACCESS_TOKEN_MAX_VALIDITY_SECONDS - 300 - 60));
});

test("a gas estimate is one eth_estimateGas call to the domain's RPC", async () => {
  const data = encodeFunctionData({ abi: TOKEN_ABI, functionName: "transfer", args: [RECIPIENT, 5n] });
  for (const sender of [account, account.address]) {
    const domain = domainRpc();
    assert.equal(
      await estimateDomainGas({ domain: domain.client, account: sender, to: TOKEN, data }),
      DOMAIN_GAS_ESTIMATE,
    );
    assert.deepEqual(domain.calls, [
      { method: "eth_estimateGas", params: [{ from: account.address, to: TOKEN, data }] },
    ]);
  }
});

test("a prepared transaction takes its nonce and gas from the domain and its fee caps from the hub", async () => {
  const l1 = l1Rpc();
  const domain = domainRpc();
  const prepared = await prepareDomainTransaction({
    l1: l1.client,
    domain: domain.client,
    hub: HUB,
    domainChainId: DOMAIN,
    account,
    to: TOKEN,
    data: "0x1234",
  });
  assert.deepEqual(prepared, {
    type: "eip1559",
    chainId: Number(DOMAIN),
    nonce: DOMAIN_NONCE,
    to: TOKEN,
    data: "0x1234",
    value: 0n,
    gas: DOMAIN_GAS_ESTIMATE,
    maxFeePerGas: GAS_PRICE,
    maxPriorityFeePerGas: 0n,
  });
  assert.deepEqual(methods(domain.calls).sort(), ["eth_estimateGas", "eth_getTransactionCount"]);
  assert.deepEqual(methods(l1.calls), ["eth_call"]);
});

test("a prepared transaction with a nonce and a gas limit needs no domain RPC", async () => {
  const l1 = l1Rpc();
  const request = { l1: l1.client, hub: HUB, domainChainId: DOMAIN, account: account.address, to: TOKEN };
  const prepared = await prepareDomainTransaction({ ...request, nonce: 3, gas: 90_000n });
  assert.equal(prepared.nonce, 3);
  assert.equal(prepared.gas, 90_000n);
  assert.equal(prepared.data, "0x");
  // @ts-expect-error
  await assert.rejects(prepareDomainTransaction({ ...request, nonce: 3 }), /provide `domain`/);
});

test("sequencing hands the hub the ciphertext of the signed transaction with the fee of its gas", async () => {
  const keys = await generateEncryptionKeyPair();
  const l1 = l1Rpc(keys.publicKey);
  const wallet = createWalletClient({ account: L1_PAYER, transport: l1.transport });
  const rawTransaction = await account.signTransaction(DOMAIN_TRANSFER);

  const result = await sequenceToDomain({ l1: l1.client, wallet, hub: HUB, domainChainId: DOMAIN, rawTransaction });

  const { request, domainChainId, rlpTx } = sequencedCall(l1.calls);
  assert.equal(request.from.toLowerCase(), L1_PAYER);
  assert.equal(request.to.toLowerCase(), HUB);
  assert.equal(domainChainId, DOMAIN);
  assert.equal(await decryptTransaction(keys.secretKey, ACTIVE_CONFIG, DOMAIN, rlpTx), rawTransaction);
  assert.equal(BigInt(request.value), 500_000n * GAS_PRICE);
  assert.equal(BigInt(request.gas), L1_GAS_ESTIMATE + HUB_INPUT_GAS_HEADROOM);
  assert.deepEqual(result, {
    l1TxHash: L1_TX_HASH,
    domainTxHash: keccak256(rawTransaction),
    fee: 500_000n * GAS_PRICE,
  });
});

test("sequencing pays the hub's minimum when the transaction's gas costs less", async () => {
  const keys = await generateEncryptionKeyPair();
  const l1 = l1Rpc(keys.publicKey);
  const wallet = createWalletClient({ account: L1_PAYER, transport: l1.transport });
  const rawTransaction = await account.signTransaction({ ...DOMAIN_TRANSFER, gas: 21_000n });

  const { fee } = await sequenceToDomain({ l1: l1.client, wallet, hub: HUB, domainChainId: DOMAIN, rawTransaction });

  const { request, rlpTx } = sequencedCall(l1.calls);
  assert.equal(fee, minSequencingFee(BigInt(size(rlpTx))));
  assert.equal(BigInt(request.value), fee);
});

test("sequencing seals to an ML-KEM-768 active config and pays for its larger payload", async () => {
  const kem = new MlKem768();
  const keypair = await kem.generateKeyPair();
  const publicKey = bytesToHex(new Uint8Array(await kem.serializePublicKey(keypair.publicKey)));
  const secretKey = bytesToHex(new Uint8Array(await kem.serializePrivateKey(keypair.privateKey)));
  const l1 = l1Rpc(publicKey, EncryptionScheme.HPKE_ML_KEM_768_HKDF_SHA256_AES_128_GCM);
  const wallet = createWalletClient({ account: L1_PAYER, transport: l1.transport });
  const rawTransaction = await account.signTransaction({ ...DOMAIN_TRANSFER, gas: 21_000n });

  const { fee } = await sequenceToDomain({ l1: l1.client, wallet, hub: HUB, domainChainId: DOMAIN, rawTransaction });

  const { rlpTx } = sequencedCall(l1.calls);
  const config = { keyId: ACTIVE_KEY_ID, scheme: EncryptionScheme.HPKE_ML_KEM_768_HKDF_SHA256_AES_128_GCM };
  assert.equal(await decryptTransaction(secretKey, config, DOMAIN, rlpTx), rawTransaction);
  assert.equal(size(rlpTx), 4 + 1088 + size(rawTransaction) + 16);
  assert.equal(fee, minSequencingFee(BigInt(size(rlpTx))));
});

test("sequencing refuses a transaction the domain would drop or fail", async () => {
  const keys = await generateEncryptionKeyPair();
  const l1 = l1Rpc(keys.publicKey);
  const keyless = l1Rpc();
  const sequence = (rawTransaction: Hex, domainChainId = DOMAIN, { client, transport } = l1) =>
    sequenceToDomain({
      l1: client,
      wallet: createWalletClient({ account: L1_PAYER, transport }),
      hub: HUB,
      domainChainId,
      rawTransaction,
    });
  const sign = account.signTransaction;

  const signed = await sign(DOMAIN_TRANSFER);
  await assert.rejects(sequence(serializeTransaction(DOMAIN_TRANSFER)), /not signed/);
  await assert.rejects(sequence(signed, DOMAIN + 1n), /not domain/);
  await assert.rejects(sequence(await sign({ ...DOMAIN_TRANSFER, value: 1n })), /carries value/);
  await assert.rejects(
    sequence(await sign({ ...DOMAIN_TRANSFER, maxFeePerGas: GAS_PRICE - 1n })),
    /below the domain gas price/,
  );
  const legacy = { type: "legacy", chainId: Number(DOMAIN), nonce: 0, to: TOKEN, gas: 21_000n } as const;
  await assert.rejects(sequence(await sign({ ...legacy, gasPrice: GAS_PRICE - 1n })), /below the domain gas price/);
  await assert.rejects(sequence(signed, DOMAIN, keyless), /has no encryption config/);
  assert.ok(![...l1.calls, ...keyless.calls].some((call) => call.method === "eth_sendTransaction"));
});

test("sequencing takes a legacy transaction that offers the domain gas price", async () => {
  const keys = await generateEncryptionKeyPair();
  const l1 = l1Rpc(keys.publicKey);
  const wallet = createWalletClient({ account: L1_PAYER, transport: l1.transport });
  const rawTransaction = await account.signTransaction({
    type: "legacy",
    chainId: Number(DOMAIN),
    nonce: 0,
    to: TOKEN,
    gas: 500_000n,
    gasPrice: GAS_PRICE,
  });

  const { fee } = await sequenceToDomain({ l1: l1.client, wallet, hub: HUB, domainChainId: DOMAIN, rawTransaction });

  assert.equal(fee, 500_000n * GAS_PRICE);
  assert.equal(
    await decryptTransaction(keys.secretKey, ACTIVE_CONFIG, DOMAIN, sequencedCall(l1.calls).rlpTx),
    rawTransaction,
  );
});

test("sequencing sends from a wallet on the hub's chain and refuses one on another", async () => {
  const keys = await generateEncryptionKeyPair();
  const rawTransaction = await account.signTransaction(DOMAIN_TRANSFER);
  const walletRpc = (chainId: number) =>
    client({ eth_chainId: () => numberToHex(chainId), eth_sendTransaction: () => L1_TX_HASH });

  const l1 = l1Rpc(keys.publicKey);
  const same = walletRpc(L1_CHAIN_ID);
  await sequenceToDomain({
    l1: l1.client,
    wallet: createWalletClient({ account: L1_PAYER, transport: same.transport }),
    hub: HUB,
    domainChainId: DOMAIN,
    rawTransaction,
  });
  assert.equal(sequencedCall(same.calls).request.to.toLowerCase(), HUB);
  assert.ok(!methods(l1.calls).includes("eth_sendTransaction"));

  const other = walletRpc(L1_CHAIN_ID + 1);
  await assert.rejects(
    sequenceToDomain({
      l1: l1.client,
      wallet: createWalletClient({ account: L1_PAYER, transport: other.transport }),
      hub: HUB,
      domainChainId: DOMAIN,
      rawTransaction,
    }),
    /the wallet is on chain 31338, not the hub's chain 31337/,
  );
  assert.deepEqual(methods(other.calls), ["eth_chainId"]);
});

test("sequencing estimates the L1 gas of a wallet that signs locally in one call", async (t) => {
  const keys = await generateEncryptionKeyPair();
  const l1 = l1Rpc(keys.publicKey);
  const wallet = createWalletClient({ account, transport: l1.transport });
  const write = t.mock.method(wallet, "writeContract", async () => L1_TX_HASH);
  const rawTransaction = await account.signTransaction(DOMAIN_TRANSFER);

  await sequenceToDomain({ l1: l1.client, wallet, hub: HUB, domainChainId: DOMAIN, rawTransaction });

  assert.equal(write.mock.callCount(), 1);
  const estimates = l1.calls.filter((call) => call.method === "eth_estimateGas");
  assert.equal(estimates.length, 1);
  assert.deepEqual(Object.keys(estimates[0]?.params[0] ?? {}).sort(), ["data", "from", "to", "value"]);
  assert.deepEqual([...new Set(methods(l1.calls))].sort(), ["eth_call", "eth_chainId", "eth_estimateGas"]);
});

test("a transaction is not signed for a wallet or a domain that cannot sequence it", async (t) => {
  const keys = await generateEncryptionKeyPair();
  const l1 = l1Rpc(keys.publicKey);
  const keyless = l1Rpc();
  const otherChain = client({ eth_chainId: () => numberToHex(L1_CHAIN_ID + 1) });
  const sign = t.mock.method(account, "signTransaction");
  const send = ({ client }: typeof l1, wallet: WalletClient) =>
    sendDomainTransaction({
      l1: client,
      wallet,
      hub: HUB,
      domainChainId: DOMAIN,
      account,
      to: TOKEN,
      gas: 80_000n,
      nonce: 0,
    });

  await assert.rejects(send(l1, createWalletClient({ transport: l1.transport })), /wallet has no account/);
  await assert.rejects(
    send(l1, createWalletClient({ account: L1_PAYER, transport: otherChain.transport })),
    /the wallet is on chain 31338/,
  );
  await assert.rejects(
    send(keyless, createWalletClient({ account: L1_PAYER, transport: keyless.transport })),
    /has no encryption config/,
  );
  assert.equal(sign.mock.callCount(), 0);

  await send(l1, createWalletClient({ account: L1_PAYER, transport: l1.transport }));
  assert.equal(sign.mock.callCount(), 1);
});

test("sequencing refuses a fee above maxFee", async () => {
  const keys = await generateEncryptionKeyPair();
  const l1 = l1Rpc(keys.publicKey);
  const domain = domainRpc();
  const wallet = createWalletClient({ account: L1_PAYER, transport: l1.transport });
  const clients = { l1: l1.client, wallet, hub: HUB, domainChainId: DOMAIN };
  const rawTransaction = await account.signTransaction(DOMAIN_TRANSFER);
  const fee = DOMAIN_TRANSFER.gas * GAS_PRICE;

  await assert.rejects(sequenceToDomain({ ...clients, rawTransaction, maxFee: fee - 1n }), /above maxFee/);
  // The fee of the gas the domain's RPC estimated.
  await assert.rejects(
    sendDomainTransaction({
      ...clients,
      domain: domain.client,
      account,
      to: TOKEN,
      maxFee: DOMAIN_GAS_ESTIMATE * GAS_PRICE - 1n,
    }),
    /above maxFee/,
  );
  assert.ok(!methods(l1.calls).includes("eth_sendTransaction"));

  assert.equal((await sequenceToDomain({ ...clients, rawTransaction, maxFee: fee })).fee, fee);
});

test("a contract write is prepared, signed by the domain account and sequenced by the L1 wallet", async () => {
  const keys = await generateEncryptionKeyPair();
  const l1 = l1Rpc(keys.publicKey);
  const domain = domainRpc();
  const wallet = createWalletClient({ account: L1_PAYER, transport: l1.transport });
  const clients = { l1: l1.client, wallet, domain: domain.client, hub: HUB, domainChainId: DOMAIN, account };

  const result = await writeDomainContract({
    ...clients,
    address: TOKEN,
    abi: TOKEN_ABI,
    functionName: "transfer",
    args: [RECIPIENT, 5n],
  });

  const { request, rlpTx } = sequencedCall(l1.calls);
  const rawTransaction = (await decryptTransaction(
    keys.secretKey,
    ACTIVE_CONFIG,
    DOMAIN,
    rlpTx,
  )) as TransactionSerializedEIP1559;
  assert.equal(result.rawTransaction, rawTransaction);
  assert.equal(result.domainTxHash, keccak256(rawTransaction));
  assert.equal(await recoverTransactionAddress({ serializedTransaction: rawTransaction }), account.address);
  const transaction = parseTransaction(rawTransaction);
  assert.equal(transaction.chainId, Number(DOMAIN));
  assert.equal(transaction.nonce, DOMAIN_NONCE);
  assert.equal(transaction.to?.toLowerCase(), TOKEN);
  assert.equal(
    transaction.data,
    encodeFunctionData({ abi: TOKEN_ABI, functionName: "transfer", args: [RECIPIENT, 5n] }),
  );
  assert.equal(transaction.value ?? 0n, 0n);
  assert.equal(transaction.gas, DOMAIN_GAS_ESTIMATE);
  assert.equal(transaction.maxFeePerGas, GAS_PRICE);
  assert.equal(result.fee, DOMAIN_GAS_ESTIMATE * GAS_PRICE);
  assert.equal(BigInt(request.value), result.fee);

  // Arguments are checked against the ABI.
  const mistyped = () =>
    writeDomainContract({
      ...clients,
      address: TOKEN,
      abi: TOKEN_ABI,
      functionName: "transfer",
      // @ts-expect-error
      args: [RECIPIENT, "5"],
    });
  assert.equal(typeof mistyped, "function");
});

test("a plain domain transaction goes the same way", async () => {
  const keys = await generateEncryptionKeyPair();
  const l1 = l1Rpc();
  const domain = domainRpc();
  const wallet = createWalletClient({ account: L1_PAYER, transport: l1.transport });

  const result = await sendDomainTransaction({
    l1: l1.client,
    wallet,
    domain: domain.client,
    hub: HUB,
    domainChainId: DOMAIN,
    account,
    data: "0x6001",
    gas: 80_000n,
    encryptionConfig: {
      keyId: 9,
      scheme: EncryptionScheme.HPKE_X25519_HKDF_SHA256_AES_128_GCM,
      publicKey: keys.publicKey,
    },
  });

  const { rlpTx } = sequencedCall(l1.calls);
  assert.equal(
    await decryptTransaction(keys.secretKey, { ...ACTIVE_CONFIG, keyId: 9 }, DOMAIN, rlpTx),
    result.rawTransaction,
  );
  const transaction = parseTransaction(result.rawTransaction);
  assert.equal(transaction.to, undefined);
  assert.equal(transaction.data, "0x6001");
  assert.equal(transaction.gas, 80_000n);
  assert.deepEqual(methods(domain.calls), ["eth_getTransactionCount"]);
});
