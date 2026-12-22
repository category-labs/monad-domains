# Off-chain tooling

## Domain setup

`npm run setup` (`src/setup.ts`) brings up a fully L1-sequenced domain end-to-end — deploying the
hub (an upgradeable proxy owned by `HUB_OWNER`, by default the admin) + L1Bridge, registering the validator set, and seeding the default token policy and bridge by sequencing their
creation transactions. The spoke needs no deployment: it is in the domain's genesis state at `DOMAIN_SPOKE`. `TOKEN_POLICY_OWNER` defaults to the admin; `INITIAL_TOKEN_POLICY`
can supply an existing domain policy instead of deploying `DomainAccessRules`; it must accept
each bridged token through `acceptPolicyTarget`, or that token's deposits fail delivery. The default policy's unconfigured
selectors are open. After a token is created, the policy owner can restrict `balanceOf` with
`SubjectMatch` and mask `1`, and `allowance` with `SubjectMatch` and mask `3`. Setup registers
policy ownership and installs the policy; it does not configure per-token read rules.

Set `DOMAIN_SALT` to a 32-byte hex value. Setup reads the derived chain ID from the hub and prints
it for the execution client, RPC, validators, and relayer. Set `DOMAIN_CHAIN_ID` before setup
to verify the ID of an already configured client.

## Fees

Every sequencing or message call on the hub carries a fee in L1 native tokens for the domain's fee
recipient. `hub.DOMAIN_GAS_PRICE()` (50 gwei, read with `readDomainGasPrice`) prices one unit of
domain gas: `npm run sequence` and `npm run setup` attach `gas * DOMAIN_GAS_PRICE` so the client
executes the transaction. The hub rejects a sequencing call below
`hub.minSequencingFee(payload length)`, and the sending helpers pay that minimum when the gas
costs less. The same price is every domain block's base fee: nothing is charged
on the domain, but a domain transaction must offer it as `maxFeePerGas` (`domainFeeCaps`), or
the client includes it as failed without executing it. A `sendL1Message` / `bridgeToDomain` / domain-bound `relayDomainMessage`
call must attach the fee of the gas its delivery needs, since the delivery runs with exactly that
much. The hub rejects anything below `hub.minDeliveryFee(payload length)`, the gas that lets the
spoke deliver or record a retryable failure, so a recorded message can be delayed by a stingy
relayer but never lost, as long as its receiver reverts instead of skipping work (see Receivers
in `PROTOCOL.md`). The hub also sells at most `DOMAIN_BLOCK_GAS_LIMIT` gas per domain per L1
block; a call that does not fit reverts and can be sent again in a later block.

A call that records a domain input costs more L1 gas when it is the domain's first of its L1
block (it opens the domain's next block in the hub's input queue) and the first of a
checkpoint period. An estimate runs against the latest block, where both may already be open,
so the tools add `HUB_INPUT_GAS_HEADROOM` to it; do the same for your own `sendL1Message`,
`bridgeToDomain` and `sequenceToDomain` calls.

## Sending domain transactions

An application sends a domain transaction with the viem clients and accounts it already has: an
L1 client and wallet, a client of the domain's RPC, and the account that signs for the domain.
That account signs locally (`privateKeyToAccount`, `toAccount`, ...), since a wallet connected
to the L1 does not sign for the domain's chain id; the L1 wallet only pays the fee.

```ts
import { createPublicClient, erc20Abi } from "viem";
import { domainTransport, signDomainAccessToken, writeDomainContract } from "@domain-bridging/prover";

// The domain RPC serves an account its own nonce and gas estimates, to a token the account signed.
// A token is valid for 30 days unless `expiresAt` says otherwise: the longest the RPC accepts.
const token = await signDomainAccessToken({ account, domainChainId });
const domain = createPublicClient({ transport: domainTransport(DOMAIN_RPC_URL, token) });

const { l1TxHash, domainTxHash } = await writeDomainContract({
  l1, wallet, domain, hub: HUB_ADDRESS, domainChainId, account,
  address: TOKEN, abi: erc20Abi, functionName: "transfer", args: [recipient, amount],
});
await l1.waitForTransactionReceipt({ hash: l1TxHash });
// The domain executes it in the block derived from that L1 block, under `domainTxHash`.
```

`writeDomainContract` and `sendDomainTransaction` (a raw `to` / `data`, or a creation) are
`prepareDomainTransaction`, the account's `signTransaction` and `sequenceToDomain` in one call;
use the three for the steps apart. `prepareDomainTransaction` reads the nonce from the domain and
takes the gas limit from `estimateDomainGas`, the RPC's `eth_estimateGas`, unless they are given;
with both given, `domain` can be left out.
The estimate carries no margin, and a transaction that runs out of gas still costs its fee;
`maxFee` refuses a fee above a limit. The domain counts a transaction in the nonce only once it
has executed it, so pass `nonce` to send several without waiting for each.
`sequenceToDomain` refuses a transaction the domain would drop or fail (unsigned, another chain
id, value, a fee cap below `DOMAIN_GAS_PRICE`) and a wallet that is not on the hub's chain.
`sendDomainTransaction` checks the wallet and the encryption key before the account signs.
`sequenceTransaction` (`npm run sequence`) sends one from an RPC URL and one key, with the gas
limit it is given (default 1,000,000) instead of an estimate.

## Transaction encryption

Every domain transaction handed to `sequenceToDomain` is encrypted to the domain's active
*encryption config*, a scheme and a public key the hub names by a key ID, so the L1 only ever
sees ciphertext and the domain execution client — the holder of the encryption secret key —
decrypts before executing. The hub reverts a transaction that does not lead with the active key
ID. `src/encryption.ts` implements both schemes, `HPKE_X25519_HKDF_SHA256_AES_128_GCM` and
`HPKE_ML_KEM_768_HKDF_SHA256_AES_128_GCM`: fixed RFC 9180 Base-mode profiles that differ in the KEM.

- KEM `DHKEM(X25519, HKDF-SHA256)` or ML-KEM-768, KDF `HKDF-SHA256`, AEAD `AES-128-GCM`
- empty `info`, associated data = `abi.encode("monad-transaction-encryption-v1", uint64 domainChainId, uint32 keyId)`
- payload = `keyId[4] || enc || AEAD(signed_transaction)`, where `keyId` is the config's key
  ID, 1 for the config a domain registers with, and `enc` is 32 bytes under
  `HPKE_X25519_HKDF_SHA256_AES_128_GCM` and 1088 under `HPKE_ML_KEM_768_HKDF_SHA256_AES_128_GCM`;
  the domain still indexes the transaction by the hash of its plaintext bytes

The execution client and senders must use the exact same associated data.

`npm run setup` registers `ENCRYPTION_PUB_KEY` as the domain's config, under `ENCRYPTION_SCHEME`
(`HPKE_X25519_HKDF_SHA256_AES_128_GCM` unless set), and encrypts the deployment transactions to it.
A domain's config is not replaced, so register only a scheme its execution client implements.
`npm run sequence` reads the active config from the hub (`readEncryptionConfig`) and rejects a
domain without one instead of sending plaintext. The domain's execution client holds the receiver
key (`monad-domain --domain <id> <key.pem>`), decrypts every payload and drops plaintext.

For `HPKE_X25519_HKDF_SHA256_AES_128_GCM` the two sides use different key encodings — the client
loads an unencrypted PKCS#8 PEM, senders use the raw 32-byte public key — and
`npm run encryption-key` bridges them:

```sh
npm run encryption-key -- generate domain-85679.pem   # new key: writes the PEM (mode 0600), prints ENCRYPTION_PUB_KEY
npm run encryption-key -- public  domain-85679.pem    # ENCRYPTION_PUB_KEY for an existing PEM (e.g. from openssl genpkey)
```

Programmatic equivalents are exported (`generateEncryptionKeyFiles`, `encryptionPubKeyFromPem`,
`encryptionSecretKeyFromPem`, `encryptionSecretKeyToPem`), alongside `encryptTransaction` /
`decryptTransaction` for tests and local tooling.

## Checkpoints

Validators attest the domain on a schedule: a checkpoint is an L1 height that is a multiple of
the domain's checkpoint interval, and the one that is due is the first that covers the oldest
input no checkpoint covers yet. A domain without new inputs is not attested. For a checkpoint,
each validator reads the hash of the domain's last block there and the root of the
domain-origin messages recorded since the previous checkpoint, signs the hub's EIP-712
`StateTransition` digest and submits it.
`npm run checkpoint` (`src/checkpoint-cli.ts`) is one such pass, or with `POLL_INTERVAL_MS` a
process that attests every checkpoint as it comes due; `src/checkpoint.ts` exports the pieces
(`oldestUnattestedPeriod`, `nextCheckpointHeight`, `buildCheckpoint`,
`stateTransitionDigest`, `attestCheckpoint`). Every validator runs it independently with its
own key; the hub advances once a quorum signed the same proposal.

The domain's own chain is numbered by domain block: block 0 is derived from the L1 block that
registered the domain, and every later L1 block that recorded an input for it yields the next.
A checkpoint names an L1 height, so the tools locate it on the domain through the hub:
`hub.latestDomainBlock(domainChainId)` read at that height names the domain's latest block
there (`domainBlockAt`), and the domain's RPC (`DOMAIN_RPC_URL`, an RPC serving the domain
client's db) serves that block's hash and state (`getDomainHeader`). A pass fails, and
is simply repeated, while the domain client has not executed that block yet.

The domain's RPC serves only chain metadata without an access token, and blocks and the spoke's
logs to the domain's operators only. `DOMAIN_RPC_KEY` is the key of one: the tools sign
the token with it, and a new one before it expires (`domainAccessTokenSource`; `npm run
access-token` prints one).

## Relaying

A message a domain records for the L1 is executed there once its checkpoint is attested and
someone proves it to the hub. `npm run relay` (`src/relay-cli.ts`) does that for every attested
message of one domain the hub has not seen, in one pass or with `POLL_INTERVAL_MS` as a
process; `relayPending` in `src/relay.ts` is the library form. The hub verifies each proof,
and marks a failed L1 callback for `retryDomainMessage`, so the L1 side needs no privileged
key; reading the messages from the domain's RPC takes an operator's token (`DOMAIN_RPC_KEY`).
`DomainRelayer` in `src/relayer.ts` runs the validator's and the relayer's passes for several
domains in one service.

## Domain messages

All domain-origin operations use `spoke.sendDomainMessage(destinationChainId, to, data)`.
The destination chain ID selects L1 application execution or native forwarding to
another domain. The spoke stores every message id by nonce; a checkpoint anchors the nonce
range recorded since the previous checkpoint, so a batch is identified by the two attested
heights (`fetchBatches` lists them, with the domain blocks each one spans).

Every domain-bound message is sealed on chain: the spoke hands
`encodePlaintext(msg.sender, to, data)` to the execution client's encryption precompile, which
seals it to the destination's encryption config bound to the source domain, the destination and the
envelope's nonce. The envelope names neither sender nor target and carries
no salt, as the ciphertext already hides its content; an envelope to the L1 gets its salt from the
same precompile. The hub forwards the envelope as an
`EncryptedMessageRecorded` delivery carrying only the ciphertext, which the destination client
opens into `(from, to, data)` before deriving the system transaction. A
spoke learns another domain's active config through `hub.sendEncryptionConfig(domainChainId, keyChainId)`,
which anyone may call for a delivery fee that also pays for the spoke storing the key: the hub
records the config as an L1 message from itself
and the spoke stores it only from such a delivery. Sending to a domain whose config the spoke does
not hold reverts.
Tracking a sealed message on its destination needs its plaintext, the `{ from, to, data }` it was
sent with (see `routedMessageDeliveryStatus` below).

```ts
import {
  DOMAIN_SPOKE, findBatchForNonce, fetchDomainBatch, proveMessage, isDomainAnchorRecorded,
  domainMessageDeliveryStatus, domainDeliveryEnvelope, routedMessageDeliveryStatus,
} from "@domain-bridging/prover";

const context = { l1ChainId: L1_CHAIN_ID, hub: HUB_ADDRESS };
// Locate the attested batch covering the message's source nonce (hub DomainStateUpdated
// events + the spoke's message count at each attested height), then rebuild it from the
// spoke's events, each id cross-checked against the spoke's stored id at the attested height.
// Include ALL destinations: filtering the batch before computing its root produces an
// invalid proof.
const located = await findBatchForNonce(l1, domainA, HUB_ADDRESS, DOMAIN_SPOKE, domainAChainId, sourceNonce, { fromBlock, toBlock });
const batch = await fetchDomainBatch(domainA, DOMAIN_SPOKE, located, context);
const { message, anchor, proof } = proveMessage(batch, messageId);
await isDomainAnchorRecorded(l1, message.sourceChainId, anchor, HUB_ADDRESS);
// Permissionlessly submit hub.relayDomainMessage(message, anchor, proof).

const status = await domainMessageDeliveryStatus(l1, message, context);
// L1 destination: "pending" | "failed" | "delivered".
// Other domain: "pending" | "queued". Queued does not mean executed.

if (message.destinationChainId === L1_CHAIN_ID) {
  // A failed L1 callback is retried with hub.retryDomainMessage(message).
} else {
  // Read deliveryNonce from DomainMessageRouted.
  // The envelope is delivered as the plaintext its source spoke sealed: `plaintext` is the
  // { from, to, data } it was sent with.
  const destinationStatus = await routedMessageDeliveryStatus(
    domainB, message, DOMAIN_SPOKE, deliveryNonce, plaintext,
  ); // "pending" | "failed" | "delivered"
  if (destinationStatus === "failed") {
    const deliveryEnvelope = domainDeliveryEnvelope(message, deliveryNonce, plaintext);
    // Submit spokeB.retryL1Message(deliveryEnvelope) with enough gas.
  }
}
```

```ts
import { DOMAIN_SPOKE, fetchL1Messages, l1MessageDeliveryStatus } from "@domain-bridging/prover";
const [deposit] = await fetchL1Messages(l1, DOMAIN_CHAIN_ID, { fromBlock, toBlock }, HUB_ADDRESS);
await l1MessageDeliveryStatus(domain, deposit, DOMAIN_SPOKE);
// "pending" | "delivered" | "failed" for this recorded L1 transport envelope.
```

## Development

```sh
npm install
npm test          # unit tests, including conformance vectors from script/GenVectors.s.sol
npm run typecheck
npm run lint
npm run format        # format TypeScript in src, test and e2e
npm run format:check  # check formatting without writing files
npm run e2e           # token bridge domain A -> L1 -> domain B against a two-domain devnet
```

`npm run e2e` (`e2e/e2e-bridge-cli.ts`) expects a fresh single-node devnet with one
`monad-domain` client and one domain RPC per domain: the clients started for the hub address the
admin's deployment yields, and the admin an operator of both RPCs. The header of that file lists
the environment it reads. On the default devnet (L1 ID 20143), the default salts 1 and 2
derive IDs `2454578663023603` and `2508535848410214` for clients A and B. After setup it starts validator and relayer processes and then only
acts as the user.
