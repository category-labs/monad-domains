# Monad Domains Protocol

## Overview

A domain is a private execution environment whose transactions are ordered by the Monad L1 but whose contents only the domain's execution clients can read. Every domain transaction is submitted to the L1 as ciphertext, the L1 orders it, and the domain client decrypts and executes it off the L1's critical path.

The core protocol and its actors are as follows:

| Component | Where | Role |
| --- | --- | --- |
| DomainHub | L1, one instance | Registry of domains (validator set, quorum, fee recipient, encryption config, checkpoint interval), transaction sequencer inbox, store of attested block hashes and outbound message anchors, L1 inbox and outbox for messages |
| DomainSpoke | One instance at each domain | Receives L1-origin and forwarded messages as system transactions, records domain-origin messages by nonce and seals the ones bound for another domain, holds the encryption configs of other domains and the access-control rules the client enforces |
| Domain execution client | Off-chain, per domain | `monad-domain`, run beside a Monad node. Derives the domain's blocks from hub events in the node's finalized L1 blocks, decrypts payloads with the encryption secret key, executes them into the domain's own state, serves the domain header |
| Validators | Off-chain keys, one per replica | Sign checkpoints: the hash of the domain's last block at a scheduled L1 height together with the root of the domain-origin messages recorded since the previous checkpoint. The hub advances once a quorum signed the same checkpoint |

![Protocol components: hub, client, spoke, validators](assets/protocol-components.png)

Senders and validators only ever talk to the hub. The client reads the hub to derive every domain block, and validators carry domain headers and message anchors back up.

End to end: a sender encrypts a signed domain transaction to the domain's active encryption config and hands the ciphertext to the hub. The domain client sees the sequencing event, decrypts, and executes the transaction in the next domain block. For message passing from domain -> L1, every validator independently signs the next scheduled checkpoint, whose anchor is the Merkle root of the messages recorded since the previous one. Once the hub holds a quorum of signatures anyone can prove a message against the anchor and have the hub execute or forward it. Messages from L1 to a domain need no proof. The hub records them as events and the client injects one system transaction per event.

## Registering a domain

Call `registerDomain(salt, validators, quorum, feeRecipient, encryptionConfig, checkpointInterval, maxUnattestedPeriods)` on the hub. It returns the domain's chain ID and emits `DomainRegistered`. `encryptionConfig` is the pair `(scheme, publicKey)` the domain's payloads are sealed to (see [Encryption](#encryption)). The caller can predict the ID with `deriveChainId(creator, salt)` on the hub proxy.

```text
hash = uint256(keccak256(abi.encode("mps-ID", block.chainid, address(this), creator, salt)))
id   = (1 << 51) | (hash & 0xffffffffffff)
```

Starting a domain requires two steps.

1. **Generate the encryption keypair.** An X25519 key (`openssl genpkey -algorithm X25519`). The secret key goes to every execution client that will serve the domain, as an unencrypted PKCS#8 PEM file. The public key is registered on the hub, in the domain's encryption config: users encrypt domain transactions to it, and other domains seal their messages to it.
2. **Configure the execution clients.** Each replica is started with the domain's chain ID, the key file and the hub's address. Every replica must hold the same secret key to decrypt the ciphertext.

The spoke needs no deployment: the execution client puts it in the domain's genesis state, at `DOMAIN_SPOKE` on every domain.

## Transactions and Message passing

Everything that enters a domain is pushed by the protocol from L1 events.

**Sequenced transactions.** A domain transaction is an ordinary EIP-1559 transaction signed with the domain chain ID, with zero value. Its encrypted bytes are passed to `sequenceToDomain` on the hub with a fee, which the hub holds for the domain's fee recipient. The hub reverts unless the bytes lead with the key ID of the domain's active encryption config. The fee buys `fee / DOMAIN_GAS_PRICE` gas, capped at `DOMAIN_BLOCK_GAS_LIMIT`, and the transaction is kept only if its gas limit is within that. The execution client derives the transactions of each L1 block from the hub's `DomainTransactionSequenced` events in its receipts, decrypts them, and executes the eligible ones as one gasless domain block (see [Deriving domain blocks](#deriving-domain-blocks)). No gas is charged on the domain.

**Fees.** Every sequencing and message call pays its fee in the L1 native token at the hub's fixed `DOMAIN_GAS_PRICE`, which the execution client mirrors. A sequencing call must pay at least `minSequencingFee(payload length)`: the price of 21,000 gas plus 10 gas per payload byte, so no input is free. The hub sells at most `DOMAIN_BLOCK_GAS_LIMIT` gas per domain per L1 block, across sequencing and messages; a call that would exceed it reverts. The hub holds each domain's fees until anyone calls `withdrawFees(domainChainId)`, which pays them to the domain's fee recipient.

**L1 to domain messages.** A call to `sendL1Message` on the hub records an event carrying the target, the payload and the fee, which must be at least `minDeliveryFee(payload length)`. The execution client derives one system transaction per event, with the gas the fee bought as its gas limit, and calls `relayL1Message` on the spoke. The spoke forwards all but `DELIVERY_GAS_RESERVE` of that gas to the target, so a target that fails or runs out of gas is still recorded as failed. Anyone can retry a failed message with `retryL1Message` and a higher gas limit.

**Domain to L1 messages.**

1. A domain contract calls `sendDomainMessage(destinationChainId, to, data)` on the spoke. For the L1 the spoke builds an envelope of source chain, destination chain, sender, target, a salt from the client's encryption precompile and the payload. For another domain it builds a sealed envelope instead, described below.
2. A batch is defined by two consecutive checkpoints: the message IDs recorded between them, in nonce order, are the leaves of a merkle tree whose root is the anchor. The tree hashes sorted pairs with keccak256, so proofs verify with OpenZeppelin `MerkleProof`, and promotes an odd node unchanged to the next level; a single message is its own root.
3. Validators sign the anchor together with the block hash. Once a quorum signed, the hub records the anchor.
4. Anyone calls `relayDomainMessage(message, anchor, proof)` on the hub to execute the message. A message to another domain is queued for that domain instead, and the caller attaches its delivery fee.

**Domain to domain messages.** A message to another domain takes the same four steps, but the L1 only ever sees ciphertext.

1. The spoke seals `abi.encode(sender, target, payload)` to the destination's encryption config through the client's encryption precompile, and records an envelope whose sender, target and salt are zero and whose data is the ciphertext. It reverts if it does not hold the destination's config.
2. The hub forwards a proven envelope as an `EncryptedMessageRecorded` event carrying the source chain, the source nonce and the ciphertext, under the destination's next delivery nonce. It rejects an envelope to a domain that names a sender, a target or a salt. It does not look into the ciphertext, whatever key ID leads it.
3. The destination client opens the ciphertext and delivers the sender, target and payload it holds through `relayL1Message`, as it delivers an L1 message.

**Encryption configs of other domains.** A spoke seals to the configs it stores. Anyone calls `sendEncryptionConfig(domainChainId, keyChainId)` on the hub with a delivery fee, and the hub records the active config of `keyChainId`, with its key ID, as an L1 message from itself to the domain's spoke, at its genesis address. The spoke stores a config only from a delivery whose source is the L1 and whose sender is the hub, in place of the one it held for that domain.

**Receivers.** A receiver must do all its work or revert. The sender does not set the gas of a delivery: on the L1 it is whatever the relayer supplies, in a domain it is what the attached fee bought, and a retry runs with its caller's gas. A callback that reverts leaves the message retryable, while one that returns normally consumes it for good. So a receiver that carries on after a failed inner call can be given just enough gas to finish without that call, and the message is lost.

**Input queue.** The hub also appends every sequenced transaction and message to the domain's input queue, a circular buffer in its own storage that holds the inputs the latest attested checkpoint does not cover; a quorum attesting a checkpoint releases the inputs up to its height. A sequencing or message call reverts if its input does not fit in the queue, or if it would open a checkpoint period `maxUnattestedPeriods` or more past the oldest one still unattested, so a domain whose validators stop attesting stops accepting inputs. The inputs of one L1 block may take at most `DOMAIN_BLOCK_WORD_LIMIT` words of the queue, about 0.4 MB and a tenth of its size; a call that would exceed that reverts.

## Checkpoint attestation

Validators attest checkpoints on a schedule. The hub accepts a checkpoint height that is a multiple of the domain's `checkpointInterval`, above the hub's last attested height. Validators attest the first such height that covers the oldest input in the queue, so a domain without new inputs is not attested. For a new domain that height starts at the last such multiple below the registering L1 block, so the first checkpoint covers that block.

Each validator signs the EIP-712 digest the hub defines, with domain `{name: "MonadDomainHub", version: "1", chainId: l1ChainId, verifyingContract: hub}` and the struct

```
StateTransition(
    uint64  domainChainId,
    uint256 stateNonce,         // the hub's current per-domain transition counter
    uint64  domainBlockNumber,  // the checkpoint's L1 height
    bytes32 newBlockHash,       // hash of the domain's last block at or before that height
    bytes32 domainAnchor        // Merkle root of the batch, or zero
)
```

**Syncing from a checkpoint.** The attested block hash and the input queue are all an execution client needs from the L1 to start without the domain's history. It gets the domain state at the checkpoint from any source and checks it against the attested hash: the block's header hashes to it, the state has the header's state root, and the hashes of the earlier blocks are in that state. It then derives the blocks after the checkpoint from the input queue. Before the first attestation the queue holds the domain from its registration.

## Encryption

Two kinds of payload are sealed to a domain's encryption config: the transactions sequenced to it, and the messages other domains send it. Derivation is the only place either is opened.

**Encryption configs.** A config is an encryption scheme and a public key of that scheme. The hub keeps a domain's configs by key ID, a `uint32`, and one of them is active. Registration stores the domain's first config under key ID 1, and nothing replaces it. `activeEncryptionConfig(domainChainId)` on the hub returns the active config and its key ID. The only scheme is `HPKE_X25519_HKDF_SHA256_AES_128_GCM`: the profile below, with a 32-byte X25519 public key that is not all zero.

**Profile.** `HPKE_X25519_HKDF_SHA256_AES_128_GCM` is a fixed RFC 9180 Base-mode suite, identical on both sides:

| Parameter | Value |
| --- | --- |
| KEM | DHKEM(X25519, HKDF-SHA256) |
| KDF | HKDF-SHA256 |
| AEAD | AES-128-GCM |
| info | empty |
| Associated data | `abi.encode("monad-transaction-encryption-v1", uint64 domainChainId, uint32 keyId)` for a sequenced transaction |

**Payload.** Both kinds lead with `keyId[4]`, the big-endian key ID of the config the payload is sealed to, and that config's scheme defines the bytes after it. Under `HPKE_X25519_HKDF_SHA256_AES_128_GCM` they are `enc[32] || ciphertext || tag[16]`, where `enc` is the sender's ephemeral X25519 public key. The hub sequences a transaction only under the key ID of the domain's active config and checks nothing after it; it does not check a message. A payload whose key ID names no config of the domain does not open. The sealed plaintext is the signed EIP-2718 transaction, or the plaintext of the message. Neither is ever empty, so a payload that seals an empty plaintext is dropped whether or not an implementation opens it.

**Messages between domains.** The source domain's client seals them, in the encryption precompile at `0x…1a7e` that the spoke calls with the destination, its source nonce and the plaintext `abi.encode(address sender, address target, bytes payload)`. The precompile reads the destination's config from the spoke's `encryptionConfigs` mapping (storage slot 7: a domain's entry holds the key ID in the low four bytes of its first slot, the scheme in the low byte of the second and the public key as Solidity `bytes` in the third, so for a 32-byte key that slot holds 65 and the key is the word at its `keccak256`), reverts if it does not implement the scheme, leads the ciphertext with the config's key ID and binds the source domain, the destination, the source nonce and the key ID as associated data, `abi.encode("monad-cross-domain-encryption-v1", uint64 sourceChainId, uint64 destinationChainId, uint256 sourceNonce, uint32 keyId)`, so a ciphertext opens only as that message. Every replica must compute the same ciphertext, so the randomness is derived rather than drawn: from the domain's secret seed, the caller, the destination's public key, the associated data and the whole plaintext. Leaving out the caller would let any contract reproduce a recorded ciphertext and confirm a guess of what it seals.

## Deriving domain blocks

Derivation turns one L1 block into at most one block per domain.

**Block existence.** Domain blocks advance in lock-step with the L1: an L1 block yields a block for a domain exactly when it emits the domain's `DomainRegistered` event (genesis, block 0) or at least one of its `DomainTransactionSequenced`, `L1MessageRecorded` or `EncryptedMessageRecorded` events. Block numbering therefore depends only on what the hub accepted, and is the numbering of the hub's input queue. Block 0's body holds the registration block's other events of the domain. A client derives a domain only from its registration onward.

**Body.** Sequenced transactions come first, in (L1 transaction index, log index) order, then one system transaction per message, plain or forwarded from another domain, in log order, which is hub nonce order. Each event's fee buys `min(fee / DOMAIN_GAS_PRICE, DOMAIN_BLOCK_GAS_LIMIT)` gas. A sequenced transaction is kept iff:

- the log comes from the hub and its first topic is the domain's chain ID
- the payload opens under the domain key
- the plaintext is a valid EIP-2718 transaction whose chain ID is the domain's
- its sender recovers and is not `SYSTEM_RELAYER`, and no authorization in it recovers to `SYSTEM_RELAYER`
- its gas limit is within the gas its fee bought

A dropped transaction leaves nothing in the block. Stateful failures (bad nonce, revert) are not dropped: they get a status-0 receipt at execution, so the body is fixed by derivation alone.

**System transactions.** Each `L1MessageRecorded` event becomes:

| Field | Value |
| --- | --- |
| type, chain ID | legacy, the domain's chain ID |
| nonce | the hub's message nonce, so derivation needs no domain state; a message whose nonce does not fit in 64 bits is dropped |
| gas price, gas limit | `DOMAIN_GAS_PRICE`, the gas the message's fee bought |
| to, value | the domain's spoke, 0 |
| data | `relayL1Message(message)`, with the envelope `(sourceChainId, destinationChainId, from, to, data, nonce)` the hub recorded; the destination is the domain's chain ID |
| signature | the L1 system sender's key, which is public by design, with RFC 6979 nonces, so the sender recovers to `SYSTEM_RELAYER` and every client derives the same bytes |

An `EncryptedMessageRecorded` event becomes the same transaction once opened. The client opens the ciphertext under the domain key, with the event's source chain, its own chain ID, the event's source nonce and the ciphertext's key ID as associated data, and takes `from`, `to` and `data` from the plaintext `abi.encode(address sender, address target, bytes payload)`. A message that does not open is dropped, and its nonce is never delivered.

**Derived block.** Derivation hands execution the transactions, in order, and the fields below. A derived block has no header, hash or encoding of its own: the only header of a domain block is the one execution produces, and how a client stores blocks is its own.

| Field | Value |
| --- | --- |
| `number` | domain height: 0 at genesis, then +1 per block. Not the L1 block number |
| `timestamp`, `mix_hash`, `slot_number` | copied from the L1 block; `slot_number` (EIP-7843) is present iff the L1 header has it |
| `gas_limit`, `base_fee_per_gas` | `DOMAIN_BLOCK_GAS_LIMIT`, `DOMAIN_GAS_PRICE` |

## Executing domain blocks

A domain block executes against the domain's state after its previous block (the genesis state for block 0), at the L1's EVM revision at its timestamp, and reads nothing from the L1. It follows the L1's rules except:

- **Gasless.** No balance is checked for fees, nothing is deducted or refunded, and no priority fee or beneficiary is paid. Gas is still metered and limited, and receipts carry it.
- **No value.** A transaction with value fails validation: a domain has no native token.
- **Failed validation keeps its place.** A transaction that fails validation (bad nonce, sender with code, value, ...) gets a receipt with status 0, no gas and no logs.
- **Deliveries.** A transaction from `SYSTEM_RELAYER` skips validation and leaves the relayer's nonce alone; the spoke orders deliveries by the hub nonce.
- **No Monad extensions.** No reserve balance checks, no staking or reserve balance precompiles (their addresses are empty accounts), no system calls around the transactions, no withdrawals and no block reward.

The environment comes from the block's header: `CHAINID` is the domain's chain ID; `NUMBER`, `TIMESTAMP`, `PREVRANDAO`, `GASLIMIT`, `BASEFEE` and `SLOTNUM` come from the header; `COINBASE` is 0; `BLOCKHASH(n)` is the hash of domain block `n` for the previous 256 domain blocks. As on the L1, a block first stores its parent's hash in the block hash history contract of EIP-2935, in the domain's own state, and `BLOCKHASH` reads it there.

**Finalized header.** Execution's output is a standard Ethereum header, and the domain block hash is `keccak256(rlp(header))`. It carries the derived block's fields, `parent_hash` (the previous block's hash, zero for genesis), the `transactions_root` of its transactions, the domain's `state_root`, `receipts_root`, `logs_bloom` and `gas_used`, a zero beneficiary and 32 zero bytes of extra data. Its fork fields are present iff the revision has them, as for an L1 header, with the values of a block without withdrawals, blobs or requests.

**State.** Each domain has a state trie of its own, laid out like the L1's at the same revision. Genesis state holds only the spoke, at `DOMAIN_SPOKE`: the code `DomainSpoke`'s constructor deploys for the domain's chain ID, the L1's chain ID and the hub, with nonce 1 and empty storage.

**The client.** `monad-domain` serves one domain beside a Monad node. It follows the node's finalized chain, reading its triedb read-only, and executes each block it derives into a triedb of the domain's own, which it creates when it derives the domain's genesis. A domain block is final as soon as it is committed. After a restart it continues from its triedb's last block, and finds the L1 block of the next one from the latest block word of the hub's input queue.

**Access control at execution time.** Before every call frame in a domain, the client makes a synthetic static call to the spoke's `canCall(caller, context, data)` with a 50,000 gas stipend and proceeds only on a canonical ABI true. The spoke forwards the question to the policy contract that the context contract's policy owner named with `setAccessPolicy`, and admits every caller of a contract without one. A policy implements `IDomainAccessPolicy.canCall` and decides from its own storage and the arguments. This is primarily used for RPC read access control.

**Allowlists.** A domain can restrict who transacts on it and who deploys to it. The spoke holds a list of senders and a list of deployers, each with a flag saying whether it is enforced; a list that is not enforced admits every account. The domain's validators change them: they sign an `AllowlistUpdate` (the list, whether it is enforced from then on, the accounts to add and then the accounts to remove) carrying the hub's next `allowlistNonces` value, anyone submits a quorum of those signatures to `updateAllowlist` on the hub with the delivery fee, and the hub records the update as an L1 message from itself to the domain's spoke. The fee must be at least `minAllowlistUpdateFee`, which adds the gas of the spoke's storage write for each account to the ordinary delivery minimum, so the delivery can store the update whoever submits it. The spoke applies an update only from such a delivery and never one older than the last it applied, so a failed delivery retried late cannot undo a later update. Updates cross the L1 in the clear, so the lists are public.

The client enforces the lists as it reads them from the spoke's storage. A sequenced transaction whose sender the sender list does not admit, and a contract creation transaction whose sender the deployer list does not admit, is not executed: it stays in the block with a failed receipt and changes no state. A transaction reverts if a contract is created within it while the deployer list does not admit its sender. System deliveries are exempt.
