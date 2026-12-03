import {
  BaseError,
  createPublicClient,
  createWalletClient,
  defineChain,
  encodeFunctionData,
  getContractAddress,
  http,
  parseAbiItem,
  parseEventLogs,
  toFunctionSelector,
  type Address,
  type Hex,
  type PublicClient,
  zeroAddress,
} from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { retry } from "./retry.js";
import { loadArtifact } from "../src/artifacts.js";
import { fetchL1Chain } from "../src/chain.js";
import { setupDomain } from "../src/setup.js";
import { readDomainGasPrice, sequenceTransaction } from "../src/sequence.js";
import { attestCheckpoint, buildCheckpoint, HUB_CHECKPOINT_ABI } from "../src/checkpoint.js";
import {
  fetchL1Messages,
  fetchDomainBatch,
  findBatchForNonce,
  l1MessageDeliveryStatus,
  domainMessageDeliveryStatus,
  proveMessage,
  type L1DeliveryStatus,
} from "../src/prover.js";
import { generateMessageSalt, type MessageContext } from "../src/message.js";

/**
 * End-to-end exercise of the domain token bridge against a live L1-sequencing
 * node (monad single-node devnet with `--private-domain` /
 * `--private-domain-sequencer` pointing at the hub deployed here):
 *
 *   1. setup: hub + L1Bridge on the L1, spoke + DomainAccessRules + DomainBridge seeded by sequencing
 *      their creation transactions through the hub;
 *   2. deposit: lock TestERC20 on the L1 — delivery is protocol-driven (the node
 *      derives a system transaction per hub L1MessageRecorded event and injects it
 *      as spoke.relayL1Message), so the CLI only watches the spoke until the mint lands;
 *   3. withdrawal: burn on the domain, validator attests the next scheduled checkpoint
 *      (block hash + root of the messages recorded since the previous one) on the hub,
 *      rebuild the attested batch, prove and release on the L1;
 *   4. access control: deploy a token through `spoke.deployContract`, name the stock
 *      `DomainAccessRules` policy for it, restrict `balanceOf` to its subject, and check
 *      that the execution client (which calls `spoke.canCall` before every domain call frame)
 *      denies both eth_call and sequenced transactions — including nested calls whose
 *      failure the caller catches — until the policy owner grants a reader;
 *   5. log access: the domain RPC serves a contract's logs to its policy owner and the log
 *      readers it names on the spoke, strips other logs from receipts, and everyone else reads
 *      only logs that name them in a topic.
 *
 * Configuration via env:
 *   L1_RPC_URL           default http://localhost:8080
 *   DOMAIN_CHAIN_ID      default (1 << 16) | 20143 = 85679
 *   DOMAIN_RPC_URL       default `${L1_RPC_URL}/domain/${DOMAIN_CHAIN_ID}`
 *   CHECKPOINT_INTERVAL  registered on the hub, default 5
 *   EXPECTED_HUB         the hub address in the node's `--private-domain-sequencer` flag; must be
 *                        CREATE(admin, 1), default 0xe7f1725E7734CE288F8367e1Bb143E90bb3F0512
 *   ENCRYPTION_PUB_KEY   the domain encryption public key matching the PEM the node was started with
 *                        (`--private-domain <id> <spoke address> <key.pem>`, where the spoke address
 *                        is CREATE(admin, 0) on the domain); every sequenced transaction is
 *                        encrypted to it
 *   DOMAIN_ACCESS_KEY    signs the domain route's access token for reads that are not tied to an
 *                        actor (default admin, the devnet's `--domain-operator`); each actor's own
 *                        reads carry its own token
 * The well-known dev accounts below exist in MONAD_DEVNET_ALLOC with huge balances.
 */

const L1_RPC_URL = process.env.L1_RPC_URL ?? "http://localhost:8080";
const DOMAIN_CHAIN_ID = BigInt(process.env.DOMAIN_CHAIN_ID ?? String((1n << 16n) | 20143n));
const DOMAIN_RPC_URL = process.env.DOMAIN_RPC_URL ?? `${L1_RPC_URL}/domain/${DOMAIN_CHAIN_ID}`;
// Validators attest at L1 heights that are multiples of this (the protocol default).
const CHECKPOINT_INTERVAL = BigInt(process.env.CHECKPOINT_INTERVAL ?? "5");
const ENCRYPTION_PUB_KEY = process.env.ENCRYPTION_PUB_KEY as Hex | undefined;

// The hub address the running node's --private-domain-sequencer flag points at.
// Must equal CREATE(admin, 1): the admin's first two L1 transactions ever deploy the hub's
// implementation and then the hub itself, its proxy.
const EXPECTED_HUB = (process.env.EXPECTED_HUB ?? "0xe7f1725E7734CE288F8367e1Bb143E90bb3F0512") as Address;

// Hardhat/Anvil dev keys, funded in the monad devnet genesis alloc.
const ADMIN_KEY = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80" as Hex; // acct 0: admin/seed/fee recipient
const VALIDATOR_KEY = "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d" as Hex; // acct 1
const ALICE_KEY = "0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a" as Hex; // acct 2: L1 depositor
const BOB_KEY = "0x7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6" as Hex; // acct 3: domain recipient
const CAROL = "0x15d34AAf54267DB7D7c367839AAf71A00a2C6A65" as Address; // acct 4: L1 withdrawal recipient
const DOMAIN_ACCESS_KEY = (process.env.DOMAIN_ACCESS_KEY ?? ADMIN_KEY) as Hex;

const DEPOSIT = 100n * 10n ** 18n;
const WITHDRAWAL = 40n * 10n ** 18n;
// Gas the deposit's protocol delivery (bridged token deployment + mint) is paid for.
const DELIVERY_GAS = 2_500_000n;

const admin = privateKeyToAccount(ADMIN_KEY);
const validator = privateKeyToAccount(VALIDATOR_KEY);
const alice = privateKeyToAccount(ALICE_KEY);
const bob = privateKeyToAccount(BOB_KEY);

function step(label: string) {
  console.log(`\n=== ${label} ===`);
}

/** `<chain id>.<EIP-712 signature over DomainAccessToken(uint64 chainId)>`, the domain route's access token. */
async function domainAccessToken(key: Hex, chainId: bigint): Promise<string> {
  const signature = await privateKeyToAccount(key).signTypedData({
    domain: { name: "Monad Domain RPC", version: "1", chainId: Number(chainId) },
    types: { DomainAccessToken: [{ name: "chainId", type: "uint64" }] },
    primaryType: "DomainAccessToken",
    message: { chainId },
  });
  return `${chainId}.${signature}`;
}

const domainClients = new Map<Hex, PublicClient>();

/** A domain client whose requests carry `key`'s access token; eth_call runs as that signer. */
function domainAs(key: Hex): PublicClient {
  let client = domainClients.get(key);
  if (!client) {
    const chain = defineChain({
      id: Number(DOMAIN_CHAIN_ID),
      name: `domain-${DOMAIN_CHAIN_ID}`,
      nativeCurrency: { name: "MON", symbol: "MON", decimals: 18 },
      rpcUrls: { default: { http: [DOMAIN_RPC_URL] } },
    });
    const token = domainAccessToken(key, DOMAIN_CHAIN_ID);
    // Batching sends each page of `domainMessageIds` reads as one JSON-RPC request.
    const transport = http(DOMAIN_RPC_URL, {
      batch: true,
      fetchFn: async (input, init) => {
        const headers = new Headers(init?.headers);
        headers.set("X-Authorization-Token", await token);
        return fetch(input, { ...init, headers });
      },
    });
    client = createPublicClient({ chain, transport });
    domainClients.set(key, client);
  }
  return client;
}

/** Waits until the domain has executed the sequenced transaction and returns its receipt. */
async function domainReceipt(domain: PublicClient, hash: Hex, label: string) {
  return retry(
    `${label} domain receipt`,
    async () => domain.getTransactionReceipt({ hash }).catch(() => null),
    (r) => r !== null,
    90_000,
  );
}

/** Waits for the domain receipt of a sequenced transaction and asserts that it succeeded. */
async function waitForDomainTx(domain: PublicClient, hash: Hex, label: string) {
  const receipt = await domainReceipt(domain, hash, label);
  if (receipt.status !== "success") {
    throw new Error(`${label}: domain transaction reverted (hash ${hash})`);
  }
  console.log(`  domain receipt ok: ${label} (block ${receipt.blockNumber}, gasUsed ${receipt.gasUsed})`);
  return receipt;
}

/** Waits for the domain receipt of a sequenced transaction and asserts that it reverted. */
async function expectDomainRevert(domain: PublicClient, hash: Hex, label: string) {
  const receipt = await domainReceipt(domain, hash, label);
  if (receipt.status !== "reverted") {
    throw new Error(`${label}: expected the domain transaction to revert, receipt status is ${receipt.status}`);
  }
  console.log(
    `  domain receipt reverted as expected: ${label} (block ${receipt.blockNumber}, gasUsed ${receipt.gasUsed})`,
  );
  return receipt;
}

/**
 * Runs a domain eth_call and asserts that the client denied it. A denial surfaces as a
 * plain revert; "private domain is not configured" instead means the RPC was started
 * without `--private-domain-spoke` for this domain and is reported as a failure.
 */
async function expectCallDenied(label: string, fn: () => Promise<unknown>) {
  let value: unknown;
  try {
    value = await fn();
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    if (message.includes("not configured")) {
      throw new Error(`${label}: ${message.split("\n")[0]}`);
    }
    console.log(`  denied as expected: ${label} (${message.split("\n")[0]})`);
    return;
  }
  throw new Error(`${label}: expected the call to be denied, it returned ${String(value)}`);
}

/** Asserts that the domain RPC refuses a request with -32007 Forbidden. */
async function expectForbidden(label: string, fn: () => Promise<unknown>) {
  try {
    await fn();
  } catch (error) {
    if (error instanceof BaseError && error.walk((e) => (e as { code?: unknown }).code === -32007)) {
      console.log(`  forbidden as expected: ${label}`);
      return;
    }
    throw error;
  }
  throw new Error(`${label}: expected the domain RPC to refuse it as Forbidden`);
}

async function main() {
  // --- Clients ---
  const l1Chain = await fetchL1Chain(L1_RPC_URL);
  const l1ChainId = l1Chain.id;
  const l1 = createPublicClient({ chain: l1Chain, transport: http(L1_RPC_URL) });
  const domain = domainAs(DOMAIN_ACCESS_KEY);
  const adminWallet = createWalletClient({ account: admin, chain: l1Chain, transport: http(L1_RPC_URL) });
  const aliceWallet = createWalletClient({ account: alice, chain: l1Chain, transport: http(L1_RPC_URL) });
  const validatorWallet = createWalletClient({ account: validator, chain: l1Chain, transport: http(L1_RPC_URL) });

  console.log("L1 chain id:", l1ChainId);
  console.log("domain chain id:", DOMAIN_CHAIN_ID.toString());
  console.log(
    "encryption public key:",
    ENCRYPTION_PUB_KEY
      ? `${ENCRYPTION_PUB_KEY.slice(0, 12)}… (sequenced transactions are encrypted)`
      : "none (plaintext)",
  );
  const domainReportedChainId = await domain.getChainId();
  if (BigInt(domainReportedChainId) !== DOMAIN_CHAIN_ID) {
    throw new Error(`domain RPC reports chain id ${domainReportedChainId}, expected ${DOMAIN_CHAIN_ID}`);
  }

  const hubArt = loadArtifact("DomainHub.sol", "DomainHub");
  const l1BridgeArt = loadArtifact("L1Bridge.sol", "L1Bridge");
  const spokeArt = loadArtifact("DomainSpoke.sol", "DomainSpoke");
  const domainBridgeArt = loadArtifact("DomainBridge.sol", "DomainBridge");
  const bridgedArt = loadArtifact("BridgedERC20.sol", "BridgedERC20");
  const tokenArt = loadArtifact("TestERC20.sol", "TestERC20");
  const rulesArt = loadArtifact("DomainAccessRules.sol", "DomainAccessRules");
  const BALANCE_OF = toFunctionSelector("balanceOf(address)");
  const ALLOWANCE = toFunctionSelector("allowance(address,address)");
  const SUBJECT_MATCH = 1; // DomainAccessRules.AccessMode.SubjectMatch

  const confirm = async (hash: Hex, label: string) => {
    const receipt = await l1.waitForTransactionReceipt({ hash });
    if (receipt.status !== "success") throw new Error(`${label}: L1 transaction reverted (${hash})`);
    console.log(`  L1 tx ok: ${label} (block ${receipt.blockNumber})`);
    return receipt;
  };

  // -------------------------------------------------------------------------
  step("1. domain setup (hub + L1Bridge on L1, spoke + policy + bridge seeded via sequencing)");
  // -------------------------------------------------------------------------
  const adminNonce = await l1.getTransactionCount({ address: admin.address });
  if (adminNonce !== 0) {
    throw new Error(
      `admin ${admin.address} has L1 nonce ${adminNonce}; expected 0 so the hub lands at ${EXPECTED_HUB} ` +
        `(the address baked into the node's --private-domain-sequencer flag). Restart from a fresh chain.`,
    );
  }
  const hubDeployBlock = await l1.getBlockNumber();

  // The client consults the configured spoke before every domain call and fails closed
  // while the spoke has no code, so on a fresh chain even a plain call to an EOA is denied.
  await expectCallDenied("domain eth_call before the spoke exists (fail closed)", () =>
    domain.call({ to: admin.address, data: "0x", account: admin.address }),
  );

  const setup = await setupDomain({
    l1RpcUrl: L1_RPC_URL,
    adminKey: ADMIN_KEY,
    domainChainId: DOMAIN_CHAIN_ID,
    validators: [validator.address],
    quorum: 1n,
    checkpointInterval: CHECKPOINT_INTERVAL,
    encryptionPubKey: ENCRYPTION_PUB_KEY,
  });
  const { hub, l1Bridge, spoke, domainBridge } = setup;
  const rules = setup.initialTokenPolicy;
  const sequence = async (senderKey: Hex, to: Address | undefined, data: Hex, gas = 300_000n) =>
    sequenceTransaction({
      l1RpcUrl: L1_RPC_URL,
      hub,
      domainChainId: DOMAIN_CHAIN_ID,
      senderKey,
      to,
      data,
      gas,
      nonce: await domain.getTransactionCount({ address: privateKeyToAccount(senderKey).address }),
      encryptionPubKey: ENCRYPTION_PUB_KEY,
    });
  if (hub.toLowerCase() !== EXPECTED_HUB.toLowerCase()) {
    throw new Error(`hub deployed at ${hub}, but the node's scanner watches ${EXPECTED_HUB} — aborting`);
  }

  // The node's scanner should have executed the seeded spoke, policy and bridge creations.
  await retry(
    "spoke code on domain",
    () => domain.getCode({ address: spoke }),
    (c) => !!c && c !== "0x",
    90_000,
  );
  await retry(
    "bridge code on domain",
    () => domain.getCode({ address: domainBridge }),
    (c) => !!c && c !== "0x",
    90_000,
  );
  console.log("  spoke + domain bridge code present on the domain");

  // -------------------------------------------------------------------------
  step("2. L1 token setup (deploy TestERC20, mint to alice, allowlist)");
  // -------------------------------------------------------------------------
  const tokenDeployHash = await aliceWallet.deployContract({ abi: tokenArt.abi, bytecode: tokenArt.bytecode });
  const tokenReceipt = await confirm(tokenDeployHash, "deploy TestERC20");
  const token = tokenReceipt.contractAddress;
  if (!token) throw new Error("TestERC20 deployment receipt has no contract address");
  console.log("  TestERC20:", token);

  await confirm(
    await aliceWallet.writeContract({
      address: token,
      abi: tokenArt.abi,
      functionName: "mint",
      args: [alice.address, 1000n * 10n ** 18n],
    }),
    "mint 1000 TEST to alice",
  );
  await confirm(
    await aliceWallet.writeContract({
      address: token,
      abi: tokenArt.abi,
      functionName: "approve",
      args: [l1Bridge, 2n ** 256n - 1n],
    }),
    "alice approves L1Bridge",
  );
  await confirm(
    await adminWallet.writeContract({
      address: l1Bridge,
      abi: l1BridgeArt.abi,
      functionName: "setTokenAllowed",
      args: [token, true],
    }),
    "allowlist TestERC20",
  );

  // -------------------------------------------------------------------------
  step("3. deposit: alice locks 100 TEST on the L1 for bob on the domain");
  // -------------------------------------------------------------------------
  const deliveryFee = DELIVERY_GAS * (await readDomainGasPrice(l1, hub));
  await confirm(
    await aliceWallet.writeContract({
      address: l1Bridge,
      abi: l1BridgeArt.abi,
      functionName: "bridgeToDomain",
      args: [bob.address, token, DEPOSIT],
      value: deliveryFee,
    }),
    "bridgeToDomain(bob, TEST, 100)",
  );

  // Off-chain listener: index the recorded L1 -> domain message from hub events.
  // eth_getLogs can lag the receipt path by a few blocks, so poll until the event shows up.
  const [deposit] = await retry(
    "L1MessageRecorded event",
    async () =>
      fetchL1Messages(l1, DOMAIN_CHAIN_ID, { fromBlock: hubDeployBlock, toBlock: await l1.getBlockNumber() }, hub),
    (batch): batch is [(typeof batch)[number]] => batch.length === 1,
  );
  console.log(`  listener indexed L1MessageRecorded (nonce ${deposit.message.nonce}, hash ${deposit.messageHash})`);

  // Delivery is protocol-driven: the node derives a system transaction from the recorded
  // event (spoke.relayL1Message from the reserved system sender, in event order) and
  // injects it into the derived domain block. Nothing to submit — watch the spoke's
  // delivery queue until the message lands.
  let delivery: L1DeliveryStatus;
  try {
    delivery = await retry(
      "protocol delivery of the deposit message",
      () => l1MessageDeliveryStatus(domain, deposit, spoke),
      (status) => status !== "pending",
      120_000,
    );
  } catch (error) {
    throw new Error(
      `the domain never delivered the deposit message (nonce ${deposit.message.nonce}). ` +
        `The node must inject one system transaction per hub L1MessageRecorded event ` +
        `(spoke.relayL1Message from spoke.SYSTEM_RELAYER, in event order); if the running ` +
        `node does not support system-transaction injection yet, the deposit leg cannot ` +
        `complete. (${error instanceof Error ? error.message : String(error)})`,
    );
  }
  if (delivery === "failed") {
    throw new Error(
      `deposit delivered but the bridge call reverted (failedL1Messages[${deposit.messageHash}] is set); ` +
        `re-executable permissionlessly via spoke.retryL1Message with the message preimage`,
    );
  }
  console.log("  protocol delivered the message (spoke.nextL1Nonce advanced past it)");

  const bridgedToken = (await domain.readContract({
    address: domainBridge,
    abi: domainBridgeArt.abi,
    functionName: "bridgedTokens",
    args: [token],
  })) as Address;
  const bridgedPolicyOwner = (await domain.readContract({
    address: spoke,
    abi: spokeArt.abi,
    functionName: "policyOwners",
    args: [bridgedToken],
  })) as Address;
  const bridgedPolicy = (await domain.readContract({
    address: spoke,
    abi: spokeArt.abi,
    functionName: "accessPolicies",
    args: [bridgedToken],
  })) as Address;
  if (
    bridgedPolicyOwner.toLowerCase() !== setup.tokenPolicyOwner.toLowerCase() ||
    bridgedPolicy.toLowerCase() !== setup.initialTokenPolicy.toLowerCase()
  ) {
    throw new Error("bridged token did not register its configured policy owner and initial policy");
  }

  // The shared policy starts open; the policy owner configures each token's read rules.
  const openBridgedBalance = await domainAs(ALICE_KEY).readContract({
    address: bridgedToken,
    abi: bridgedArt.abi,
    functionName: "balanceOf",
    args: [bob.address],
    account: alice.address,
  });
  if (openBridgedBalance !== DEPOSIT) throw new Error("unconfigured bridged token balance should be readable");
  for (const [selector, subjects] of [
    [BALANCE_OF, 0b1],
    [ALLOWANCE, 0b11],
  ] as const) {
    const restrictRead = await sequence(
      ADMIN_KEY,
      rules,
      encodeFunctionData({
        abi: rulesArt.abi,
        functionName: "setAccessControl",
        args: [bridgedToken, selector, SUBJECT_MATCH, subjects],
      }),
    );
    await waitForDomainTx(domain, restrictRead.domainTxHash, `rules.setAccessControl(bridgedToken, ${selector})`);
  }
  const bobBalance = (await domainAs(BOB_KEY).readContract({
    address: bridgedToken,
    abi: bridgedArt.abi,
    functionName: "balanceOf",
    args: [bob.address],
    account: bob.address,
  })) as bigint;
  console.log(`  bridged token ${bridgedToken}, bob balance on domain: ${bobBalance}`);
  if (bobBalance !== DEPOSIT) throw new Error(`deposit mismatch: bob has ${bobBalance}, expected ${DEPOSIT}`);
  await expectCallDenied("alice -> bridgedToken.balanceOf(bob)", () =>
    domainAs(ALICE_KEY).readContract({
      address: bridgedToken,
      abi: bridgedArt.abi,
      functionName: "balanceOf",
      args: [bob.address],
      account: alice.address,
    }),
  );
  const readBridgedAllowance = (key: Hex) =>
    domainAs(key).readContract({
      address: bridgedToken,
      abi: bridgedArt.abi,
      functionName: "allowance",
      args: [bob.address, alice.address],
      account: privateKeyToAccount(key).address,
    });
  if ((await readBridgedAllowance(BOB_KEY)) !== 0n || (await readBridgedAllowance(ALICE_KEY)) !== 0n) {
    throw new Error("unexpected bridged token allowance");
  }
  await expectCallDenied("admin -> bridgedToken.allowance(bob, alice)", () => readBridgedAllowance(ADMIN_KEY));
  console.log("  ✅ L1 -> domain deposit complete");

  // -------------------------------------------------------------------------
  step("4. withdrawal: bob burns 40 TEST on the domain for carol on the L1");
  // -------------------------------------------------------------------------
  const bridgeToL1 = await sequenceTransaction({
    l1RpcUrl: L1_RPC_URL,
    hub,
    domainChainId: DOMAIN_CHAIN_ID,
    senderKey: BOB_KEY,
    to: domainBridge,
    data: encodeFunctionData({
      abi: domainBridgeArt.abi,
      functionName: "bridgeToL1",
      args: [CAROL, token, WITHDRAWAL, generateMessageSalt()],
    }),
    gas: 500_000n,
    nonce: await domain.getTransactionCount({ address: bob.address }),
    encryptionPubKey: ENCRYPTION_PUB_KEY,
  });
  console.log("  sequenced domainBridge.bridgeToL1:", bridgeToL1.domainTxHash);
  // Bob's receipt leaves out the spoke's log, which names no account, but keeps the bridge's
  // event with the message ID.
  const burnReceipt = await waitForDomainTx(domainAs(BOB_KEY), bridgeToL1.domainTxHash, "domainBridge.bridgeToL1");
  const [withdrawalLog] = parseEventLogs({
    abi: domainBridgeArt.abi,
    eventName: "WithdrawalInitiated",
    logs: burnReceipt.logs,
  });
  if (!withdrawalLog) throw new Error("bob's bridgeToL1 receipt has no WithdrawalInitiated log");
  const { messageId } = withdrawalLog.args as { messageId: Hex };
  const context: MessageContext = { l1ChainId: BigInt(l1ChainId), hub };

  // The validator attests the first scheduled checkpoint at or above the burn's block: the
  // hash of the domain's last block there plus the root of every message recorded since the previous
  // checkpoint. Finality on the devnet trails the head by a few blocks, so wait for the slot
  // to finalize before reading the domain state there.
  const interval = BigInt(
    await l1.readContract({
      address: hub,
      abi: HUB_CHECKPOINT_ABI,
      functionName: "checkpointIntervals",
      args: [DOMAIN_CHAIN_ID],
    }),
  );
  const checkpointHeight = ((burnReceipt.blockNumber + interval - 1n) / interval) * interval;
  await retry(
    `L1 block ${checkpointHeight} finalized`,
    () => l1.getBlock({ blockTag: "finalized" }).then((b) => b.number),
    (finalized) => finalized >= checkpointHeight,
    120_000,
  );
  const checkpoint = await buildCheckpoint({
    l1,
    domain,
    hub,
    spoke,
    domainChainId: DOMAIN_CHAIN_ID,
    height: checkpointHeight,
  });
  if (checkpoint.toNonce !== checkpoint.fromNonce + 1n) {
    throw new Error(
      `expected exactly one recorded message in the batch, got [${checkpoint.fromNonce}, ${checkpoint.toNonce})`,
    );
  }
  console.log(`  checkpoint ${checkpointHeight}: block hash ${checkpoint.blockHash}, anchor ${checkpoint.anchor}`);
  const attestation = await attestCheckpoint({
    l1,
    submitter: validatorWallet,
    chain: l1Chain,
    hub,
    checkpoint,
    validatorKeys: [VALIDATOR_KEY],
  });
  if (!attestation.advanced) throw new Error("hub did not advance after the single validator signed (quorum 1)");
  console.log(`  hub.submitStateSignature ok (${attestation.submitted[0]}); hub attested block ${checkpointHeight}`);

  // Anyone rebuilds the attested batch from the hub's event, the spoke's events and state. The
  // node serves a block's logs a little after its receipt, so poll for the attestation event.
  const batch = await retry(
    "attested batch covering the withdrawal",
    async () =>
      findBatchForNonce(l1, domain, hub, spoke, DOMAIN_CHAIN_ID, checkpoint.fromNonce, {
        fromBlock: hubDeployBlock,
        toBlock: await l1.getBlockNumber(),
      }),
    (found) => found !== null,
    60_000,
  );
  const withdrawalBatch = await fetchDomainBatch(domain, spoke, batch, context, { scanFromBlock: hubDeployBlock });
  console.log(
    `  rebuilt batch [${batch.fromNonce}, ${batch.toNonce}) from blocks (${batch.fromBlock}, ${batch.toBlock}]`,
  );
  const withdrawalProof = proveMessage(withdrawalBatch, messageId);
  if (withdrawalProof.anchor !== checkpoint.anchor) {
    throw new Error(`rebuilt anchor ${withdrawalProof.anchor} differs from the attested ${checkpoint.anchor}`);
  }
  const anchorOnHub = await l1.readContract({
    address: hub,
    abi: hubArt.abi,
    functionName: "domainAnchors",
    args: [DOMAIN_CHAIN_ID, withdrawalProof.anchor],
  });
  if (!anchorOnHub) throw new Error("withdrawal anchor not recorded on the hub after quorum");

  // Anyone proves and relays the withdrawal through the hub (alice does).
  await confirm(
    await aliceWallet.writeContract({
      address: hub,
      abi: hubArt.abi,
      functionName: "relayDomainMessage",
      args: [withdrawalProof.message, withdrawalProof.anchor, withdrawalProof.proof],
      // Caller-selected budget for this test token's callback. Estimating the hub call
      // alone can underestimate gas because a failed delivery also returns successfully.
      gas: 500_000n,
    }),
    "hub.relayDomainMessage",
  );
  const withdrawalStatus = await domainMessageDeliveryStatus(l1, withdrawalProof.message, context);
  if (withdrawalStatus !== "delivered") {
    throw new Error(`withdrawal delivery ${withdrawalStatus}; failed calls can be retried via hub.retryDomainMessage`);
  }

  // -------------------------------------------------------------------------
  step("5. access control: the client calls spoke.canCall before every domain call frame");
  // -------------------------------------------------------------------------
  const readerArt = loadArtifact("BalanceReader.sol", "BalanceReader");
  const PRIVATE_SUPPLY = 1000n * 10n ** 18n;

  // These examples use spoke.deployContract; bridged tokens instead register during construction.
  const deployViaSpoke = async (
    initCode: Hex,
    label: string,
    policyOwner: Address = admin.address,
  ): Promise<Address> => {
    const spokeNonce = await domain.getTransactionCount({ address: spoke });
    const predicted = getContractAddress({ from: spoke, nonce: BigInt(spokeNonce) });
    const seq = await sequence(
      ADMIN_KEY,
      spoke,
      encodeFunctionData({ abi: spokeArt.abi, functionName: "deployContract", args: [initCode, policyOwner] }),
      3_000_000n,
    );
    const receipt = await waitForDomainTx(
      domain,
      seq.domainTxHash,
      `spoke.deployContract(${label}, policyOwner=${policyOwner})`,
    );
    const [log] = parseEventLogs({ abi: spokeArt.abi, eventName: "ContractDeployed", logs: receipt.logs });
    const emitted = (log?.args as { target?: Address } | undefined)?.target;
    if (emitted && emitted.toLowerCase() !== predicted.toLowerCase()) {
      throw new Error(`${label}: ContractDeployed target ${emitted} != CREATE(spoke, ${spokeNonce}) = ${predicted}`);
    }
    const deployed = emitted ?? predicted;
    if (!emitted) console.log(`  (no ContractDeployed log in the domain receipt; using CREATE(spoke, ${spokeNonce}))`);
    await retry(
      `${label} code`,
      () => domain.getCode({ address: deployed }),
      (c) => !!c && c !== "0x",
      30_000,
    );
    const owner = (await domain.readContract({
      address: spoke,
      abi: spokeArt.abi,
      functionName: "policyOwners",
      args: [deployed],
    })) as Address;
    if (owner.toLowerCase() !== policyOwner.toLowerCase())
      throw new Error(`${label}: policy owner is ${owner}, expected ${policyOwner}`);
    console.log(`  ${label} deployed through the spoke at ${deployed} (policy owner: ${policyOwner})`);
    return deployed;
  };
  const privateToken = await deployViaSpoke(tokenArt.bytecode, "TestERC20");
  const reader = await deployViaSpoke(readerArt.bytecode, "BalanceReader");

  const mint = await sequence(
    ADMIN_KEY,
    privateToken,
    encodeFunctionData({ abi: tokenArt.abi, functionName: "mint", args: [alice.address, PRIVATE_SUPPLY] }),
  );
  await waitForDomainTx(domain, mint.domainTxHash, "privateToken.mint(alice, 1000)");

  const balanceOfData = (subject: Address) =>
    encodeFunctionData({ abi: tokenArt.abi, functionName: "balanceOf", args: [subject] });
  const readBalance = (fromKey: Hex, subject: Address) =>
    domainAs(fromKey).readContract({
      address: privateToken,
      abi: tokenArt.abi,
      functionName: "balanceOf",
      args: [subject],
      account: privateKeyToAccount(fromKey).address,
    }) as Promise<bigint>;

  // No policy yet: canCall returns true for everyone, so bob can read alice's balance.
  const openRead = await readBalance(BOB_KEY, alice.address);
  if (openRead !== PRIVATE_SUPPLY)
    throw new Error(`unrestricted read returned ${openRead}, expected ${PRIVATE_SUPPLY}`);
  console.log(`  before any policy, bob reads alice's balance: ${openRead}`);

  // Naming the rule table changes nothing until a rule is stored for the selector.
  const namePolicy = await sequence(
    ADMIN_KEY,
    spoke,
    encodeFunctionData({ abi: spokeArt.abi, functionName: "setAccessPolicy", args: [privateToken, rules] }),
  );
  await waitForDomainTx(domain, namePolicy.domainTxHash, "spoke.setAccessPolicy(privateToken, rules)");
  const namedPolicy = (await domain.readContract({
    address: spoke,
    abi: spokeArt.abi,
    functionName: "accessPolicies",
    args: [privateToken],
  })) as Address;
  if (namedPolicy.toLowerCase() !== rules.toLowerCase())
    throw new Error(`accessPolicies(privateToken) is ${namedPolicy}, expected ${rules}`);
  const openUnderPolicy = await readBalance(BOB_KEY, alice.address);
  if (openUnderPolicy !== PRIVATE_SUPPLY)
    throw new Error(`read under a policy without rules returned ${openUnderPolicy}`);
  console.log("  policy named, no rule yet: bob still reads alice's balance");

  // The policy owner restricts balanceOf to its subject (word 0, mask 0b1); approved readers bypass the rule.
  const restrict = await sequence(
    ADMIN_KEY,
    rules,
    encodeFunctionData({
      abi: rulesArt.abi,
      functionName: "setAccessControl",
      args: [privateToken, BALANCE_OF, SUBJECT_MATCH, 0b1],
    }),
  );
  await waitForDomainTx(
    domain,
    restrict.domainTxHash,
    "rules.setAccessControl(privateToken, balanceOf, SubjectMatch, word 0)",
  );
  const [ruleMode, ruleSubjects] = (await domain.readContract({
    address: rules,
    abi: rulesArt.abi,
    functionName: "accessControl",
    args: [privateToken, BALANCE_OF],
  })) as [number, number];
  if (ruleMode !== SUBJECT_MATCH || ruleSubjects !== 0b1)
    throw new Error(`rule not stored: (${ruleMode}, ${ruleSubjects})`);

  // The spoke's own verdicts, read directly.
  const verdict = (caller: Address, subject: Address) =>
    domain.readContract({
      address: spoke,
      abi: spokeArt.abi,
      functionName: "canCall",
      args: [caller, privateToken, balanceOfData(subject)],
    }) as Promise<boolean>;
  if ((await verdict(alice.address, alice.address)) !== true)
    throw new Error("canCall(alice, token, balanceOf(alice)) should be true");
  if ((await verdict(bob.address, alice.address)) !== false)
    throw new Error("canCall(bob, token, balanceOf(alice)) should be false");
  console.log("  spoke.canCall: alice->balanceOf(alice) true, bob->balanceOf(alice) false");

  // eth_call on the domain route runs the same check with caller = `from`.
  const aliceOwn = await readBalance(ALICE_KEY, alice.address);
  if (aliceOwn !== PRIVATE_SUPPLY) throw new Error(`alice's own read returned ${aliceOwn}`);
  console.log(`  eth_call alice -> balanceOf(alice): ${aliceOwn}`);
  const bobOwn = await readBalance(BOB_KEY, bob.address);
  if (bobOwn !== 0n) throw new Error(`bob's own read returned ${bobOwn}`);
  console.log(`  eth_call bob -> balanceOf(bob): ${bobOwn}`);
  await expectCallDenied("eth_call bob -> balanceOf(alice)", () => readBalance(BOB_KEY, alice.address));
  await expectCallDenied("eth_call admin (policy owner, no grant) -> balanceOf(alice)", () =>
    readBalance(ADMIN_KEY, alice.address),
  );
  const supply = (await domainAs(BOB_KEY).readContract({
    address: privateToken,
    abi: tokenArt.abi,
    functionName: "totalSupply",
    account: bob.address,
  })) as bigint;
  if (supply !== PRIVATE_SUPPLY) throw new Error(`totalSupply (unrestricted selector) returned ${supply}`);
  console.log(`  eth_call bob -> totalSupply() (unrestricted selector): ${supply}`);

  // A two-party view: allowance(owner, spender) is readable by either party (argument words 0
  // and 1) and by nobody else, the policy owner included.
  const bothParties = await sequence(
    ADMIN_KEY,
    rules,
    encodeFunctionData({
      abi: rulesArt.abi,
      functionName: "setAccessControl",
      args: [privateToken, ALLOWANCE, SUBJECT_MATCH, 0b11],
    }),
  );
  await waitForDomainTx(
    domain,
    bothParties.domainTxHash,
    "rules.setAccessControl(privateToken, allowance, SubjectMatch, words 0|1)",
  );
  const readAllowance = (fromKey: Hex) =>
    domainAs(fromKey).readContract({
      address: privateToken,
      abi: tokenArt.abi,
      functionName: "allowance",
      args: [alice.address, bob.address],
      account: privateKeyToAccount(fromKey).address,
    }) as Promise<bigint>;
  const ownerRead = await readAllowance(ALICE_KEY);
  const spenderRead = await readAllowance(BOB_KEY);
  if (ownerRead !== 0n || spenderRead !== 0n)
    throw new Error(`allowance reads returned ${ownerRead} / ${spenderRead}, expected 0 (nothing approved)`);
  console.log("  eth_call allowance(alice, bob): readable by alice (owner) and by bob (spender)");
  await expectCallDenied("eth_call admin (policy owner and RPC operator, neither party) -> allowance(alice, bob)", () =>
    readAllowance(ADMIN_KEY),
  );

  // Sequenced transactions: a denied frame reverts the whole transaction.
  const bobDirect = await sequence(BOB_KEY, privateToken, balanceOfData(alice.address));
  await expectDomainRevert(domain, bobDirect.domainTxHash, "bob -> privateToken.balanceOf(alice)");
  const aliceDirect = await sequence(ALICE_KEY, privateToken, balanceOfData(alice.address));
  await waitForDomainTx(domain, aliceDirect.domainTxHash, "alice -> privateToken.balanceOf(alice)");

  // Nested call: the reader contract is the caller the client authenticates, and its
  // try/catch cannot hide the denial — the client reverts the transaction at the root.
  const tryReadAlice = encodeFunctionData({
    abi: readerArt.abi,
    functionName: "tryRead",
    args: [privateToken, alice.address],
  });
  const bobViaReader = await sequence(BOB_KEY, reader, tryReadAlice);
  await expectDomainRevert(
    domain,
    bobViaReader.domainTxHash,
    "bob -> reader.tryRead(privateToken, alice) [inner denial caught by try/catch]",
  );
  const aliceViaReader = await sequence(ALICE_KEY, reader, tryReadAlice);
  await expectDomainRevert(
    domain,
    aliceViaReader.domainTxHash,
    "alice -> reader.tryRead(privateToken, alice) [caller is the reader, not alice]",
  );
  const readsBeforeGrant = (await domain.readContract({
    address: reader,
    abi: readerArt.abi,
    functionName: "reads",
  })) as bigint;
  if (readsBeforeGrant !== 0n)
    throw new Error(`reader state changed by denied transactions: reads = ${readsBeforeGrant}`);

  // The policy owner approves the reader contract; nested reads of any subject now work.
  const grant = await sequence(
    ADMIN_KEY,
    rules,
    encodeFunctionData({
      abi: rulesArt.abi,
      functionName: "setReaderAllowed",
      args: [privateToken, BALANCE_OF, reader, true],
    }),
  );
  await waitForDomainTx(domain, grant.domainTxHash, "rules.setReaderAllowed(privateToken, balanceOf, reader)");
  const bobViaApprovedReader = await sequence(
    BOB_KEY,
    reader,
    encodeFunctionData({ abi: readerArt.abi, functionName: "read", args: [privateToken, alice.address] }),
  );
  await waitForDomainTx(
    domain,
    bobViaApprovedReader.domainTxHash,
    "bob -> reader.read(privateToken, alice) [reader approved]",
  );
  const lastBalance = (await domain.readContract({
    address: reader,
    abi: readerArt.abi,
    functionName: "lastBalance",
  })) as bigint;
  if (lastBalance !== PRIVATE_SUPPLY) throw new Error(`reader stored ${lastBalance}, expected ${PRIVATE_SUPPLY}`);
  console.log(`  reader.lastBalance after the approved read: ${lastBalance}`);
  const bobOwnViaReader = await sequence(
    BOB_KEY,
    reader,
    encodeFunctionData({ abi: readerArt.abi, functionName: "tryRead", args: [privateToken, bob.address] }),
  );
  await waitForDomainTx(
    domain,
    bobOwnViaReader.domainTxHash,
    "bob -> reader.tryRead(privateToken, bob) [reader approved for every subject]",
  );

  // A self-policy without canCall fails closed: every call into the token is denied.
  const unanswerable = await sequence(
    ADMIN_KEY,
    spoke,
    encodeFunctionData({ abi: spokeArt.abi, functionName: "setAccessPolicy", args: [privateToken, privateToken] }),
  );
  await waitForDomainTx(
    domain,
    unanswerable.domainTxHash,
    "spoke.setAccessPolicy(privateToken, privateToken) [no canCall: fails closed]",
  );
  await expectCallDenied("eth_call alice -> balanceOf(alice) under a policy that cannot answer", () =>
    readBalance(ALICE_KEY, alice.address),
  );

  // Clearing the policy reopens the token.
  const cleared = await sequence(
    ADMIN_KEY,
    spoke,
    encodeFunctionData({ abi: spokeArt.abi, functionName: "setAccessPolicy", args: [privateToken, zeroAddress] }),
  );
  await waitForDomainTx(domain, cleared.domainTxHash, "spoke.setAccessPolicy(privateToken, 0)");
  const reopened = await readBalance(BOB_KEY, alice.address);
  if (reopened !== PRIVATE_SUPPLY) throw new Error(`read after clearing the policy returned ${reopened}`);
  console.log("  policy cleared: bob reads alice's balance again");

  // eth_estimateGas on the domain route accounts for the canCall frames.
  const estimate = await domainAs(ALICE_KEY).estimateContractGas({
    address: privateToken,
    abi: tokenArt.abi,
    functionName: "transfer",
    args: [bob.address, 1n],
    account: alice.address,
  });
  console.log(`  eth_estimateGas alice -> privateToken.transfer(bob, 1): ${estimate}`);
  console.log("  ✅ access control enforced by the client for eth_call and sequenced transactions");

  // -------------------------------------------------------------------------
  step("6. log access: the domain RPC serves a contract's logs to its policy owner and log readers");
  // -------------------------------------------------------------------------
  // Admin is an RPC operator and bypasses every rule, so alice owns this token. Bob mints to
  // carol (a log naming neither) and admin mints to bob (a log naming bob).
  const logsFrom = await domain.getBlockNumber();
  const logToken = await deployViaSpoke(tokenArt.bytecode, "TestERC20 (log access)", alice.address);
  const mintToCarol = await sequence(
    BOB_KEY,
    logToken,
    encodeFunctionData({ abi: tokenArt.abi, functionName: "mint", args: [CAROL, 5n] }),
  );
  await waitForDomainTx(domain, mintToCarol.domainTxHash, "bob -> logToken.mint(carol, 5)");
  const mintToBob = await sequence(
    ADMIN_KEY,
    logToken,
    encodeFunctionData({ abi: tokenArt.abi, functionName: "mint", args: [bob.address, 7n] }),
  );
  await waitForDomainTx(domain, mintToBob.domainTxHash, "admin -> logToken.mint(bob, 7)");

  const tokenLogs = (key: Hex, address: Address | Address[] = logToken) =>
    domainAs(key).getLogs({ address, fromBlock: logsFrom, toBlock: "latest" });
  const ownerLogs = await retry(
    "alice's logToken logs",
    () => tokenLogs(ALICE_KEY),
    (logs) => logs.length === 2,
  );
  console.log(`  alice (policy owner) reads every logToken log: ${ownerLogs.length} Transfer logs`);
  await expectForbidden("bob -> eth_getLogs(logToken)", () => tokenLogs(BOB_KEY));
  await expectForbidden("alice -> eth_getLogs([logToken, privateToken]) [privateToken is admin's]", () =>
    tokenLogs(ALICE_KEY, [logToken, privateToken]),
  );
  const pinned = await domainAs(BOB_KEY).getLogs({
    address: logToken,
    event: parseAbiItem("event Transfer(address indexed from, address indexed to, uint256 value)"),
    args: { to: bob.address },
    fromBlock: logsFrom,
    toBlock: "latest",
  });
  if (pinned.length !== 1 || pinned[0]?.args.value !== 7n)
    throw new Error(`bob's pinned query returned ${pinned.length} logs`);
  console.log("  bob reads only the logToken Transfer that names him (topic pinning)");

  // The sender gets its receipt without the logs it may not read; the bloom covers the rest.
  const ZERO_BLOOM = `0x${"00".repeat(256)}`;
  const fullReceipt = await domain.getTransactionReceipt({ hash: mintToCarol.domainTxHash });
  const bobReceipt = () => domainAs(BOB_KEY).getTransactionReceipt({ hash: mintToCarol.domainTxHash });
  const redacted = await bobReceipt();
  if (fullReceipt.logs.length !== 1 || redacted.logs.length !== 0 || redacted.logsBloom !== ZERO_BLOOM) {
    throw new Error(
      `bob's receipt kept ${redacted.logs.length} of ${fullReceipt.logs.length} logs, bloom ${redacted.logsBloom}`,
    );
  }
  console.log("  bob's receipt for mint(carol): Transfer log removed, bloom zeroed");
  await expectForbidden("alice -> eth_getTransactionReceipt(bob's mint) [not the sender]", () =>
    domainAs(ALICE_KEY).getTransactionReceipt({ hash: mintToCarol.domainTxHash }),
  );

  // Naming bob a log reader opens the token's whole log history to him, receipts included.
  const setLogReader = async (allowed: boolean) => {
    const seq = await sequence(
      ALICE_KEY,
      spoke,
      encodeFunctionData({ abi: spokeArt.abi, functionName: "setLogReader", args: [logToken, bob.address, allowed] }),
    );
    await waitForDomainTx(domain, seq.domainTxHash, `alice -> spoke.setLogReader(logToken, bob, ${allowed})`);
  };
  await setLogReader(true);
  const readerLogs = await tokenLogs(BOB_KEY);
  if (readerLogs.length !== 2) throw new Error(`bob as log reader read ${readerLogs.length} logToken logs, expected 2`);
  const unredacted = await bobReceipt();
  if (unredacted.logs.length !== 1 || unredacted.logsBloom !== fullReceipt.logsBloom) {
    throw new Error(`bob's receipt as log reader kept ${unredacted.logs.length} logs, bloom ${unredacted.logsBloom}`);
  }
  console.log("  bob as log reader: reads both logToken logs and the full receipt");

  await setLogReader(false);
  await expectForbidden("bob -> eth_getLogs(logToken) after the grant is revoked", () => tokenLogs(BOB_KEY));
  if ((await bobReceipt()).logs.length !== 0) throw new Error("bob's receipt kept the log after the grant was revoked");
  console.log("  ✅ log access enforced by the domain RPC");

  // -------------------------------------------------------------------------
  step("7. final accounting");
  // -------------------------------------------------------------------------
  const carolBalance = (await l1.readContract({
    address: token,
    abi: tokenArt.abi,
    functionName: "balanceOf",
    args: [CAROL],
  })) as bigint;
  const lockedCollateral = (await l1.readContract({
    address: token,
    abi: tokenArt.abi,
    functionName: "balanceOf",
    args: [l1Bridge],
  })) as bigint;
  const bobAfter = (await domainAs(BOB_KEY).readContract({
    address: bridgedToken,
    abi: bridgedArt.abi,
    functionName: "balanceOf",
    args: [bob.address],
    account: bob.address,
  })) as bigint;
  const bridgedSupply = (await domain.readContract({
    address: bridgedToken,
    abi: bridgedArt.abi,
    functionName: "totalSupply",
    args: [],
  })) as bigint;

  console.log(`  carol L1 balance:        ${carolBalance} (expected ${WITHDRAWAL})`);
  console.log(`  locked collateral:       ${lockedCollateral} (expected ${DEPOSIT - WITHDRAWAL})`);
  console.log(`  bob domain balance:   ${bobAfter} (expected ${DEPOSIT - WITHDRAWAL})`);
  console.log(`  bridged total supply:    ${bridgedSupply} (expected ${DEPOSIT - WITHDRAWAL})`);

  if (carolBalance !== WITHDRAWAL) throw new Error("carol did not receive the withdrawal");
  if (lockedCollateral !== DEPOSIT - WITHDRAWAL) throw new Error("locked collateral mismatch");
  if (bobAfter !== DEPOSIT - WITHDRAWAL) throw new Error("bob domain balance mismatch");
  if (bridgedSupply !== DEPOSIT - WITHDRAWAL) throw new Error("bridged supply mismatch");

  console.log("\n✅ end-to-end deposit + withdrawal + access control succeeded");
  console.log(
    JSON.stringify({ hub, l1Bridge, spoke, domainBridge, token, bridgedToken, privateToken, reader }, null, 2),
  );
}

main().catch((error) => {
  console.error("\n❌ e2e failed:", error instanceof Error ? error.message : error);
  process.exitCode = 1;
});
