import { spawn, type ChildProcess } from "node:child_process";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import {
  createPublicClient,
  createWalletClient,
  defineChain,
  encodeAbiParameters,
  encodeDeployData,
  encodeFunctionData,
  http,
  parseAbi,
  parseEventLogs,
  type Address,
  type Hex,
  type PublicClient,
} from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { loadArtifact } from "../src/artifacts.js";
import {
  DOMAIN_RPC_AUTH_HEADER,
  DOMAIN_SPOKE,
  domainTransport,
  fetchL1Chain,
  signDomainAccessToken,
} from "../src/chain.js";
import { getDomainHeader, HUB_CHECKPOINT_ABI, oldestUnattestedPeriod } from "../src/checkpoint.js";
import { sealBlob } from "../src/encryption.js";
import { decodeDomainMessage } from "../src/message.js";
import {
  DOMAIN_MESSAGE_RECORDED_EVENT,
  domainMessageDeliveryStatus,
  fetchL1Messages,
  l1MessageDeliveryStatus,
} from "../src/prover.js";
import { HUB_INPUT_GAS_HEADROOM, readDomainGasPrice, sequenceTransaction } from "../src/sequence.js";
import { setupDomain } from "../src/setup.js";
import { retry } from "./retry.js";

/**
 * End-to-end token bridge from domain A to domain B, against a fresh single-node devnet whose
 * L1 node feeds one `monad-domain` client per domain, each with an RPC serving its own chain
 * to holders of an access token. The admin (dev account 0) must be an operator of both RPCs.
 *
 * Tokens are native to the L1 and each domain mints its own bridged representation, so the
 * value travels A -> L1 -> B over the plain message routes: a withdrawal message from A that
 * the hub executes on the L1 once its checkpoint is attested and it is proven, then an L1
 * message to B that B's client delivers as a system transaction.
 *
 * After setup the script starts the processes a deployment runs and then only acts as the user:
 *
 *   - one `npm run checkpoint` process per validator, attesting every checkpoint of its domain
 *     that covers an input (two validators with a quorum of two on A, one on B);
 *   - one `npm run relay` process per domain, proving attested messages to the hub.
 *
 *   1. setup: hub, both domains, an L1Bridge per domain, the policy and bridge of each domain
 *      seeded by sequencing their creations (the spoke is in each domain's genesis state);
 *   2. the domain RPC serves nothing without an access token, a user only her own data, and a
 *      call as the account that makes it, without state overrides;
 *   3. deposit: alice locks TEST on the L1 for domain A; A's client delivers the mint;
 *   4. withdrawal: alice burns on A, naming herself on the L1; validators attest the
 *      checkpoint, the relayer proves the message, the L1 bridge releases the tokens;
 *   5. deposit: alice locks the released tokens for bob on domain B; B's client delivers;
 *   6. the block hash the hub holds for each domain is the hash of the domain's own block;
 *   7. no checkpoint is attested while a domain records no input;
 *   8. access control: a policy on the bridged token denies bob's transfer at execution;
 *   9. the hub sends B's encryption public key to A's spoke, and A's spoke seals and records a
 *      message to B; its delivery on B is not checked;
 *  10. sealed blob: alice sends 15 from the L1 to a receiver on B, with bob's address sealed
 *      offchain for it; the receiver reads 15 and opens bob, whose address never appears on the L1.
 *
 * The clients must provide the encryption precompile: withdrawals take their salt from it, step 9
 * seals with it and step 10 opens with it. Step 8 depends on whether the client checks access at execution: it
 * reports the outcome and fails only if it is neither possible one.
 *
 * Env:
 *   L1_RPC_URL                      default http://localhost:8080
 *   DOMAIN_A_CHAIN_ID / _B_         default 85679 / 151215
 *   DOMAIN_A_RPC_URL / _B_          default http://localhost:8181 / :8182
 *   ENCRYPTION_PUB_KEY_A / _B       required: the public keys of the clients' PEMs
 *   CHECKPOINT_INTERVAL             L1 blocks between checkpoints, default 20
 *   POLL_INTERVAL_MS                how often the validators and relayers look, default 1000
 *   EXPECTED_HUB                    the hub address the clients derive from: the proxy, which
 *                                   must be CREATE(admin, 1), default 0xe7f1725E7734CE288F8367e1Bb143E90bb3F0512
 */

const L1_RPC_URL = process.env.L1_RPC_URL ?? "http://localhost:8080";
const DOMAIN_A = BigInt(process.env.DOMAIN_A_CHAIN_ID ?? String((1n << 16n) | 20143n));
const DOMAIN_B = BigInt(process.env.DOMAIN_B_CHAIN_ID ?? String((2n << 16n) | 20143n));
const DOMAIN_A_RPC_URL = process.env.DOMAIN_A_RPC_URL ?? "http://localhost:8181";
const DOMAIN_B_RPC_URL = process.env.DOMAIN_B_RPC_URL ?? "http://localhost:8182";
const ENCRYPTION_PUB_KEY_A = process.env.ENCRYPTION_PUB_KEY_A as Hex | undefined;
const ENCRYPTION_PUB_KEY_B = process.env.ENCRYPTION_PUB_KEY_B as Hex | undefined;
const CHECKPOINT_INTERVAL = BigInt(process.env.CHECKPOINT_INTERVAL ?? "20");
const POLL_INTERVAL_MS = process.env.POLL_INTERVAL_MS ?? "1000";
const EXPECTED_HUB = (process.env.EXPECTED_HUB ?? "0xe7f1725E7734CE288F8367e1Bb143E90bb3F0512") as Address;

// Hardhat/Anvil dev keys, funded in the monad devnet genesis alloc.
const ADMIN_KEY = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80" as Hex; // acct 0: admin, seed, fee recipient, operator of both domain RPCs
const VALIDATOR_A1_KEY = "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d" as Hex; // acct 1
const ALICE_KEY = "0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a" as Hex; // acct 2: the user
const BOB_KEY = "0x7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6" as Hex; // acct 3: recipient on domain B
const BOB = privateKeyToAccount(BOB_KEY).address;
const CAROL = "0x15d34AAf54267DB7D7c367839AAf71A00a2C6A65" as Address; // acct 4: receives bob's transfer
const RELAYER_A_KEY = "0x8b3a350cf5c34c9194ca85829a2df0ec3153be0318b5e2d3348e872092edffba" as Hex; // acct 5
const VALIDATOR_B_KEY = "0x92db14e403b83dfe3df233f83dfa3a0d7096f21ca9b0d6d6b8d88b2b4ec1564e" as Hex; // acct 6
const RELAYER_B_KEY = "0x4bbbf85ce3377467afe5d46f804f221813b2bb87f24d81f60f1fcdbf7cbf4356" as Hex; // acct 7
const VALIDATOR_A2_KEY = "0xdbda1821b80551c9d65939329250298aa3472ba22feea921c0cf5d620ea67b97" as Hex; // acct 8

const AMOUNT = 100n * 10n ** 18n;
// Gas a deposit's delivery is paid for: the first one on a domain also deploys the bridged token.
const DELIVERY_GAS = 2_500_000n;

const SPOKE_ABI = parseAbi([
  "function SYSTEM_RELAYER() view returns (address)",
  "function DOMAIN_CHAIN_ID() view returns (uint64)",
  "function HUB() view returns (address)",
  "function nextL1Nonce() view returns (uint256)",
  "function domainMessageCount() view returns (uint256)",
  "function encryptionPubKeys(uint64 domainChainId) view returns (bytes32)",
  "function sendDomainMessage(uint64 destinationChainId, address to, bytes data) returns (bytes32)",
]);
const HUB_STATE_ABI = parseAbi([
  "function blockHashes(uint64 domainChainId) view returns (bytes32)",
  "function l1MessageCounts(uint64 domainChainId) view returns (uint256)",
  "function minDeliveryFee(uint256 dataLength) pure returns (uint256)",
  "function sendEncryptionPubKey(uint64 domainChainId, uint64 keyChainId) payable",
  "function encryptionPubKeys(uint64 domainChainId) view returns (bytes)",
  "function sendL1Message(uint64 domainChainId, address to, bytes data) payable",
]);
const ACCESS_RULES_ABI = parseAbi([
  "function setAccessControl(address target, bytes4 selector, uint8 mode, uint16 subjectArguments)",
]);
// JSON-RPC error codes of the domain RPC.
const UNAUTHORIZED = -32006;
const FORBIDDEN = -32007;

const admin = privateKeyToAccount(ADMIN_KEY);
const alice = privateKeyToAccount(ALICE_KEY);

function step(label: string) {
  console.log(`\n=== ${label} ===`);
}

/** How long a step waits for the domain clients, validators and relayers by default. */
const WAIT_MS = 120_000;

function assertEqual<T>(actual: T, expected: T, label: string) {
  if (actual !== expected) throw new Error(`${label}: expected ${String(expected)}, got ${String(actual)}`);
  console.log(`  ok: ${label} = ${String(actual)}`);
}

/** A client of a domain's RPC that presents `key`'s access token. */
async function domainClient(chainId: bigint, url: string, key: Hex): Promise<PublicClient> {
  const chain = defineChain({
    id: Number(chainId),
    name: `domain-${chainId}`,
    nativeCurrency: { name: "MON", symbol: "MON", decimals: 18 },
    rpcUrls: { default: { http: [url] } },
  });
  return createPublicClient({
    chain,
    transport: domainTransport(url, await signDomainAccessToken(key, chainId), { batch: true }),
  });
}

/** One JSON-RPC call to a domain's RPC with the given token, returning the raw response. */
async function rawDomainCall(url: string, token: string | undefined, method: string, params: unknown[]) {
  const response = await fetch(url, {
    method: "POST",
    headers: { "content-type": "application/json", ...(token ? { [DOMAIN_RPC_AUTH_HEADER]: token } : {}) },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
  });
  return (await response.json()) as { result?: unknown; error?: { code: number; message: string } };
}

// ---------------------------------------------------------------------------
// The processes of a deployment
// ---------------------------------------------------------------------------

const OFFCHAIN_DIR = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const TSX_CLI = resolve(OFFCHAIN_DIR, "node_modules/tsx/dist/cli.mjs");
const children: ChildProcess[] = [];

/** Runs one of the offchain CLIs as its own process, prefixing every line it prints. */
function startProcess(label: string, script: string, env: Record<string, string>) {
  const child = spawn(process.execPath, [TSX_CLI, script], {
    cwd: OFFCHAIN_DIR,
    env: { ...process.env, ...env },
    stdio: ["ignore", "pipe", "pipe"],
  });
  const forward = (stream: NodeJS.ReadableStream) => {
    let pending = "";
    stream.on("data", (chunk: Buffer) => {
      const lines = (pending + chunk.toString()).split("\n");
      pending = lines.pop() ?? "";
      for (const line of lines) console.log(`    [${label}] ${line}`);
    });
  };
  if (child.stdout) forward(child.stdout);
  if (child.stderr) forward(child.stderr);
  child.on("exit", (code) => {
    if (code !== null && code !== 0) console.log(`    [${label}] exited with code ${code}`);
  });
  children.push(child);
}

function stopProcesses() {
  for (const child of children) child.kill("SIGTERM");
}

async function main() {
  if (!ENCRYPTION_PUB_KEY_A || !ENCRYPTION_PUB_KEY_B) {
    throw new Error(
      "ENCRYPTION_PUB_KEY_A and ENCRYPTION_PUB_KEY_B are required: the public keys of the two domain clients' PEMs",
    );
  }
  const l1Chain = await fetchL1Chain(L1_RPC_URL);
  const l1 = createPublicClient({ chain: l1Chain, transport: http(L1_RPC_URL) });
  const adminWallet = createWalletClient({ account: admin, chain: l1Chain, transport: http(L1_RPC_URL) });
  const aliceWallet = createWalletClient({ account: alice, chain: l1Chain, transport: http(L1_RPC_URL) });
  // The admin operates both domain RPCs, which serve an operator every method.
  const domainA = await domainClient(DOMAIN_A, DOMAIN_A_RPC_URL, ADMIN_KEY);
  const domainB = await domainClient(DOMAIN_B, DOMAIN_B_RPC_URL, ADMIN_KEY);
  console.log("L1 chain id:", l1Chain.id, "domain A:", DOMAIN_A.toString(), "domain B:", DOMAIN_B.toString());

  const l1BridgeArt = loadArtifact("L1Bridge.sol", "L1Bridge");
  const domainBridgeArt = loadArtifact("DomainBridge.sol", "DomainBridge");
  const bridgedArt = loadArtifact("BridgedERC20.sol", "BridgedERC20");
  const tokenArt = loadArtifact("TestERC20.sol", "TestERC20");

  const confirm = async (hash: Hex, label: string) => {
    const receipt = await l1.waitForTransactionReceipt({ hash });
    if (receipt.status !== "success") throw new Error(`${label}: L1 transaction reverted (${hash})`);
    console.log(`  L1 tx ok: ${label} (block ${receipt.blockNumber})`);
    return receipt;
  };

  // -------------------------------------------------------------------------
  step("1. setup: hub, domains A and B, their bridges");
  // -------------------------------------------------------------------------
  const adminNonce = await l1.getTransactionCount({ address: admin.address });
  if (adminNonce !== 0) {
    throw new Error(
      `admin ${admin.address} has L1 nonce ${adminNonce}; expected 0 so the hub's proxy lands at ${EXPECTED_HUB}, ` +
        `the address the domain clients derive from. Restart from a fresh chain.`,
    );
  }
  const scanFromBlock = await l1.getBlockNumber();
  const validatorsA = [privateKeyToAccount(VALIDATOR_A1_KEY).address, privateKeyToAccount(VALIDATOR_A2_KEY).address];
  const validatorB = privateKeyToAccount(VALIDATOR_B_KEY).address;

  const setupA = await setupDomain({
    l1RpcUrl: L1_RPC_URL,
    adminKey: ADMIN_KEY,
    domainChainId: DOMAIN_A,
    validators: validatorsA,
    quorum: 2n,
    checkpointInterval: CHECKPOINT_INTERVAL,
    encryptionPubKey: ENCRYPTION_PUB_KEY_A,
  });
  const hub = setupA.hub;
  if (hub.toLowerCase() !== EXPECTED_HUB.toLowerCase()) {
    throw new Error(`hub deployed at ${hub}, but the domain clients derive from ${EXPECTED_HUB}`);
  }
  const setupB = await setupDomain({
    l1RpcUrl: L1_RPC_URL,
    adminKey: ADMIN_KEY,
    existingHub: hub,
    domainChainId: DOMAIN_B,
    validators: [validatorB],
    quorum: 1n,
    checkpointInterval: CHECKPOINT_INTERVAL,
    encryptionPubKey: ENCRYPTION_PUB_KEY_B,
  });
  const context = { l1ChainId: BigInt(l1Chain.id), hub };

  // Each domain's client creates its db, with the spoke in it, when it derives the registering
  // L1 block; the domain's RPC comes up after that.
  for (const [name, domain, chainId, setup] of [
    ["A", domainA, DOMAIN_A, setupA],
    ["B", domainB, DOMAIN_B, setupB],
  ] as const) {
    assertEqual(
      BigInt(
        await retry(
          `domain ${name} RPC`,
          () => domain.getChainId(),
          () => true,
          WAIT_MS,
        ),
      ),
      chainId,
      `domain ${name} RPC chain id`,
    );
    await retry(
      `spoke code on ${name}`,
      () => domain.getCode({ address: DOMAIN_SPOKE }),
      (c) => !!c && c !== "0x",
      WAIT_MS,
    );
    await retry(
      `bridge code on ${name}`,
      () => domain.getCode({ address: setup.domainBridge }),
      (c) => !!c && c !== "0x",
      WAIT_MS,
    );
    assertEqual(
      BigInt(
        (await domain.readContract({
          address: DOMAIN_SPOKE,
          abi: SPOKE_ABI,
          functionName: "DOMAIN_CHAIN_ID",
        })) as bigint,
      ),
      chainId,
      `genesis spoke ${name} is bound to its domain`,
    );
    assertEqual(
      (
        (await domain.readContract({ address: DOMAIN_SPOKE, abi: SPOKE_ABI, functionName: "HUB" })) as Address
      ).toLowerCase(),
      hub.toLowerCase(),
      `genesis spoke ${name} is bound to the hub`,
    );
    console.log(
      `  domain ${name}: genesis spoke ${DOMAIN_SPOKE}, bridge ${setup.domainBridge} deployed, L1Bridge ${setup.l1Bridge}`,
    );
  }

  // -------------------------------------------------------------------------
  step("1b. the domain RPC: nothing without a token, a user's own data only");
  // -------------------------------------------------------------------------
  const aliceTokenA = await signDomainAccessToken(ALICE_KEY, DOMAIN_A);
  const aliceTokenB = await signDomainAccessToken(ALICE_KEY, DOMAIN_B);
  const adminTokenA = await signDomainAccessToken(ADMIN_KEY, DOMAIN_A);
  const spokeCall = {
    to: DOMAIN_SPOKE,
    data: encodeFunctionData({ abi: SPOKE_ABI, functionName: "domainMessageCount" }),
  };
  assertEqual(
    (await rawDomainCall(DOMAIN_A_RPC_URL, undefined, "eth_getTransactionCount", [alice.address, "latest"])).error
      ?.code,
    UNAUTHORIZED,
    "no token: rejected",
  );
  assertEqual(
    (await rawDomainCall(DOMAIN_A_RPC_URL, aliceTokenB, "eth_chainId", [])).error?.code,
    UNAUTHORIZED,
    "a token for domain B on domain A: rejected",
  );
  assertEqual(
    BigInt((await rawDomainCall(DOMAIN_A_RPC_URL, aliceTokenA, "eth_chainId", [])).result as Hex),
    DOMAIN_A,
    "alice's token: chain id",
  );
  assertEqual(
    (await rawDomainCall(DOMAIN_A_RPC_URL, aliceTokenA, "eth_getTransactionCount", [alice.address, "latest"])).result,
    "0x0",
    "alice reads her own nonce",
  );
  assertEqual(
    (await rawDomainCall(DOMAIN_A_RPC_URL, aliceTokenA, "eth_getTransactionCount", [admin.address, "latest"])).error
      ?.code,
    FORBIDDEN,
    "alice reads the admin's nonce: forbidden",
  );
  assertEqual(
    BigInt((await rawDomainCall(DOMAIN_A_RPC_URL, aliceTokenA, "eth_call", [spokeCall, "latest"])).result as Hex),
    0n,
    "alice makes a call: the spoke's message count",
  );
  const overrides = { [admin.address]: { balance: "0x1" } };
  for (const [who, accessToken] of [
    ["alice", aliceTokenA],
    ["an operator", adminTokenA],
  ] as const) {
    assertEqual(
      (await rawDomainCall(DOMAIN_A_RPC_URL, accessToken, "eth_call", [spokeCall, "latest", overrides])).error?.code,
      FORBIDDEN,
      `${who} makes a call with state overrides: forbidden`,
    );
  }
  assertEqual(
    (await rawDomainCall(DOMAIN_A_RPC_URL, aliceTokenA, "eth_getBlockByNumber", ["latest", false])).error?.code,
    FORBIDDEN,
    "alice reads a block: forbidden",
  );
  assertEqual(
    (await rawDomainCall(DOMAIN_A_RPC_URL, aliceTokenA, "eth_sendRawTransaction", ["0x"])).error?.code,
    -32601,
    "eth_sendRawTransaction: not found (transactions are sequenced on the L1)",
  );

  // -------------------------------------------------------------------------
  step("2. validators and relayers start");
  // -------------------------------------------------------------------------
  const common = { L1_RPC_URL, HUB_ADDRESS: hub, POLL_INTERVAL_MS };
  // Validators and relayers read blocks and the spoke's logs, which the domain RPC serves to
  // operators only: they present an operator's token.
  const envA = {
    ...common,
    DOMAIN_CHAIN_ID: DOMAIN_A.toString(),
    DOMAIN_RPC_URL: DOMAIN_A_RPC_URL,
    DOMAIN_RPC_KEY: ADMIN_KEY,
  };
  const envB = {
    ...common,
    DOMAIN_CHAIN_ID: DOMAIN_B.toString(),
    DOMAIN_RPC_URL: DOMAIN_B_RPC_URL,
    DOMAIN_RPC_KEY: ADMIN_KEY,
  };
  // A validator pays for its own submissions here; any funded account could.
  startProcess("validator A1", "src/checkpoint-cli.ts", {
    ...envA,
    VALIDATOR_KEYS: VALIDATOR_A1_KEY,
    SUBMITTER_KEY: VALIDATOR_A1_KEY,
  });
  startProcess("validator A2", "src/checkpoint-cli.ts", {
    ...envA,
    VALIDATOR_KEYS: VALIDATOR_A2_KEY,
    SUBMITTER_KEY: VALIDATOR_A2_KEY,
  });
  startProcess("validator B", "src/checkpoint-cli.ts", {
    ...envB,
    VALIDATOR_KEYS: VALIDATOR_B_KEY,
    SUBMITTER_KEY: VALIDATOR_B_KEY,
  });
  startProcess("relayer A", "src/relay-cli.ts", {
    ...envA,
    RELAYER_KEY: RELAYER_A_KEY,
    SCAN_FROM_BLOCK: scanFromBlock.toString(),
  });
  startProcess("relayer B", "src/relay-cli.ts", {
    ...envB,
    RELAYER_KEY: RELAYER_B_KEY,
    SCAN_FROM_BLOCK: scanFromBlock.toString(),
  });

  // -------------------------------------------------------------------------
  step("3. L1 token: deploy TestERC20, mint to alice, allow it on both L1 bridges");
  // -------------------------------------------------------------------------
  const tokenReceipt = await confirm(
    await aliceWallet.deployContract({ abi: tokenArt.abi, bytecode: tokenArt.bytecode }),
    "deploy TestERC20",
  );
  const token = tokenReceipt.contractAddress;
  if (!token) throw new Error("TestERC20 deployment receipt carries no contractAddress");
  console.log("  TestERC20:", token);
  await confirm(
    await aliceWallet.writeContract({
      address: token,
      abi: tokenArt.abi,
      functionName: "mint",
      args: [alice.address, AMOUNT],
    }),
    "mint 100 TEST to alice",
  );
  for (const [name, setup] of [
    ["A", setupA],
    ["B", setupB],
  ] as const) {
    await confirm(
      await adminWallet.writeContract({
        address: setup.l1Bridge,
        abi: l1BridgeArt.abi,
        functionName: "setTokenAllowed",
        args: [token, true],
      }),
      `allow TEST on L1Bridge ${name}`,
    );
    await confirm(
      await aliceWallet.writeContract({
        address: token,
        abi: tokenArt.abi,
        functionName: "approve",
        args: [setup.l1Bridge, 2n ** 256n - 1n],
      }),
      `alice approves L1Bridge ${name}`,
    );
  }
  const l1Balance = (account: Address) =>
    l1.readContract({
      address: token,
      abi: tokenArt.abi,
      functionName: "balanceOf",
      args: [account],
    }) as Promise<bigint>;
  /** Balance of the bridged token on a domain; zero while the domain bridge has not deployed it. */
  const domainBalance = async (domain: PublicClient, domainBridge: Address, account: Address): Promise<bigint> => {
    const bridged = (await domain.readContract({
      address: domainBridge,
      abi: domainBridgeArt.abi,
      functionName: "bridgedTokens",
      args: [token],
    })) as Address;
    if (BigInt(bridged) === 0n) return 0n;
    return (await domain.readContract({
      address: bridged,
      abi: bridgedArt.abi,
      functionName: "balanceOf",
      args: [account],
    })) as bigint;
  };
  const deliveryFee = DELIVERY_GAS * (await readDomainGasPrice(l1, hub));
  /** Locks `AMOUNT` of alice's TEST in `l1Bridge` for `recipient` on its domain. */
  const deposit = async (l1Bridge: Address, recipient: Address) => {
    const request = {
      account: alice,
      address: l1Bridge,
      abi: l1BridgeArt.abi,
      functionName: "bridgeToDomain",
      args: [recipient, token, AMOUNT],
      value: deliveryFee,
    } as const;
    // The deposit records a message for the domain: see HUB_INPUT_GAS_HEADROOM.
    return aliceWallet.writeContract({
      ...request,
      gas: (await l1.estimateContractGas(request)) + HUB_INPUT_GAS_HEADROOM,
    });
  };

  // -------------------------------------------------------------------------
  step("4. deposit: alice locks 100 TEST on the L1 for herself on domain A");
  // -------------------------------------------------------------------------
  const depositA = await confirm(await deposit(setupA.l1Bridge, alice.address), "L1BridgeA.bridgeToDomain");
  assertEqual(await l1Balance(setupA.l1Bridge), AMOUNT, "TEST locked in L1Bridge A");
  // No relayer takes part: A's client delivers the hub's message as a system transaction.
  await retry(
    "mint on domain A",
    () => domainBalance(domainA, setupA.domainBridge, alice.address),
    (b) => b === AMOUNT,
    WAIT_MS,
  );
  assertEqual(
    await domainBalance(domainA, setupA.domainBridge, alice.address),
    AMOUNT,
    "alice's bridged TEST on domain A",
  );
  const [depositMessage] = await fetchL1Messages(
    l1,
    DOMAIN_A,
    { fromBlock: depositA.blockNumber, toBlock: depositA.blockNumber },
    hub,
  );
  if (!depositMessage) throw new Error("the hub recorded no message for the deposit to domain A");
  assertEqual(
    await l1MessageDeliveryStatus(domainA, depositMessage, DOMAIN_SPOKE),
    "delivered",
    "deposit delivery status on spoke A",
  );
  // A call runs as the account that makes it, whatever sender the request names: bob holds
  // nothing on domain A, so this transfer only succeeds as alice.
  const bridgedOnA = (await domainA.readContract({
    address: setupA.domainBridge,
    abi: domainBridgeArt.abi,
    functionName: "bridgedTokens",
    args: [token],
  })) as Address;
  const transferAsBob = {
    from: BOB,
    to: bridgedOnA,
    data: encodeFunctionData({ abi: bridgedArt.abi, functionName: "transfer", args: [CAROL, 1n] }),
  };
  assertEqual(
    BigInt((await rawDomainCall(DOMAIN_A_RPC_URL, aliceTokenA, "eth_call", [transferAsBob, "latest"])).result as Hex),
    1n,
    "alice's call naming bob as its sender runs as alice",
  );
  // An operator is no exception: the admin holds nothing on domain A either.
  const transferAsAlice = { ...transferAsBob, from: alice.address };
  assertEqual(
    (await rawDomainCall(DOMAIN_A_RPC_URL, adminTokenA, "eth_call", [transferAsAlice, "latest"])).error !== undefined,
    true,
    "an operator's call naming alice as its sender runs as the operator and reverts",
  );

  // -------------------------------------------------------------------------
  step("5. withdrawal: alice burns on domain A for herself on the L1");
  // -------------------------------------------------------------------------
  const withdrawal = await sequenceTransaction({
    l1RpcUrl: L1_RPC_URL,
    hub,
    domainChainId: DOMAIN_A,
    senderKey: ALICE_KEY,
    to: setupA.domainBridge,
    data: encodeFunctionData({
      abi: domainBridgeArt.abi,
      functionName: "bridgeToL1",
      args: [alice.address, token, AMOUNT],
    }),
    gas: 500_000n,
    domainRpcUrl: DOMAIN_A_RPC_URL,
    encryptionPubKey: ENCRYPTION_PUB_KEY_A,
  });
  console.log(`  sequenced on the L1 in ${withdrawal.l1TxHash}; domain transaction ${withdrawal.domainTxHash}`);
  const withdrawalReceipt = await retry(
    "withdrawal receipt on domain A",
    () => domainA.getTransactionReceipt({ hash: withdrawal.domainTxHash }).catch(() => null),
    (r) => r !== null,
    WAIT_MS,
  );
  if (withdrawalReceipt.status !== "success") throw new Error("withdrawal: the domain transaction reverted");
  console.log(`  executed in domain block ${withdrawalReceipt.blockNumber} (gas used ${withdrawalReceipt.gasUsed})`);
  const [recorded] = parseEventLogs({ abi: [DOMAIN_MESSAGE_RECORDED_EVENT], logs: withdrawalReceipt.logs });
  if (!recorded) throw new Error("withdrawal: the spoke recorded no message");
  const message = decodeDomainMessage(recorded.args.message);
  assertEqual(message.destinationChainId, BigInt(l1Chain.id), "withdrawal destination chain");
  // Alice is served her own receipt, without its logs.
  const ownReceipt = (
    await rawDomainCall(DOMAIN_A_RPC_URL, aliceTokenA, "eth_getTransactionReceipt", [withdrawal.domainTxHash])
  ).result as { status: Hex; logs: unknown[] } | undefined;
  assertEqual(ownReceipt?.status, "0x1", "alice reads her own receipt");
  assertEqual(ownReceipt?.logs.length, 0, "logs in the receipt alice is served");
  assertEqual(
    await domainBalance(domainA, setupA.domainBridge, alice.address),
    0n,
    "alice's bridged TEST on domain A after the burn",
  );
  assertEqual(await l1Balance(alice.address), 0n, "alice's TEST on the L1 before the relay");

  // The validators attest the checkpoint that covers the message, then the relayer proves it.
  console.log(`  waiting for validators to attest message ${recorded.args.messageId} and the relayer to prove it...`);
  await retry(
    "release on the L1",
    () => l1Balance(alice.address),
    (b) => b === AMOUNT,
    180_000,
  );
  assertEqual(await l1Balance(alice.address), AMOUNT, "alice's TEST on the L1 after the relay");
  assertEqual(await l1Balance(setupA.l1Bridge), 0n, "TEST locked in L1Bridge A");
  assertEqual(await domainMessageDeliveryStatus(l1, message, context), "delivered", "withdrawal status on the hub");

  // -------------------------------------------------------------------------
  step("6. deposit: alice locks the released TEST for bob on domain B");
  // -------------------------------------------------------------------------
  const depositB = await confirm(await deposit(setupB.l1Bridge, BOB), "L1BridgeB.bridgeToDomain");
  await retry(
    "mint on domain B",
    () => domainBalance(domainB, setupB.domainBridge, BOB),
    (b) => b === AMOUNT,
    WAIT_MS,
  );
  assertEqual(await domainBalance(domainB, setupB.domainBridge, BOB), AMOUNT, "bob's bridged TEST on domain B");
  assertEqual(await l1Balance(setupB.l1Bridge), AMOUNT, "TEST locked in L1Bridge B");
  assertEqual(await l1Balance(alice.address), 0n, "alice's TEST on the L1");
  const [depositBMessage] = await fetchL1Messages(
    l1,
    DOMAIN_B,
    { fromBlock: depositB.blockNumber, toBlock: depositB.blockNumber },
    hub,
  );
  if (!depositBMessage) throw new Error("the hub recorded no message for the deposit to domain B");
  assertEqual(
    await l1MessageDeliveryStatus(domainB, depositBMessage, DOMAIN_SPOKE),
    "delivered",
    "deposit delivery status on spoke B",
  );

  // -------------------------------------------------------------------------
  step("7. the block hash the hub holds for each domain is the hash of the domain's own block");
  // -------------------------------------------------------------------------
  const attested = { A: 0n, B: 0n };
  for (const [name, domain, chainId] of [
    ["A", domainA, DOMAIN_A],
    ["B", domainB, DOMAIN_B],
  ] as const) {
    // Validators attest only the checkpoints that cover an input.
    await retry(
      `every input of domain ${name} attested`,
      () => oldestUnattestedPeriod(l1, hub, chainId),
      (period) => period === null,
      180_000,
    );
    // Read the hub at one L1 block.
    const blockNumber = await l1.getBlockNumber({ cacheTime: 0 });
    const [attestedHeight, attestedHash, stateNonce, [latestL1Block, latestDomainBlock], deliveries] =
      await Promise.all([
        l1.readContract({
          address: hub,
          abi: HUB_CHECKPOINT_ABI,
          functionName: "domainBlockNumbers",
          args: [chainId],
          blockNumber,
        }),
        l1.readContract({
          address: hub,
          abi: HUB_STATE_ABI,
          functionName: "blockHashes",
          args: [chainId],
          blockNumber,
        }),
        l1.readContract({
          address: hub,
          abi: HUB_CHECKPOINT_ABI,
          functionName: "stateNonces",
          args: [chainId],
          blockNumber,
        }),
        l1.readContract({
          address: hub,
          abi: HUB_CHECKPOINT_ABI,
          functionName: "latestDomainBlock",
          args: [chainId],
          blockNumber,
        }),
        l1.readContract({
          address: hub,
          abi: HUB_STATE_ABI,
          functionName: "l1MessageCounts",
          args: [chainId],
          blockNumber,
        }),
      ]);
    const header = await getDomainHeader({ l1, domain, hub, domainChainId: chainId }, BigInt(attestedHeight));
    if (!header) throw new Error(`domain ${name} is not registered at its attested height`);
    console.log(
      `  domain ${name}: ${stateNonce} checkpoints attested, the latest at L1 height ${attestedHeight} ` +
        `(domain block ${header.number}, derived from L1 block ${header.l1BlockNumber})`,
    );
    assertEqual(header.hash, attestedHash, `domain ${name} block hash at the attested height`);
    // The client numbers the domain's blocks exactly as the hub does.
    const clientBlock = await retry(
      `domain ${name} client at the hub's latest block`,
      () => domain.getBlockNumber({ cacheTime: 0 }),
      (n) => n >= BigInt(latestDomainBlock),
      WAIT_MS,
    );
    assertEqual(
      clientBlock,
      BigInt(latestDomainBlock),
      `domain ${name} latest block (hub: derived from L1 block ${latestL1Block})`,
    );
    assertEqual(
      (await domain.readContract({ address: DOMAIN_SPOKE, abi: SPOKE_ABI, functionName: "nextL1Nonce" })) as bigint,
      BigInt(deliveries),
      `spoke ${name} next L1 message nonce (hub recorded ${deliveries})`,
    );
    attested[name] = BigInt(stateNonce);
  }

  // -------------------------------------------------------------------------
  step("8. no checkpoint is attested while a domain records no input");
  // -------------------------------------------------------------------------
  const idleFrom = await l1.getBlockNumber({ cacheTime: 0 });
  await retry(
    "two checkpoint intervals of L1 blocks",
    () => l1.getBlockNumber({ cacheTime: 0 }),
    (n) => n >= idleFrom + 2n * CHECKPOINT_INTERVAL,
    300_000,
  );
  for (const [name, chainId] of [
    ["A", DOMAIN_A],
    ["B", DOMAIN_B],
  ] as const) {
    assertEqual(await oldestUnattestedPeriod(l1, hub, chainId), null, `domain ${name} oldest unattested period`);
    assertEqual(
      BigInt(
        await l1.readContract({ address: hub, abi: HUB_CHECKPOINT_ABI, functionName: "stateNonces", args: [chainId] }),
      ),
      attested[name],
      `domain ${name} attested checkpoints after two idle intervals`,
    );
  }

  // -------------------------------------------------------------------------
  step("9. access control at execution: a policy on the bridged token on domain B");
  // -------------------------------------------------------------------------
  const sequenceOnB = async (senderKey: Hex, to: Address, data: Hex, label: string) => {
    const sequenced = await sequenceTransaction({
      l1RpcUrl: L1_RPC_URL,
      hub,
      domainChainId: DOMAIN_B,
      senderKey,
      to,
      data,
      gas: 500_000n,
      domainRpcUrl: DOMAIN_B_RPC_URL,
      encryptionPubKey: ENCRYPTION_PUB_KEY_B,
    });
    const receipt = await retry(
      `${label} receipt on domain B`,
      () => domainB.getTransactionReceipt({ hash: sequenced.domainTxHash }).catch(() => null),
      (r) => r !== null,
      WAIT_MS,
    );
    console.log(`  ${label}: ${receipt.status} in domain block ${receipt.blockNumber}`);
    return receipt.status;
  };
  const bridgedOnB = (await domainB.readContract({
    address: setupB.domainBridge,
    abi: domainBridgeArt.abi,
    functionName: "bridgedTokens",
    args: [token],
  })) as Address;
  const transferData = (amount: bigint) =>
    encodeFunctionData({ abi: bridgedArt.abi, functionName: "transfer", args: [CAROL, amount] });
  const transferSelector = transferData(1n).slice(0, 10) as Hex;
  const READERS_ONLY = 2;
  // The admin owns the token's policy; the rule admits approved readers of `transfer` only.
  assertEqual(
    await sequenceOnB(
      ADMIN_KEY,
      setupB.initialTokenPolicy,
      encodeFunctionData({
        abi: ACCESS_RULES_ABI,
        functionName: "setAccessControl",
        args: [bridgedOnB, transferSelector, READERS_ONLY, 0],
      }),
      "setAccessControl(token, transfer, ReadersOnly)",
    ),
    "success",
    "the policy owner sets a rule",
  );
  const deniedStatus = await sequenceOnB(BOB_KEY, bridgedOnB, transferData(1n), "bob's transfer under the rule");
  const carolBalance = await domainBalance(domainB, setupB.domainBridge, CAROL);
  const accessEnforced = deniedStatus === "reverted" && carolBalance === 0n;
  if (!accessEnforced && !(deniedStatus === "success" && carolBalance === 1n)) {
    throw new Error(`access control: unexpected outcome (status ${deniedStatus}, carol holds ${carolBalance})`);
  }
  console.log(
    accessEnforced
      ? "  FOUND: the client enforces the spoke's access policies (canCall) at execution"
      : "  FOUND: the client does NOT enforce the spoke's access policies at execution: the transfer went through",
  );
  // Open the selector again; bob's transfer then goes through either way.
  assertEqual(
    await sequenceOnB(
      ADMIN_KEY,
      setupB.initialTokenPolicy,
      encodeFunctionData({
        abi: ACCESS_RULES_ABI,
        functionName: "setAccessControl",
        args: [bridgedOnB, transferSelector, 0, 0],
      }),
      "setAccessControl(token, transfer, Open)",
    ),
    "success",
    "the policy owner opens the selector",
  );
  assertEqual(
    await sequenceOnB(BOB_KEY, bridgedOnB, transferData(2n), "bob's transfer without the rule"),
    "success",
    "bob's transfer",
  );
  assertEqual(
    await domainBalance(domainB, setupB.domainBridge, CAROL),
    carolBalance + 2n,
    "carol's bridged TEST on domain B",
  );

  // The same policies decide what a user's call may read: only the account `balanceOf` names.
  const bobTokenB = await signDomainAccessToken(BOB_KEY, DOMAIN_B);
  const balanceOfCall = (account: Address) => ({
    to: bridgedOnB,
    data: encodeFunctionData({ abi: bridgedArt.abi, functionName: "balanceOf", args: [account] }),
  });
  const balanceOfSelector = balanceOfCall(BOB).data.slice(0, 10) as Hex;
  const SUBJECT_MATCH = 1;
  assertEqual(
    await sequenceOnB(
      ADMIN_KEY,
      setupB.initialTokenPolicy,
      encodeFunctionData({
        abi: ACCESS_RULES_ABI,
        functionName: "setAccessControl",
        args: [bridgedOnB, balanceOfSelector, SUBJECT_MATCH, 1],
      }),
      "setAccessControl(token, balanceOf, SubjectMatch)",
    ),
    "success",
    "the policy owner restricts balanceOf to the account it names",
  );
  const ownBalance = await rawDomainCall(DOMAIN_B_RPC_URL, bobTokenB, "eth_call", [balanceOfCall(BOB), "latest"]);
  assertEqual(BigInt(ownBalance.result as Hex) > 0n, true, "bob reads his own balance under the rule");
  const othersBalance = await rawDomainCall(DOMAIN_B_RPC_URL, bobTokenB, "eth_call", [balanceOfCall(CAROL), "latest"]);
  if (accessEnforced) {
    assertEqual(othersBalance.error !== undefined, true, "bob reads carol's balance under the rule: denied");
  }
  assertEqual(
    await sequenceOnB(
      ADMIN_KEY,
      setupB.initialTokenPolicy,
      encodeFunctionData({
        abi: ACCESS_RULES_ABI,
        functionName: "setAccessControl",
        args: [bridgedOnB, balanceOfSelector, 0, 0],
      }),
      "setAccessControl(token, balanceOf, Open)",
    ),
    "success",
    "the policy owner opens balanceOf",
  );
  await retry(
    "a checkpoint covering domain B's new inputs",
    () => l1.readContract({ address: hub, abi: HUB_CHECKPOINT_ABI, functionName: "stateNonces", args: [DOMAIN_B] }),
    (n) => BigInt(n) > attested.B,
    180_000,
  );
  console.log("  ok: domain B is attested again once it records inputs");

  // -------------------------------------------------------------------------
  step("10. domain to domain: B's encryption public key reaches A's spoke; a message from A to B");
  // -------------------------------------------------------------------------
  // The hub sends B's registered key to A's spoke as an L1 message from itself.
  const keyFee = DELIVERY_GAS * (await readDomainGasPrice(l1, hub));
  const keyRequest = {
    account: alice,
    address: hub,
    abi: HUB_STATE_ABI,
    functionName: "sendEncryptionPubKey",
    args: [DOMAIN_A, DOMAIN_B],
    value: keyFee,
  } as const;
  await confirm(
    await aliceWallet.writeContract({
      ...keyRequest,
      gas: (await l1.estimateContractGas(keyRequest)) + HUB_INPUT_GAS_HEADROOM,
    }),
    "hub.sendEncryptionPubKey(A, B)",
  );
  const storedKey = await retry(
    "B's encryption public key on spoke A",
    () =>
      domainA.readContract({
        address: DOMAIN_SPOKE,
        abi: SPOKE_ABI,
        functionName: "encryptionPubKeys",
        args: [DOMAIN_B],
      }) as Promise<Hex>,
    (key) => BigInt(key) !== 0n,
    WAIT_MS,
  );
  assertEqual(storedKey.toLowerCase(), ENCRYPTION_PUB_KEY_B.toLowerCase(), "spoke A holds B's encryption public key");

  // The spoke seals a message to another domain in the client's encryption precompile.
  const countBefore = (await domainA.readContract({
    address: DOMAIN_SPOKE,
    abi: SPOKE_ABI,
    functionName: "domainMessageCount",
  })) as bigint;
  const toDomain = await sequenceTransaction({
    l1RpcUrl: L1_RPC_URL,
    hub,
    domainChainId: DOMAIN_A,
    senderKey: ALICE_KEY,
    to: DOMAIN_SPOKE,
    data: encodeFunctionData({
      abi: SPOKE_ABI,
      functionName: "sendDomainMessage",
      args: [DOMAIN_B, BOB, "0x1234"],
    }),
    gas: 500_000n,
    domainRpcUrl: DOMAIN_A_RPC_URL,
    encryptionPubKey: ENCRYPTION_PUB_KEY_A,
  });
  const toDomainReceipt = await retry(
    "sendDomainMessage receipt on domain A",
    () => domainA.getTransactionReceipt({ hash: toDomain.domainTxHash }).catch(() => null),
    (r) => r !== null,
    WAIT_MS,
  );
  const countAfter = (await domainA.readContract({
    address: DOMAIN_SPOKE,
    abi: SPOKE_ABI,
    functionName: "domainMessageCount",
  })) as bigint;
  if (toDomainReceipt.status !== "success" || countAfter !== countBefore + 1n) {
    throw new Error(
      `domain to domain: the spoke did not seal and record the message (status ${toDomainReceipt.status}, message count ${countBefore} -> ${countAfter})`,
    );
  }
  console.log("  ok: the spoke sealed and recorded a message for domain B; delivery on B is not checked here");

  // -------------------------------------------------------------------------
  step("11. sealed blob: an L1 message carries an amount and a recipient only a contract on B can open");
  // -------------------------------------------------------------------------
  const receiverArt = loadArtifact("SealedRecipientReceiver.sol", "SealedRecipientReceiver");
  const receiverDeploy = await sequenceTransaction({
    l1RpcUrl: L1_RPC_URL,
    hub,
    domainChainId: DOMAIN_B,
    senderKey: ADMIN_KEY,
    data: encodeDeployData({ abi: receiverArt.abi, bytecode: receiverArt.bytecode, args: [DOMAIN_SPOKE] }),
    gas: 1_000_000n,
    domainRpcUrl: DOMAIN_B_RPC_URL,
    encryptionPubKey: ENCRYPTION_PUB_KEY_B,
  });
  const receiverReceipt = await retry(
    "receiver deployment receipt on domain B",
    () => domainB.getTransactionReceipt({ hash: receiverDeploy.domainTxHash }).catch(() => null),
    (r) => r !== null,
    WAIT_MS,
  );
  const receiver = receiverReceipt.contractAddress;
  if (receiverReceipt.status !== "success" || !receiver) throw new Error("sealed blob: the receiver was not deployed");
  console.log(`  receiver ${receiver} on domain B`);

  // Alice seals bob's address for the receiver offchain, to the key B published on the hub.
  const appContext = (await domainB.readContract({
    address: receiver,
    abi: receiverArt.abi,
    functionName: "APP_CONTEXT",
  })) as Hex;
  const keyB = (await l1.readContract({
    address: hub,
    abi: HUB_STATE_ABI,
    functionName: "encryptionPubKeys",
    args: [DOMAIN_B],
  })) as Hex;
  const sealedBob = await sealBlob(
    keyB,
    encodeAbiParameters([{ type: "address" }], [BOB]),
    DOMAIN_B,
    receiver,
    appContext,
  );
  const sendRequest = {
    account: alice,
    address: hub,
    abi: HUB_STATE_ABI,
    functionName: "sendL1Message",
    args: [DOMAIN_B, receiver, encodeAbiParameters([{ type: "uint256" }, { type: "bytes" }], [15n, sealedBob])],
    value: DELIVERY_GAS * (await readDomainGasPrice(l1, hub)),
  } as const;
  const sendHash = await aliceWallet.writeContract({
    ...sendRequest,
    gas: (await l1.estimateContractGas(sendRequest)) + HUB_INPUT_GAS_HEADROOM,
  });
  const sent = await confirm(sendHash, "hub.sendL1Message(B, receiver, (15, sealed bob))");
  const sentInput = (await l1.getTransaction({ hash: sendHash })).input.toLowerCase();
  if (sentInput.includes(BOB.slice(2).toLowerCase()))
    throw new Error("sealed blob: bob's address is in plaintext on the L1");
  console.log("  ok: bob's address does not appear in the L1 transaction");

  const [sealedMessage] = await fetchL1Messages(
    l1,
    DOMAIN_B,
    { fromBlock: sent.blockNumber, toBlock: sent.blockNumber },
    hub,
  );
  if (!sealedMessage) throw new Error("sealed blob: the hub recorded no message to the receiver");
  const sealedStatus = await retry(
    "delivery to the receiver on domain B",
    () => l1MessageDeliveryStatus(domainB, sealedMessage, DOMAIN_SPOKE),
    (status) => status !== "pending",
    WAIT_MS,
  );
  // The receiver reverts if the precompile does not open the recipient for it.
  assertEqual(sealedStatus, "delivered", "delivery to the receiver");
  const readReceiver = (functionName: "amount" | "recipient") =>
    domainB.readContract({ address: receiver, abi: receiverArt.abi, functionName });
  assertEqual((await readReceiver("amount")) as bigint, 15n, "amount the receiver read");
  assertEqual((await readReceiver("recipient")) as Address, BOB, "recipient the receiver opened");

  console.log("\nE2E PASSED: 100 TEST moved from alice on domain A to bob on domain B");
}

main()
  .then(() => {
    stopProcesses();
    process.exit(0);
  })
  .catch((error) => {
    stopProcesses();
    console.error("\nE2E FAILED:", error instanceof Error ? error.message : error);
    process.exit(1);
  });
