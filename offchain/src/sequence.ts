import {
  createPublicClient,
  createWalletClient,
  encodeFunctionData,
  http,
  keccak256,
  parseAbi,
  parseEventLogs,
  parseTransaction,
  size,
  type Abi,
  type Account,
  type Address,
  type ContractFunctionArgs,
  type ContractFunctionName,
  type ContractFunctionParameters,
  type EncodeFunctionDataParameters,
  type Hex,
  type LocalAccount,
  type PublicClient,
  type UnionOmit,
  type WalletClient,
} from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { domainTransportFor, fetchL1Chain } from "./chain.js";
import { encryptTransaction, type EncryptionConfig } from "./encryption.js";

const HUB_SEQUENCING_ABI = parseAbi([
  "function DOMAIN_GAS_PRICE() view returns (uint256)",
  "function minSequencingFee(uint256 payloadLength) pure returns (uint256)",
  "function sequenceToDomain(uint64 domainChainId, bytes rlpTx) payable",
  "function activeEncryptionConfig(uint64 domainChainId) view returns (uint32 keyId, (uint8 scheme, bytes publicKey) config)",
  "event DomainTransactionSequenced(uint64 indexed domainChainId, bytes rlpTx, uint256 fee)",
  "error DomainNotRegistered(uint64 domainChainId)",
  "error InactiveEncryptionKey(uint32 activeKeyId)",
  "error SequencingFeeTooLow(uint256 minFee)",
  "error DomainBlockGasLimitExceeded(uint256 gasSold, uint256 limit)",
  "error DomainBlockSizeLimitExceeded(uint256 words, uint256 limit)",
  "error InputQueueFull(uint256 wordsNeeded, uint256 wordsAvailable)",
  "error TooManyUnattestedPeriods(uint64 period, uint64 firstPeriod, uint8 maxUnattestedPeriods)",
]);

/**
 * Fee fields of a domain transaction. Nothing is charged for it on the domain, but the signed
 * transaction must still pass ordinary EIP-1559 validity checks there, and every domain block
 * has the hub's `DOMAIN_GAS_PRICE` (`readDomainGasPrice`) as its base fee: a transaction that
 * offers less is included as failed, without executing.
 */
export function domainFeeCaps(domainGasPrice: bigint): { maxFeePerGas: bigint; maxPriorityFeePerGas: bigint } {
  return { maxFeePerGas: domainGasPrice, maxPriorityFeePerGas: 0n };
}

/**
 * Gas to add to the estimate of an L1 call that records a domain input (a sequenced
 * transaction, a message, a deposit). The first input of an L1 block opens the domain's next
 * block in the hub's input queue, and the first of a checkpoint period opens the period; an
 * estimate against the latest block may cover neither.
 */
export const HUB_INPUT_GAS_HEADROOM = 100_000n;

/**
 * The hub's price of one unit of domain gas, in wei of the L1 native token. A sequencing or
 * message call buys `fee / price` gas: a sequenced transaction executes only if that covers its
 * gas limit, and a message delivery runs with exactly that much.
 */
export async function readDomainGasPrice(l1: PublicClient, hub: Address): Promise<bigint> {
  return l1.readContract({ address: hub, abi: HUB_SEQUENCING_ABI, functionName: "DOMAIN_GAS_PRICE" });
}

/**
 * Gas a transaction needs on the domain: `eth_estimateGas` on the domain's RPC. The RPC runs
 * it as the account its access token authenticates, which must be the sender.
 */
export async function estimateDomainGas(parameters: {
  domain: PublicClient;
  account: Account | Address;
  /** Omit for a contract creation. */
  to?: Address;
  data?: Hex;
}): Promise<bigint> {
  const { domain, account, to, data } = parameters;
  // Unprepared, viem sends the call as it is, and reads no block: the RPC serves blocks to operators only.
  return domain.estimateGas({ account, to, data, prepare: false });
}

/** Where the nonce and the gas limit come from: the domain's RPC fills in the one not given, so it is optional only with both. */
type DomainSource =
  | {
      /** Client of the domain's RPC presenting the sender's access token. */
      domain: PublicClient;
      /** Domain gas limit, which the L1 fee pays for. Default: `estimateDomainGas`. */
      gas?: bigint;
      /** Domain nonce of the sender. Default: read from the domain, which does not count transactions it has not executed yet. */
      nonce?: number;
    }
  | { domain?: PublicClient; gas: bigint; nonce: number };

export type PrepareDomainTransactionParameters = DomainSource & {
  /** L1 client, where the hub lives. */
  l1: PublicClient;
  hub: Address;
  domainChainId: bigint;
  /** Sender of the domain transaction. */
  account: Account | Address;
  /** Domain target address. Omit for a contract creation. */
  to?: Address;
  /** Domain calldata, or creation code. Default `0x`. */
  data?: Hex;
};

/** A domain transaction ready to sign: `account.signTransaction` takes it as it is. */
export interface PreparedDomainTransaction {
  type: "eip1559";
  chainId: number;
  nonce: number;
  to?: Address;
  data: Hex;
  value: bigint;
  gas: bigint;
  maxFeePerGas: bigint;
  maxPriorityFeePerGas: bigint;
}

/**
 * Fills in a domain transaction: an EIP-1559 transaction of the domain's chain id with zero
 * value, the sender's nonce, a gas limit and the fee caps a domain block accepts (`domainFeeCaps`).
 */
export async function prepareDomainTransaction(
  parameters: PrepareDomainTransactionParameters,
): Promise<PreparedDomainTransaction> {
  const { l1, domain, hub, domainChainId, account, to, data = "0x" } = parameters;
  const sender = typeof account === "string" ? account : account.address;
  const domainRpc = (): PublicClient => {
    if (!domain) throw new Error("sequence: provide `domain`, or both `nonce` and `gas`");
    return domain;
  };
  const [nonce, gas, domainGasPrice] = await Promise.all([
    parameters.nonce ?? domainRpc().getTransactionCount({ address: sender }),
    parameters.gas ?? estimateDomainGas({ domain: domainRpc(), account: sender, to, data }),
    readDomainGasPrice(l1, hub),
  ]);
  return {
    type: "eip1559",
    chainId: Number(domainChainId),
    nonce,
    to,
    data,
    value: 0n,
    gas,
    ...domainFeeCaps(domainGasPrice),
  };
}

export interface SequenceToDomainParameters {
  /** L1 client, where the hub lives. */
  l1: PublicClient;
  /** L1 wallet that submits `sequenceToDomain` and pays its fee. */
  wallet: WalletClient;
  hub: Address;
  domainChainId: bigint;
  /** The signed domain transaction, as `signTransaction` returns it. */
  rawTransaction: Hex;
  /** Encryption config to seal to. Default: the domain's active config on the hub, the only one it sequences under. */
  encryptionConfig?: EncryptionConfig;
  /** The most the L1 fee may be, in wei: a higher fee is refused. Default: no limit. */
  maxFee?: bigint;
}

export interface SequenceToDomainReturnType {
  /** The `sequenceToDomain` transaction hash on the L1. */
  l1TxHash: Hex;
  /** `keccak256(rawTransaction)` — how the domain will index this transaction. */
  domainTxHash: Hex;
  /** The fee paid on the L1: the price of the gas limit, or the hub's minimum for the payload if that is more. */
  fee: bigint;
}

/**
 * Reads the domain's active encryption config from the hub: the one transactions must be sealed
 * to. Refuses a domain that has none, which is one the hub has not registered.
 */
export async function readEncryptionConfig(
  l1: PublicClient,
  hub: Address,
  domainChainId: bigint,
): Promise<EncryptionConfig> {
  let keyId: number;
  let config: { scheme: number; publicKey: Hex };
  try {
    [keyId, config] = await l1.readContract({
      address: hub,
      abi: HUB_SEQUENCING_ABI,
      functionName: "activeEncryptionConfig",
      args: [domainChainId],
    });
  } catch (error) {
    throw new Error(
      `sequence: could not read the domain's encryption config from hub ${hub}; pass encryptionConfig explicitly ` +
        `(${error instanceof Error ? error.message.split("\n")[0] : String(error)})`,
    );
  }
  if (keyId === 0) {
    throw new Error(`sequence: domain ${domainChainId} has no encryption config on hub ${hub}; is it registered?`);
  }
  return { keyId, scheme: config.scheme, publicKey: config.publicKey };
}

interface Sequencing {
  /** The wallet's account, which pays the fee. */
  account: Account;
  domainGasPrice: bigint;
  encryptionConfig: EncryptionConfig;
}

/**
 * What sequencing takes besides the signed transaction. Refuses a wallet that has no account or
 * is not on the hub's chain, and a domain without an encryption config.
 */
async function prepareSequencing(
  parameters: Omit<SequenceToDomainParameters, "rawTransaction" | "maxFee">,
): Promise<Sequencing> {
  const { l1, wallet, hub, domainChainId } = parameters;
  const account = wallet.account;
  if (!account) throw new Error("sequence: wallet has no account");

  const [l1ChainId, walletChainId, domainGasPrice] = await Promise.all([
    l1.getChainId(),
    wallet.getChainId(),
    readDomainGasPrice(l1, hub),
  ]);
  // On another network the fee would go to whatever has the hub's address there.
  if (walletChainId !== l1ChainId) {
    throw new Error(`sequence: the wallet is on chain ${walletChainId}, not the hub's chain ${l1ChainId}`);
  }
  const encryptionConfig = parameters.encryptionConfig ?? (await readEncryptionConfig(l1, hub, domainChainId));
  return { account, domainGasPrice, encryptionConfig };
}

async function sequenceSigned(
  parameters: SequenceToDomainParameters,
  { account, domainGasPrice, encryptionConfig }: Sequencing,
): Promise<SequenceToDomainReturnType> {
  const { l1, wallet, hub, domainChainId, rawTransaction, maxFee } = parameters;

  // The fee is spent even when the domain drops the transaction or fails its validation.
  const transaction = parseTransaction(rawTransaction);
  if (transaction.r === undefined) throw new Error("sequence: the domain transaction is not signed");
  if (transaction.chainId === undefined || BigInt(transaction.chainId) !== domainChainId) {
    throw new Error(
      `sequence: the domain transaction is signed for chain ${transaction.chainId}, not domain ${domainChainId}`,
    );
  }
  if (transaction.value) {
    throw new Error("sequence: the domain transaction carries value, and a domain has no native token");
  }
  const feeCap = transaction.maxFeePerGas ?? transaction.gasPrice ?? 0n;
  if (feeCap < domainGasPrice) {
    throw new Error(
      `sequence: the domain transaction offers ${feeCap} wei per gas, below the domain gas price ${domainGasPrice}`,
    );
  }

  const rlpTx = await encryptTransaction(encryptionConfig, domainChainId, rawTransaction);
  const minimumFee = await l1.readContract({
    address: hub,
    abi: HUB_SEQUENCING_ABI,
    functionName: "minSequencingFee",
    args: [BigInt(size(rlpTx))],
  });
  // The fee buys the gas limit, and the hub takes no less than its minimum for the payload.
  const gasFee = (transaction.gas ?? 0n) * domainGasPrice;
  const fee = gasFee > minimumFee ? gasFee : minimumFee;
  if (maxFee !== undefined && fee > maxFee) throw new Error(`sequence: the fee ${fee} is above maxFee ${maxFee}`);
  const request = {
    account,
    address: hub,
    abi: HUB_SEQUENCING_ABI,
    functionName: "sequenceToDomain",
    args: [domainChainId, rlpTx],
    value: fee,
  } as const;
  // Unprepared: for an account that signs locally, viem would fill in a nonce and fees here, and again to send.
  const gas = (await l1.estimateContractGas({ ...request, prepare: false })) + HUB_INPUT_GAS_HEADROOM;
  const l1TxHash = await wallet.writeContract({ ...request, chain: wallet.chain ?? l1.chain ?? null, gas });
  return { l1TxHash, domainTxHash: keccak256(rawTransaction), fee };
}

/**
 * Encrypts a signed domain transaction to the domain's active encryption config and hands it to
 * `DomainHub.sequenceToDomain`, with the fee that buys its gas limit. Returns once the L1
 * transaction is submitted: the domain executes the transaction in the block it derives from
 * the L1 block that includes it. Refuses a transaction the domain would drop or fail, and a
 * wallet that is not on the hub's chain.
 */
export async function sequenceToDomain(parameters: SequenceToDomainParameters): Promise<SequenceToDomainReturnType> {
  return sequenceSigned(parameters, await prepareSequencing(parameters));
}

export type SendDomainTransactionParameters = UnionOmit<PrepareDomainTransactionParameters, "account"> & {
  /** Signs the domain transaction: an account that signs locally, since no wallet is connected to a domain. */
  account: LocalAccount;
  /** L1 wallet that submits `sequenceToDomain` and pays its fee. */
  wallet: WalletClient;
  /** Encryption config to seal to. Default: the domain's active config on the hub. */
  encryptionConfig?: EncryptionConfig;
  /** The most the L1 fee may be, in wei: a higher fee is refused. Default: no limit, whatever the gas estimate. */
  maxFee?: bigint;
};

export interface SendDomainTransactionReturnType extends SequenceToDomainReturnType {
  /** The signed raw domain transaction that was sequenced. */
  rawTransaction: Hex;
}

/**
 * Sends a domain transaction in one call: prepares it (`prepareDomainTransaction`), signs it
 * with `account` and sequences it through the hub from `wallet` (`sequenceToDomain`). The
 * account signs only after the wallet and the domain's encryption config have passed
 * `sequenceToDomain`'s checks.
 */
export async function sendDomainTransaction(
  parameters: SendDomainTransactionParameters,
): Promise<SendDomainTransactionReturnType> {
  const [sequencing, prepared] = await Promise.all([
    prepareSequencing(parameters),
    prepareDomainTransaction(parameters),
  ]);
  const rawTransaction = await parameters.account.signTransaction(prepared);
  const sequenced = await sequenceSigned({ ...parameters, rawTransaction }, sequencing);
  return { ...sequenced, rawTransaction };
}

type DomainWriteMutability = "nonpayable" | "payable";

export type WriteDomainContractParameters<
  abi extends Abi | readonly unknown[] = Abi,
  functionName extends ContractFunctionName<abi, DomainWriteMutability> = ContractFunctionName<
    abi,
    DomainWriteMutability
  >,
  args extends ContractFunctionArgs<abi, DomainWriteMutability, functionName> = ContractFunctionArgs<
    abi,
    DomainWriteMutability,
    functionName
  >,
> = ContractFunctionParameters<abi, DomainWriteMutability, functionName, args> &
  UnionOmit<SendDomainTransactionParameters, "to" | "data">;

/** Calls a function of a domain contract in a domain transaction (`sendDomainTransaction`). */
export async function writeDomainContract<
  const abi extends Abi | readonly unknown[],
  functionName extends ContractFunctionName<abi, DomainWriteMutability>,
  const args extends ContractFunctionArgs<abi, DomainWriteMutability, functionName>,
>(parameters: WriteDomainContractParameters<abi, functionName, args>): Promise<SendDomainTransactionReturnType> {
  const { abi, address, functionName, args, ...request } = parameters as WriteDomainContractParameters;
  const data = encodeFunctionData({ abi, functionName, args } as EncodeFunctionDataParameters);
  return sendDomainTransaction({ ...request, to: address, data });
}

export interface SequenceConfig {
  /** L1 RPC endpoint where the hub lives. */
  l1RpcUrl: string;
  /** The DomainHub address on the L1. */
  hub: Address;
  /** Target domain chain id. */
  domainChainId: bigint;
  /** Key that both signs the domain transaction and submits `sequenceToDomain` on the L1. */
  senderKey: Hex;
  /** Domain target address. Omit for a contract creation. */
  to?: Address;
  /** Domain calldata. Default `0x`. */
  data?: Hex;
  /** Domain gas limit stamped on the transaction, which the L1 fee pays for. Default 1_000_000. */
  gas?: bigint;
  /** Domain nonce for the sender. Required unless `domainRpcUrl` is given (then it is fetched). */
  nonce?: number;
  /** If set, the sender's current domain nonce is read from this domain RPC, as the sender. */
  domainRpcUrl?: string;
  /**
   * Encryption config the signed transaction is sealed to before sequencing. When omitted, the
   * domain's active config on the hub is used. A domain without one is an error.
   */
  encryptionConfig?: EncryptionConfig;
}

export interface SequenceResult {
  /** The `sequenceToDomain` transaction hash on the L1. */
  l1TxHash: Hex;
  /** `keccak256(rawTransaction)` — how the domain will index this transaction. */
  domainTxHash: Hex;
  /** The signed raw domain transaction that was sequenced. */
  rawTransaction: Hex;
  /** The fee paid on the L1: the price of the gas limit, or the hub's minimum for the payload if that is more. */
  fee: bigint;
  /** The `DomainTransactionSequenced` event decoded from the receipt, or null if not found. */
  event: { domainChainId: bigint; fee: bigint } | null;
}

/**
 * Submits a domain transaction through the L1, from an RPC endpoint and one key. A domain has
 * no mempool: a transaction is a normal signed domain transaction whose encrypted raw bytes are
 * handed to `DomainHub.sequenceToDomain` with a fee that buys the transaction's gas limit;
 * nothing is charged on the domain. The hub holds the fee for the fee recipient and emits the
 * payload; the domain client decrypts and executes it in the domain block derived from that L1
 * block. `sendDomainTransaction` is the same for clients and accounts the caller already has.
 */
export async function sequenceTransaction(config: SequenceConfig): Promise<SequenceResult> {
  const { l1RpcUrl, hub, domainChainId, senderKey, to, data, gas = 1_000_000n, domainRpcUrl } = config;

  const sender = privateKeyToAccount(senderKey);
  const l1Chain = await fetchL1Chain(l1RpcUrl);
  const l1 = createPublicClient({ chain: l1Chain, transport: http(l1RpcUrl) });
  const wallet = createWalletClient({ account: sender, chain: l1Chain, transport: http(l1RpcUrl) });

  let nonceSource: { nonce: number } | { domain: PublicClient };
  if (config.nonce !== undefined) {
    nonceSource = { nonce: config.nonce };
  } else {
    if (!domainRpcUrl) throw new Error("sequence: provide `nonce` or `domainRpcUrl` to look it up");
    // The domain RPC serves an account its own nonce, to a token the account signed.
    const transport = await domainTransportFor(domainRpcUrl, domainChainId, senderKey);
    nonceSource = { domain: createPublicClient({ transport }) };
  }

  const latestBlock = await l1.getBlock({ blockTag: "latest" });
  // The fee never buys more than one L1 block of gas, so a larger limit could never execute.
  if (gas > latestBlock.gasLimit)
    throw new Error(`sequence: gas ${gas} exceeds the L1 block gas limit ${latestBlock.gasLimit}`);

  const sent = await sendDomainTransaction({
    l1,
    wallet,
    hub,
    domainChainId,
    account: sender,
    to,
    data,
    gas,
    encryptionConfig: config.encryptionConfig,
    ...nonceSource,
  });
  const receipt = await l1.waitForTransactionReceipt({ hash: sent.l1TxHash });
  const [log] = parseEventLogs({
    abi: HUB_SEQUENCING_ABI,
    eventName: "DomainTransactionSequenced",
    logs: receipt.logs,
  });
  const event = log ? { domainChainId: log.args.domainChainId, fee: log.args.fee } : null;

  return { ...sent, event };
}
