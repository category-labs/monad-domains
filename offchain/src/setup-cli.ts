import type { Address, Hex } from "viem";
import { setupDomain, type SetupConfig } from "./setup.js";

/**
 * CLI wrapper: reads configuration from the environment and runs the end-to-end domain setup.
 *
 *   L1_RPC_URL=...          \
 *   ADMIN_KEY=0x...         \  # deploys hub + L1Bridge and registers the domain; L1Bridge owner
 *   DOMAIN_SALT=0x..       \
 *   VALIDATORS=0x..,0x..    \  # comma-separated
 *   QUORUM=2                \
 *   ENCRYPTION_PUB_KEY=0x.. \  # encryption public key: published on the hub, encrypts the seeded txs
 *   [ENCRYPTION_SCHEME=0]   \  # scheme of that key, as its number in EncryptionScheme
 *   [EXISTING_HUB_ADDRESS=0x..] \ # reuse the hub when adding another domain
 *   [HUB_OWNER=0x..]        \  # may upgrade the hub deployed here; defaults to admin
 *   [SEED_DEPLOYER_KEY=0x.] \  # domain seed account; defaults to ADMIN_KEY
 *   [FEE_RECIPIENT=0x..]    \  # receives sequencing and delivery fees; defaults to admin
 *   [CHECKPOINT_INTERVAL=5] \  # attested heights are multiples of this
 *   [MAX_UNATTESTED_PERIODS=50] \ # unattested checkpoint periods before inputs are refused
 *   [TOKEN_POLICY_OWNER=0x..] \  # domain policy administrator; defaults to admin
 *   [INITIAL_TOKEN_POLICY=0x..] \  # existing domain policy; default deploys unconfigured DomainAccessRules
 *   [ALLOWED_TOKEN=0x..]    \  # e.g. wrapped MON
 *   [DOMAIN_GAS=5000000]    \  # gas limit of each seeded creation, paid at DOMAIN_GAS_PRICE
 *     npm run setup
 */
function required(name: string): string {
  const value = process.env[name];
  if (!value) throw new Error(`setup: ${name} is required`);
  return value;
}

function main() {
  const config: SetupConfig = {
    l1RpcUrl: required("L1_RPC_URL"),
    adminKey: required("ADMIN_KEY") as Hex,
    salt: required("DOMAIN_SALT") as Hex,
    validators: required("VALIDATORS")
      .split(",")
      .map((a) => a.trim())
      .filter(Boolean) as Address[],
    quorum: BigInt(required("QUORUM")),
    encryptionPubKey: required("ENCRYPTION_PUB_KEY") as Hex,
  };
  if (process.env.ENCRYPTION_SCHEME) config.encryptionScheme = Number(process.env.ENCRYPTION_SCHEME);
  if (process.env.DOMAIN_CHAIN_ID) config.domainChainId = BigInt(process.env.DOMAIN_CHAIN_ID);
  if (process.env.EXISTING_HUB_ADDRESS) config.existingHub = process.env.EXISTING_HUB_ADDRESS as Address;
  if (process.env.HUB_OWNER) config.hubOwner = process.env.HUB_OWNER as Address;
  if (process.env.SEED_DEPLOYER_KEY) config.seedDeployerKey = process.env.SEED_DEPLOYER_KEY as Hex;
  if (process.env.FEE_RECIPIENT) config.feeRecipient = process.env.FEE_RECIPIENT as Address;
  if (process.env.CHECKPOINT_INTERVAL) config.checkpointInterval = BigInt(process.env.CHECKPOINT_INTERVAL);
  if (process.env.MAX_UNATTESTED_PERIODS) config.maxUnattestedPeriods = Number(process.env.MAX_UNATTESTED_PERIODS);
  if (process.env.TOKEN_POLICY_OWNER) config.tokenPolicyOwner = process.env.TOKEN_POLICY_OWNER as Address;
  if (process.env.INITIAL_TOKEN_POLICY) config.initialTokenPolicy = process.env.INITIAL_TOKEN_POLICY as Address;
  if (process.env.ALLOWED_TOKEN) config.allowedToken = process.env.ALLOWED_TOKEN as Address;
  if (process.env.DOMAIN_GAS) config.domainGas = BigInt(process.env.DOMAIN_GAS);

  return setupDomain(config);
}

main()
  .then((result) => {
    console.log("\nSetup complete:");
    console.log(JSON.stringify({ ...result, domainChainId: result.domainChainId.toString() }, null, 2));
  })
  .catch((error) => {
    console.error(error instanceof Error ? error.message : error);
    process.exitCode = 1;
  });
