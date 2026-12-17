import type { Hex } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { DOMAIN_ACCESS_TOKEN_MAX_VALIDITY_SECONDS, DOMAIN_RPC_AUTH_HEADER, signDomainAccessToken } from "./chain.js";

/**
 * Prints the access token an account presents to a domain's RPC.
 *
 *   DOMAIN_CHAIN_ID=...  \
 *   ACCOUNT_KEY=0x...    \  # the account's key; a privileged account's gives access to every method
 *   VALIDITY_SECONDS=... \  # optional: how long the token is valid; 30 days by default, which is the most
 *     npm run access-token
 *
 *   curl -H "X-Authorization-Token: $(npm run --silent access-token)" ...
 */
async function main() {
  const domainChainId = process.env.DOMAIN_CHAIN_ID;
  const key = process.env.ACCOUNT_KEY as Hex | undefined;
  if (!domainChainId || !key)
    throw new Error(
      `access-token: DOMAIN_CHAIN_ID and ACCOUNT_KEY are required (the token goes in the ${DOMAIN_RPC_AUTH_HEADER} header)`,
    );
  const validity = Number(process.env.VALIDITY_SECONDS ?? DOMAIN_ACCESS_TOKEN_MAX_VALIDITY_SECONDS);
  if (!Number.isInteger(validity) || validity <= 0 || validity > DOMAIN_ACCESS_TOKEN_MAX_VALIDITY_SECONDS) {
    throw new Error(
      `access-token: VALIDITY_SECONDS must be a number of seconds up to ${DOMAIN_ACCESS_TOKEN_MAX_VALIDITY_SECONDS}`,
    );
  }
  const now = Math.floor(Date.now() / 1000);
  const issuedAt = now - 60;
  const expiresAt = Math.min(now + validity, issuedAt + DOMAIN_ACCESS_TOKEN_MAX_VALIDITY_SECONDS);
  console.log(
    await signDomainAccessToken({
      account: privateKeyToAccount(key),
      domainChainId: BigInt(domainChainId),
      issuedAt: BigInt(issuedAt),
      expiresAt: BigInt(expiresAt),
    }),
  );
}

main().catch((error) => {
  console.error(error instanceof Error ? error.message : error);
  process.exitCode = 1;
});
