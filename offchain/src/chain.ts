import {
  createPublicClient,
  defineChain,
  http,
  type Address,
  type Chain,
  type Hex,
  type HttpTransport,
  type LocalAccount,
} from "viem";
import { privateKeyToAccount } from "viem/accounts";

/** A viem chain for the L1 behind `rpcUrl`, with its chain id read from the endpoint. */
export async function fetchL1Chain(rpcUrl: string): Promise<Chain> {
  const id = await createPublicClient({ transport: http(rpcUrl) }).getChainId();
  return defineChain({
    id,
    name: `l1-${id}`,
    nativeCurrency: { name: "MON", symbol: "MON", decimals: 18 },
    rpcUrls: { default: { http: [rpcUrl] } },
  });
}

/** The DomainSpoke of every domain: the execution client puts it in the domain's genesis state at this address. */
export const DOMAIN_SPOKE: Address = "0x000000000000000000446f6d61696E53706f6B65";

/** HTTP header the domain RPC reads the access token from. */
export const DOMAIN_RPC_AUTH_HEADER = "X-Authorization-Token";

/**
 * The longest an access token may be valid, 30 days, which is also how long one is valid unless
 * its signer says otherwise. The domain RPC rejects a token that is valid for longer.
 */
export const DOMAIN_ACCESS_TOKEN_MAX_VALIDITY_SECONDS = 30 * 24 * 60 * 60;

/**
 * The access token `account` presents to the RPC of domain `domainChainId`: an EIP-712
 * signature over the domain chain id and the Unix seconds the token is valid from and until.
 * The RPC rejects a token whose `issuedAt` is ahead of its clock, so the default is a minute
 * ago; `expiresAt` defaults to 30 days after `issuedAt`, the longest the RPC accepts.
 */
export async function signDomainAccessToken(parameters: {
  account: LocalAccount;
  domainChainId: bigint;
  issuedAt?: bigint;
  expiresAt?: bigint;
}): Promise<string> {
  const { account, domainChainId } = parameters;
  const issuedAt = parameters.issuedAt ?? BigInt(Math.floor(Date.now() / 1000) - 60);
  const expiresAt = parameters.expiresAt ?? issuedAt + BigInt(DOMAIN_ACCESS_TOKEN_MAX_VALIDITY_SECONDS);
  const signature = await account.signTypedData({
    domain: { name: "Monad Domain RPC", version: "1", chainId: Number(domainChainId) },
    types: {
      DomainAccessToken: [
        { name: "chainId", type: "uint64" },
        { name: "issuedAt", type: "uint64" },
        { name: "expiresAt", type: "uint64" },
      ],
    },
    primaryType: "DomainAccessToken",
    message: { chainId: domainChainId, issuedAt, expiresAt },
  });
  return `${domainChainId}.${issuedAt}.${expiresAt}.${signature}`;
}

/**
 * Signs `account`'s access tokens for domain `domainChainId` as they are needed: the same one
 * until five minutes before it expires, then a new one. For a process that outlives a token.
 */
export function domainAccessTokenSource(account: LocalAccount, domainChainId: bigint): () => Promise<string> {
  let token: string | undefined;
  let renewAt = 0;
  return async () => {
    const now = Math.floor(Date.now() / 1000);
    if (token === undefined || now >= renewAt) {
      const issuedAt = BigInt(now - 60);
      const expiresAt = issuedAt + BigInt(DOMAIN_ACCESS_TOKEN_MAX_VALIDITY_SECONDS);
      token = await signDomainAccessToken({ account, domainChainId, issuedAt, expiresAt });
      renewAt = Number(expiresAt) - 300;
    }
    return token;
  };
}

/**
 * Transport of a domain RPC, which serves only its open methods without a token and most
 * methods to privileged accounts only. `token` is one token, or what returns the token of each
 * request.
 */
export function domainTransport(
  rpcUrl: string,
  token?: string | (() => Promise<string>),
  options: { batch?: boolean } = {},
): HttpTransport {
  if (typeof token === "function") {
    return http(rpcUrl, {
      ...options,
      onFetchRequest: async (_request, init) => ({
        ...init,
        headers: { ...(init.headers as Record<string, string>), [DOMAIN_RPC_AUTH_HEADER]: await token() },
      }),
    });
  }
  return http(rpcUrl, {
    ...options,
    ...(token ? { fetchOptions: { headers: { [DOMAIN_RPC_AUTH_HEADER]: token } } } : {}),
  });
}

/** Transport of the RPC of domain `domainChainId`, authenticated as `key`'s account if one is given. */
export async function domainTransportFor(
  rpcUrl: string,
  domainChainId: bigint,
  key?: Hex,
  options: { batch?: boolean } = {},
): Promise<HttpTransport> {
  const token = key ? domainAccessTokenSource(privateKeyToAccount(key), domainChainId) : undefined;
  return domainTransport(rpcUrl, token, options);
}
