import { createPublicClient, defineChain, http, type Chain, type PublicClient } from "viem";
import { CHAIN_A, CHAIN_B, L1_CHAIN_ID } from "./deployment";

/**
 * In the browser everything goes through the page's own origin by default: `/rpc` is the
 * node's L1 route and `/rpc/domain/<id>` its domain routes (see vite.config.ts / server.mjs).
 * The node-side scripts hit the RPC directly (`RPC_URL`, optionally `DOMAIN_RPC_URL`).
 */
const inBrowser = typeof window !== "undefined";
/**
 * Build-time prefix for the browser's `/rpc`, `/rpc/domain/<id>` and `/api` calls. Empty (the
 * default) keeps them on the page's own origin; a page on a host that cannot proxy them
 * (Webflow) is built with `VITE_API_BASE=<the operator's public URL>` and calls it directly.
 */
const API_BASE = ((import.meta.env?.VITE_API_BASE as string | undefined) ?? "").replace(/\/$/, "");
/** The operator service's API (`/api` under `API_BASE` in the browser). */
export const OPERATOR_URL = inBrowser ? API_BASE : (process.env.OPERATOR_URL ?? "http://127.0.0.1:8787").replace(/\/$/, "");
// Scripts default to the operator's RPC gateway, like the page does through its proxy.
export const RPC_URL = inBrowser ? `${API_BASE}/rpc` : (process.env.RPC_URL ?? `${OPERATOR_URL}/rpc`).replace(/\/$/, "");
const DOMAIN_RPC = inBrowser
  ? `${API_BASE}/rpc/domain`
  : (process.env.DOMAIN_RPC_URL ?? (process.env.RPC_URL ? `${RPC_URL}/domain` : `${OPERATOR_URL}/rpc/domain`)).replace(/\/$/, "");

export const domainRpcUrl = (chainId: bigint) => `${DOMAIN_RPC}/${chainId}`;

/** The L1 as a viem chain - wallets are asked to switch to it. */
export const l1Chain: Chain = defineChain({
  id: L1_CHAIN_ID,
  name: L1_CHAIN_ID === 10143 ? "Monad Testnet" : `monad-${L1_CHAIN_ID}`,
  nativeCurrency: { name: "MON", symbol: "MON", decimals: 18 },
  rpcUrls: { default: { http: [L1_CHAIN_ID === 10143 ? "https://testnet-rpc.monad.xyz" : RPC_URL] } },
  blockExplorers: L1_CHAIN_ID === 10143 ? { default: { name: "Monad Explorer", url: "https://testnet.monadexplorer.com" } } : undefined,
});

const domainChain = (chainId: bigint): Chain =>
  defineChain({
    id: Number(chainId),
    name: `domain-${chainId}`,
    nativeCurrency: { name: "MON", symbol: "MON", decimals: 18 },
    rpcUrls: { default: { http: [domainRpcUrl(chainId)] } },
  });

/** HTTP transport for every client. */
export const transport = (url: string) => http(url, { timeout: 30_000, retryCount: 2 });

export const l1: PublicClient = createPublicClient({ chain: l1Chain, transport: transport(RPC_URL), pollingInterval: 500 });
export const domainA: PublicClient = createPublicClient({ chain: domainChain(CHAIN_A), transport: transport(domainRpcUrl(CHAIN_A)), pollingInterval: 500 });
export const domainB: PublicClient = createPublicClient({ chain: domainChain(CHAIN_B), transport: transport(domainRpcUrl(CHAIN_B)), pollingInterval: 500 });

export const domainClient = (chainId: bigint): PublicClient => {
  if (chainId === CHAIN_A) return domainA;
  if (chainId === CHAIN_B) return domainB;
  throw new Error(`no domain client for chain id ${chainId}`);
};

/** Polls `fn` until `predicate` holds. */
export async function until<T>(
  label: string,
  fn: () => Promise<T>,
  predicate: (value: T) => boolean,
  timeoutMs = 120_000,
  intervalMs = 1_000,
): Promise<T> {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    try {
      const value = await fn();
      if (predicate(value)) return value;
    } catch {
      // transient RPC failure; keep polling
    }
    if (Date.now() > deadline) throw new Error(`timed out waiting for ${label}`);
    await new Promise((resolve) => setTimeout(resolve, intervalMs));
  }
}
