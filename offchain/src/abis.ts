import hub from "../../out/DomainHub.sol/DomainHub.json" with { type: "json" };
import spoke from "../../out/DomainSpoke.sol/DomainSpoke.json" with { type: "json" };
import type { Abi } from "viem";

export const DOMAIN_HUB_ABI = hub.abi satisfies Abi;
export const DOMAIN_SPOKE_ABI = spoke.abi satisfies Abi;
