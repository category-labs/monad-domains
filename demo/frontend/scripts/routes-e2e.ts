// Headless run of the two-wallet page's Send: two fresh companies are onboarded and every leg
// a route is made of is sent through `sendRoute`, exactly as the page does, with the balances
// asserted after each: deposits and withdrawals of both banks, a private transfer, the bank
// payment in both directions (€ → $ through Bank A's pool, $ → € through Bank B's), the direct
// swaps at both pools, and one chained route.
//
//   OPERATOR_URL=<operator api> [RPC_URL=<node rpc>] [ONLY=eurA>usdB,usdB>eurA] npm run e2e:routes
import { formatEther, parseEther, type Address } from "viem";
import { generatePrivateKey } from "viem/accounts";
import { browserIdentity, type Identity } from "../src/lib/account";
import { HAS_REVERSE_POOL } from "../src/lib/deployment";
import { onboard } from "../src/lib/flows";
import { balanceOn, costOf, fetchWalletBalances, poolCanSwap, sendRoute, type Ledger } from "../src/demo/send";

const started = Date.now();
const stamp = () => `${((Date.now() - started) / 1000).toFixed(1).padStart(6)}s`;
const only = process.env.ONLY?.split(",").map((r) => r.trim());

interface Route {
  from: Ledger;
  to: Ledger;
  sender: "alder" | "brightline";
  recipient: "alder" | "brightline";
  /** What arrives, in the destination's currency. */
  amount: string;
  needs?: "swap" | "reversePool";
}

// In an order that funds each step from the ones before it.
const ROUTES: Route[] = [
  { from: "eurL1", to: "eurA", sender: "alder", recipient: "alder", amount: "200" },
  { from: "eurA", to: "eurA", sender: "alder", recipient: "brightline", amount: "20" },
  { from: "eurA", to: "usdB", sender: "alder", recipient: "brightline", amount: "60" },
  { from: "eurA", to: "eurL1", sender: "alder", recipient: "brightline", amount: "10" },
  { from: "eurL1", to: "usdL1", sender: "alder", recipient: "alder", amount: "36", needs: "swap" },
  { from: "usdL1", to: "usdB", sender: "alder", recipient: "alder", amount: "24" },
  { from: "usdB", to: "eurA", sender: "alder", recipient: "brightline", amount: "10", needs: "reversePool" },
  { from: "usdB", to: "usdL1", sender: "brightline", recipient: "brightline", amount: "30" },
  { from: "usdL1", to: "eurL1", sender: "alder", recipient: "brightline", amount: "10", needs: "reversePool" },
  { from: "eurL1", to: "usdB", sender: "alder", recipient: "brightline", amount: "12", needs: "swap" },
];

async function main() {
  const who: Record<Route["sender"], Identity> = {
    alder: browserIdentity(generatePrivateKey()),
    brightline: browserIdentity(generatePrivateKey()),
  };
  const address = (name: Route["sender"]): Address => who[name].domain.address;
  console.log(`alder ${address("alder")}, brightline ${address("brightline")}`);

  console.log("\n== Onboarding ==");
  for (const name of ["alder", "brightline"] as const) {
    await onboard(who[name], (step) => {
      if (step.status === "done") console.log(`  ${stamp()} ✓ ${name}: ${step.title}`);
    });
  }
  const direct = await poolCanSwap();
  const results: { route: string; seconds: number }[] = [];

  for (const route of ROUTES) {
    const key = `${route.from}>${route.to}`;
    if (only && !only.includes(key)) continue;
    if ((route.needs === "swap" && !direct) || (route.needs === "reversePool" && !HAS_REVERSE_POOL)) {
      console.log(`\n== ${key}: skipped, the deployment has no ${route.needs === "swap" ? "direct swap" : "$ → € pool"} ==`);
      continue;
    }
    const amount = parseEther(route.amount);
    const cost = costOf(route.from, route.to, amount);
    const sender = who[route.sender];
    const recipient = who[route.recipient];
    console.log(`\n== ${key}: ${route.sender} sends ${route.amount} to ${route.recipient} (costs ${formatEther(cost)}) ==`);
    const [senderBefore, recipientBefore] = await Promise.all([fetchWalletBalances(sender), fetchWalletBalances(recipient)]);
    const t = Date.now();
    await sendRoute(sender, route.from, route.to, recipient.domain.address, amount, (text, running) => {
      console.log(`  ${stamp()} ${running ? "…" : "✓"} ${text}`);
    });
    const seconds = (Date.now() - t) / 1000;
    const [senderAfter, recipientAfter] = await Promise.all([fetchWalletBalances(sender), fetchWalletBalances(recipient)]);

    const same = route.sender === route.recipient;
    const spent = balanceOn(route.from, senderBefore) - balanceOn(route.from, senderAfter);
    const received = balanceOn(route.to, recipientAfter) - balanceOn(route.to, recipientBefore);
    // A route within one account and one ledger moves nothing; none of the routes here is one.
    const expectSpent = same && route.from === route.to ? 0n : cost;
    if (spent !== expectSpent) throw new Error(`ASSERTION FAILED: ${key} - sender spent ${formatEther(spent)}, expected ${formatEther(expectSpent)}`);
    if (received !== amount) throw new Error(`ASSERTION FAILED: ${key} - recipient received ${formatEther(received)}, expected ${route.amount}`);
    console.log(`  ok: spent ${formatEther(spent)}, received ${formatEther(received)} (${seconds.toFixed(1)}s)`);
    results.push({ route: key, seconds });
  }

  console.log("\nROUTES E2E PASSED");
  for (const r of results) console.log(`  ${r.route.padEnd(14)} ${r.seconds.toFixed(1)}s`);
  console.log(`total ${((Date.now() - started) / 1000).toFixed(1)}s`);
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});
