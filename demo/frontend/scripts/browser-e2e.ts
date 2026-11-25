// Drives the real page in headless Chromium with a fresh browser account: get test funds,
// deposit, pay, and check the rendered ledger reaches the final step and the balances move.
//
//   (operator service + `npm run dev` or `npm run start` up)  DEMO_URL=http://localhost:5173 npm run e2e:browser
// It drives the single-account walkthrough at /simple/.
import { mkdirSync } from "node:fs";
import { chromium } from "playwright";

const URL = process.env.DEMO_URL ?? "http://localhost:5173";
const STEP_TIMEOUT = 15 * 60_000;

async function main() {
  mkdirSync("screenshots", { recursive: true });
  const browser = await chromium.launch();
  const context = await browser.newContext({ viewport: { width: 1360, height: 1100 } });
  const page = await context.newPage();
  page.on("pageerror", (err) => {
    throw new Error(`page error: ${err.message}`);
  });
  page.on("console", (msg) => {
    if (msg.type() === "error") console.log(`console.error: ${msg.text()}`);
  });

  await page.goto(`${URL.replace(/\/$/, "")}/simple/`);
  await page.waitForSelector(".node-badge:not(.offline)", { timeout: 20_000 });
  const address = await page.locator(".account-row .address-chip code").first().innerText();
  console.log(`page up, browser account ${address}`);
  await page.screenshot({ path: "screenshots/1-initial.png", fullPage: true });

  /** One figure of the account's "Funds" line, by its label ("€ at Bank A"). */
  const funds = async (label: string): Promise<number> => {
    const text = await page.locator(".funds > span", { hasText: label }).first().locator("strong").innerText();
    return parseFloat(text.replace(/,/g, "").trim());
  };
  const finished = async (count: number, label: string) => {
    await page.waitForSelector(`.ledger-count >> text=${count}/${count}`, { timeout: STEP_TIMEOUT });
    console.log(`${label} finished (${count}/${count} steps)`);
  };
  /** The action buttons come back once the flow ended and the balances were read again. */
  const idle = () => page.waitForSelector(".account-actions .btn:not([disabled]) >> text=Get test funds", { timeout: 60_000 });

  await page.getByRole("button", { name: /Get test funds/ }).click();
  await finished(3, "onboarding");
  await idle();
  await page.screenshot({ path: "screenshots/2-onboarded.png", fullPage: true });

  const bankABefore = await funds("€ at Bank A");
  await page.getByRole("button", { name: "Deposit", exact: true }).click();
  await finished(3, "deposit");
  await idle();
  await page.waitForTimeout(3_000);
  const bankAAfterDeposit = await funds("€ at Bank A");
  if (bankAAfterDeposit < bankABefore + 50) throw new Error(`expected >= ${bankABefore + 50} € at Bank A, saw ${bankAAfterDeposit}`);
  await page.screenshot({ path: "screenshots/3-after-deposit.png", fullPage: true });

  // The recipient defaults to the visitor's own account at Bank B.
  const recipientBefore = await funds("$ at Bank B");
  await page.getByRole("button", { name: "Send", exact: true }).click();
  await page.waitForSelector(".entry.atomic", { timeout: STEP_TIMEOUT });
  console.log("atomic L1 settlement entry appeared");
  await finished(10, "payment");
  await idle();
  await page.waitForTimeout(3_000);
  await page.screenshot({ path: "screenshots/4-after-payment.png", fullPage: true });

  const recipientAfter = await funds("$ at Bank B");
  const bankAAfterPayment = await funds("€ at Bank A");
  const atomicBadge = await page.locator(".atomic-badge").first().innerText();
  if (recipientAfter !== recipientBefore + 60) throw new Error(`you at Bank B: expected ${recipientBefore + 60}, saw ${recipientAfter}`);
  if (bankAAfterPayment !== bankAAfterDeposit - 50) throw new Error(`you at Bank A: expected ${bankAAfterDeposit - 50}, saw ${bankAAfterPayment}`);
  if (!/1 L1 TX/.test(atomicBadge)) throw new Error(`atomic badge missing, saw "${atomicBadge}"`);
  console.log(`you at Bank B: ${recipientBefore} -> ${recipientAfter}, you at Bank A: ${bankAAfterDeposit} -> ${bankAAfterPayment}`);
  console.log("BROWSER E2E PASSED");
  await browser.close();
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
