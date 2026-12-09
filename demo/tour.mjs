// Walks the Rabby demo end to end and saves a screenshot of every surface to demo/shots/.
// Needs the patched Rabby build, the snapshot server on :8787 and the demo dapp on :8788 (see README.md).
// Run: DIST=<Rabby>/dist CHROME=<Chrome for Testing> bun tour.mjs   (OUT: where the screenshots go)
// Every run uses a fresh browser profile and a throwaway key.
import { chromium } from 'playwright-core';
import { randomBytes } from 'node:crypto';
import { mkdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const here = new URL('.', import.meta.url).pathname;
const DIST = process.env.DIST;
if (!DIST) throw new Error('set DIST to the dist/ folder of the patched Rabby build (see README.md)');
const OUT = process.env.OUT ?? join(here, 'shots');
const PW = 'demo-password-1';
const DAPP = 'http://127.0.0.1:8788/';
// Public mainnet accounts, imported watch-only, each showing one kind of note.
const ACCOUNTS = [
  ['0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045', 'vitalik.eth', 'vitalik'],
  ['0x235f7d421b12f8df9ca0c61bb4add3586ad45573', 'Trust Wallet account', 'trust'],
  ['0x8c4d6660946b028860f5e01fc60fea18ef3bbdff', 'Orderly swap signer', 'orderly'],
  ['0x9fC3dc011b461664c835F2527fffb1169b3C213e', 'EF DeFi multisig', 'efsafe'],
  ['0xfd1e02b42694e845fbf28741e5ce9881507d9551', 'Fixed-gas wallet', 'fixedgas'],
];
// Buttons of demo/dapp/index.html.
const REQUESTS = ['oxbow', 'tornado', 'railgun', 'fixedgas', 'approve1inch', 'seaport', 'permit', 'auth7702'];

const profile = join(tmpdir(), `pqr-tour-${process.pid}`);
mkdirSync(OUT, { recursive: true });
const ctx = await chromium.launchPersistentContext(profile, {
  executablePath: process.env.CHROME,
  headless: false,
  viewport: { width: 1200, height: 800 },
  args: [`--disable-extensions-except=${DIST}`, `--load-extension=${DIST}`, '--no-first-run', '--no-default-browser-check'],
});
const wait = (ms) => new Promise((r) => setTimeout(r, ms));
const shot = (page, name) => page.screenshot({ path: join(OUT, `${name}.png`) });

try {
  const sw = ctx.serviceWorkers()[0] ?? (await ctx.waitForEvent('serviceworker', { timeout: 30000 }));
  const ext = new URL(sw.url()).host;
  const url = (path) => `chrome-extension://${ext}/${path}`;

  // Onboarding with a throwaway key; telemetry off.
  await wait(2000);
  const main = ctx.pages().find((p) => p.url().startsWith('chrome-extension://')) ?? (await ctx.newPage());
  if (!main.url().includes('new-user')) await main.goto(url('index.html#/new-user/guide'));
  await wait(1500);
  await main.getByText('I already have an address').click();
  await main.getByText('Seed Phrase or Private Key').click();
  await main.getByText('Private Key', { exact: true }).click();
  await main.locator('textarea, input').first().fill(randomBytes(32).toString('hex'));
  await main.getByRole('button', { name: /Next|Confirm/ }).click();
  await wait(1500);
  const pw = main.locator('input[type=password]');
  await pw.nth(0).fill(PW);
  await pw.nth(1).fill(PW);
  await main.locator('button[role=switch], .ant-switch').first().click();
  await main.getByRole('button', { name: 'Confirm' }).click();
  await wait(2500);

  const pop = await ctx.newPage();
  await pop.setViewportSize({ width: 400, height: 600 });
  const open = async (path, ms = 1800) => {
    await pop.goto('about:blank');
    await pop.goto(url(path));
    await wait(ms);
  };
  for (const [i, [address, alias]] of ACCOUNTS.entries()) {
    await open('index.html#/import/watch-address', 1200);
    await pop.locator('textarea, input').first().fill(address);
    await wait(1000);
    await pop.getByRole('button', { name: 'Confirm' }).click();
    await wait(2000);
    const q = new URLSearchParams({ address: address.toLowerCase(), type: 'Watch Address', brandName: 'Watch Address', byImport: '' });
    await open(`popup.html#/settings/address-detail?${q}`);
    await pop.locator(`text=Watch-only ${i + 1}`).first().click();
    await pop.locator('input').fill(alias);
    await pop.getByRole('button', { name: 'Confirm' }).click();
    await wait(800);
  }
  const switchTo = async (address) => {
    await open('popup.html#/switch-address', 1500);
    await pop.locator(`text=${address.slice(0, 8).toLowerCase()}`).last().click();
    await wait(5000);
  };

  // Account list, then each account's strip, drawer and key-off preview.
  await open('popup.html#/switch-address', 4000);
  await shot(pop, 'switcher');
  for (const [address, , name] of ACCOUNTS) {
    await switchTo(address);
    await shot(pop, `dash-${name}`);
    await pop.getByTestId('pq-account-banner').click();
    await wait(1200);
    await shot(pop, `drawer-${name}`);
    const preview = pop.getByText("Before you turn this account's key off (preview)");
    if (await preview.count()) {
      await preview.click();
      await wait(2500);
      await shot(pop, `migrate-${name}`);
    }
  }

  // Signing screens: connect the dapp with the key account, then each request.
  await open('popup.html#/switch-address', 1500);
  await pop.locator('text=Private Key 1').first().click();
  await wait(3000);
  const dapp = await ctx.newPage();
  await dapp.goto(DAPP);
  await wait(1500);
  const closeApprovals = async () => {
    for (const p of ctx.pages()) if (p.url().includes('notification.html')) await p.close().catch(() => {});
    await wait(1500);
  };
  // Rabby sometimes closes its approval window and opens a new one: take the newest once it has stayed open 3 s.
  const approval = async (button) => {
    await closeApprovals();
    await dapp.click(`#${button}`);
    let n, since = 0;
    for (let t = 0; t < 30000; t += 500) {
      await wait(500);
      const newest = ctx.pages().filter((p) => p.url().includes('notification.html')).at(-1);
      if (newest !== n) [n, since] = [newest, t];
      if (n && t - since >= 3000) break;
    }
    if (!n) throw new Error(`no approval window for ${button}`);
    await n.setViewportSize({ width: 400, height: 760 });
    await n.waitForLoadState();
    await wait(4000);
    return n;
  };
  const connect = await approval('connect');
  await connect.getByText('Ignore all').click();
  await connect.getByRole('button', { name: 'Connect' }).click();
  await wait(2500);
  for (const button of REQUESTS) {
    const n = await approval(button);
    await shot(n, `sign-${button}`);
    if (button === 'tornado') {
      await n.getByTestId('pq-signing-row').click();
      await wait(1200);
      await shot(n, 'sign-tornado-drawer');
    }
  }
  await closeApprovals();
  console.log(`screenshots in ${OUT}`);
} finally {
  await ctx.close();
  rmSync(profile, { recursive: true, force: true });
}
