/**
 * On a phone, what a page is for stays on the screen. The four Blacklists
 * tabs went onto three lines, and the access log put each request's outcome
 * past the right edge, reachable only by scrolling the table.
 */
import { expect, test } from '@playwright/test';
import { mockApi } from './fixtures';

const phoneOnly = (project: string) => test.skip(project !== 'phone-390', 'a phone-width defect');

test('the Blacklists tabs stay on one line', async ({ page }, info) => {
  phoneOnly(info.project.name);
  await mockApi(page);
  await page.goto('/blacklists');
  const tabs = page.getByRole('tab');
  await expect(tabs).toHaveCount(4);
  // All of them in one call: the page slides up as it opens, and tabs read one
  // after the other were a pixel apart while they were level.
  const tops = await tabs.evaluateAll((els) => [...new Set(els.map((el) => Math.round(el.getBoundingClientRect().top)))]);
  expect(tops, 'the tabs sit on more than one line').toHaveLength(1);
  // The selected tab is in view; the others scroll within the tab list.
  const selected = page.getByRole('tab', { selected: true });
  const box = (await selected.boundingBox())!;
  expect(box.x).toBeGreaterThanOrEqual(0);
  expect(box.x + box.width).toBeLessThanOrEqual(390);
});

test('the selected Blacklists tab is scrolled into view', async ({ page }, info) => {
  phoneOnly(info.project.name);
  await mockApi(page);
  await page.goto('/blacklists?tab=allowed-domains');
  const box = (await page.getByRole('tab', { selected: true }).boundingBox())!;
  expect(box.x).toBeGreaterThanOrEqual(0);
  expect(box.x + box.width, 'the selected tab ends past the screen').toBeLessThanOrEqual(390);
});

test('each access log row shows its destination and its outcome without scrolling', async ({ page }, info) => {
  phoneOnly(info.project.name);
  await mockApi(page);
  await page.goto('/logs');
  const table = page.getByRole('table').first();
  const rows = table.getByRole('row');
  await expect(rows.nth(1)).toBeVisible();
  const rowList = (await rows.all()).slice(1);
  expect(rowList.length).toBeGreaterThan(1);
  for (const row of rowList) {
    // The destination is the row's button; the outcome is its badge, the
    // rule that blocked it or "Allowed".
    const destination = row.getByRole('button').first();
    const outcome = row.locator('[data-tone]').filter({ visible: true }).first();
    for (const [what, el] of [['destination', destination], ['outcome', outcome]] as const) {
      await expect(el).toBeVisible();
      const b = (await el.boundingBox())!;
      expect(b.x, `the ${what} starts off the screen`).toBeGreaterThanOrEqual(0);
      expect(b.x + b.width, `the ${what} ends past the screen`).toBeLessThanOrEqual(390);
    }
    const scroller = table.locator('xpath=..');
    expect(await scroller.evaluate((el) => el.scrollWidth - el.clientWidth), 'the table scrolls sideways').toBe(0);
  }
});

test("a WAF block's detail keeps its rules and exception buttons on the screen", async ({ page }, info) => {
  phoneOnly(info.project.name);
  await mockApi(page);
  await page.goto('/logs');
  await page.getByRole('button', { name: /tienda\.shop-example\.org/ }).click();
  const drawer = page.getByRole('dialog', { name: 'Request details' });
  await expect(drawer.getByText('What the WAF matched')).toBeVisible();
  for (const name of ['Exception for tienda.shop-example.org', 'Only this path', 'Only ARGS:pwd', 'Log only, every host']) {
    const b = (await drawer.getByRole('button', { name }).boundingBox())!;
    expect(b.x, `"${name}" starts off the screen`).toBeGreaterThanOrEqual(0);
    expect(b.x + b.width, `"${name}" ends past the screen`).toBeLessThanOrEqual(390);
  }
  expect(await drawer.evaluate((el) => el.scrollWidth - el.clientWidth), 'the drawer scrolls sideways').toBeLessThanOrEqual(0);
});
