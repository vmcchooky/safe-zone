import { expect, test, type Page } from '@playwright/test';

const ADMIN_KEY = 'Bearer playwright_test_api_key_1234_abcdefg';
const ADMIN_PASSWORD = 'playwright_test_password_1234';

test.use({ viewport: { width: 390, height: 844 }, hasTouch: true, isMobile: true });

async function loginAdmin(page: Page) {
  const login = await page.request.post('/v1/auth/login', {
    data: { username: 'admin', password: ADMIN_PASSWORD },
  });
  expect(login.ok()).toBeTruthy();
}

async function expectNoHorizontalOverflow(page: Page) {
  const metrics = await page.evaluate(() => {
    const main = document.querySelector('.shell-main') as HTMLElement | null;
    const offenders = Array.from(document.querySelectorAll<HTMLElement>('.shell-content *'))
      .filter((el) => {
        const rect = el.getBoundingClientRect();
        return rect.width > 0 && rect.right > window.innerWidth + 1;
      })
      .slice(0, 6)
      .map((el) => `${el.tagName.toLowerCase()}.${String(el.className).slice(0, 80)}`);
    return {
      documentOverflow: document.documentElement.scrollWidth - window.innerWidth,
      mainOverflow: main ? main.scrollWidth - main.clientWidth : 0,
      offenders,
    };
  });
  expect(metrics.documentOverflow).toBeLessThanOrEqual(1);
  expect(metrics.mainOverflow, metrics.offenders.join(' | ')).toBeLessThanOrEqual(1);
}

test('operator pages fit a phone viewport and keep the dock reachable', async ({ page }) => {
  await loginAdmin(page);
  const pages: Array<{ path: string; heading: string }> = [
    { path: '/app/analysis', heading: 'Domain Inspection' },
    { path: '/app/telemetry', heading: 'Network Telemetry' },
    { path: '/app/overrides', heading: 'Domain Overrides' },
    { path: '/app/system', heading: 'System' },
  ];

  for (const item of pages) {
    await page.goto(item.path);
    await expect(page.getByRole('heading', { name: item.heading }).first()).toBeVisible({ timeout: 20000 });
    await expectNoHorizontalOverflow(page);
  }

  const dock = page.getByTestId('workspace-dock');
  await page.waitForTimeout(3200);
  await expect(dock).toBeVisible();
  const links = dock.getByRole('link');
  expect(await links.count()).toBeGreaterThan(0);
  for (let i = 0; i < (await links.count()); i += 1) {
    const box = await links.nth(i).boundingBox();
    expect(box).not.toBeNull();
    expect(box!.height).toBeGreaterThanOrEqual(44);
  }
});

test('telemetry and override tables scroll inside their cards on mobile', async ({ page, request }) => {
  let seeded = false;
  for (let attempt = 0; attempt < 3 && !seeded; attempt += 1) {
    const created = await request.post('/v1/overrides', {
      headers: { Authorization: ADMIN_KEY },
      data: { domain: 'mobile-layout.example', action: 'block', reason: 'mobile layout spec' },
    });
    seeded = created.ok();
  }
  expect(seeded).toBeTruthy();

  await loginAdmin(page);
  await expect(async () => {
    await page.goto('/app/overrides');
    await expect(
      page.getByRole('button', { name: /Delete the override for mobile-layout\.example/i }),
    ).toBeVisible();
  }).toPass({ timeout: 90_000 });
  const overrideTable = page.locator('section', { hasText: 'Manage' }).locator('table').first();
  await expect(overrideTable).toBeVisible();
  await expectNoHorizontalOverflow(page);
  const deleteButton = page.getByRole('button', { name: /Delete the override for mobile-layout\.example/i });
  expect(await deleteButton.evaluate((el) => getComputedStyle(el).opacity)).toBe('1');

  await expect(async () => {
    await page.goto('/app/telemetry');
    await expect(page.getByRole('heading', { name: 'Network Telemetry' })).toBeVisible();
    const wrapper = page.locator('div.overflow-x-auto', { has: page.locator('table') }).first();
    await expect(wrapper).toBeVisible();
    expect(await wrapper.evaluate((el) => el.scrollWidth > el.clientWidth)).toBeTruthy();
  }).toPass({ timeout: 90_000 });
  await expectNoHorizontalOverflow(page);
});

test('login screen fits a small viewport and avoids input zoom', async ({ page }) => {
  await page.goto('/app/analysis');
  await expect(page.getByTestId('login-card')).toBeVisible();
  await expectNoHorizontalOverflow(page);
  const input = page.locator('input').first();
  await expect(input).toBeVisible();
  const fontSize = await input.evaluate((el) => Number.parseFloat(getComputedStyle(el).fontSize));
  expect(fontSize).toBeGreaterThanOrEqual(16);
});
