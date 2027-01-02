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
    { path: '/app/endpoints', heading: 'Endpoints' },
    { path: '/app/overrides', heading: 'Domain Overrides' },
    { path: '/app/reports', heading: 'User Reports' },
    { path: '/app/system', heading: 'System' },
    { path: '/app/settings', heading: 'Settings' },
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
  // Row actions stay pinned to the right edge of the horizontally scrollable table.
  await expect
    .poll(async () => {
      const box = await deleteButton.boundingBox();
      return box ? box.x + box.width : Number.POSITIVE_INFINITY;
    })
    .toBeLessThanOrEqual(391);

  // Brand row actions are likewise pinned to the viewport and are large enough to tap.
  await expect(async () => {
    await page.goto('/app/overrides');
    const brandEdit = page.getByRole('button', { name: 'Edit the brand rule for acb' }).first();
    await expect(brandEdit).toBeVisible({ timeout: 15_000 });
    const brandBox = await brandEdit.boundingBox();
    expect(brandBox).not.toBeNull();
    expect(brandBox!.height).toBeGreaterThanOrEqual(40);
    expect(brandBox!.width).toBeGreaterThanOrEqual(40);
    expect(brandBox!.x + brandBox!.width).toBeLessThanOrEqual(391);
  }).toPass({ timeout: 90_000 });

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

test('settings, modals, and narrow phones keep controls inside the viewport', async ({ page, request }) => {
  await loginAdmin(page);
  await page.goto('/app/settings');
  await expect(page.getByRole('heading', { name: 'Settings' }).first()).toBeVisible({ timeout: 20_000 });
  await expectNoHorizontalOverflow(page);

  // The adblock match-mode select used to force the whole page wider than the phone.
  const select = page.locator('#adblock-match-mode');
  await expect(select).toBeVisible();
  const selectRight = await select.evaluate((el) => el.getBoundingClientRect().right);
  expect(selectRight).toBeLessThanOrEqual(390);
  // The page heading is visible above the fold, before the emergency control card.
  const headingBox = await page.getByRole('heading', { name: 'Settings' }).boundingBox();
  expect(headingBox).not.toBeNull();
  expect(headingBox!.y).toBeLessThan(390);

  // Smaller phone width: settings must still fit without horizontal page scroll.
  await page.setViewportSize({ width: 360, height: 800 });
  await page.goto('/app/settings');
  await expect(page.getByRole('heading', { name: 'Settings' }).first()).toBeVisible({ timeout: 20_000 });
  await expectNoHorizontalOverflow(page);
  const narrowSelectRight = await page
    .locator('#adblock-match-mode')
    .evaluate((el) => el.getBoundingClientRect().right);
  expect(narrowSelectRight).toBeLessThanOrEqual(360);

  // Info tooltips are interactive controls: their touch target must be at least 24px.
  const tooltip = page.locator('.info-tooltip-trigger').first();
  const tooltipBox = await tooltip.boundingBox();
  expect(tooltipBox).not.toBeNull();
  expect(tooltipBox!.width).toBeGreaterThanOrEqual(24);
  expect(tooltipBox!.height).toBeGreaterThanOrEqual(24);

  // The policy-group modal must leave a margin on both sides of the phone viewport.
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto('/app/endpoints');
  await expect(page.getByRole('heading', { name: 'Endpoints' }).first()).toBeVisible({ timeout: 20_000 });
  await page.getByRole('button', { name: /Add Group/i }).click();
  const dialog = page.getByRole('dialog');
  await expect(dialog).toBeVisible();
  const dialogBox = await dialog.boundingBox();
  expect(dialogBox).not.toBeNull();
  expect(dialogBox!.x).toBeGreaterThanOrEqual(8);
  expect(dialogBox!.x + dialogBox!.width).toBeLessThanOrEqual(390 - 8);
  await page.keyboard.press('Escape');
  await expect(dialog).toHaveCount(0);

  // Mobile report cards expose 44px-tall review actions instead of an off-screen table.
  const reportResponse = await request.post('/block/report', {
    form: {
      domain: 'mobile-report.example',
      contact: 'mobile@example.com',
      note: 'Mobile review card regression fixture.',
    },
  });
  expect(reportResponse.ok()).toBeTruthy();
  await page.goto('/app/reports');
  await expect(page.getByRole('heading', { name: 'User Reports' }).first()).toBeVisible({ timeout: 20_000 });
  const allowButton = page
    .getByRole('button', { name: 'Allow mobile-report.example as a false positive' })
    .first();
  await expect(allowButton).toBeVisible({ timeout: 20_000 });
  const allowBox = await allowButton.boundingBox();
  expect(allowBox).not.toBeNull();
  expect(allowBox!.height).toBeGreaterThanOrEqual(44);
  await expectNoHorizontalOverflow(page);
});

test('guest notice popover stays inside the phone viewport and clears the heading', async ({ browser }) => {
  const guestContext = await browser.newContext({
    viewport: { width: 390, height: 844 },
    hasTouch: true,
    isMobile: true,
  });
  const guestPage = await guestContext.newPage();
  try {
    await guestPage.route('**/v1/auth/session', (route) =>
      route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          username: 'guest',
          role: 'guest',
          read_only: true,
          can_mutate: false,
          can_view_settings: false,
          guest_message:
            'Khách không được quyền thay đổi hoặc áp dụng các chính sách mới vào hệ thống, nếu muốn hãy liên hệ với quản trị viên của Safe Zone DNS tại contact@quorix.io.vn.',
        }),
      }),
    );
    await guestPage.goto('/app/analysis');
    const heading = guestPage.getByRole('heading', { name: 'Domain Inspection' });
    await expect(heading).toBeVisible({ timeout: 20_000 });

    const bell = guestPage.getByLabel('Guest access notice');
    await expect(bell).toBeVisible();
    await bell.click();
    const bubble = guestPage.locator('#guest-access-notice');
    await expect(bubble).toBeVisible();
    const bubbleBox = await bubble.boundingBox();
    expect(bubbleBox).not.toBeNull();
    expect(bubbleBox!.x).toBeGreaterThanOrEqual(0);
    expect(bubbleBox!.x + bubbleBox!.width).toBeLessThanOrEqual(391);

    const bellBox = await bell.boundingBox();
    const headingBox = await heading.boundingBox();
    expect(bellBox).not.toBeNull();
    expect(headingBox).not.toBeNull();
    expect(headingBox!.y).toBeGreaterThanOrEqual(bellBox!.y + bellBox!.height);
    await expectNoHorizontalOverflow(guestPage);

    // A guest only sees one dock item; it renders as a compact centered pill.
    const dockBox = await guestPage.getByTestId('workspace-dock').boundingBox();
    expect(dockBox).not.toBeNull();
    expect(dockBox!.width).toBeLessThan(200);
  } finally {
    await guestContext.close();
  }
});
