import { expect, test } from '@playwright/test';

const ADMIN_KEY = 'Bearer playwright_test_api_key_1234_abcdefg';
const GUEST_PASSWORD = 'playwright_guest_password_1234';

// Guest sessions exist so a visitor can look up a link. They must not reach
// operator pages, even by typing the URL, and the lookup page itself must not
// expose recent activity from other clients.
test('a guest session can only use the link lookup page', async ({ page, request }) => {
  const adminHeaders = { Authorization: ADMIN_KEY };

  const configure = await request.post('/v1/settings/guest-access', {
    headers: adminHeaders,
    data: { enabled: true, password: GUEST_PASSWORD },
  });
  expect(configure.ok()).toBeTruthy();

  const login = await page.request.post('/v1/auth/login', {
    data: { username: 'guest', password: GUEST_PASSWORD },
  });
  expect(login.ok()).toBeTruthy();

  const session = await page.request.get('/v1/auth/session');
  expect(session.ok()).toBeTruthy();
  const sessionPayload = await session.json();
  expect(sessionPayload.read_only).toBe(true);
  expect(sessionPayload.can_mutate).toBe(false);

  await page.goto('/app/analysis');
  await expect(page.getByRole('heading', { name: 'Domain Inspection' })).toBeVisible();
  await expect(
    page.getByRole('navigation', { name: 'Workspace routes' }).getByRole('link', { name: 'Analysis' }),
  ).toBeVisible();
  await expect(page.getByRole('link', { name: 'Telemetry' })).toHaveCount(0);
  await expect(page.getByRole('link', { name: 'Endpoints' })).toHaveCount(0);
  await expect(page.getByRole('link', { name: 'Overrides' })).toHaveCount(0);
  await expect(page.getByRole('link', { name: 'Reports' })).toHaveCount(0);
  await expect(page.getByRole('link', { name: 'System' })).toHaveCount(0);
  await expect(page.getByRole('link', { name: 'Settings' })).toHaveCount(0);
  await expect(page.getByRole('heading', { name: 'Recent activity' })).toHaveCount(0);

  await page.getByPlaceholder('secure-login-wallet-example.com').fill('example.com');
  await page.getByRole('button', { name: 'Analyze', exact: true }).click();
  await expect(page.getByRole('button', { name: 'Allow', exact: true })).toBeDisabled();
  await expect(page.getByRole('button', { name: 'Block', exact: true })).toBeDisabled();
  await expect(page.getByRole('button', { name: 'OSINT', exact: true })).toHaveCount(0);
  await expect(page.getByRole('button', { name: 'View Raw Data' })).toHaveCount(0);

  for (const path of [
    '/app/overrides',
    '/app/system',
    '/app/endpoints',
    '/app/telemetry',
    '/app/reports',
    '/app/settings',
  ]) {
    await page.goto(path);
    await expect(page).toHaveURL(/\/app\/analysis$/);
    await expect(page.getByRole('heading', { name: 'Domain Inspection' })).toBeVisible();
  }

  for (const path of [
    '/v1/overrides',
    '/v1/groups',
    '/v1/telemetry/recent',
    '/v1/telemetry/stats',
    '/v1/status',
    '/v1/analysis/recent',
    '/v1/analyze/raw?domain=example.com',
    '/v1/osint/evidence?domain=example.com',
    '/v1/agent/status',
  ]) {
    const response = await page.request.get(path);
    expect(response.status(), path).toBe(403);
  }
  const analyze = await page.request.get('/v1/analyze?domain=example.com');
  expect(analyze.status()).toBe(200);
  const feedback = await page.request.post('/v1/url-ml/feedback', {
    data: { event_id: 'guest-denied', label: 'benign' },
  });
  expect(feedback.status()).toBe(403);
});
