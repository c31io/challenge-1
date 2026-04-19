const { test, expect } = require('@playwright/test');
const { TOTP } = require('otpauth');
const { randomUUID } = require('crypto');

const BASE_URL = 'http://localhost:8080';
const API_URL = 'http://localhost:3000';

function generateTotp(secret) {
  const totp = new TOTP({ secret });
  return totp.generate();
}

function sleep(ms) {
  return new Promise(r => setTimeout(r, ms));
}

async function addVirtualAuthenticator(page) {
  const client = await page.context().newCDPSession(page);
  await client.send('WebAuthn.enable');
  const result = await client.send('WebAuthn.addVirtualAuthenticator', {
    options: {
      protocol: 'ctap2',
      transport: 'internal',
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
      automaticPresenceSimulation: true,
    },
  });
  return { client, authenticatorId: result.authenticatorId };
}

async function signupAndLoginApi(request, role = 'member') {
  const email = `${role}_${randomUUID()}@test.com`;
  const password = 'Password123!';

  const signupRes = await request.post(`${API_URL}/api/signup`, {
    data: { role, email, password, enable_totp: true }
  });
  expect(signupRes.ok()).toBeTruthy();
  const signupData = await signupRes.json();
  const totpUri = signupData.totp_uri;
  const secretMatch = totpUri.match(/secret=([A-Z2-7]+)/);
  const totpSecret = secretMatch[1];

  const loginRes = await request.post(`${API_URL}/api/login/password`, {
    data: { email, password }
  });
  const loginData = await loginRes.json();

  const totpCode = generateTotp(totpSecret);
  const otpRes = await request.post(`${API_URL}/api/login/otp`, {
    data: { mfa_token: loginData.mfa_token, code: totpCode }
  });
  const otpData = await otpRes.json();

  return {
    email,
    password,
    totpSecret,
    access_token: otpData.access_token,
    refresh_token: otpData.refresh_token,
  };
}

async function cleanupAccount(request, token) {
  try {
    await request.delete(`${API_URL}/api/account`, {
      headers: { 'Authorization': `Bearer ${token}` }
    });
  } catch {
    // Ignore cleanup errors
  }
}

test.describe('Challenge 1 - Multi-Subject Auth', () => {
  test('Member: full signup → login → echo → logout flow', async ({ page }) => {
    const email = `member_${randomUUID()}@test.com`;
    const password = 'Password123!';
    let totpSecret = '';

    // Capture console logs
    page.on('console', msg => console.log('BROWSER CONSOLE:', msg.type(), msg.text()));
    page.on('pageerror', err => console.log('BROWSER ERROR:', err.message));

    // 1. Index page
    await page.goto(`${BASE_URL}/index.html`);
    await expect(page.locator('h1')).toHaveText('Multi-Subject Auth & Echo');

    // 2. Go to signup for Member
    await page.locator('.role-card:has-text("Member") a:has-text("Sign Up")').click();
    await expect(page.locator('h2')).toHaveText('Sign Up');

    // 3. Fill signup form
    await page.selectOption('#role', 'member');
    await page.fill('#email', email);
    await page.fill('#password', password);
    await page.fill('#confirmPassword', password);
    await page.check('#enableTotp');
    await page.click('button[type="submit"]');

    // 4. Wait for QR code to appear and extract TOTP URI
    await expect(page.locator('#totpSection')).not.toHaveClass(/hidden/);
    const totpUri = await page.locator('#totpUri').textContent();
    expect(totpUri).toContain('otpauth://totp/');

    // Extract secret from URI
    const secretMatch = totpUri.match(/secret=([A-Z2-7]+)/);
    expect(secretMatch).toBeTruthy();
    totpSecret = secretMatch[1];
    console.log('TOTP secret:', totpSecret);

    // 5. Go to login
    await page.click('a:has-text("Go to Login")');
    await expect(page.locator('h2')).toHaveText('Log In');

    // 6. Password login
    await page.fill('#email', email);
    await page.fill('#password', password);
    await page.click('#passwordForm button[type="submit"]');

    // 7. OTP step should appear
    await expect(page.locator('#otpForm')).not.toHaveClass(/hidden/);

    // Generate and enter TOTP code
    const totpCode = generateTotp(totpSecret);
    console.log('TOTP code:', totpCode);
    await page.fill('#otpCode', totpCode);
    await page.click('#otpForm button[type="submit"]');

    // 8. Should redirect to app page
    await expect(page.locator('h2')).toHaveText('Echo Console');
    await expect(page.locator('#userInfo')).toContainText('Member');

    // 9. Test echo
    await page.fill('#echoText', 'Hello from Playwright');
    await page.click('#btnEcho');
    await expect(page.locator('#echoResult')).toHaveText('[Member] Hello from Playwright');

    // 10. Go to settings
    await page.click('a:has-text("Settings")');
    await expect(page.locator('h2')).toHaveText('Account Settings');

    // 11. Check passkeys list is visible
    await expect(page.locator('#passkeyList')).toContainText('No passkeys registered.');

    // 12. Logout
    await page.click('button:has-text("Log Out")');
    // After logout, should redirect to index (requireGuest redirects logged-in users)
    await expect(page.locator('h1')).toHaveText('Multi-Subject Auth & Echo');
  });

  test('Community Staff: signup → login → echo → delete account', async ({ page }) => {
    const email = `community_${randomUUID()}@test.com`;
    const password = 'Password123!';
    let totpSecret = '';

    await page.goto(`${BASE_URL}/signup.html?role=community_staff`);
    await expect(page.locator('h2')).toHaveText('Sign Up');

    await page.fill('#email', email);
    await page.fill('#password', password);
    await page.fill('#confirmPassword', password);
    await page.check('#enableTotp');
    await page.click('button[type="submit"]');

    await expect(page.locator('#totpSection')).not.toHaveClass(/hidden/);
    const totpUri = await page.locator('#totpUri').textContent();
    const secretMatch = totpUri.match(/secret=([A-Z2-7]+)/);
    totpSecret = secretMatch[1];

    await page.goto(`${BASE_URL}/login.html`);
    await page.fill('#email', email);
    await page.fill('#password', password);
    await page.click('#passwordForm button[type="submit"]');

    const totpCode = generateTotp(totpSecret);
    await page.fill('#otpCode', totpCode);
    await page.click('#otpForm button[type="submit"]');

    await expect(page.locator('h2')).toHaveText('Echo Console');
    await expect(page.locator('#userInfo')).toContainText('Community Staff');

    await page.fill('#echoText', 'Community test');
    await page.click('#btnEcho');
    await expect(page.locator('#echoResult')).toHaveText('[Community Staff] Community test');

    // Delete account
    await page.click('a:has-text("Settings")');
    page.on('dialog', dialog => dialog.accept());
    await page.click('#btnDeleteAccount');

    // Should redirect to index after account deletion
    await expect(page.locator('h1')).toHaveText('Multi-Subject Auth & Echo');
  });

  test('Role guard: Member cannot access Community Staff echo', async ({ request }) => {
    const { access_token } = await signupAndLoginApi(request, 'member');

    // Try to access community_staff echo with member token
    const echoRes = await request.post(`${API_URL}/api/echo/community_staff`, {
      headers: { 'Authorization': `Bearer ${access_token}` },
      data: { text: 'should fail' }
    });
    expect(echoRes.status()).toBe(403);

    // Cleanup
    await cleanupAccount(request, access_token);
  });

  test('Frontend: wrong password shows error toast', async ({ page }) => {
    await page.goto(`${BASE_URL}/login.html`);
    await expect(page.locator('h2')).toHaveText('Log In');

    await page.fill('#email', 'nobody@test.com');
    await page.fill('#password', 'wrongpassword');
    await page.click('#passwordForm button[type="submit"]');

    // Should show error toast
    await expect(page.locator('.toast')).toBeVisible();
    await expect(page.locator('.toast')).toContainText('Invalid credentials');
  });

  test('Settings: TOTP already enabled, disable blocked without alternative factor', async ({ page }) => {
    const email = `settings_${randomUUID()}@test.com`;
    const password = 'Password123!';

    // Accept all confirm dialogs in this test
    page.on('dialog', dialog => dialog.accept());

    // Signup and login via UI
    await page.goto(`${BASE_URL}/signup.html`);
    await page.fill('#email', email);
    await page.fill('#password', password);
    await page.fill('#confirmPassword', password);
    await page.check('#enableTotp');
    await page.click('button[type="submit"]');
    await expect(page.locator('#totpSection')).not.toHaveClass(/hidden/);

    const totpUri = await page.locator('#totpUri').textContent();
    const secretMatch = totpUri.match(/secret=([A-Z2-7]+)/);
    const totpSecret = secretMatch[1];

    await page.goto(`${BASE_URL}/login.html`);
    await page.fill('#email', email);
    await page.fill('#password', password);
    await page.click('#passwordForm button[type="submit"]');

    const totpCode = generateTotp(totpSecret);
    await page.fill('#otpCode', totpCode);
    await page.click('#otpForm button[type="submit"]');

    await expect(page.locator('h2')).toHaveText('Echo Console');

    // Go to settings
    await page.click('a:has-text("Settings")');
    await expect(page.locator('h2')).toHaveText('Account Settings');

    // TOTP should show as enabled, Enable button hidden, Disable button visible
    await expect(page.locator('#totpStatus')).toContainText('TOTP is enabled.');
    await expect(page.locator('#btnEnableTotp')).toBeHidden();
    await expect(page.locator('#btnDisableTotp')).toBeVisible();

    // Try to disable TOTP (should fail because only password+TOTP, no passkey)
    await page.click('#btnDisableTotp');
    await expect(page.locator('.toast')).toBeVisible();
    await expect(page.locator('.toast')).toContainText('Cannot disable TOTP');

    // Cleanup: delete account
    await page.click('#btnDeleteAccount');
    await expect(page.locator('h1')).toHaveText('Multi-Subject Auth & Echo');
  });

  test('Refresh token flow via API', async ({ request }) => {
    const { refresh_token, access_token } = await signupAndLoginApi(request, 'member');

    // Refresh
    const refreshRes = await request.post(`${API_URL}/api/refresh`, {
      data: { refresh_token: refresh_token }
    });
    expect(refreshRes.ok()).toBeTruthy();
    const refreshData = await refreshRes.json();
    expect(refreshData.access_token).toBeTruthy();
    expect(refreshData.refresh_token).toBeTruthy();

    // Old refresh token should be invalid
    const oldRefreshRes = await request.post(`${API_URL}/api/refresh`, {
      data: { refresh_token: refresh_token }
    });
    expect(oldRefreshRes.status()).toBe(401);

    // Cleanup with new token
    await cleanupAccount(request, refreshData.access_token);
  });

  test('Logout revokes token', async ({ page, request }) => {
    const email = `logout_${randomUUID()}@test.com`;
    const password = 'Password123!';

    // Signup and login via UI
    await page.goto(`${BASE_URL}/signup.html`);
    await page.fill('#email', email);
    await page.fill('#password', password);
    await page.fill('#confirmPassword', password);
    await page.check('#enableTotp');
    await page.click('button[type="submit"]');
    await expect(page.locator('#totpSection')).not.toHaveClass(/hidden/);

    const totpUri = await page.locator('#totpUri').textContent();
    const secretMatch = totpUri.match(/secret=([A-Z2-7]+)/);
    const totpSecret = secretMatch[1];

    await page.goto(`${BASE_URL}/login.html`);
    await page.fill('#email', email);
    await page.fill('#password', password);
    await page.click('#passwordForm button[type="submit"]');

    const totpCode = generateTotp(totpSecret);
    await page.fill('#otpCode', totpCode);
    await page.click('#otpForm button[type="submit"]');

    await expect(page.locator('h2')).toHaveText('Echo Console');

    // Get token from localStorage
    const token = await page.evaluate(() => localStorage.getItem('access_token'));
    expect(token).toBeTruthy();

    // Logout via UI
    await page.click('button:has-text("Log Out")');
    await expect(page.locator('h1')).toHaveText('Multi-Subject Auth & Echo');

    // Try to use the old token via API - should be revoked
    const echoRes = await request.post(`${API_URL}/api/echo/member`, {
      headers: { 'Authorization': `Bearer ${token}` },
      data: { text: 'should fail' }
    });
    expect(echoRes.status()).toBe(401);
  });

  test('Passkey: register passkey from settings', async ({ page }) => {
    const email = `passkey_reg_${randomUUID()}@test.com`;
    const password = 'Password123!';

    await addVirtualAuthenticator(page);

    page.on('console', msg => console.log('BROWSER CONSOLE:', msg.type(), msg.text()));
    page.on('pageerror', err => console.log('BROWSER ERROR:', err.message));

    // Signup
    await page.goto(`${BASE_URL}/signup.html`);
    await page.fill('#email', email);
    await page.fill('#password', password);
    await page.fill('#confirmPassword', password);
    await page.check('#enableTotp');
    await page.click('button[type="submit"]');
    await expect(page.locator('#totpSection')).not.toHaveClass(/hidden/);

    const totpUri = await page.locator('#totpUri').textContent();
    const secretMatch = totpUri.match(/secret=([A-Z2-7]+)/);
    const totpSecret = secretMatch[1];

    // Login
    await page.goto(`${BASE_URL}/login.html`);
    await page.fill('#email', email);
    await page.fill('#password', password);
    await page.click('#passwordForm button[type="submit"]');

    const totpCode = generateTotp(totpSecret);
    await page.fill('#otpCode', totpCode);
    await page.click('#otpForm button[type="submit"]');

    await expect(page.locator('h2')).toHaveText('Echo Console');

    // Go to settings
    await page.click('a:has-text("Settings")');
    await expect(page.locator('h2')).toHaveText('Account Settings');

    // Register passkey
    await page.click('#btnAddPasskey');

    // Should show success toast
    await expect(page.locator('.toast')).toBeVisible();
    await expect(page.locator('.toast')).toContainText('Passkey registered');

    // Passkey should appear in list
    await expect(page.locator('#passkeyList')).not.toContainText('No passkeys registered.');
    await expect(page.locator('#passkeyList code')).toBeVisible();

    // Cleanup: delete account
    page.on('dialog', dialog => dialog.accept());
    await page.click('#btnDeleteAccount');
    await expect(page.locator('h1')).toHaveText('Multi-Subject Auth & Echo');
  });

  test('Passkey: login with passkey', async ({ page }) => {
    const email = `passkey_login_${randomUUID()}@test.com`;
    const password = 'Password123!';

    await addVirtualAuthenticator(page);

    page.on('console', msg => console.log('BROWSER CONSOLE:', msg.type(), msg.text()));
    page.on('pageerror', err => console.log('BROWSER ERROR:', err.message));

    // Signup
    await page.goto(`${BASE_URL}/signup.html`);
    await page.fill('#email', email);
    await page.fill('#password', password);
    await page.fill('#confirmPassword', password);
    await page.check('#enableTotp');
    await page.click('button[type="submit"]');
    await expect(page.locator('#totpSection')).not.toHaveClass(/hidden/);

    const totpUri = await page.locator('#totpUri').textContent();
    const secretMatch = totpUri.match(/secret=([A-Z2-7]+)/);
    const totpSecret = secretMatch[1];

    // Login with password
    await page.goto(`${BASE_URL}/login.html`);
    await page.fill('#email', email);
    await page.fill('#password', password);
    await page.click('#passwordForm button[type="submit"]');

    const totpCode = generateTotp(totpSecret);
    await page.fill('#otpCode', totpCode);
    await page.click('#otpForm button[type="submit"]');

    await expect(page.locator('h2')).toHaveText('Echo Console');

    // Register passkey in settings
    await page.click('a:has-text("Settings")');
    await expect(page.locator('h2')).toHaveText('Account Settings');
    await page.click('#btnAddPasskey');
    await expect(page.locator('.toast')).toContainText('Passkey registered');

    // Logout
    await page.click('button:has-text("Log Out")');
    await expect(page.locator('h1')).toHaveText('Multi-Subject Auth & Echo');

    // Login with passkey
    await page.goto(`${BASE_URL}/login.html`);
    await page.click('#tabPasskey');
    await page.fill('#pkEmail', email);
    await page.click('#btnPasskey');

    // Should redirect to app page
    await expect(page.locator('h2')).toHaveText('Echo Console');
    await expect(page.locator('#userInfo')).toContainText('Member');

    // Echo should work
    await page.fill('#echoText', 'Passkey login works');
    await page.click('#btnEcho');
    await expect(page.locator('#echoResult')).toHaveText('[Member] Passkey login works');

    // Cleanup: delete account
    await page.click('a:has-text("Settings")');
    page.on('dialog', dialog => dialog.accept());
    await page.click('#btnDeleteAccount');
    await expect(page.locator('h1')).toHaveText('Multi-Subject Auth & Echo');
  });

  test('Passkey: login fails when no passkey registered', async ({ page, request }) => {
    const email = `passkey_none_${randomUUID()}@test.com`;
    const password = 'Password123!';

    await addVirtualAuthenticator(page);

    // Signup (no passkey registered)
    await page.goto(`${BASE_URL}/signup.html`);
    await page.fill('#email', email);
    await page.fill('#password', password);
    await page.fill('#confirmPassword', password);
    await page.check('#enableTotp');
    await page.click('button[type="submit"]');
    await expect(page.locator('#totpSection')).not.toHaveClass(/hidden/);

    const totpUri = await page.locator('#totpUri').textContent();
    const secretMatch = totpUri.match(/secret=([A-Z2-7]+)/);
    const totpSecret = secretMatch[1];

    // Login with password to get a token for cleanup
    await page.goto(`${BASE_URL}/login.html`);
    await page.fill('#email', email);
    await page.fill('#password', password);
    await page.click('#passwordForm button[type="submit"]');
    const totpCode = generateTotp(totpSecret);
    await page.fill('#otpCode', totpCode);
    await page.click('#otpForm button[type="submit"]');

    // Get token and cleanup
    const token = await page.evaluate(() => localStorage.getItem('access_token'));

    // Try passkey login
    await page.goto(`${BASE_URL}/login.html`);
    await page.click('#tabPasskey');
    await page.fill('#pkEmail', email);
    await page.click('#btnPasskey');

    // Should show error toast
    await expect(page.locator('.toast')).toBeVisible();
    await expect(page.locator('.toast')).toContainText('No passkey registered');

    // Cleanup
    await cleanupAccount(request, token);
  });
});
