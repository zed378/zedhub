import { alert, expect, heading, loseReply, setUp, signIn, signOut, test } from './lab.ts';

test('a member signs in, reloads and signs out', async ({ page, lab }) => {
	const who = await lab.account([{ role: 'member', network: 'open' }], 'Test Person');
	await page.goto('/');
	await heading(page, 'Sign in');
	expect(new URL(page.url()).pathname).toBe('/login');
	await signIn(page, who);
	await heading(page, 'Your account');
	await expect(page.getByText(who.username, { exact: true })).toBeVisible();
	await expect(page.getByText('Test Person')).toBeVisible();
	await expect(page.getByRole('listitem').filter({ hasText: 'Member' })).toContainText('Network ');

	await page.reload();
	await heading(page, 'Your account');
	await page.getByRole('button', { name: 'Sign out' }).click();
	await expect(page.getByText('You are signed out.')).toBeVisible();
	await expect(page.getByText(who.username)).toHaveCount(0);

	// Nothing private comes back with the history.
	await page.goBack().catch(() => null);
	await expect(page.getByText(who.username)).toHaveCount(0);
	await page.goto('/device');
	await heading(page, 'Sign in');
});

test('an account without roles sees why it is empty', async ({ page, lab }) => {
	await signIn(page, await lab.account([]));
	await expect(page.getByText('Your account has no roles yet')).toBeVisible();
});

test('AB-25: an administrator gets nothing before the second factor', async ({ page, lab }) => {
	const who = await lab.account([{ role: 'network-admin', network: 'open' }]);
	await signIn(page, who);
	await heading(page, 'Set up a second factor');
	expect(await page.evaluate(async () => (await fetch('/api/v1/me')).status)).toBe(401);
	await expect(page.getByRole('navigation')).toHaveCount(0);

	const { secret, used, codes } = await setUp(page, lab, who);
	await page.getByRole('button', { name: 'Continue' }).click();
	await expect(page.getByText('Save the codes first')).toBeVisible();
	await page.getByLabel('I have saved these codes').check();
	await page.getByRole('button', { name: 'Continue' }).click();
	await heading(page, 'Your account');
	await expect(page.getByText(codes[0] ?? '-')).toHaveCount(0);
	await signOut(page);

	// A used code fails, the next one works.
	await signIn(page, who);
	await heading(page, 'Enter your second factor');
	const code = page.getByLabel('Six-digit code');
	await code.fill(used);
	await page.getByRole('button', { name: 'Continue' }).click();
	await expect(alert(page)).toContainText('The code was not accepted.');
	await expect(code).toHaveValue('');
	await expect(code).toBeFocused();
	// The limit for one account counts the good attempts too.
	await lab.advance(60);
	await code.fill(await lab.totp(secret));
	await page.getByRole('button', { name: 'Continue' }).click();
	await heading(page, 'Your account');
	await signOut(page);

	// A recovery code works once.
	for (const [i, want] of ['Your account', 'Enter a recovery code'].entries()) {
		await lab.advance(60);
		await signIn(page, who);
		await page.getByRole('button', { name: 'Use a recovery code' }).click();
		await page.getByLabel('Recovery code').fill(codes[0] ?? '');
		await page.getByRole('button', { name: 'Continue' }).click();
		if (i === 1) await expect(alert(page)).toContainText('The recovery code was not accepted.');
		await heading(page, want);
		if (i === 0) {
			await expect(page.getByText('9', { exact: true })).toBeVisible();
			await signOut(page);
		}
	}
});

test('AB-25: wrong, unknown and limited sign-ins look the same until the wait', async ({ page, lab }) => {
	const who = await lab.account([{ role: 'member', network: 'open' }]);
	const say = async (username: string) => {
		await signIn(page, { ...who, username, password: 'wrong password' });
		return alert(page).innerText();
	};
	const wrong = await say(who.username);
	expect(wrong).toContain('was not accepted');
	expect(await say('nobody-here')).toBe(wrong);
	await expect(page.getByLabel('Password')).toHaveValue('');
	let last = '';
	for (let i = 0; i < 6 && !last.includes('Too many attempts'); i++) last = await say(who.username);
	expect(last).toMatch(/Too many attempts\. Try again in \d+ (second|minute)s?\./);
	expect(last).not.toContain(who.username);
});

test('AB-25: a restarted or expired step starts at the password', async ({ page, lab, context }) => {
	const who = await lab.account([{ role: 'owner' }]);
	await signIn(page, who);
	await heading(page, 'Set up a second factor');
	await context.clearCookies();
	await page.getByRole('button', { name: 'Show the setup key' }).click();
	await expect(alert(page)).toContainText('Start again with your password.');
	await heading(page, 'Sign in');
});

test('AB-14: cookies are out of reach and other origins change nothing', async ({ page, lab, context }) => {
	const who = await lab.account([{ role: 'member', network: 'open' }]);
	await signIn(page, who);
	await heading(page, 'Your account');
	const cookies = await context.cookies();
	expect(cookies).toHaveLength(1);
	expect(cookies[0]).toMatchObject({ name: '__Host-zedhub_session', httpOnly: true, secure: true, sameSite: 'Strict', path: '/' });
	expect(await page.evaluate(() => document.cookie)).toBe('');
	expect(await page.evaluate(() => localStorage.length + sessionStorage.length)).toBe(0);
	expect(await page.evaluate(async () => (await indexedDB.databases?.())?.length ?? 0)).toBe(0);
	expect(await page.evaluate(async () => (await caches.keys()).length)).toBe(0);

	const own = await page.evaluate(async () => (await fetch('/api/v1/auth/logout', { method: 'POST' })).status);
	expect(own, 'logout without the CSRF token').toBe(403);

	const other = await context.newPage();
	await other.route('https://foreign.example/', (r) => r.fulfill({ contentType: 'text/html', body: '<!doctype html><title>x</title>' }));
	await other.goto('https://foreign.example/');
	await other.evaluate(
		async (url) => fetch(url, { method: 'POST', mode: 'no-cors', credentials: 'include' }).catch(() => null),
		`${lab.origin}/api/v1/auth/logout`
	);
	await other.close();
	await page.reload();
	await heading(page, 'Your account');
});

test('a session that ended on the controller ends on the page', async ({ page, lab }) => {
	const who = await lab.account([{ role: 'member', network: 'open' }]);
	await signIn(page, who);
	await heading(page, 'Your account');
	await page.getByRole('link', { name: 'Confirm a device' }).first().click();
	await lab.advance(31 * 60);
	await page.getByLabel('Login code').fill('K7QF-2M9X');
	await page.getByRole('button', { name: 'Find the device' }).click();
	await expect(page.getByText('Your session ended.')).toBeVisible();
	await expect(page.getByRole('navigation')).toHaveCount(0);
	// The page goes back to where the person was.
	await signIn2(page, who);
	await heading(page, 'Confirm a device');
});

async function signIn2(page: import('@playwright/test').Page, who: { username: string; password: string }) {
	await page.getByLabel('Username').fill(who.username);
	await page.getByLabel('Password').fill(who.password);
	await page.getByRole('button', { name: 'Sign in' }).click();
}

test('signing out in one tab ends the other', async ({ page, lab, context }) => {
	const who = await lab.account([{ role: 'member', network: 'open' }]);
	await signIn(page, who);
	await heading(page, 'Your account');
	const second = await context.newPage();
	await second.goto('/');
	await heading(second, 'Your account');
	await page.getByRole('button', { name: 'Sign out' }).click();
	await heading(second, 'Sign in');
	await expect(second.getByText(who.username)).toHaveCount(0);
	await signIn(second, who);
	await heading(page, 'Your account');
});

test('the page hides itself after 29 minutes without use', async ({ page, lab }) => {
	await page.clock.install();
	const who = await lab.account([{ role: 'member', network: 'open' }]);
	await signIn(page, who);
	await heading(page, 'Your account');
	let calls = 0;
	page.on('request', () => calls++);
	await page.clock.fastForward('28:50');
	await heading(page, 'Your account');
	await page.clock.fastForward('00:15');
	await heading(page, 'Hidden after a while without use');
	await expect(page.getByText(who.username)).toHaveCount(0);
	expect(calls, 'requests while nobody used the page').toBe(0);
	await page.getByRole('button', { name: 'Show the page' }).click();
	await heading(page, 'Your account');
});

test('a controller that does not answer is not a sign-out', async ({ page, lab }) => {
	const who = await lab.account([{ role: 'member', network: 'open' }]);
	await signIn(page, who);
	await heading(page, 'Your account');
	await page.route('**/api/v1/**', (r) => r.abort());
	await page.getByRole('button', { name: 'Sign out' }).click();
	await expect(alert(page)).toContainText('It is not clear whether you are signed out.');
	await heading(page, 'The controller does not answer');
	await expect(page.getByText(who.username)).toHaveCount(0);
	await page.unroute('**/api/v1/**');
	await page.getByRole('button', { name: 'Try again' }).click();
	await heading(page, 'Your account');
});

for (const part of ['body', 'all'] as const) {
	test(`a lost reply after the setup says what is known (${part})`, async ({ page, lab }) => {
		const who = await lab.account([{ role: 'owner' }]);
		await signIn(page, who);
		await page.getByRole('button', { name: 'Show the setup key' }).click();
		const secret = (await page.locator('dd.key').innerText()).replaceAll(' ', '');
		await page.route('**/api/v1/auth/enroll/confirm', (r) => loseReply(page, r, part));
		await page.getByLabel('Code from the app').fill(await lab.totp(secret));
		await page.getByRole('button', { name: 'Turn on the second factor' }).click();
		if (part === 'body') {
			await heading(page, 'The recovery codes did not arrive');
			await page.getByRole('button', { name: 'Continue' }).click();
			await heading(page, 'Your account');
			return;
		}
		await expect(alert(page)).toContainText('it is not clear whether the second factor is on');
		await heading(page, 'Sign in');
		await signIn(page, who);
		await heading(page, 'Enter your second factor');
	});
}

test('AB-21: secrets stay out of the address, the history, the log and the audit events', async ({ page, lab }) => {
	const who = await lab.account([{ role: 'owner' }]);
	const seen: string[] = [];
	page.on('request', (r) => seen.push(r.url()));
	const { secret, codes } = await setUp(page, lab, who);
	await page.getByLabel('I have saved these codes').check();
	await page.getByRole('button', { name: 'Continue' }).click();
	await heading(page, 'Your account');
	const cookie = (await page.context().cookies())[0]?.value ?? '';
	const csrf = await page.evaluate(async () => ((await (await fetch('/api/v1/me')).json()) as { csrfToken: string }).csrfToken);
	const secrets = [who.password, secret, cookie, csrf, ...codes];
	await lab.noLeaks(secrets);
	const html = await page.content();
	const left = secrets.filter((s) => html.includes(s) || seen.some((u) => u.includes(encodeURIComponent(s)))).length;
	expect(left, 'secrets in the page or in an address').toBe(0);
	await page.goBack().catch(() => null);
	const back = await page.content();
	expect(codes.filter((c) => back.includes(c)).length, 'recovery codes after going back').toBe(0);
});
