import AxeBuilder from '@axe-core/playwright';
import type { Page } from '@playwright/test';
import { confirmDevice, expect, other, signIn, test } from './lab.ts';
import type { Account, Lab } from './lab.ts';

async function check(page: Page, where: string) {
	const result = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa', 'best-practice']).analyze();
	expect(result.violations.map((v) => `${where}: ${v.id} ${v.nodes.map((n) => n.target.join(' ')).join(', ')}`)).toEqual([]);
	const wide = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
	expect(wide, `${where}: scrolls sideways`).toBeLessThanOrEqual(0);
	const small = await page.locator('button:visible, input:visible:not([type=checkbox]), nav a:visible').evaluateAll((all) =>
		all.filter((e) => e.getBoundingClientRect().height < 44).map((e) => e.textContent)
	);
	expect(small, `${where}: controls below 44 px`).toEqual([]);
}

/** Signs in for the first time, in any language. */
async function owner(page: Page, lab: Lab): Promise<Account> {
	const who = await lab.account([{ role: 'owner' }], 'A name that is long enough to need more than one line on a phone');
	await signIn(page, who);
	await page.locator('main button.act').click();
	await page.locator('#code').fill(await lab.totp((await page.locator('dd.key').innerText()).replaceAll(' ', '')));
	await page.locator('button[type=submit]').click();
	await page.locator('#saved').check();
	await page.locator('button[type=submit]').click();
	await expect(page.locator('dl.facts').first()).toBeVisible();
	return who;
}

/** Checks a page, each step that opens on it, and each step with wrong input. */
async function checkAll(page: Page, path: string, atLeast: number) {
	const steps = page.locator('main button[aria-expanded]');
	const load = async () => {
		await page.goto(path);
		await expect(page.locator('h1')).toBeVisible();
		await page.waitForLoadState('networkidle');
	};
	await load();
	await check(page, path);
	const count = await steps.count();
	expect(count, `${path}: steps`).toBeGreaterThanOrEqual(atLeast);
	for (let i = 0; i < count; i++) {
		if (i > 0) await load();
		const step = steps.nth(i);
		const where = `${path}, ${await step.innerText()}`;
		await step.click();
		const form = page.locator('form.action');
		await expect(form).toBeVisible();
		await expect(form.locator('h2'), `${where}: focus`).toBeFocused();
		await check(page, where);
		// An empty required field means that nothing is sent.
		const empty = await form.locator('input[required]').evaluateAll((all) => all.some((e) => (e as HTMLInputElement).value === ''));
		if (!empty) continue;
		await form.locator('button[type=submit]').click();
		await expect(form.locator('.field-error').first()).toBeVisible();
		await check(page, `${where}, with errors`);
	}
}

/** Sends the first step of a page and waits for the new entry or secret. */
async function add(page: Page, path: string, values: Record<string, string>, result: string) {
	await page.goto(path);
	await page.locator('main button[aria-expanded]').first().click();
	for (const [id, value] of Object.entries(values)) await page.locator(id).fill(value);
	await page.locator('form.action button[type=submit]').click();
	await expect(page.locator(result)).toHaveCount(1);
}

test('the pages of a network pass the accessibility checks @layout', async ({ page, lab }) => {
	test.setTimeout(150_000);
	await owner(page, lab);
	const device = await lab.device('open', 'a-name-with-exactly-as-many-characters-as-a-device-may-suggest');
	await confirmDevice(page, device);
	const net = `/networks/${device.networkId}`;
	await checkAll(page, '/networks', 1);
	await checkAll(page, net, 2);
	await checkAll(page, `${net}/nodes`, 0);
	await checkAll(page, `${net}/nodes/${device.requestId}`, 4);
	await checkAll(page, `${net}/policy`, 0);
	await checkAll(page, `${net}/dns`, 1);
});

test('keys, tags and routes pass the accessibility checks @layout', async ({ page, lab }) => {
	test.setTimeout(150_000);
	await owner(page, lab);
	const device = await lab.device('open', 'a-name-with-exactly-as-many-characters-as-a-device-may-suggest');
	await confirmDevice(page, device);
	await lab.offer('open', device.requestId, ['192.168.40.0/24', 'fd12:3456:789a:bcde::/64'], true);
	const net = `/networks/${device.networkId}`;
	await add(page, `${net}/tags`, { '#tag-name': 'servers' }, 'ul.rows li');
	await add(page, `${net}/keys`, {}, 'dd.secret');
	await check(page, 'new key');
	await checkAll(page, `${net}/keys`, 2);
	await checkAll(page, `${net}/tags`, 3);
	await checkAll(page, `${net}/routes`, 6);
});

test('users and approvals pass the accessibility checks @layout', async ({ page, lab }) => {
	test.setTimeout(150_000);
	await owner(page, lab);
	const member = await lab.account([{ role: 'member', network: 'gated' }], 'Robin');
	const waiting = await lab.device('gated', 'laptop');
	const theirs = await other(page);
	await signIn(theirs, member);
	await expect(theirs.locator('dl.facts').first()).toBeVisible();
	await confirmDevice(theirs, waiting);
	await theirs.context().close();
	await checkAll(page, '/', 1);
	await checkAll(page, `/networks/${waiting.networkId}/nodes`, 2);
	await checkAll(page, '/users', 1);
	await checkAll(page, `/users/${member.userId}`, 5);
});

test('tokens, audit events, relays and system pass the accessibility checks @layout', async ({ page, lab }) => {
	test.setTimeout(150_000);
	await owner(page, lab);
	const relay = { '#relay-name': 'relay-1', '#relay-host': 'relay.example', '#relay-key': Buffer.alloc(32, 7).toString('base64url') };
	await add(page, '/relays', relay, 'ul.rows li');
	await checkAll(page, '/tokens', 1);
	await checkAll(page, '/audit', 0);
	await checkAll(page, '/relays', 4);
	await checkAll(page, '/system', 1);
});

test('every screen of a device owner passes the automated accessibility checks @layout', async ({ page, lab }) => {
	test.setTimeout(150_000);
	await page.goto('/login');
	await expect(page.locator('h1')).toBeVisible();
	await check(page, 'login');
	await page.locator('button[type=submit]').click();
	await expect(page.locator('.field-error')).toHaveCount(2);
	await check(page, 'login with errors');

	const admin = await lab.account([{ role: 'owner' }], 'A name that is long enough to need more than one line on a phone');
	await signIn(page, admin);
	await expect(page.locator('main button.act')).toBeVisible();
	await check(page, 'setup');
	await page.locator('main button.act').click();
	const key = page.locator('dd.key');
	await expect(key).toBeVisible();
	await check(page, 'setup key');
	await page.locator('#code').fill(await lab.totp((await key.innerText()).replaceAll(' ', '')));
	await page.locator('button[type=submit]').click();
	await expect(page.locator('ul.codes li')).toHaveCount(10);
	await check(page, 'recovery codes');
	await page.locator('#saved').check();
	await page.locator('button[type=submit]').click();
	await expect(page.locator('dl.facts')).toBeVisible();
	await check(page, 'account');

	await page.goto('/device');
	await expect(page.locator('#device-code')).toBeVisible();
	await check(page, 'device');
	await page.locator('#device-code').fill('ZZZZ-ZZZZ');
	await page.locator('button[type=submit]').click();
	await expect(page.locator('.notice.problem')).toBeVisible();
	await check(page, 'unknown code');
	const device = await lab.device('gated', 'a-name-with-exactly-as-many-characters-as-a-device-may-suggest');
	await page.locator('#device-code').fill(device.code);
	await page.locator('button[type=submit]').click();
	await expect(page.locator('.plate')).toBeVisible();
	await check(page, 'review');
	await page.locator('#match').check();
	await page.locator('button[type=submit]').click();
	await expect(page.locator('dl.facts')).toBeVisible();
	await check(page, 'confirmed');

	await page.goto('/no-such-page');
	await expect(page.locator('main a[href="/"]')).toBeVisible();
	await check(page, 'missing page');
});

/** Moves with Tab and checks that the focus is visible. */
async function tabTo(page: Page, selector: string) {
	for (let i = 0; i < 25; i++) {
		if (await page.locator(selector).evaluateAll((all) => all.some((e) => e === document.activeElement))) {
			const outline = await page.evaluate(() => getComputedStyle(document.activeElement as Element).outlineStyle);
			expect(outline, `${selector} shows the focus`).not.toBe('none');
			return;
		}
		await page.keyboard.press('Tab');
	}
	throw new Error(`${selector} is not reachable with Tab`);
}

test('the device flow works with the keyboard alone @layout', async ({ page, lab }) => {
	const who = await lab.account([{ role: 'member', network: 'open' }]);
	await page.goto('/device');
	await expect(page.locator('#username')).toBeVisible();
	await tabTo(page, '#username');
	await page.keyboard.type(who.username);
	await tabTo(page, '#password');
	await page.keyboard.type(who.password);
	await page.keyboard.press('Enter');
	await expect(page.locator('#device-code')).toBeVisible();
	await expect(page.locator('h1')).toBeFocused();
	const device = await lab.device('open', 'laptop');
	await tabTo(page, '#device-code');
	await page.keyboard.type(device.code);
	await page.keyboard.press('Enter');
	await expect(page.locator('.plate')).toBeVisible();
	await expect(page.locator('h1')).toBeFocused();
	await tabTo(page, '#match');
	await page.keyboard.press('Space');
	await tabTo(page, 'button[type=submit]');
	await page.keyboard.press('Enter');
	await expect.poll(() => lab.request('open', device.requestId)).toEqual({ state: 'closed', node: true });
});

test('an administrator adds and deletes a tag with the keyboard alone @layout', async ({ page, lab }) => {
	await owner(page, lab);
	const { networkId } = await lab.device('open', 'laptop');
	await page.goto(`/networks/${networkId}/tags`);
	const opener = 'main button[aria-expanded]';
	const step = page.locator('form.action');
	await expect(page.locator(opener)).toBeVisible();
	await tabTo(page, opener);
	await page.keyboard.press('Enter');
	await expect(step.locator('h2')).toBeFocused();
	await tabTo(page, 'form.action button[type=button]');
	await page.keyboard.press('Space');
	await expect(step).toHaveCount(0);
	await expect(page.locator(opener)).toBeFocused();
	await page.keyboard.press('Enter');
	await tabTo(page, '#tag-name');
	await page.keyboard.type('No Good');
	await page.keyboard.press('Enter');
	await expect(page.locator('#tag-name')).toBeFocused();
	await expect(page.locator('#tag-name')).toHaveAttribute('aria-invalid', 'true');
	await page.keyboard.press('ControlOrMeta+a');
	await page.keyboard.type('servers');
	await page.keyboard.press('Enter');
	await expect(page.locator('#outcome')).toBeFocused();
	await tabTo(page, 'ul.rows li button:last-of-type');
	await page.keyboard.press('Enter');
	await expect(step.locator('h2')).toBeFocused();
	await tabTo(page, 'form.action button[type=submit]');
	await page.keyboard.press('Enter');
	await expect(page.locator('#outcome')).toBeFocused();
	await expect(page.locator('ul.rows')).toHaveCount(0);
});
