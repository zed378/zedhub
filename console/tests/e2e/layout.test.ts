import AxeBuilder from '@axe-core/playwright';
import type { Page } from '@playwright/test';
import { expect, signIn, test } from './lab.ts';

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

test('every screen passes the automated accessibility checks @layout', async ({ page, lab }) => {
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

test('the device flow works with the keyboard alone @layout', async ({ page, lab }) => {
	const who = await lab.account([{ role: 'member', network: 'open' }]);
	await page.goto('/device');
	await expect(page.locator('#username')).toBeVisible();
	const tabTo = async (selector: string) => {
		for (let i = 0; i < 25; i++) {
			if (await page.locator(selector).evaluateAll((all) => all.some((e) => e === document.activeElement))) {
				const outline = await page.evaluate(() => getComputedStyle(document.activeElement as Element).outlineStyle);
				expect(outline, `${selector} shows the focus`).not.toBe('none');
				return;
			}
			await page.keyboard.press('Tab');
		}
		throw new Error(`${selector} is not reachable with Tab`);
	};
	await tabTo('#username');
	await page.keyboard.type(who.username);
	await tabTo('#password');
	await page.keyboard.type(who.password);
	await page.keyboard.press('Enter');
	await expect(page.locator('#device-code')).toBeVisible();
	await expect(page.locator('h1')).toBeFocused();
	const device = await lab.device('open', 'laptop');
	await tabTo('#device-code');
	await page.keyboard.type(device.code);
	await page.keyboard.press('Enter');
	await expect(page.locator('.plate')).toBeVisible();
	await expect(page.locator('h1')).toBeFocused();
	await tabTo('#match');
	await page.keyboard.press('Space');
	await tabTo('button[type=submit]');
	await page.keyboard.press('Enter');
	await expect.poll(() => lab.request('open', device.requestId)).toEqual({ state: 'closed', node: true });
});
