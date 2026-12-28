import type { Page } from '@playwright/test';
import { alert, expect, loseReply, heading, setUp, signIn, test } from './lab.ts';
import type { Device } from './lab.ts';

async function find(page: Page, code: string) {
	await page.getByLabel('Login code').fill(code);
	await page.getByRole('button', { name: 'Find the device' }).click();
}

async function review(page: Page, device: Device) {
	await find(page, device.code);
	await heading(page, 'Is this your device?');
	const plate = page.getByRole('group', { name: 'Fingerprint of the device' });
	expect((await plate.innerText()).replaceAll(/\s/g, '').replaceAll('-', '')).toBe(device.fingerprint.replaceAll('-', ''));
}

test('a member confirms a device after comparing the fingerprint', async ({ page, lab }) => {
	const who = await lab.account([{ role: 'member', network: 'open' }]);
	const device = await lab.device('open', 'laptop');
	await page.goto('/device');
	await heading(page, 'Sign in');
	await page.getByLabel('Username').fill(who.username);
	await page.getByLabel('Password').fill(who.password);
	await page.keyboard.press('Enter');
	await heading(page, 'Confirm a device');

	await find(page, 'K7QF-2M9');
	await expect(page.getByText('Enter the eight characters of the code.')).toBeVisible();
	await review(page, { ...device, code: device.code.toLowerCase().replace('-', ' ') });
	await expect(page.getByText('laptop')).toBeVisible();
	await expect(page.getByText(device.networkId)).toBeVisible();
	expect(await lab.request('open', device.requestId)).toEqual({ state: 'awaiting_user', node: false });

	await page.getByRole('button', { name: 'Confirm this device' }).click();
	await expect(page.getByText('Compare the fingerprint first')).toBeVisible();
	expect(await lab.request('open', device.requestId)).toEqual({ state: 'awaiting_user', node: false });
	await page.getByLabel('All eight groups match').check();
	await page.getByRole('button', { name: 'Confirm this device' }).click();
	await heading(page, 'The device is confirmed');
	expect(await lab.request('open', device.requestId)).toEqual({ state: 'closed', node: true });
	expect(page.url()).toBe(`${lab.origin}/device`);
	await lab.noLeaks([device.code, device.code.replace('-', '')]);

	// The same machine signs in again: no second approval.
	const again = await lab.device('open', 'laptop', device.requestId);
	await page.getByRole('button', { name: 'Confirm another device' }).click();
	await review(page, again);
	await expect(page.getByText('A device of this network signs in again')).toBeVisible();
	await page.getByRole('button', { name: 'Cancel' }).click();
	await heading(page, 'Confirm a device');
	expect(await lab.request('open', again.requestId)).toEqual({ state: 'awaiting_user', node: false });
});

test('AB-01: a network with approval shows a waiting device, not a member', async ({ page, lab }) => {
	await signIn(page, await lab.account([{ role: 'member', network: 'gated' }]));
	await heading(page, 'Your account');
	await page.goto('/device');
	const device = await lab.device('gated', 'phone');
	await review(page, device);
	await page.getByLabel('All eight groups match').check();
	await page.getByRole('button', { name: 'Confirm this device' }).click();
	await heading(page, 'Waiting for an administrator');
	await expect(page.getByText('the device has no access')).toBeVisible();
	expect(await lab.request('gated', device.requestId)).toEqual({ state: 'awaiting_approval', node: false });
});

test('an administrator confirms without a second approval', async ({ page, lab }) => {
	await setUp(page, lab, await lab.account([{ role: 'network-admin', network: 'gated' }]));
	await page.getByLabel('I have saved these codes').check();
	await page.getByRole('button', { name: 'Continue' }).click();
	await heading(page, 'Your account');
	await page.goto('/device');
	const device = await lab.device('gated', '');
	await review(page, device);
	await page.getByLabel('All eight groups match').check();
	await page.getByRole('button', { name: 'Confirm this device' }).click();
	await heading(page, 'The device is confirmed');
});

test('AB-15: codes that a person may not confirm all look unknown', async ({ page, lab }) => {
	await signIn(page, await lab.account([{ role: 'member', network: 'open' }, { role: 'network-auditor', network: 'gated' }]));
	await heading(page, 'Your account');
	await page.goto('/device');
	const foreign = await lab.device('gated', 'secret-name');
	const texts: string[] = [];
	for (const code of [foreign.code, 'ZZZZ-ZZZZ']) {
		await find(page, code);
		await expect(alert(page)).toContainText('No waiting device has this code');
		texts.push(await page.getByRole('main').innerText());
	}
	expect(texts[0]).toBe(texts[1]);
	expect(texts[0]).not.toContain('secret-name');
});

test('AB-15: a role that ends during the review stops the confirmation', async ({ page, lab }) => {
	const who = await lab.account([{ role: 'member', network: 'open' }]);
	await signIn(page, who);
	await heading(page, 'Your account');
	await page.goto('/device');
	const device = await lab.device('open', 'laptop');
	await review(page, device);
	await lab.dropRoles(who.userId);
	await page.getByLabel('All eight groups match').check();
	await page.getByRole('button', { name: 'Confirm this device' }).click();
	await expect(page.getByText('Your session ended.')).toBeVisible();
	await expect(page.getByText(device.fingerprint.slice(0, 4), { exact: true })).toHaveCount(0);
	expect(await lab.request('open', device.requestId)).toEqual({ state: 'awaiting_user', node: false });
});

test('an expired code and a sixth lookup are explained', async ({ page, lab }) => {
	await signIn(page, await lab.account([{ role: 'member', network: 'open' }]));
	await heading(page, 'Your account');
	await page.goto('/device');
	const device = await lab.device('open', 'laptop');
	await lab.advance(601);
	await find(page, device.code);
	await expect(alert(page)).toContainText('No waiting device has this code');
	for (let i = 0; i < 4; i++) {
		await find(page, 'ZZZZ-ZZZZ');
		await expect(page.getByRole('button', { name: 'Find the device' })).toHaveAttribute('aria-disabled', 'false');
	}
	await find(page, 'ZZZZ-ZZZZ');
	await expect(alert(page)).toContainText(/Too many attempts\. Try again in/);
});

test('a lost confirmation is not reported as a success', async ({ page, lab }) => {
	await signIn(page, await lab.account([{ role: 'member', network: 'open' }]));
	await heading(page, 'Your account');
	await page.goto('/device');
	const device = await lab.device('open', 'laptop');
	await review(page, device);
	let sent = 0;
	await page.route('**/api/v1/enrollments/confirm', async (r) => {
		sent++;
		await loseReply(page, r, 'all');
	});
	await page.getByLabel('All eight groups match').check();
	await page.getByRole('button', { name: 'Confirm this device' }).dblclick();
	await heading(page, 'It is not clear whether the device was confirmed');
	expect(sent, 'requests without a new decision').toBe(1);
	expect(await lab.request('open', device.requestId)).toEqual({ state: 'closed', node: true });
});

test('AB-14: another account in the same browser voids a review', async ({ page, lab, context }) => {
	await signIn(page, await lab.account([{ role: 'member', network: 'open' }]));
	await heading(page, 'Your account');
	await page.goto('/device');
	const device = await lab.device('open', 'laptop');
	await review(page, device);
	const second = await context.newPage();
	await second.goto('/');
	await heading(second, 'Your account');
	await second.getByRole('button', { name: 'Sign out' }).click();
	await signIn(second, await lab.account([{ role: 'member', network: 'open' }]));
	await heading(second, 'Your account');
	await heading(page, 'Confirm a device');
	await expect(page.getByLabel('Login code')).toHaveValue('');
	expect(await lab.request('open', device.requestId)).toEqual({ state: 'awaiting_user', node: false });
});
