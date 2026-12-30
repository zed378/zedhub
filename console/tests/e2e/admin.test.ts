import { readFile } from 'node:fs/promises';
import type { Page, Route } from '@playwright/test';
import { alert, confirmDevice, enter, expect, heading, loseReply, other, signIn, signOut, test } from './lab.ts';

const button = (page: Page, name: string | RegExp) => page.getByRole('button', { name, exact: typeof name === 'string' });
/** Waits for a result, and for the lists that load again after it. */
async function said(page: Page, text: string | RegExp): Promise<void> {
	await expect(page.locator('#outcome')).toHaveText(text);
	await expect(page.locator('main [aria-busy=true]')).toHaveCount(0);
}
const nav = (page: Page) => page.getByRole('navigation', { name: 'Console' }).getByRole('link');

/** The ID of a network, from the address of its page. */
async function openNetwork(page: Page, name: string): Promise<string> {
	await page.goto('/networks');
	await page.getByRole('link', { name, exact: true }).click();
	await heading(page, name);
	return new URL(page.url()).pathname;
}

test('an administrator sees one network and gets no refusals on the way (AB-15)', async ({ page, lab }) => {
	const refused: string[] = [];
	const who = await lab.account([{ role: 'network-admin', network: 'open' }]);
	const foreign = (await lab.device('gated', 'far')).networkId;
	await enter(page, lab, who);
	page.on('response', (r) => r.status() === 403 && refused.push(r.url()));
	await expect(nav(page)).toHaveText(['Networks', 'Users', 'Audit events', 'Relays', 'API tokens', 'Confirm a device', 'Your account']);

	const net = await openNetwork(page, 'open');
	await expect(page.getByRole('link', { name: 'gated' })).toHaveCount(0);
	await expect(button(page, 'Edit the network')).toBeVisible();
	await expect(button(page, 'Delete the network')).toHaveCount(0);
	for (const [area, title] of [['nodes', 'Devices'], ['keys', 'Pre-auth keys'], ['tags', 'Tags'], ['policy', 'Policy'], ['routes', 'Routes and exits'], ['dns', 'DNS']]) {
		await page.goto(`${net}/${area}`);
		await heading(page, title ?? '');
	}
	for (const path of ['/users', '/audit', '/relays', '/tokens']) {
		await page.goto(path);
		await expect(page.locator('h1')).toBeVisible();
		await page.waitForLoadState('networkidle');
		await expect(button(page, /^Add a (user|relay)$/)).toHaveCount(0);
	}
	expect(refused).toEqual([]);

	await page.goto(`/networks/${foreign}`);
	await expect(page.getByText('This does not exist, or you may not see it.')).toBeVisible();
	await expect(page.getByText('gated')).toHaveCount(0);
	// A page that the person has no right to asks the controller, which decides.
	await page.goto('/system');
	await expect(page.getByText('Your roles do not allow this.').first()).toBeVisible();
	await expect(page.getByText('Base domain')).toHaveCount(0);
});

test('a member sees and changes only the own devices (AB-12, AB-15)', async ({ page, lab }) => {
	const [mine, theirs] = [await lab.account([{ role: 'member', network: 'open' }]), await lab.account([{ role: 'member', network: 'open' }])];
	await signIn(page, theirs);
	await heading(page, 'Your account');
	const foreign = await lab.device('open', 'foreign');
	await confirmDevice(page, foreign);
	await signOut(page);
	await signIn(page, mine);
	await heading(page, 'Your account');
	await confirmDevice(page, await lab.device('open', 'laptop'));
	await expect(nav(page)).toHaveText(['Networks', 'API tokens', 'Confirm a device', 'Your account']);
	const net = await openNetwork(page, 'open');
	await expect(page.getByRole('navigation', { name: 'Pages of open' }).getByRole('link')).toHaveText(['Settings', 'Devices', 'DNS']);
	await expect(button(page, 'Edit the network')).toHaveCount(0);

	await page.goto(`${net}/nodes/${foreign.requestId}`);
	await expect(page.getByText('This does not exist, or you may not see it.')).toBeVisible();
	await page.goto(`${net}/nodes`);
	await expect(page.getByText('foreign')).toHaveCount(0);
	await page.getByRole('link', { name: 'laptop' }).click();
	await expect(button(page, 'Change tags')).toHaveCount(0);
	await button(page, 'Rename').click();
	await page.getByRole('textbox', { name: 'Name' }).fill('desk');
	await button(page, 'Save the name').click();
	await said(page, 'The device is now called desk.');
	await expect(page.locator('#outcome')).toBeFocused();
	await heading(page, 'desk');
	await button(page, 'Disable').click();
	await button(page, 'Disable this device').click();
	await said(page, 'desk was disabled.');
	await expect(button(page, 'Enable')).toHaveCount(0);
	await button(page, 'Remove').click();
	await button(page, 'Cancel').click();
	await expect(button(page, 'Remove')).toBeFocused();
	await button(page, 'Remove').click();
	await button(page, 'Remove this device').click();
	await said(page, 'desk was removed.');
	await heading(page, 'Devices');
});

test('an administrator approves one device and rejects another, and ends a key (AB-01, AB-13)', async ({ page, lab }) => {
	const admin = await lab.account([{ role: 'network-admin', network: 'gated' }]);
	const member = await lab.account([{ role: 'member', network: 'gated' }]);
	const [good, bad] = [await lab.device('gated', 'laptop'), await lab.device('gated', 'stranger')];
	await signIn(page, member);
	await heading(page, 'Your account');
	await confirmDevice(page, good);
	await confirmDevice(page, bad);
	expect(await lab.request('gated', good.requestId)).toMatchObject({ node: false });
	await signOut(page);
	await enter(page, lab, admin);
	await page.goto(`/networks/${good.networkId}/nodes`);
	await button(page, 'Approve laptop').click();
	const step = page.locator('form.action');
	await expect(step.getByRole('heading')).toBeFocused();
	await expect(step.getByRole('group', { name: 'Fingerprint of the device' })).toHaveText(good.fingerprint.replaceAll(/\s/g, ''), { useInnerText: false });
	await button(page, 'Approve this device').click();
	await said(page, 'laptop was approved.');
	await button(page, 'Reject stranger').click();
	await button(page, 'Reject this device').click();
	await said(page, 'stranger was rejected.');
	await expect(page.getByText('No device is waiting.')).toBeVisible();
	await expect(page.getByRole('link', { name: 'laptop' })).toBeVisible();
	await expect(page.getByText('The controller forgets the last contact of a device when it restarts.')).toBeVisible();
	await expect(page.getByRole('list', { name: 'Devices of this network' })).toContainText('Not connected since the controller started');
	expect(await lab.request('gated', good.requestId)).toMatchObject({ node: true });
	expect(await lab.request('gated', bad.requestId)).toMatchObject({ node: false });
	await page.getByRole('link', { name: 'laptop' }).click();
	await expect(page.locator('dl.facts')).toContainText('Connection');
	await expect(page.locator('dl.facts')).toContainText('Not connected since the controller started');
	await expect(page.getByText('Connected means the control connection to the controller, not a tunnel between devices.')).toBeVisible();
	await button(page, 'End the key now').click();
	await button(page, 'End this key').click();
	await said(page, 'The key of laptop has ended.');
	await expect(page.locator('dl.facts')).toContainText('Key expired');
});

test('a new pre-auth key shows once, and a lost answer makes no second one (AB-01, AB-21)', async ({ page, lab }) => {
	await enter(page, lab, await lab.account([{ role: 'network-admin', network: 'open' }]));
	const net = await openNetwork(page, 'open');
	await page.goto(`${net}/keys`);
	await button(page, 'Make a key').click();
	await page.getByLabel('Valid for, in hours').fill('25');
	await button(page, 'Make the key').click();
	await expect(page.getByLabel('Valid for, in hours')).toBeFocused();
	await page.getByLabel('Valid for, in hours').fill('0,5');
	await button(page, 'Make the key').click();
	const secret = await page.locator('dd.secret').innerText();
	expect(secret.length).toBeGreaterThan(20);
	await button(page, 'Hide it').click();
	await expect(page.getByText('Save it first, then tick the box.')).toBeVisible();
	await page.getByLabel('I have saved it').check();
	await button(page, 'Hide it').click();
	await said(page, 'The key was made.');
	await expect(page.getByText(secret)).toHaveCount(0);
	expect(await page.content()).not.toContain(secret);
	expect(page.url()).not.toContain(secret);
	await expect(page.getByText('Usable', { exact: true })).toHaveCount(1);
	await button(page, /^Revoke the key/).click();
	await button(page, 'Revoke this key').click();
	await said(page, 'The key was revoked.');
	await expect(page.getByText('Revoked', { exact: true })).toHaveCount(1);

	const path = '**/preauth-keys';
	await button(page, 'Make a key').click();
	await page.route(path, (route) => (route.request().method() === 'POST' ? loseReply(page, route, 'all', 201) : route.fallback()));
	await button(page, 'Make the key').click();
	await expect(alert(page)).toContainText('did not confirm the change');
	await page.unroute(path);
	await button(page, 'Make the key').click();
	await said(page, 'The key was made, but its text did not arrive. Revoke it and make a new one.');
	await expect(page.getByText('Usable', { exact: true })).toHaveCount(1);
	await lab.noLeaks([secret]);
});

test('an old view never overwrites a newer change', async ({ page, lab }) => {
	const who = await lab.account([{ role: 'network-admin', network: 'open' }]);
	await enter(page, lab, who);
	await openNetwork(page, 'open');
	const second = await page.context().newPage();
	await second.goto(page.url());
	await button(second, 'Edit the network').click();
	await button(page, 'Edit the network').click();
	await page.getByRole('textbox', { name: 'Name' }).fill('first');
	await button(page, 'Save').click();
	await said(page, 'The network first was saved.');
	await second.getByLabel('Name').fill('second');
	await button(second, 'Save').click();
	await expect(alert(second)).toContainText('Somebody changed this in the meantime');
	await heading(second, 'first');
	await page.reload();
	await heading(page, 'first');
});

test('the policy page finds errors, refuses failed tests and keeps a text after a conflict (AB-11)', async ({ page, lab }) => {
	await enter(page, lab, await lab.account([{ role: 'network-admin', network: 'open' }]));
	const [a, b] = [await lab.device('open', 'alpha'), await lab.device('open', 'beta')];
	await confirmDevice(page, a);
	await confirmDevice(page, b);
	const net = `/networks/${a.networkId}`;
	await page.goto(`${net}/policy`);
	const text = page.getByLabel('Policy as JSON');
	const policy = (expected: 'allow' | 'deny', port = 443) =>
		JSON.stringify(
			{
				version: 1,
				groups: [],
				allow: [{ sources: [`node:${a.requestId}`], destinations: [`node:${b.requestId}`], protocol: 'tcp', destinationPorts: [port] }],
				tests: [{ source: `node:${a.requestId}`, destination: `node:${b.requestId}`, protocol: 'tcp', destinationPort: 22, expect: expected }]
			},
			null,
			2
		);
	expect(JSON.parse(await text.inputValue())).toMatchObject({ version: 1, allow: [] });

	await text.fill('{\n  "version": 1,\n  "surprise": true\n}');
	await button(page, 'Check').click();
	await expect(alert(page)).toContainText('The policy has errors. Nothing was published.');
	await expect(alert(page)).toContainText('line 3');
	await expect(text).toBeFocused();

	await text.fill(policy('allow'));
	await button(page, 'Check and publish').click();
	await expect(alert(page)).toContainText('A test in the policy failed. Nothing was published.');
	await expect(alert(page)).toContainText('/tests/0');
	await expect(button(page, 'Publish now')).toHaveCount(0);
	await text.fill(policy('deny'));
	await button(page, 'Check and publish').click();
	await button(page, 'Publish now').click();
	await said(page, /^Version \S+ is published/);

	// Another administrator publishes while this text is open.
	const draft = `${policy('deny')} `;
	await text.fill(draft);
	const second = await page.context().newPage();
	await second.goto(`${net}/policy`);
	await second.getByLabel('Policy as JSON').fill(policy('deny', 8443));
	await button(second, 'Check and publish').click();
	await button(second, 'Publish now').click();
	await said(second, /^Version \S+ is published/);
	await button(page, 'Check and publish').click();
	await button(page, 'Publish now').click();
	await expect(alert(page)).toContainText('Somebody changed this in the meantime');
	await expect(text).toHaveValue(draft);
	await expect(page.getByText('Somebody published another version while you were writing')).toBeVisible();

	page.once('dialog', (d) => void d.dismiss());
	await page.getByRole('link', { name: 'Tags' }).click();
	await expect(text).toHaveValue(draft);
	await button(page, 'Take the current version').click();
	await page.getByRole('link', { name: 'Tags' }).click();
	await heading(page, 'Tags');
});

test('an auditor reads the policy and changes nothing (AB-15)', async ({ page, lab }) => {
	await signIn(page, await lab.account([{ role: 'network-auditor', network: 'open' }]));
	await heading(page, 'Your account');
	const net = await openNetwork(page, 'open');
	await page.goto(`${net}/policy`);
	await expect(button(page, 'Check')).toBeVisible();
	await expect(button(page, 'Check and publish')).toHaveCount(0);
	for (const area of ['keys', 'tags', 'routes', 'dns', 'nodes']) {
		await page.goto(`${net}/${area}`);
		await expect(page.locator('h1')).toBeVisible();
		await page.waitForLoadState('networkidle');
		await expect(page.locator('main').getByRole('button', { name: /^(Make|Add|Edit|Approve|Reject|Revoke|Delete)/ })).toHaveCount(0);
	}
});

test('an administrator approves a route and an exit, and revokes them (AB-18, AB-19)', async ({ page, lab }) => {
	await enter(page, lab, await lab.account([{ role: 'network-admin', network: 'open' }]));
	const d = await lab.device('open', 'router');
	await confirmDevice(page, d);
	await lab.offer('open', d.requestId, ['192.168.40.0/24'], true);
	await page.goto(`/networks/${d.networkId}/routes`);
	for (const prefix of ['192.168.40.0/24', '0.0.0.0/0']) {
		await button(page, `Approve ${prefix} on router`).click();
		await expect(page.locator('form.action')).toContainText('Devices that the policy allows');
		await button(page, 'Approve it').click();
		await said(page, `${prefix} on router was approved.`);
		await button(page, `Revoke ${prefix} on router`).click();
		await button(page, 'Revoke it').click();
		await said(page, `${prefix} on router was revoked.`);
		await expect(button(page, `Approve ${prefix} on router`)).toHaveCount(0);
	}
});

test('an owner makes, disables and deletes a user (AB-14)', async ({ page, lab }) => {
	const owner = await lab.account([{ role: 'owner' }]);
	await enter(page, lab, owner);
	await page.goto('/users');
	await button(page, 'Add a user').click();
	await page.getByLabel('Username').fill('No Spaces');
	await page.getByLabel('Role').selectOption('member');
	await button(page, 'Create the user').click();
	await expect(page.getByText('Use three to 64 of the allowed characters.')).toBeVisible();
	await expect(page.getByText('Choose the network for this role.')).toBeVisible();
	await page.getByLabel('Username').fill('robin');
	await page.locator('#role-network').selectOption({ label: 'open' });
	await button(page, 'Create the user').click();
	const password = await page.locator('dd.secret').innerText();
	await page.getByLabel('I have saved it').check();
	await button(page, 'Hide it').click();
	await said(page, 'The user robin was created.');

	const person = await other(page);
	await signIn(person, { userId: '', username: 'robin', password });
	await heading(person, 'Your account');
	await page.getByRole('link', { name: 'robin' }).click();
	await button(page, 'Disable').click();
	await button(page, 'Disable this user').click();
	await said(page, 'robin was disabled.');
	await person.goto('/networks');
	await heading(person, 'Sign in');
	await person.context().close();

	await button(page, 'Enable').click();
	await button(page, 'Enable this user').click();
	await button(page, 'Give a role').click();
	await page.locator('#role-network').selectOption({ label: 'gated' });
	await page.locator('#role-name').selectOption('network-auditor');
	await button(page, 'Give this role').click();
	await said(page, 'The role was given.');
	await button(page, /^Revoke Network auditor.*gated/).click();
	await button(page, 'Revoke this role').click();
	await said(page, 'The role was revoked.');
	await button(page, 'Reset the password').click();
	// A step that is opened before the answer comes must not swallow the password.
	const slow = async (route: Route) => {
		await new Promise((resolve) => setTimeout(resolve, 1000));
		await route.continue();
	};
	await page.route('**/users/*', slow, { times: 1 });
	await button(page, 'Make a new password').click();
	await button(page, 'Change the name').click();
	const reset = await page.locator('dd.secret').innerText();
	expect(reset).not.toBe(password);
	await page.getByLabel('I have saved it').check();
	await button(page, 'Hide it').click();
	await button(page, 'Delete').click();
	await button(page, 'Delete this user').click();
	await said(page, 'robin was deleted.');
	await heading(page, 'Users');
	await lab.noLeaks([password, reset]);

	await page.goto(`/users/${owner.userId}`);
	await button(page, /^Revoke Owner/).click();
	await expect(page.locator('form.action')).toContainText('This is your own role.');
	await button(page, 'Revoke this role').click();
	await expect(alert(page)).toContainText('This is the last owner who can sign in.');
});

test('a token needs a proof, shows once and can be revoked (AB-16)', async ({ page, lab }) => {
	const who = await lab.account([{ role: 'member', network: 'open' }]);
	await signIn(page, who);
	await heading(page, 'Your account');
	await page.goto('/tokens');
	await button(page, 'Make a token').click();
	await expect(page.getByLabel(/^(user:manage|role:grant|token:manage|policy:write)$/)).toHaveCount(0);
	await page.getByRole('textbox', { name: 'Name' }).fill('backup-job');
	await button(page, 'Make the token').click();
	await expect(page.getByText('Choose at least one.')).toBeVisible();
	await page.getByLabel('node:read').check();
	await page.getByLabel('Your current password').fill('not the password');
	await button(page, 'Make the token').click();
	await expect(alert(page)).toContainText('was not accepted');
	await page.getByLabel('Your current password').fill(who.password);
	await button(page, 'Make the token').click();
	const secret = await page.locator('dd.secret').innerText();
	await page.getByLabel('I have saved it').check();
	await button(page, 'Hide it').click();
	await said(page, 'The token was made.');
	expect(await page.content()).not.toContain(secret);
	await button(page, 'Revoke backup-job').click();
	await button(page, 'Revoke this token').click();
	await said(page, 'The token backup-job was revoked.');
	await expect(button(page, 'Revoke backup-job')).toHaveCount(0);
	await lab.noLeaks([secret, who.password]);
});

test('an auditor sees and downloads the events of the own network only (AB-15)', async ({ page, lab }) => {
	const who = await lab.account([{ role: 'network-auditor', network: 'open' }]);
	await lab.device('open', 'near');
	const far = await lab.device('gated', 'far');
	await signIn(page, who);
	await heading(page, 'Your account');
	await page.goto('/audit');
	await expect(page.getByRole('heading', { name: 'join_request.create' })).toHaveCount(1);
	await expect(page.getByLabel('Network')).not.toContainText('gated');
	const [download] = await Promise.all([page.waitForEvent('download'), button(page, 'Download these events').click()]);
	const lines = (await readFile(await download.path(), 'utf8')).trim().split('\n').map((l) => JSON.parse(l) as { networkId: string; end?: true });
	expect(lines.length).toBeGreaterThan(0);
	expect(lines.some((l) => l.networkId === far.networkId || l.end)).toBe(false);
	await expect(page.getByText('The file is complete.')).toBeVisible();

	await page.getByLabel('Action').selectOption('network.delete');
	await button(page, 'Show').click();
	await expect(page.getByText('No events match.')).toBeVisible();
	await page.route('**/audit-events?*', (route) => route.fulfill({ status: 200, contentType: 'application/x-ndjson', body: '{"eventId":"1"}\n' }));
	await button(page, 'Download these events').click();
	await expect(alert(page)).toContainText('no file was saved');
});

test('an owner manages networks, tags, DNS, relays and the base domain', async ({ page, lab }) => {
	await enter(page, lab, await lab.account([{ role: 'owner' }]));
	await page.goto('/networks');
	await button(page, 'Add a network').click();
	await page.getByRole('textbox', { name: 'Name' }).fill('lab');
	await page.getByLabel('IPv4 range').fill('10.80.0.0/20');
	await button(page, 'Create the network').click();
	await said(page, 'The network lab was created.');
	const net = await openNetwork(page, 'lab');
	await expect(page.getByText('180 days')).toBeVisible();

	await page.goto(`${net}/tags`);
	await button(page, 'Add a tag').click();
	await page.getByRole('textbox', { name: 'Name' }).fill('servers');
	await button(page, 'Create the tag').click();
	await said(page, 'The tag servers was created.');
	await button(page, 'Rename servers').click();
	await page.getByRole('textbox', { name: 'Name' }).fill('printers');
	await button(page, 'Save').click();
	await said(page, 'The tag is now called printers.');
	await button(page, 'Delete printers').click();
	await button(page, 'Delete this tag').click();
	await said(page, 'The tag printers was deleted.');

	await page.goto(`${net}/dns`);
	await button(page, 'Edit DNS').click();
	await page.getByLabel('Give devices internal names').check();
	await page.getByLabel('Domains with their own name servers').fill('corp.example dns.example');
	await button(page, 'Save').click();
	await expect(alert(page)).toContainText('Write servers as addresses');
	await page.getByLabel('Domains with their own name servers').fill('corp.example 10.0.0.53');
	await button(page, 'Save').click();
	await said(page, 'The DNS settings were saved.');
	await expect(page.getByRole('heading', { name: 'corp.example' })).toBeVisible();

	await page.goto(net);
	await button(page, 'Delete the network').click();
	await button(page, 'Delete this network').click();
	await said(page, 'The network lab was deleted.');

	await page.goto('/relays');
	await button(page, 'Add a relay').click();
	await page.getByLabel('Name', { exact: true }).fill('relay-1');
	await page.getByLabel('Host name').fill('relay.example');
	await page.getByLabel('Identity key').fill('A'.repeat(42));
	await button(page, 'Add this relay').click();
	await expect(page.getByText('Enter the 43 characters of the public key.')).toBeVisible();
	await page.getByLabel('Identity key').fill(Buffer.alloc(32, 7).toString('base64url'));
	await button(page, 'Add this relay').click();
	await said(page, 'The relay relay-1 was added.');
	await expect(page.getByText('The controller forgets the last contact of a relay when it restarts.')).toBeVisible();
	const relays = page.getByRole('list', { name: 'Relays' });
	await expect(relays).toContainText('Last contact');
	await expect(relays).toContainText('Unknown');
	await button(page, 'Edit relay-1').click();
	await page.getByLabel('UDP port for STUN').fill('0');
	await button(page, 'Save').click();
	await said(page, 'The relay relay-1 was saved.');
	await button(page, 'Disable relay-1').click();
	await button(page, 'Disable this relay').click();
	await said(page, 'The relay relay-1 was disabled.');
	await expect(relays).toContainText('Disabled');
	await expect(relays.locator('.problem')).toHaveCount(0);
	await button(page, 'Enable relay-1').click();
	await button(page, 'Enable this relay').click();
	await said(page, 'The relay relay-1 was enabled.');
	await button(page, 'Remove relay-1').click();
	await button(page, 'Remove this relay').click();
	await said(page, 'The relay relay-1 was removed.');

	await page.goto('/system');
	await expect(page.getByText('Working')).toHaveCount(2);
	await button(page, 'Change the domain').click();
	await page.getByLabel('Base domain').fill('mesh.internal');
	await button(page, 'Save').click();
	await said(page, 'Internal names now end with mesh.internal.');
});

test('a person changes the password and sets up a second factor (AB-25)', async ({ page, lab }) => {
	const who = await lab.account([{ role: 'member', network: 'open' }]);
	await signIn(page, who);
	await heading(page, 'Your account');
	await button(page, 'Change your password').click();
	const next = `${who.password}-2`;
	await page.getByLabel('Your current password').fill(who.password);
	await page.getByLabel('New password', { exact: true }).fill(next);
	await page.getByLabel('New password again').fill('something else');
	await button(page, 'Change the password').click();
	await expect(page.getByText('The two new passwords differ.')).toBeVisible();
	await page.getByLabel('New password again').fill(next);
	await button(page, 'Change the password').click();
	await expect(page.getByText('Your password was changed. Sign in with the new one.')).toBeVisible();
	await signIn(page, { ...who, password: next });
	await heading(page, 'Your account');

	await button(page, 'Set up a second factor').click();
	await page.getByLabel('Your current password').fill(next);
	await button(page, 'Show the setup key').click();
	const secret = (await page.locator('dd.key').innerText()).replaceAll(' ', '');
	await page.getByLabel('Code from the app').fill(await lab.totp(secret));
	await button(page, 'Turn on the second factor').click();
	const list = page.getByRole('list', { name: 'Recovery codes' }).getByRole('listitem');
	await expect(list).toHaveCount(10);
	const codes = await list.allInnerTexts();
	await page.getByLabel('I have saved these codes').check();
	await button(page, 'Continue').click();
	await expect(button(page, 'Make new recovery codes')).toBeVisible();

	await lab.advance(60);
	await button(page, 'Make new recovery codes').click();
	await page.getByLabel('Your current password').fill(next);
	await page.getByLabel('Six-digit code from your app').fill(await lab.totp(secret));
	await button(page, 'Make new codes').click();
	await expect(list).toHaveCount(10);
	const fresh = await list.allInnerTexts();
	expect(fresh.some((c) => codes.includes(c))).toBe(false);
	await page.getByLabel('I have saved these codes').check();
	await button(page, 'Continue').click();
	await expect(button(page, 'Change your password')).toBeVisible();
	await lab.noLeaks([secret, next, ...codes, ...fresh]);
});
