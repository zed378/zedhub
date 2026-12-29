import { expect, test as base } from '@playwright/test';
import type { Locator, Page, Route } from '@playwright/test';
import { spawn } from 'node:child_process';
import { createHmac } from 'node:crypto';
import { once } from 'node:events';
import { connect } from 'node:http2';
import { createConnection } from 'node:net';
import { createInterface } from 'node:readline';
import { fileURLToPath } from 'node:url';
import { binary } from './setup.ts';

export type Account = { userId: string; username: string; password: string };
export type Device = { requestId: string; networkId: string; code: string; fingerprint: string };
type Role = { role: string; network?: 'open' | 'gated' };

/** A real controller with synthetic accounts, see test/console/server. */
export class Lab {
	readonly origin: string;
	readonly #control: string;

	constructor(origin: string, control: string) {
		this.origin = origin;
		this.#control = control;
	}

	async #do<T>(command: Record<string, unknown>): Promise<T> {
		const res = await fetch(this.#control, { method: 'POST', body: JSON.stringify(command) });
		if (!res.ok) throw new Error(`test controller: ${await res.text()}`);
		return (await res.json()) as T;
	}

	account = (roles: Role[], name = ''): Promise<Account> => this.#do({ op: 'account', roles, name });
	device = (network: string, name: string, sameMachineAs = ''): Promise<Device> =>
		this.#do({ op: 'device', network, name, sameMachineAs });
	dropRoles = (userId: string): Promise<unknown> => this.#do({ op: 'dropRoles', userId });
	advance = (seconds: number): Promise<unknown> => this.#do({ op: 'advance', seconds });
	request = (network: string, requestId: string): Promise<{ state: string; node: boolean }> =>
		this.#do({ op: 'request', network, requestId });

	/** Sets what an active device offers to pass on. */
	offer = (network: string, nodeId: string, prefixes: string[], exit = false): Promise<unknown> =>
		this.#do({ op: 'offer', network, nodeId, prefixes, exit });

	/** Fails if a secret is in the log or the audit events. Never prints it. */
	async noLeaks(markers: string[]): Promise<void> {
		const { found, bytes } = await this.#do<{ found: number[]; bytes: number }>({ op: 'leaks', markers });
		expect(bytes, 'the log and the audit events are empty').toBeGreaterThan(100);
		expect(found, 'positions of the leaked secrets').toEqual([]);
	}

	/** The code an authenticator app shows now, or some steps later. */
	async totp(secret: string, steps = 0): Promise<string> {
		const { unix } = await this.#do<{ unix: number }>({ op: 'now' });
		const bits = [...secret].map((c) => 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.indexOf(c).toString(2).padStart(5, '0')).join('');
		const key = Buffer.from((bits.match(/.{8}/g) ?? []).map((b) => Number.parseInt(b, 2)));
		const counter = Buffer.alloc(8);
		counter.writeBigUInt64BE(BigInt(Math.floor(unix / 30) + steps));
		const mac = createHmac('sha1', key).update(counter).digest();
		const at = (mac[19] ?? 0) & 0xf;
		return String((mac.readUInt32BE(at) & 0x7fffffff) % 1_000_000).padStart(6, '0');
	}
}

function listens(port: number): Promise<boolean> {
	return new Promise((resolve) => {
		const socket = createConnection(port, 'localhost');
		socket.once('connect', () => resolve(true)).once('error', () => resolve(false));
		socket.once('connect', () => socket.destroy());
	});
}

// Refused requests, and two remarks of WebKit: on a feature that the page does not
// use, and on a slow computer that takes seconds to run a file it loaded early.
const expected = /status of (4|5)\d\d|net::ERR|NetworkError|Failed to load resource|not cross-origin isolated|was preloaded using link preload but not used within a few seconds/;

async function start() {
	const root = fileURLToPath(new URL('../../..', import.meta.url));
	const server = spawn(binary(root), { stdio: ['pipe', 'pipe', 'inherit'] });
	const ended = new Promise<never>((_, reject) => server.once('exit', () => reject(new Error('the test controller ended early'))));
	ended.catch(() => undefined);
	const line = new Promise<string>((resolve) => createInterface({ input: server.stdout }).once('line', resolve));
	const { origin, control } = JSON.parse(await Promise.race([line, ended])) as { origin: string; control: string };
	const ready = expect.poll(() => listens(Number(new URL(origin).port)), { timeout: 10_000 }).toBe(true);
	await Promise.race([ready, ended]);
	return { server, origin, control };
}

type Fixtures = { lab: Lab; clean: void };

export const test = base.extend<Fixtures>({
	// Each test gets its own controller, because some of them move its clock.
	lab: async ({}, use) => {
		// Another program can take the free port before the controller does.
		const { server, origin, control } = await start().catch(start);
		await use(new Lab(origin, control));
		// Closing stdin lets the server remove its folder.
		const ended = new Promise((resolve) => server.once('exit', resolve));
		server.stdin.end();
		await ended;
	},
	baseURL: async ({ lab }, use) => use(lab.origin),
	// A message in the browser console is a fault: a blocked file or style, or an
	// error that nobody handles. Refused requests are expected and reported apart.
	clean: [
		async ({ page }, use) => {
			const messages: string[] = [];
			page.on('console', (m) => {
				if (['error', 'warning'].includes(m.type()) && !expected.test(m.text())) messages.push(m.text());
			});
			page.on('pageerror', (e) => messages.push(e.message));
			await use();
			expect(messages).toEqual([]);
		},
		{ auto: true }
	]
});

export { expect };

export async function signIn(page: Page, who: Account): Promise<void> {
	await page.goto('/login');
	await page.getByLabel(/^(Username|Nama pengguna)$/).fill(who.username);
	await page.getByLabel(/^(Password|Kata sandi)$/).fill(who.password);
	await page.getByRole('button', { name: /^(Sign in|Masuk)$/ }).click();
}

/** Waits for the answer, because leaving the page earlier cancels the request. */
export async function signOut(page: Page): Promise<void> {
	await page.getByRole('button', { name: 'Sign out' }).click();
	await expect(page.getByText('You are signed out.')).toBeVisible();
}

/** Signs in an administrator for the first time and returns the new secrets. */
export async function setUp(page: Page, lab: Lab, who: Account): Promise<{ secret: string; used: string; codes: string[] }> {
	await signIn(page, who);
	await page.getByRole('button', { name: 'Show the setup key' }).click();
	const secret = (await page.locator('dd.key').innerText()).replaceAll(' ', '');
	const used = await lab.totp(secret);
	await page.getByLabel('Code from the app').fill(used);
	await page.getByRole('button', { name: 'Turn on the second factor' }).click();
	const list = page.getByRole('list', { name: 'Recovery codes' }).getByRole('listitem');
	await expect(list).toHaveCount(10);
	const codes = await list.allInnerTexts();
	return { secret, used, codes };
}

/** Signs in and passes the first setup of the second factor. */
export async function enter(page: Page, lab: Lab, who: Account): Promise<{ secret: string; used: string; codes: string[] }> {
	const secrets = await setUp(page, lab, who);
	await page.getByLabel('I have saved these codes').check();
	await page.getByRole('button', { name: 'Continue' }).click();
	await heading(page, 'Your account');
	return secrets;
}

/** Lets the owner of a device confirm it, as after zedhub up --login. */
export async function confirmDevice(page: Page, device: Device): Promise<void> {
	await page.goto('/device');
	await page.locator('#device-code').fill(device.code);
	await page.locator('button[type=submit]').click();
	await page.locator('#match').check();
	await page.locator('button[type=submit]').click();
	await expect(page.locator('#match')).toHaveCount(0);
	await expect(page.locator('dl.facts')).toBeVisible();
}

/** Opens another browser for another person. */
export async function other(page: Page): Promise<Page> {
	const context = await page.context().browser()?.newContext({ ignoreHTTPSErrors: true, locale: 'en-GB', baseURL: new URL(page.url()).origin });
	if (!context) throw new Error('no browser');
	return context.newPage();
}

export async function heading(page: Page, name: string | RegExp): Promise<void> {
	await expect(page.getByRole('heading', { level: 1, name })).toBeVisible();
}

/** The message that a screen reader announces now. */
export function alert(page: Page): Locator {
	return page.getByRole('alert').filter({ hasText: /\S/ });
}

/**
 * Lets the controller do the work of a request and loses the answer: all of it,
 * or only the body. Playwright's own fetch speaks HTTP/1.1, which the controller
 * does not serve.
 */
export async function loseReply(page: Page, route: Route, part: 'all' | 'body', status = 200): Promise<void> {
	const request = route.request();
	const url = new URL(request.url());
	// WebKit leaves the cookies out of the headers it reports.
	const cookie = (await page.context().cookies()).map((c) => `${c.name}=${c.value}`).join('; ');
	const headers = Object.entries(await request.allHeaders()).filter(([k]) => !k.startsWith(':') && k !== 'host' && k !== 'connection');
	const client = connect(url.origin, { rejectUnauthorized: false });
	try {
		const stream = client.request({ ':method': request.method(), ':path': url.pathname, ...Object.fromEntries(headers), cookie });
		stream.end(request.postData() ?? '');
		const [reply] = (await once(stream, 'response')) as [Record<string, string | string[] | undefined>];
		stream.resume();
		await once(stream, 'end');
		expect(reply[':status'], 'the controller did the work').toBe(status);
		if (part === 'all') return await route.abort();
		const cookies = [reply['set-cookie'] ?? []].flat().join('\n');
		await route.fulfill({ status, headers: { 'content-type': 'application/json', 'set-cookie': cookies }, body: '{' });
	} finally {
		client.close();
	}
}
