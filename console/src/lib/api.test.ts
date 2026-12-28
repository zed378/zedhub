import { afterEach, expect, test, vi } from 'vitest';
import { api, ApiError, failureOf } from './api.ts';
import { i18n } from './i18n/index.svelte.ts';
import type { DeviceReview } from './types.ts';

const user = {
	userId: 'u1',
	username: 'person',
	displayName: '',
	roles: [{ role: 'owner' }, { role: 'member', networkId: 'n1' }],
	totpRequired: true,
	totpEnabled: true,
	remainingRecoveryCodes: 9
};
const me = { csrfToken: 'token', ...user };
const review = {
	requestId: 'r1',
	networkId: 'n1',
	networkName: 'office',
	purpose: 'enroll',
	suggestedName: '',
	machineFingerprint: '0123-4567-89ab-cdef-0123-4567-89ab-cdef',
	createdAt: '2026-12-28T10:00:00Z',
	expiresAt: '2026-12-28T10:10:00Z'
};
const seen = review as unknown as DeviceReview;

function reply(body: unknown, init: ResponseInit = {}, type = 'application/json') {
	const send = vi.fn<typeof fetch>(async () => new Response(typeof body === 'string' ? body : JSON.stringify(body), { headers: { 'Content-Type': type }, ...init }));
	vi.stubGlobal('fetch', send);
	return send;
}

function refuse(status: number, type: string, headers: Record<string, string> = {}) {
	return reply({ type, title: 'text of the controller' }, { status, headers: { 'Content-Type': 'application/problem+json', ...headers } });
}

const failure = (p: Promise<unknown>) => p.then(() => 'none', failureOf);

afterEach(() => vi.unstubAllGlobals());

test('drops what it does not know', async () => {
	reply({ ...me, extra: 1 });
	expect(await api.me()).toEqual({ csrfToken: 'token', user });
});

test('sends secrets only in the body and never follows a redirect', async () => {
	const send = reply({ status: 'totp_required' });
	expect(await api.login('person', 'phrase')).toEqual({ status: 'totp_required' });
	const [url, init] = send.mock.calls[0] ?? [];
	expect(url).toBe('/api/v1/auth/login');
	expect(init).toMatchObject({ method: 'POST', redirect: 'error', cache: 'no-store', credentials: 'same-origin', referrerPolicy: 'no-referrer' });
	expect(init?.body).toBe('{"username":"person","password":"phrase"}');
	expect(init?.headers).not.toHaveProperty('X-CSRF-Token');
});

test('sends the CSRF token as a header', async () => {
	const send = reply(review);
	await api.findDevice('token', 'K7QF-2M9X');
	expect(send.mock.calls[0]?.[1]?.headers).toMatchObject({ 'X-CSRF-Token': 'token' });
});

test('knows the problems by their type, not by their status or text', async () => {
	refuse(429, 'urn:zedhub:problem:rate-limited', { 'Retry-After': '30' });
	const err = await api.me().catch((e: unknown) => e);
	expect(err).toBeInstanceOf(ApiError);
	expect(err).toMatchObject({ failure: 'rate-limited', retryAfter: 30 });
	expect(String((err as Error).message)).not.toContain('text of the controller');
	refuse(401, 'urn:zedhub:problem:something-new');
	expect(await failure(api.me())).toBe('unexpected');
	refuse(401, 'https://foreign.example/session-required');
	expect(await failure(api.me())).toBe('unexpected');
});

test.each(['-1', '0', '1.5', 'Wed, 21 Oct 2026 07:28:00 GMT'])('ignores the wait %j', async (wait) => {
	refuse(429, 'urn:zedhub:problem:rate-limited', { 'Retry-After': wait });
	expect(await api.me().catch((e: unknown) => (e as ApiError).retryAfter)).toBeUndefined();
});

test('a proxy page is not a reply of the controller', async () => {
	reply('<h1>502</h1>', { status: 502 }, 'text/html');
	expect(await failure(api.me())).toBe('unexpected');
	reply('<h1>ok</h1>', {}, 'text/html');
	expect(await failure(api.me())).toBe('unexpected');
});

test('refuses a reply that is too large', async () => {
	reply({ ...me, pad: 'x'.repeat(1024 * 1024) });
	expect(await failure(api.me())).toBe('unexpected');
});

test('a change without a usable answer may have happened', async () => {
	vi.stubGlobal('fetch', () => Promise.reject(new TypeError('network')));
	expect(await failure(api.logout('token'))).toBe('no-reply');
	reply('{');
	expect(await failure(api.finishSetup('123456'))).toBe('no-reply');
	reply({ state: 'active', nodeId: 'x', networkId: 'other' });
	expect(await failure(api.confirmDevice('token', 'K7QF-2M9X', seen))).toBe('no-reply');
	reply({ state: 'awaitingApproval', requestId: 'other', networkId: 'n1', expiresAt: review.expiresAt });
	expect(await failure(api.confirmDevice('token', 'K7QF-2M9X', seen))).toBe('no-reply');
});

test('reads the result for the reviewed device', async () => {
	const send = reply({ state: 'active', nodeId: 'node', networkId: 'n1' });
	expect(await api.confirmDevice('token', 'K7QF-2M9X', seen)).toEqual({ state: 'active', nodeId: 'node', networkId: 'n1' });
	expect(send.mock.calls[0]?.[1]?.body).toBe(JSON.stringify({ userCode: 'K7QF-2M9X', machineFingerprint: review.machineFingerprint }));
});

test.each([
	{ machineFingerprint: '0123' },
	{ machineFingerprint: review.machineFingerprint.toUpperCase() },
	{ purpose: 'other' },
	{ networkName: '' },
	{ expiresAt: 'soon' },
	{ suggestedName: undefined }
])('refuses a review with %j', async (change) => {
	reply({ ...review, ...change });
	expect(await failure(api.findDevice('token', 'K7QF-2M9X'))).not.toBe('none');
});

test('every failure has a text without the words of the controller', async () => {
	for (const kind of ['invalid-request', 'session-required', 'not-found', 'conflict', 'internal', 'overloaded', 'unavailable', 'fingerprint-mismatch', 'forbidden']) {
		refuse(400, `urn:zedhub:problem:${kind}`);
		const err = (await api.me().catch((e: unknown) => e)) as ApiError;
		expect(err.failure).toBe(kind);
		expect(i18n.error(err)).not.toMatch(/text of the controller|undefined/);
	}
});
