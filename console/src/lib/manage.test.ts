import { afterEach, expect, test, vi } from 'vitest';
import { api } from './api.ts';
import { exportAudit } from './auditexport.ts';
import { ApiError, failureOf } from './http.ts';
import { all, manage } from './manage.ts';

const net = '018f0000-0000-7000-8000-000000000001';
const other = '018f0000-0000-7000-8000-000000000002';
const network = {
	networkId: net,
	name: 'office',
	ipv4Prefix: '10.80.0.0/20',
	ipv6UlaPrefix: 'fd00::/48',
	requireApproval: false,
	nodeKeyLifetimeS: 86400,
	createdAt: '2026-12-28T10:00:00Z'
};

function reply(body: BodyInit | null | object, init: ResponseInit = {}, type = 'application/json') {
	const send = vi.fn<typeof fetch>(
		async () =>
			new Response(body === null || typeof body === 'string' || body instanceof ReadableStream ? body : JSON.stringify(body), {
				...init,
				headers: { 'Content-Type': type, ...(init.headers as Record<string, string>) }
			})
	);
	vi.stubGlobal('fetch', send);
	return send;
}

const failure = (p: Promise<unknown>) => p.then(() => 'none', failureOf);
const headers = (send: ReturnType<typeof reply>) => send.mock.calls[0]?.[1]?.headers as Record<string, string>;

afterEach(() => vi.unstubAllGlobals());

test('a change names the version that the person saw', async () => {
	reply(network, { headers: { ETag: '"v1"' } });
	expect((await manage.network(net)).etag).toBe('"v1"');
	const send = reply(network);
	await manage.updateNetwork('token', net, '"v1"', { name: 'office' });
	expect(headers(send)).toMatchObject({ 'If-Match': '"v1"', 'X-CSRF-Token': 'token' });
	reply(network);
	expect(await failure(manage.network(net)), 'an object without a version').toBe('unexpected');
});

test('a creation carries its repeat key, except where the body has a password', async () => {
	const send = reply(network, { status: 201 });
	await manage.createNetwork('token', 'key', { name: 'office', ipv4Prefix: '10.80.0.0/20', requireApproval: false, nodeKeyLifetimeS: 86400 });
	expect(headers(send)['Idempotency-Key']).toBe('key');
	const users = reply({}, { status: 201 });
	await manage.createUser('token', { username: 'person', displayName: '', password: 'phrase', grants: [] }).catch(() => undefined);
	expect(headers(users)).not.toHaveProperty('Idempotency-Key');
});

test('refuses an object of another network (AB-15)', async () => {
	reply({ ...network, networkId: other }, { headers: { ETag: '"v1"' } });
	expect(await failure(manage.network(net))).toBe('unexpected');
	reply({ items: [{ tagId: other, networkId: other, name: 'servers' }] });
	expect(await failure(manage.tags(net))).toBe('unexpected');
});

test('an ID cannot change the path of a request', async () => {
	const send = reply(network, { headers: { ETag: '"v1"' } });
	await manage.network('../users?x=1').catch(() => undefined);
	expect(send.mock.calls[0]?.[0]).toBe('/api/v1/networks/..%2Fusers%3Fx%3D1');
});

test('a change with a broken answer may have happened', async () => {
	reply('{');
	expect(await failure(manage.disableNode('token', net, other))).toBe('no-reply');
	reply('{');
	expect(await failure(manage.networks())).toBe('unexpected');
	reply(null, { status: 204 });
	expect(await failure(manage.removeNode('token', net, other))).toBe('none');
});

test('takes codes and places from a refused policy, never text', async () => {
	reply(
		{
			type: 'urn:zedhub:problem:invalid-policy',
			errors: [
				{ code: 'invalidPort', pointer: '/rules/0/ports/1', message: 'text of the controller' },
				{ code: 'invalidJson', pointer: '', byteOffset: 7 },
				{ code: 'two words', pointer: '' },
				{ code: 'wrongType', pointer: 'no slash' },
				null
			]
		},
		{ status: 422 },
		'application/problem+json'
	);
	const err = await manage.publishPolicy('token', net, '"v1"', '{"version":1}').catch((e: unknown) => e);
	expect(err).toBeInstanceOf(ApiError);
	expect((err as ApiError).issues).toEqual([
		{ code: 'invalidPort', pointer: '/rules/0/ports/1' },
		{ code: 'invalidJson', pointer: '', byteOffset: 7 }
	]);
});

test('sends a policy exactly as it was written', async () => {
	const send = reply({ valid: true, tests: [] });
	const raw = '{ "version": 1,\n  "version": 1 }';
	await manage.checkPolicy('token', net, raw).catch(() => undefined);
	expect(send.mock.calls[0]?.[1]?.body).toBe(raw);
});

test('six digits are a code of the app and everything else is a recovery code', () => {
	expect(api.factor(' 123 456 ')).toEqual({ code: '123456' });
	expect(api.factor('ABCD-EFGH')).toEqual({ recoveryCode: 'ABCD-EFGH' });
	expect(api.factor(' ')).toEqual({});
});

test('reads all pages up to a limit and says if it is not everything', async () => {
	const read = vi.fn(async (cursor?: string) => ({ items: [cursor ?? 'first'], next: 'more' }));
	expect(await all(read, 3)).toEqual({ items: ['first', 'more', 'more'], complete: false });
	expect(await all(async () => ({ items: [1], next: undefined }))).toEqual({ items: [1], complete: true });
});

const lines = '{"eventId":"1"}\n{"eventId":"2"}\n';
const nd = 'application/x-ndjson';

test('an export is only a file when its last line arrived', async () => {
	const send = reply(`${lines}{"end":true,"truncated":false,"nextCursor":null}\n`, {}, nd);
	const whole = await exportAudit({ networkId: net, action: '' }, 'c1');
	expect(send.mock.calls[0]?.[0]).toBe(`/api/v1/audit-events?networkId=${net}&cursor=c1&format=ndjson`);
	expect(await whole.file.text()).toBe(lines);
	expect(whole.next).toBeUndefined();

	reply(`${lines}{"end":true,"truncated":true,"nextCursor":"c2"}\n`, {}, nd);
	expect((await exportAudit({})).next).toBe('c2');
	reply('{"end":true,"truncated":false}\n', {}, nd);
	expect(await (await exportAudit({})).file.text()).toBe('');

	for (const broken of [lines, `${lines}{"end":tr`, '', '\n', 'null\n']) {
		reply(broken, {}, nd);
		expect(await failure(exportAudit({})), JSON.stringify(broken)).toBe('no-reply');
	}
	reply({ type: 'urn:zedhub:problem:rate-limited' }, { status: 429 }, 'application/problem+json');
	expect(await failure(exportAudit({}))).toBe('rate-limited');
});
